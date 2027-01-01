"""Logique métier d'un agent CTI : publier, relire, consulter, exporter."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import crypto, membership
from .chain import TLP_NAMES, Chain, ChainError
from .config import Settings
from .ipfs import IPFSClient
from .nodes import REQUEST_TTL, NodeManager, NodeRegistry
from .sources import MispError, push_to_misp
from .stix_utils import IOC, build_bundle, bundle_to_bytes, iocs_from_bundle, report_title, sanitize, to_wazuh_cdb

log = logging.getLogger("ctiagent")


class NoKeyYet(Exception):
    """La clé de déchiffrement n'a pas encore été remise à cette organisation."""


class Agent:
    def __init__(self, settings: Settings, chain: Chain | None = None, ipfs: IPFSClient | None = None):
        self.s = settings
        self.chain = chain or Chain(settings.rpc_url, settings.deployment_file, settings.private_key)
        self.ipfs = ipfs or IPFSClient(settings.ipfs_url)
        self._pool: ThreadPoolExecutor | None = None
        self._enc_key = self._load_or_create_enc_key()
        # Clés des paquets produits, rangées par déploiement : après un redéploiement des contrats,
        # la numérotation des renseignements repart à 1 et ne doit pas reprendre d'anciennes clés.
        registry = self.chain.c["registry"].address
        self._vault = settings.vault
        self._keys_file = settings.data_dir / f"package_keys-{registry[2:10].lower()}.json"
        self._keys: dict[str, str] = self._read_keys()
        self._last_block = -1
        self.nodes = NodeManager(self)
        self.registry = NodeRegistry(self)
        self._ballots_to_close: dict[str, int] = {}  # votes d'adhésion ouverts : compte → échéance

    # ------------------------------------------------------------ clés locales

    _vault = None  # coffre à clés ; sans lui, les clés sont dans des fichiers de agent/data/<role>/

    def _load_or_create_enc_key(self):
        if self.s.vault:
            stored = self.s.vault.update("encryption", lambda cur: cur or {
                "pem": crypto.private_key_to_pem(crypto.generate_encryption_key()).decode()})
            return crypto.private_key_from_pem(stored["pem"].encode())
        path = self.s.data_dir / "encryption_key.pem"
        if path.exists():
            return crypto.private_key_from_pem(path.read_bytes())
        key = crypto.generate_encryption_key()
        path.write_bytes(crypto.private_key_to_pem(key))
        return key

    @property
    def encryption_public_key(self) -> bytes:
        return crypto.public_key_bytes(self._enc_key)

    def _read_keys(self) -> dict[str, str]:
        if self._vault:
            return self._vault.read(self._keys_file.stem) or {}
        return json.loads(self._keys_file.read_text(encoding="utf-8")) if self._keys_file.exists() else {}

    # Publications simultanées et surveillance de la chaîne écrivent dans le même fichier.
    _keys_lock = threading.Lock()

    def _update_keys(self, add: dict[str, str], drop: str | None = None) -> None:
        # Un autre processus de la même organisation (script, test) a pu ajouter des clés :
        # on repart du fichier pour ne pas les effacer, et on le remplace d'un seul coup.
        def merge(stored: dict[str, str]) -> dict[str, str]:
            keys = {**self._keys, **stored, **add}
            keys.pop(drop, None)
            return keys

        with self._keys_lock:
            if self._vault:
                self._keys = self._vault.update(self._keys_file.stem, merge)
                return
            keys = merge(self._read_keys())
            tmp = self._keys_file.with_suffix(f".{uuid.uuid4().hex[:8]}.tmp")
            with tmp.open("w", encoding="utf-8") as f:
                json.dump(keys, f, indent=2)
                f.flush()
                os.fsync(f.fileno())  # sur le disque avant de continuer, même en cas de coupure
            tmp.replace(self._keys_file)
            self._keys = keys

    @staticmethod
    def _pending(cipher_hash: bytes) -> str:
        """Nom provisoire d'une clé, tant que le numéro du renseignement n'est pas connu."""
        return "pending:" + cipher_hash.hex()

    def _save_package_key(self, intel_id: int, key: bytes, pending: str | None = None) -> None:
        self._update_keys({str(intel_id): key.hex()}, drop=pending)

    def _own_key(self, intel_id: int) -> str | None:
        """Clé d'un paquet produit ici ; le fichier est relu si elle n'est pas encore connue.

        Si l'agent s'est arrêté entre l'envoi de la transaction et sa confirmation, la clé est encore
        rangée sous l'empreinte du paquet : elle est alors rattachée à son numéro.
        """
        if str(intel_id) not in self._keys:
            with self._keys_lock:
                self._keys = {**self._keys, **self._read_keys()}
            if str(intel_id) not in self._keys and any(k.startswith("pending:") for k in self._keys):
                info = self.chain.intel(intel_id)
                pending = self._pending(bytes.fromhex(info["cipherHash"][2:]))
                key = self._keys.get(pending)
                if key and info["producer"] == self.s.address:
                    self._save_package_key(intel_id, bytes.fromhex(key), pending)
                    log.info("clé du renseignement %s retrouvée après une interruption", intel_id)
        return self._keys.get(str(intel_id))

    # ------------------------------------------------------------ adhésion (organisation)

    MEMBER_STATUS = ["None", "Pending", "Active", "Suspended", "Rejected", "Voting"]

    def participant(self, account: str | None = None) -> dict:
        p = self.chain.call("participants", "getParticipant", account or self.s.address)
        return {"orgId": "0x" + p[0].hex(), "dossierHash": "0x" + p[1].hex(), "encPubKey": "0x" + p[2].hex(),
                "status": self.MEMBER_STATUS[p[3]], "requestedAt": p[4], "joinedAt": p[5]}

    def ballot(self, account: str | None = None) -> dict:
        """Vote en cours, ou dernier vote, concernant une organisation."""
        b = self.chain.call("participants", "getBallot", account or self.s.address)
        return {"kind": ["admission", "suspension"][b[0]], "open": b[1], "openedAt": b[2], "deadline": b[3],
                "eligible": b[4], "required": b[5], "approvals": b[6], "rejections": b[7],
                "roles": {"contributor": b[9], "reviewer": b[10], "consumer": b[11]}}

    def request_membership(self, contact: str = "", agent_url: str | None = None) -> tuple[dict, str]:
        """Étape 1 : prépare le dossier, l'inscrit (empreinte seule) sur la chaîne et le signe.

        Idempotent : si une demande est déjà en cours ou acceptée, renvoie le dossier existant.
        """
        local = self.s.data_dir / "dossier.json"
        status = self.participant()["status"]
        if status not in ("None", "Rejected") and local.exists():
            saved = json.loads(local.read_text(encoding="utf-8"))
            return saved["dossier"], saved["signature"]
        dossier = membership.make_dossier(
            name=self.s.name, contact=contact, account=self.s.address, org_id=membership.new_org_id(),
            enc_pub_key=self.encryption_public_key, agent_url=agent_url,
        )
        self.chain.send(self.chain.c["participants"].functions.requestMembership(
            bytes.fromhex(dossier["orgId"][2:]), membership.dossier_hash(dossier), self.encryption_public_key))
        signature = membership.sign_dossier(dossier, self.s.private_key)
        local.write_text(json.dumps({"dossier": dossier, "signature": signature}, indent=2, ensure_ascii=False),
                         encoding="utf-8")
        return dossier, signature

    def send_dossier(self, dossier: dict, signature: str) -> dict:
        """Transmet le dossier signé à l'agent du coordinateur (hors chaîne)."""
        r = httpx.post(f"{self.s.coordinator_url}/organizations", json={"dossier": dossier, "signature": signature},
                       timeout=30)
        if r.status_code >= 400:
            raise ChainError(f"dossier refusé par le coordinateur : {r.json().get('detail', r.text)}")
        return r.json()

    def profile(self) -> dict:
        p = self.participant()
        score, pos, neg = self.chain.call("reputation", "recordOf", self.s.address)
        roles = {}
        for r in ("CONTRIBUTOR_ROLE", "REVIEWER_ROLE", "CONSUMER_ROLE"):
            roles[r.split("_")[0].lower()] = self.chain.call(
                "participants", "hasRole", self.chain.call("participants", r), self.s.address
            )
        return {
            "role": self.s.role,
            "name": self.s.name,
            "address": self.s.address,
            "orgId": p["orgId"],
            "status": p["status"],
            "isCoordinator": self.is_coordinator,
            "ballot": b if p["status"] in ("Voting", "Suspended") and (b := self.ballot())["open"] else None,
            "roles": roles,
            "reputation": score,
            "positive": pos,
            "negative": neg,
            "balance": str(self.chain.call("token", "balanceOf", self.s.address)),
        }

    # ------------------------------------------------------------ annuaire

    _names_cache: tuple[float, dict] = (0.0, {})

    def names(self) -> dict[str, str]:
        """Nom d'affichage de chaque compte, tiré de l'annuaire du coordinateur (30 s de cache).

        Sans annuaire joignable, un nom court dérivé de l'identifiant opaque est affiché.
        """
        at, cached = self._names_cache
        if time.time() - at < 30 and cached:
            return cached
        try:
            entries = self.directory() if self.is_coordinator else \
                httpx.get(f"{self.s.coordinator_url}/directory", timeout=5).json()
            names = {e["account"]: e["name"] for e in entries}
        except (httpx.HTTPError, ValueError):
            names = {}
        names.setdefault(self.s.address, self.s.name)
        self._names_cache = (time.time(), names)
        return names

    # ------------------------------------------------------------ coordinateur

    @property
    def is_coordinator(self) -> bool:
        if not hasattr(self, "_is_coord"):
            self._is_coord = self.chain.call("participants", "hasRole", b"\x00" * 32, self.s.address)
        return self._is_coord

    @property
    def dossiers(self) -> membership.DossierStore:
        return membership.DossierStore(self.s.data_dir)

    def _require_coordinator(self) -> None:
        if not self.is_coordinator:
            raise PermissionError("réservé à l'agent du coordinateur")

    def active_signer(self, purpose: str, at: int, signature: str, record: dict | None = None) -> str:
        """Compte qui a signé une demande reçue d'un autre agent ; il doit être un membre actif."""
        if not isinstance(at, int) or abs(time.time() - at) > REQUEST_TTL:
            raise PermissionError("demande expirée")
        try:
            signer = membership.request_signer(purpose, at, signature, record)
        except Exception:
            raise PermissionError("signature illisible") from None
        if self.participant(signer)["status"] != "Active":
            raise PermissionError("réservé aux membres actifs du consortium")
        return signer

    def receive_dossier(self, dossier: dict, signature: str) -> dict:
        """Étape 2 (début) : vérifie qu'un dossier correspond à une demande inscrite sur la chaîne."""
        self._require_coordinator()
        account = dossier.get("account", "")
        try:
            signer = membership.signer_of(dossier, signature)
        except Exception:
            raise ValueError("signature illisible") from None
        if signer != account:
            raise ValueError("le dossier n'est pas signé par le compte qui fait la demande")
        p = self.participant(account)
        if p["status"] != "Pending":
            raise ValueError("aucune demande en attente sur la chaîne pour ce compte")
        if p["orgId"] != dossier.get("orgId") or p["dossierHash"] != "0x" + membership.dossier_hash(dossier).hex():
            raise ValueError("le dossier ne correspond pas à l'empreinte inscrite sur la chaîne")
        if p["encPubKey"] != dossier.get("encPubKey"):
            raise ValueError("la clé de chiffrement du dossier diffère de celle publiée")
        self.dossiers.save(account, dossier, signature)
        self._names_cache = (0.0, {})
        return {"account": account, "orgId": p["orgId"], "status": "dossier reçu et vérifié"}

    def _dossier_view(self, account: str, p: dict) -> dict:
        rec = self.dossiers.get(account)
        d = rec["dossier"] if rec else None
        verified = bool(d) and p["dossierHash"] == "0x" + membership.dossier_hash(d).hex()
        return {
            "account": account, **{k: p[k] for k in ("orgId", "status", "requestedAt", "joinedAt", "dossierHash")},
            "dossierReceived": bool(d), "dossierVerified": verified,
            "name": membership.display_name(d["name"]) if verified else None, "contact": d["contact"] if verified else None,
            "agentUrl": d.get("agentUrl") if verified else None,
            "submittedAt": d.get("submittedAt") if verified else None,
        }

    def organizations(self) -> list[dict]:
        self._require_coordinator()
        role_ids = {r: self.chain.call("participants", f"{r.upper()}_ROLE") for r in ("contributor", "reviewer", "consumer")}
        out = []
        for a in self.chain.call("participants", "members"):
            row = self._dossier_view(a, self.participant(a))
            if row["status"] in ("Voting", "Suspended"):
                row["ballot"] = b if (b := self.ballot(a))["open"] else None
            row["roles"] = {r: self.chain.call("participants", "hasRole", rid, a) for r, rid in role_ids.items()}
            out.append(row)
        return out

    def directory(self) -> list[dict]:
        """Annuaire des membres admis (actifs ou suspendus) : nom, identifiant opaque, agent.

        Les contacts et les demandes en cours ne sont pas diffusés.
        """
        self._require_coordinator()
        out = []
        for a in self.chain.call("participants", "members"):
            p = self.participant(a)
            if p["status"] not in ("Active", "Suspended"):
                continue
            v = self._dossier_view(a, p)
            out.append({"account": a, "orgId": p["orgId"], "status": p["status"],
                        "name": v["name"] or f"org-{p['orgId'][2:10]}", "agentUrl": v["agentUrl"]})
        return out

    def decide(self, account: str, action: str, justification: str = "", *, contributor: bool = True,
               reviewer: bool = True, consumer: bool = True, initial_balance: int = 50 * 10**18) -> dict:
        """Avis favorable (ouvre le vote des membres), refus, suspension ou réactivation.

        Les membres fondateurs sont admis directement : au démarrage, il n'y a personne pour voter.

        La justification reste hors chaîne (journal du coordinateur) ; seule son empreinte
        est inscrite avec la décision. L'admission exige un dossier reçu et vérifié.
        """
        self._require_coordinator()
        p = self.chain.c["participants"]
        jh = membership.justification_hash(justification)
        if action == "approve":
            if not self._dossier_view(account, self.participant(account))["dossierVerified"]:
                raise ValueError("dossier d'adhésion non reçu ou non vérifié : admission impossible")
            if self.founding_open:
                receipt = self.chain.send(p.functions.approve(account, contributor, reviewer, consumer))
                self._grant_initial_balance(account, initial_balance)
            else:  # la dotation sera versée à l'admission, par process_events
                receipt = self.chain.send(p.functions.openAdmissionVote(account, contributor, reviewer, consumer, jh))
        elif action == "reject":
            receipt = self.chain.send(p.functions.reject(account, jh))
        elif action == "suspend":
            receipt = self.chain.send(p.functions.suspend(account, jh))
        elif action == "reactivate":
            receipt = self.chain.send(p.functions.reactivate(account, jh))
        else:
            raise ValueError(f"action inconnue : {action}")
        entry = {"account": account, "action": action, "justification": justification.strip(),
                 "justificationHash": "0x" + jh.hex(), "tx": receipt.transactionHash.hex(),
                 "block": receipt.blockNumber, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        if action == "approve":
            entry["roles"] = {"contributor": contributor, "reviewer": reviewer, "consumer": consumer}
        self.dossiers.log_decision(entry)
        self._names_cache = (0.0, {})
        return {**entry, "status": self.participant(account)["status"]}

    @property
    def founding_open(self) -> bool:
        """Vrai tant que le coordinateur peut encore admettre des membres fondateurs sans vote."""
        return self.chain.call("participants", "founders") < self.chain.call("participants", "founderLimit")

    def _grant_initial_balance(self, account: str, amount: int = 50 * 10**18) -> None:
        if amount and not self.chain.call("token", "initialGranted", account):
            self.chain.send(self.chain.c["token"].functions.grantInitialBalance(account, amount))

    # ------------------------------------------------------------ vote des membres

    def ballots_for(self, at: int, signature: str) -> list[dict]:
        """Coordinateur : nom et avis pour chaque vote ouvert, réservés aux membres actifs.

        Le contact et le reste du dossier ne sont pas transmis.
        """
        self._require_coordinator()
        self.active_signer("lecture des votes d'adhésion", at, signature)
        last = {d["account"]: d["justification"] for d in self.dossiers.decisions()}
        out = []
        for a in self.chain.call("participants", "members"):
            p = self.participant(a)
            if p["status"] in ("Voting", "Suspended") and self.ballot(a)["open"]:
                out.append({"account": a, "name": self._dossier_view(a, p)["name"], "justification": last.get(a, "")})
        return out

    def open_votes(self) -> list[dict]:
        """Votes ouverts, lus sur la chaîne, avec le nom et l'avis fournis par le coordinateur."""
        votes = []
        for a in self.chain.call("participants", "members"):
            p = self.participant(a)
            if p["status"] not in ("Voting", "Suspended") or a == self.s.address:
                continue
            b = self.ballot(a)
            if b["open"]:
                mine = self.chain.call("participants", "ballotVoteOf", a, self.s.address)
                votes.append({"account": a, "orgId": p["orgId"], **b, "myVote": [None, True, False][mine],
                              "canVote": self.participant()["joinedAt"] < b["openedAt"],
                              "name": None, "justification": None})
        if votes:
            at = int(time.time())
            try:
                r = httpx.post(f"{self.s.coordinator_url}/organizations/votes", timeout=10,
                               json={"at": at, "signature": membership.sign_request("lecture des votes d'adhésion", self.s.private_key, at)})
                known = {d["account"]: d for d in r.json()} if r.status_code == 200 else {}
            except (httpx.HTTPError, ValueError):
                known = {}  # coordinateur absent : le vote reste possible, avec l'identifiant opaque
            for v in votes:
                d = known.get(v["account"], {})
                v.update(name=d.get("name"), justification=d.get("justification"))
        return votes

    def vote_on_member(self, account: str, support: bool) -> dict:
        self.chain.send(self.chain.c["participants"].functions.voteOnMember(account, support))
        return {"status": self.participant(account)["status"], **self.ballot(account)}

    def _follow_ballots(self, start: int, latest: int) -> int:
        """Clôt les votes arrivés à échéance et, chez le coordinateur, verse la dotation des admis.

        Le coordinateur clôt en premier ; les autres agents prennent le relais au bout de 30 s,
        pour qu'il ne puisse pas laisser un vote en suspens.
        """
        for e in self.chain.logs("participants", "MemberVoteOpened", start, latest):
            self._ballots_to_close[e["args"]["account"]] = e["args"]["deadline"]
        actions, grace = 0, 0 if self.is_coordinator else 30
        now = self.chain.w3.eth.get_block(latest)["timestamp"] if self._ballots_to_close else 0
        for account, deadline in list(self._ballots_to_close.items()):
            if now <= deadline + grace:
                continue
            b = self.ballot(account)
            if b["open"] and now > b["deadline"]:
                try:
                    self.chain.send(self.chain.c["participants"].functions.closeVote(account))
                    actions += 1
                except ChainError:
                    pass  # un autre agent vient de le clore
            if not b["open"] or now > b["deadline"]:
                del self._ballots_to_close[account]
        if self.is_coordinator:
            for e in self.chain.logs("participants", "MemberApproved", start, latest):
                if not self.chain.call("token", "initialGranted", e["args"]["account"]):
                    self._grant_initial_balance(e["args"]["account"])
                    actions += 1
                self._names_cache = (0.0, {})
        return actions

    def membership_history(self) -> list[dict]:
        """Journal public des décisions, lu sur la chaîne et complété par les justifications locales."""
        self._require_coordinator()
        latest = self.chain.w3.eth.block_number
        names = dict(self.names())
        for a in self.chain.call("participants", "members"):  # candidates : nom connu du coordinateur seul
            names.setdefault(a, self._dossier_view(a, self.participant(a))["name"])
        decisions = self.dossiers.decisions()
        notes = {d["justificationHash"]: d["justification"] for d in decisions}
        by_tx = {d["tx"].removeprefix("0x"): d["justification"] for d in decisions}
        labels = {"MembershipRequested": "demande d'adhésion", "MemberApproved": "admission",
                  "MembershipRejected": "refus", "MemberSuspended": "suspension", "MemberReactivated": "réactivation",
                  "MemberVoteOpened": "ouverture du vote", "MemberVoteCast": "vote", "MemberVoteClosed": "résultat du vote"}
        out = []
        for ev, label in labels.items():
            for e in self.chain.logs("participants", ev, 0, latest):
                a = e["args"]
                jh = "0x" + a["justificationHash"].hex() if any(a.get("justificationHash", b"")) else None
                if ev == "MemberVoteOpened":
                    label = f"ouverture du vote ({'admission' if a['kind'] == 0 else 'suspension'}, {a['required']} voix requises sur {a['eligible']})"
                elif ev == "MemberVoteCast":
                    label = f"{names.get(a['voter']) or a['voter'][:10]} vote {'pour' if a['support'] else 'contre'}"
                elif ev == "MemberVoteClosed":
                    label = (f"{'admission' if a['kind'] == 0 else 'suspension'} {'approuvée' if a['passed'] else 'non approuvée'} "
                             f"({a['approvals']} pour, {a['rejections']} contre)")
                item = {"block": e["blockNumber"], "logIndex": e["logIndex"], "tx": e["transactionHash"].hex(), "event": label,
                        "account": a["account"], "orgId": "0x" + a["orgId"].hex() if "orgId" in a else None,
                        "name": names.get(a["account"]), "justificationHash": jh,
                        "justification": notes.get(jh) if jh else by_tx.get(e["transactionHash"].hex().removeprefix("0x"))}
                if ev == "MemberApproved":
                    item["roles"] = {"contributor": a["contributor"], "reviewer": a["reviewer"], "consumer": a["consumer"]}
                out.append(item)
        out.sort(key=lambda x: (x["block"], x["logIndex"]), reverse=True)
        return out

    # ------------------------------------------------------------ publication

    def publish(
        self,
        iocs: list[IOC],
        *,
        tlp: str = "GREEN",
        title: str,
        description: str = "",
        intel_type: str = "indicator",
        observed_at: datetime | None = None,
    ) -> dict:
        """Anonymise, chiffre, dépose sur IPFS et inscrit la preuve sur la chaîne."""
        self.nodes.require()
        if not self.s.consortium_key:
            self.s.consortium_key = self.nodes.consortium_key()
        tlp = tlp.upper()
        if tlp not in TLP_NAMES:
            raise ValueError(f"TLP inconnu : {tlp}")
        clean = sanitize(iocs)
        if not clean.kept:
            raise ValueError("aucun indicateur partageable après anonymisation")
        observed_at = observed_at or datetime.now(timezone.utc)

        bundle = build_bundle(clean.kept, producer_name=self.s.name, tlp=tlp, title=title,
                              description=description, observed_at=observed_at)
        key = crypto.new_package_key()
        package = crypto.encrypt_package(bundle_to_bytes(bundle), key)
        cipher_hash = crypto.sha256(package)
        cid = self.ipfs.add(package)
        dedup = crypto.dedup_key(self.s.consortium_key, [i.normalized() for i in clean.kept])

        # Le contrat refuse une observation postérieure au bloc, et la simulation de la transaction
        # utilise l'heure du dernier bloc : l'horloge du PC peut avoir plusieurs secondes d'avance sur lui.
        observed_ts = min(int(observed_at.timestamp()), self.chain.w3.eth.get_block("latest")["timestamp"])
        # La clé est enregistrée AVANT l'envoi : si l'agent s'arrête ensuite, la publication reste lisible.
        pending = self._pending(cipher_hash)
        self._update_keys({pending: key.hex()})
        try:
            receipt = self.chain.send(
                self.chain.c["registry"].functions.submitIntel(
                    cid, cipher_hash, dedup, TLP_NAMES.index(tlp), intel_type, observed_ts
                )
            )
        except ChainError:  # refus certain du contrat ; toute autre erreur laisse un doute, la clé est gardée
            self._update_keys({}, drop=pending)
            raise
        intel_id = self.chain.events(receipt, "registry", "IntelSubmitted")[0]["intelId"]
        self._save_package_key(intel_id, key, pending)
        reviewers = self.chain.events(receipt, "validation", "ReviewOpened")[0]["reviewers"]
        for r in reviewers:
            self._deliver_key(intel_id, r)
        log.info("renseignement %s publié (%s IoC, TLP:%s)", intel_id, len(clean.kept), tlp)
        return {
            "intelId": intel_id,
            "cid": cid,
            "cipherHash": "0x" + cipher_hash.hex(),
            "tlp": tlp,
            "kept": [asdict(i) for i in clean.kept],
            "removed": [{"ioc": asdict(i), "reason": why} for i, why in clean.removed],
            "reviewers": list(reviewers),
            "txHash": receipt.transactionHash.hex(),
            "block": receipt.blockNumber,
        }

    def revoke(self, intel_id: int) -> None:
        self.chain.send(self.chain.c["registry"].functions.revoke(intel_id))

    # ------------------------------------------------------------ distribution des clés

    def _deliver_key(self, intel_id: int, recipient: str) -> bool:
        key_hex = self._own_key(intel_id)
        if not key_hex:
            return False
        if self.chain.call("access", "keyEnvelope", intel_id, recipient):
            return False  # déjà remise
        pub = self.chain.call("participants", "encryptionKeyOf", recipient)
        envelope = crypto.ecies_encrypt(bytes(pub), bytes.fromhex(key_hex))
        self.chain.send(self.chain.c["access"].functions.deliverKey(intel_id, recipient, envelope))
        log.info("clé du renseignement %s remise à %s", intel_id, recipient)
        return True

    def process_events(self) -> int:
        """Traite les événements de la chaîne qui demandent une action de ce producteur.

        - ReviewOpened   : remise de la clé aux relecteurs désignés ;
        - AccessGranted  : remise de la clé au consommateur autorisé ;
        - validation d'un renseignement TLP:CLEAR : publication de la clé en clair.
        Idempotent : une clé déjà remise n'est pas renvoyée.
        """
        latest = self.chain.w3.eth.block_number
        start = self._last_block + 1
        if start > latest:
            return 0
        actions = 0
        for e in self.chain.logs("validation", "ReviewOpened", start, latest):
            if e["args"]["producer"] == self.s.address:
                for r in e["args"]["reviewers"]:
                    actions += self._deliver_key(e["args"]["intelId"], r)
        for e in self.chain.logs("access", "AccessGranted", start, latest):
            iid = e["args"]["intelId"]
            if self.chain.call("registry", "producerOf", iid) == self.s.address:
                actions += self._deliver_key(iid, e["args"]["consumer"])
        for e in self.chain.logs("registry", "IntelStatusChanged", start, latest):
            iid, status = e["args"]["intelId"], e["args"]["status"]
            if status == 2 and self._own_key(iid):
                info = self.chain.intel(iid)
                if info["tlp"] == "CLEAR" and info["producer"] == self.s.address \
                        and not self.chain.call("access", "clearKey", iid):
                    self.chain.send(self.chain.c["access"].functions.publishClearKey(iid, bytes.fromhex(self._own_key(iid))))
                    actions += 1
        actions += self._follow_ballots(start, latest)
        self._last_block = latest
        return actions

    # ------------------------------------------------------------ lecture du contenu

    def package_key(self, intel_id: int) -> bytes:
        own = self._own_key(intel_id)
        if own:
            return bytes.fromhex(own)
        clear = self.chain.call("access", "clearKey", intel_id)
        if clear:
            return bytes(clear)
        envelope = self.chain.call("access", "keyEnvelope", intel_id, self.s.address)
        if not envelope:
            raise NoKeyYet("clé non encore remise par le producteur (son agent doit être en ligne)")
        return crypto.ecies_decrypt(self._enc_key, bytes(envelope))

    def fetch(self, intel_id: int) -> dict:
        """Récupère le paquet, vérifie son empreinte AVANT déchiffrement, puis le déchiffre."""
        info = self.chain.intel(intel_id)
        package = self.ipfs.cat(info["cid"])
        crypto.verify_package(package, bytes.fromhex(info["cipherHash"][2:]))
        # Paquet vérifié : notre nœud IPFS en garde une copie, qui reste disponible pour le
        # consortium même si le nœud du producteur s'arrête. Un échec n'empêche pas la lecture.
        try:
            self.ipfs.pin(info["cid"])
        except Exception:  # noqa: BLE001
            pass
        bundle = json.loads(crypto.decrypt_package(package, self.package_key(intel_id)))
        return {
            "intel": info,
            "title": report_title(bundle),
            "iocs": [asdict(i) for i in iocs_from_bundle(bundle)],
            "bundle": bundle,
            "integrity": "vérifiée",
        }

    # ------------------------------------------------------------ relecture

    def vote(self, intel_id: int, approve: bool, novel: bool) -> dict:
        receipt = self.chain.send(self.chain.c["validation"].functions.vote(intel_id, approve, novel))
        return {"txHash": receipt.transactionHash.hex(), "review": self.chain.review(intel_id),
                "status": self.chain.intel(intel_id)["status"]}

    def finalize(self, intel_id: int) -> None:
        self.chain.send(self.chain.c["validation"].functions.finalize(intel_id))

    # ------------------------------------------------------------ consultation

    def request_access(self, intel_id: int) -> dict:
        self.nodes.require()
        info = self.chain.intel(intel_id)
        fee = 0
        if info["tlp"] == "AMBER":
            fee = self.chain.call("access", "accessFee")
            access_addr = self.chain.c["access"].address
            if self.chain.call("token", "allowance", self.s.address, access_addr) < fee:
                self.chain.send(self.chain.c["token"].functions.approve(access_addr, fee))
        self.chain.send(self.chain.c["access"].functions.requestAccess(intel_id))
        return {"intelId": intel_id, "feePaid": str(fee)}

    def export(self, intel_id: int, fmt: str = "stix") -> dict:
        content = self.fetch(intel_id)
        iocs = [IOC(**i) for i in content["iocs"]]
        out_dir = self.s.data_dir / "exports"
        out_dir.mkdir(exist_ok=True)
        if fmt == "stix":
            text, ext = json.dumps(content["bundle"], indent=2, ensure_ascii=False), "json"
        elif fmt == "wazuh":
            text, ext = to_wazuh_cdb(iocs, label=f"cti-chain-{intel_id}"), "cdb"
        elif fmt == "txt":
            text, ext = "".join(f"{i.value}\n" for i in iocs), "txt"
        else:
            raise ValueError("format attendu : stix, wazuh ou txt")
        path = out_dir / f"intel-{intel_id}.{ext}"
        path.write_text(text, encoding="utf-8")
        return {"path": str(path), "format": fmt, "content": text}

    def import_to_misp(self, intel_id: int) -> dict:
        if not (self.s.misp_url and self.s.misp_key):
            raise MispError("cette organisation n'a pas d'instance MISP configurée")

        content = self.fetch(intel_id)
        info = content["intel"]
        registry = self.chain.c["registry"].address
        producer = next((membership.display_name(o["name"]) for o in content["bundle"]["objects"] if o["type"] == "identity"), info["producer"])
        event_id, created = push_to_misp(
            self.s.misp_url, self.s.misp_key, content["title"], [IOC(**i) for i in content["iocs"]],
            # Le registre fait partie de l'identité : la numérotation repart à 1 après un redéploiement
            event_uuid=str(uuid.uuid5(uuid.NAMESPACE_URL, f"cti-chain:{registry}:{intel_id}")),
            tlp=info["tlp"],
            origin=f"Origine : CTI-Chain #{intel_id}, producteur {producer}, registre {registry}, "
                   f"empreinte du paquet {info['cipherHash']}",
        )
        return {"mispEventId": event_id, "created": created}

    # ------------------------------------------------------------ catalogue

    def catalog(self) -> list[dict]:
        # Lectures en parallèle : une dizaine d'appels par renseignement, faits un par un
        # ils rendaient le catalogue de plus en plus lent à mesure qu'il grossit.
        # Le pool est créé une seule fois : web3 garde une connexion HTTP par thread, et de
        # nouveaux threads à chaque appel finiraient par saturer les connexions de Besu.
        if self._pool is None:
            self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="catalog")
        pool = self._pool
        names = self.names()
        count = self.chain.call("registry", "intelCount")
        return list(pool.map(lambda iid: self._catalog_entry(iid, names), range(1, count + 1)))

    def _catalog_entry(self, iid: int, names: dict) -> dict:
        info = self.chain.intel(iid)
        rev = self.chain.review(iid)
        mine = info["producer"] == self.s.address
        my_vote = ["none", "approve", "reject"][self.chain.call("validation", "voteOf", iid, self.s.address)]
        has_key = (mine or bool(self.chain.call("access", "keyEnvelope", iid, self.s.address))
                   or bool(self.chain.call("access", "clearKey", iid)))
        return {
            **info,
            "producerName": names.get(info["producer"], info["producer"]),
            "review": {**rev, "reward": str(rev["reward"]),
                       "reviewerNames": [names.get(r, r) for r in rev["reviewers"]]},
            "mine": mine,
            "isReviewer": self.s.address in rev["reviewers"],
            "myVote": my_vote,
            "accessGranted": self.chain.call("access", "granted", iid, self.s.address),
            "hasKey": has_key,
            "accessCount": self.chain.call("access", "accessCount", iid),
        }


__all__ = ["Agent", "ChainError", "NoKeyYet", "IOC"]
