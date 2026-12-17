"""Logique métier d'un agent CTI : publier, relire, consulter, exporter."""
from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import httpx

from . import crypto, membership
from .chain import TLP_NAMES, Chain, ChainError
from .config import Settings
from .ipfs import IPFSClient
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
        self._keys_file = settings.data_dir / "package_keys.json"
        self._keys: dict[str, str] = (
            json.loads(self._keys_file.read_text(encoding="utf-8")) if self._keys_file.exists() else {}
        )
        self._last_block = -1

    # ------------------------------------------------------------ clés locales

    def _load_or_create_enc_key(self):
        path = self.s.data_dir / "encryption_key.pem"
        if path.exists():
            return crypto.private_key_from_pem(path.read_bytes())
        key = crypto.generate_encryption_key()
        path.write_bytes(crypto.private_key_to_pem(key))
        return key

    @property
    def encryption_public_key(self) -> bytes:
        return crypto.public_key_bytes(self._enc_key)

    def _save_package_key(self, intel_id: int, key: bytes) -> None:
        self._keys[str(intel_id)] = key.hex()
        self._keys_file.write_text(json.dumps(self._keys, indent=2), encoding="utf-8")

    # ------------------------------------------------------------ adhésion (organisation)

    MEMBER_STATUS = ["None", "Pending", "Active", "Suspended", "Rejected"]

    def participant(self, account: str | None = None) -> dict:
        p = self.chain.call("participants", "getParticipant", account or self.s.address)
        return {"orgId": "0x" + p[0].hex(), "dossierHash": "0x" + p[1].hex(), "encPubKey": "0x" + p[2].hex(),
                "status": self.MEMBER_STATUS[p[3]], "requestedAt": p[4], "joinedAt": p[5]}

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
            "name": d["name"] if verified else None, "contact": d["contact"] if verified else None,
            "agentUrl": d.get("agentUrl") if verified else None,
            "submittedAt": d.get("submittedAt") if verified else None,
        }

    def organizations(self) -> list[dict]:
        self._require_coordinator()
        role_ids = {r: self.chain.call("participants", f"{r.upper()}_ROLE") for r in ("contributor", "reviewer", "consumer")}
        out = []
        for a in self.chain.call("participants", "members"):
            row = self._dossier_view(a, self.participant(a))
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
        """Étapes 3 et 6 (admission et activation), refus, suspension ou réactivation.

        La justification reste hors chaîne (journal du coordinateur) ; seule son empreinte
        est inscrite avec la décision. L'admission exige un dossier reçu et vérifié.
        """
        self._require_coordinator()
        p = self.chain.c["participants"]
        jh = membership.justification_hash(justification)
        if action == "approve":
            if not self._dossier_view(account, self.participant(account))["dossierVerified"]:
                raise ValueError("dossier d'adhésion non reçu ou non vérifié : admission impossible")
            receipt = self.chain.send(p.functions.approve(account, contributor, reviewer, consumer))
            if initial_balance:
                self.chain.send(self.chain.c["token"].functions.grantInitialBalance(account, initial_balance))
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

    def membership_history(self) -> list[dict]:
        """Journal public des décisions, lu sur la chaîne et complété par les justifications locales."""
        self._require_coordinator()
        latest = self.chain.w3.eth.block_number
        names = self.names()
        decisions = self.dossiers.decisions()
        notes = {d["justificationHash"]: d["justification"] for d in decisions}
        by_tx = {d["tx"].removeprefix("0x"): d["justification"] for d in decisions}
        labels = {"MembershipRequested": "demande d'adhésion", "MemberApproved": "admission",
                  "MembershipRejected": "refus", "MemberSuspended": "suspension", "MemberReactivated": "réactivation"}
        out = []
        for ev, label in labels.items():
            for e in self.chain.logs("participants", ev, 0, latest):
                a = e["args"]
                jh = "0x" + a["justificationHash"].hex() if "justificationHash" in a else None
                item = {"block": e["blockNumber"], "tx": e["transactionHash"].hex(), "event": label,
                        "account": a["account"], "orgId": "0x" + a["orgId"].hex(),
                        "name": names.get(a["account"]), "justificationHash": jh,
                        "justification": notes.get(jh) if jh else by_tx.get(e["transactionHash"].hex().removeprefix("0x"))}
                if ev == "MemberApproved":
                    item["roles"] = {"contributor": a["contributor"], "reviewer": a["reviewer"], "consumer": a["consumer"]}
                out.append(item)
        out.sort(key=lambda x: x["block"], reverse=True)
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

        # Horodatage d'observation strictement inférieur au bloc (contrainte du contrat)
        observed_ts = min(int(observed_at.timestamp()), int(time.time()) - 5)
        receipt = self.chain.send(
            self.chain.c["registry"].functions.submitIntel(
                cid, cipher_hash, dedup, TLP_NAMES.index(tlp), intel_type, observed_ts
            )
        )
        intel_id = self.chain.events(receipt, "registry", "IntelSubmitted")[0]["intelId"]
        self._save_package_key(intel_id, key)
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
        key_hex = self._keys.get(str(intel_id))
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
            if status == 2 and str(iid) in self._keys:
                info = self.chain.intel(iid)
                if info["tlp"] == "CLEAR" and info["producer"] == self.s.address \
                        and not self.chain.call("access", "clearKey", iid):
                    self.chain.send(self.chain.c["access"].functions.publishClearKey(iid, bytes.fromhex(self._keys[str(iid)])))
                    actions += 1
        self._last_block = latest
        return actions

    # ------------------------------------------------------------ lecture du contenu

    def package_key(self, intel_id: int) -> bytes:
        if str(intel_id) in self._keys:
            return bytes.fromhex(self._keys[str(intel_id)])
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
            raise RuntimeError("MISP non configuré (CTI_MISP_URL / CTI_MISP_KEY)")
        from .sources import push_to_misp

        content = self.fetch(intel_id)
        event_id = push_to_misp(self.s.misp_url, self.s.misp_key, content["title"],
                                [IOC(**i) for i in content["iocs"]], f"cti-chain:intel={intel_id}")
        return {"mispEventId": event_id}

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
