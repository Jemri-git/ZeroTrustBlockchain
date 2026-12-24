"""Ligne de commande de l'agent.

  python -m ctiagent onboard              adhésion des 5 organisations de démonstration
  python -m ctiagent join --role acme --name "Acme SA" --contact soc@acme.example --port 8106
                                          inscription d'une nouvelle organisation (demande + dossier)
  python -m ctiagent serve --role bank    API locale de l'agent d'une organisation
  python -m ctiagent serve-all            lance le coordinateur (8100), les 5 agents de démonstration
                                          (8101 à 8105), les organisations inscrites et le service d'inscription
  python -m ctiagent welcome              service d'inscription seul (8099), utilisé par le dashboard
  python -m ctiagent connect --to 100.x.y.z
                                          relie cette machine à un consortium hébergé sur une autre (Tailscale)
  python -m ctiagent status --role bank   profil, réputation, solde

Utilisateurs en mode local seulement (CTI_AUTH=local ; avec Keycloak : network/setup_keycloak.py) :
  python -m ctiagent user add --role bank --login alice --profile analyste
                                          crée un utilisateur (mot de passe demandé au clavier)
  python -m ctiagent user list --role bank | user remove --role bank --login alice
  python -m ctiagent demo-users           utilisateurs locaux de démonstration de chaque organisation
"""
from __future__ import annotations

import argparse
import getpass
import json
import secrets
import logging
import subprocess
import sys

import httpx

from . import vault
from .auth import PROFILES, UserStore
from .config import DEFAULT_PORTS, ROOT, data_root, gateway_url, joined_roles, load_accounts, load_settings
from .gateway import GATEWAY_PORT, serve_gateway
from .joining import WELCOME_PORT, register, serve_welcome
from .service import Agent

ORGS = ["bank", "hospital", "telecom", "cert", "mallory"]


DEMO_CONTACTS = {"bank": "soc@banque.example", "hospital": "rssi@hopital.example", "telecom": "cert@telecom.example",
                 "cert": "contact@cert.example", "mallory": "contact@mallory.example"}


def onboard() -> None:
    """Parcours d'adhésion des 5 organisations de démonstration.

    Chaque organisation inscrit sa demande (identifiant opaque + empreinte du dossier) et remet
    son dossier signé au coordinateur, qui le vérifie puis admet l'organisation.
    """
    admin = Agent(load_settings("admin"))
    for role in ORGS:
        ag = Agent(load_settings(role))
        dossier, signature = ag.request_membership(DEMO_CONTACTS[role], f"http://127.0.0.1:{DEFAULT_PORTS[role]}")
        if ag.participant()["status"] == "Pending":
            admin.receive_dossier(dossier, signature)
            admin.decide(ag.s.address, "approve", "organisation de démonstration du laboratoire")
        print(f"  {ag.s.name:<45} {ag.s.address}  {ag.participant()['status']}")


def join(role: str, name: str, contact: str, port: int, rpc_url: str | None) -> None:
    """Inscription d'une nouvelle organisation (étapes 1 et 4 du parcours du cahier des charges).

    Crée le compte de l'organisation et sa clé de chiffrement (dans agent/data/<role>/, hors
    dépôt), inscrit la demande sur la chaîne puis transmet le dossier signé au coordinateur.
    L'organisation reste « en attente » jusqu'à la décision du coordinateur.
    """
    try:
        ag, signed = register(role, name, contact, port, rpc_url)
    except ValueError as e:
        raise SystemExit(str(e))
    dossier, signature = signed["dossier"], signed["signature"]
    print(f"  demande inscrite sur la chaîne : identifiant {dossier['orgId'][:18]}…, statut {ag.participant()['status']}")
    try:
        print(f"  coordinateur : {ag.send_dossier(dossier, signature)['status']}")
    except Exception as e:
        print(f"  dossier non transmis ({e}) : relancez la commande quand l'agent du coordinateur tourne")
    print(f"  lancez son agent : python -m ctiagent serve --role {role}")


def read_password() -> str:
    """Mot de passe saisi au clavier (deux fois), ou lu sur l'entrée standard pour un script."""
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    pw = getpass.getpass("Mot de passe : ")
    if pw != getpass.getpass("Confirmation : "):
        raise SystemExit("les deux saisies diffèrent")
    return pw


def demo_users() -> None:
    """Un utilisateur par profil pour chaque organisation de la démo, mots de passe aléatoires.

    Les identifiants sont écrits dans agent/data/demo-credentials-local.txt (hors dépôt, laboratoire
    uniquement) et jamais affichés.
    """
    lines = ["# Identifiants de démonstration (laboratoire uniquement, à ne pas diffuser)", ""]
    for role in ["admin"] + ORGS + joined_roles():
        s = load_settings(role)
        store = UserStore(s.data_dir)
        lines.append(f"[{s.name}]  http://127.0.0.1:{s.port}")
        for profile in PROFILES:
            pw = secrets.token_urlsafe(12)
            store.add(profile, profile, pw)
            lines.append(f"  {profile:<12} {pw}")
        lines.append("")
    out = data_root() / "demo-credentials-local.txt"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"  utilisateurs lecteur / analyste / responsable créés ; identifiants dans {out}")


def serve(role: str, port: int | None) -> None:
    import uvicorn

    from .api import create_app

    uvicorn.run(create_app(role), host="127.0.0.1", port=port or load_settings(role).port, log_level="info")


def connect(address: str) -> None:
    """Relie cette machine au consortium : adresses des contrats et passerelle, sans aucun secret."""
    if (ROOT / "network" / "accounts.json").exists():
        raise SystemExit("cette machine héberge déjà un consortium : lancez « connect » sur l'autre machine")
    gateway = f"http://{address}:{GATEWAY_PORT}" if "://" not in address else address.rstrip("/")
    if joined_roles() and gateway_url() != gateway:
        raise SystemExit("une organisation de cette machine est déjà reliée à un autre consortium")
    try:
        deployment = httpx.get(f"{gateway}/consortium", timeout=20).raise_for_status().json()
        members = httpx.get(f"{gateway}/directory", timeout=30).raise_for_status().json()
    except (httpx.HTTPError, ValueError) as e:
        raise SystemExit(f"consortium injoignable à {gateway} ({type(e).__name__}) : vérifiez que Tailscale est actif des "
                         "deux côtés, que les agents y tournent et que « network/vpn.py ouvrir » a été lancé") from None
    target = ROOT / "contracts" / "deployments" / "besu.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(deployment, indent=2), encoding="utf-8")
    data_root().mkdir(parents=True, exist_ok=True)
    (data_root() / "consortium.json").write_text(json.dumps({"gateway": gateway}, indent=2), encoding="utf-8")
    print(f"  consortium joint à {gateway} : {len(deployment['contracts'])} contrats, {len(members)} membres")
    print("  étape suivante : python -m ctiagent serve-all, puis « Rejoindre le consortium » dans le dashboard")


def serve_all() -> None:
    if vault.enabled(data_root()):  # un message clair ici plutôt que dans chaque agent
        vault.Vault(json.loads((data_root() / "vault.json").read_text(encoding="utf-8"))["url"], "", "", "").check_open()
    procs = []
    for role in ([] if gateway_url() else ["admin"] + ORGS) + joined_roles():
        procs.append(subprocess.Popen([sys.executable, "-m", "ctiagent", "serve", "--role", role]))
        print(f"  agent {role:<9} -> http://127.0.0.1:{load_settings(role, secrets=False).port}")
    # Service d'inscription : formulaire « Rejoindre le consortium » du dashboard
    procs.append(subprocess.Popen([sys.executable, "-m", "ctiagent", "welcome"]))
    print(f"  inscription     -> http://127.0.0.1:{WELCOME_PORT}")
    if not gateway_url():  # entrée des organisations d'autres machines, fermée sans network/vpn.py
        procs.append(subprocess.Popen([sys.executable, "-m", "ctiagent", "gateway"]))
        print(f"  passerelle      -> http://127.0.0.1:{GATEWAY_PORT}")
    try:
        for pr in procs:
            pr.wait()
    except KeyboardInterrupt:
        for pr in procs:
            pr.terminate()


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s : %(message)s")
    # httpx journalise l'URL complète de chaque requête : celle d'URLhaus contient la clé abuse.ch
    logging.getLogger("httpx").setLevel(logging.WARNING)
    ap = argparse.ArgumentParser(prog="ctiagent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("onboard")
    s = sub.add_parser("serve")
    s.add_argument("--role", required=True, help="admin, organisation de démonstration ou inscrite avec join")
    s.add_argument("--port", type=int)
    j = sub.add_parser("join")
    j.add_argument("--role", required=True, help="identifiant local de l'organisation (ex. acme)")
    j.add_argument("--name", required=True)
    j.add_argument("--contact", required=True)
    j.add_argument("--port", type=int, required=True, help="port de l'API locale de son agent")
    j.add_argument("--rpc", help="nœud Besu utilisé (défaut : celui de la banque)")
    sub.add_parser("serve-all")
    sub.add_parser("welcome")
    sub.add_parser("gateway")
    c = sub.add_parser("connect")
    c.add_argument("--to", required=True, help="adresse Tailscale de la machine du consortium")
    st = sub.add_parser("status")
    st.add_argument("--role", required=True)
    sub.add_parser("accounts")
    u = sub.add_parser("user")
    usub = u.add_subparsers(dest="ucmd", required=True)
    ua = usub.add_parser("add")
    ua.add_argument("--role", required=True)
    ua.add_argument("--login", required=True)
    ua.add_argument("--profile", required=True, choices=PROFILES)
    ul = usub.add_parser("list")
    ul.add_argument("--role", required=True)
    ur = usub.add_parser("remove")
    ur.add_argument("--role", required=True)
    ur.add_argument("--login", required=True)
    sub.add_parser("demo-users")
    args = ap.parse_args(argv)

    try:
        run(args)
    except vault.VaultError as e:
        raise SystemExit(f"  {e}") from None


def run(args) -> None:
    if args.cmd == "onboard":
        onboard()
    elif args.cmd == "join":
        join(args.role, args.name, args.contact, args.port, args.rpc)
    elif args.cmd == "serve":
        serve(args.role, args.port)
    elif args.cmd == "connect":
        connect(args.to)
    elif args.cmd == "gateway":
        serve_gateway()
    elif args.cmd == "welcome":
        serve_welcome()
    elif args.cmd == "serve-all":
        serve_all()
    elif args.cmd == "status":
        print(json.dumps(Agent(load_settings(args.role)).profile(), indent=2, ensure_ascii=False))
    elif args.cmd == "user":
        store = UserStore(load_settings(args.role, secrets=False).data_dir)
        if args.ucmd == "add":
            try:
                store.add(args.login, args.profile, read_password())
            except ValueError as e:
                raise SystemExit(str(e))
            print(f"  {args.login} ({args.profile}) enregistré")
        elif args.ucmd == "list":
            for x in store.users():
                print(f"  {x['login']:<20} {x['profile']}")
        else:
            print("  supprimé" if store.remove(args.login) else "  utilisateur inconnu")
    elif args.cmd == "demo-users":
        demo_users()
    elif args.cmd == "accounts":
        for a in load_accounts():
            print(f"  {a['role']:<9} {a['address']}  {a['name']}")


if __name__ == "__main__":
    main()
