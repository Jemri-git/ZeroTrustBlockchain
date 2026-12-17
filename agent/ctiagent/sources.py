"""Sources de renseignement : MISP (PyMISP) et flux publics abuse.ch."""
from __future__ import annotations

import csv
import io

import httpx

from .stix_utils import IOC

# Correspondance types d'attributs MISP -> types CTI-Chain
_MISP_TYPES = {
    "ip-dst": "ipv4",
    "ip-src": "ipv4",
    "domain": "domain",
    "hostname": "domain",
    "url": "url",
    "link": "url",
    "sha256": "sha256",
}

FEEDS = {
    # Serveurs de commande et contrôle de botnets (Feodo Tracker) : une IP par ligne.
    # abuse.ch indique que ce jeu de données est actuellement presque vide.
    "feodo": ("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "ipv4"),
    # URL de distribution de logiciels malveillants (URLhaus), export CSV des 30 derniers jours.
    # Depuis le 21/10/2026, abuse.ch exige une Auth-Key gratuite (https://auth.abuse.ch/),
    # placée dans l'URL : variable d'environnement CTI_ABUSECH_KEY.
    "urlhaus": ("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", "url"),
}


class FeedError(Exception):
    """Flux indisponible ou mal configuré (message sans la clé d'accès)."""


def from_misp_event(misp_url: str, misp_key: str, event_id: str | int, verify_tls: bool = True) -> tuple[str, list[IOC]]:
    """Lit un événement MISP et retourne (titre, IoC).

    Seuls les attributs marqués « to_ids » et dont la diffusion n'est pas limitée
    à l'organisation (distribution != 0) sont repris : la sélection ne doit pas
    élargir les droits de diffusion d'origine.
    """
    from pymisp import PyMISP  # import tardif : MISP est optionnel

    misp = PyMISP(misp_url, misp_key, ssl=verify_tls)
    event = misp.get_event(event_id, pythonify=True)
    if isinstance(event, dict) and event.get("errors"):
        raise RuntimeError(f"MISP : {event['errors']}")
    iocs: list[IOC] = []
    attributes = list(event.attributes) + [a for o in event.objects for a in o.attributes]
    for attr in attributes:
        ioc_type = _MISP_TYPES.get(attr.type)
        if not ioc_type or not attr.to_ids or str(getattr(attr, "distribution", "5")) == "0":
            continue
        iocs.append(IOC(ioc_type, attr.value, attr.comment or ""))
    return event.info, iocs


def push_to_misp(misp_url: str, misp_key: str, title: str, iocs: list[IOC], source_tag: str,
                 verify_tls: bool = True) -> str:
    """Crée un événement MISP local à partir d'un renseignement reçu et retourne son identifiant."""
    from pymisp import MISPEvent, PyMISP

    reverse = {"ipv4": "ip-dst", "domain": "domain", "url": "url", "sha256": "sha256"}
    misp = PyMISP(misp_url, misp_key, ssl=verify_tls)
    ev = MISPEvent()
    ev.info = title
    ev.distribution = 0  # reste dans l'organisation qui importe
    ev.add_tag(source_tag)
    for i in iocs:
        ev.add_attribute(reverse[i.type], i.value, comment=i.description, to_ids=True)
    created = misp.add_event(ev, pythonify=True)
    return str(created.id)


def from_feed(name: str, limit: int = 20, timeout: float = 20.0, auth_key: str | None = None) -> list[IOC]:
    url, ioc_type = FEEDS[name]
    if "{key}" in url:
        if not auth_key:
            raise FeedError(
                "URLhaus exige une Auth-Key abuse.ch depuis le 21/10/2026 : créez-en une gratuitement sur "
                "https://auth.abuse.ch/ puis définissez CTI_ABUSECH_KEY avant de lancer l'agent"
            )
        url = url.format(key=auth_key)
    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=True)
    except httpx.HTTPError as e:
        raise FeedError(f"{name} injoignable ({type(e).__name__})") from None
    if resp.status_code in (401, 403):
        raise FeedError(f"{name} : Auth-Key refusée par abuse.ch (HTTP {resp.status_code})")
    if resp.status_code != 200:
        # Pas l'URL dans le message : elle contient la clé d'accès
        raise FeedError(f"{name} : réponse HTTP {resp.status_code} d'abuse.ch")
    source = f"source : {name} (abuse.ch)"
    if url.endswith(".csv"):
        values = parse_urlhaus_csv(resp.text, limit)
    else:
        values = [line.strip() for line in resp.text.splitlines() if line.strip() and not line.startswith("#")][:limit]
    return [IOC(ioc_type, v, source) for v in values]


def parse_urlhaus_csv(text: str, limit: int) -> list[str]:
    """Export URLhaus : id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter."""
    rows = csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l.strip() and not l.startswith("#"))))
    out = []
    for row in rows:
        if len(row) > 2 and row[2].startswith(("http://", "https://")):
            out.append(row[2])
            if len(out) >= limit:
                break
    return out
