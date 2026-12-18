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


class MispError(Exception):
    """MISP injoignable, refus de MISP ou événement non partageable (message destiné à l'utilisateur)."""


_TLP_ORDER = ("CLEAR", "GREEN", "AMBER", "RED")


def _connect(misp_url: str, misp_key: str, verify_tls: bool = True):
    from pymisp import PyMISP  # import tardif : MISP est optionnel
    from pymisp.exceptions import PyMISPError

    try:
        return PyMISP(misp_url, misp_key, ssl=verify_tls, timeout=30)
    except PyMISPError:
        raise MispError(f"MISP injoignable ou clé d'API refusée ({misp_url})") from None


def _tlp_of(tags) -> str | None:
    """TLP le plus restrictif parmi les étiquettes (tlp:white est l'ancien nom de CLEAR)."""
    found = []
    for tag in tags:
        name = tag.name.lower().removeprefix("tlp:") if tag.name.lower().startswith("tlp:") else ""
        level = {"white": "CLEAR", "amber+strict": "RED"}.get(name, name.upper())
        if level in _TLP_ORDER:
            found.append(level)
    return max(found, key=_TLP_ORDER.index) if found else None


def parse_misp_event(event) -> tuple[str, list[IOC], str | None]:
    """Retourne (titre, IoC, TLP) d'un MISPEvent.

    Seuls les attributs marqués « to_ids » et dont la diffusion n'est pas limitée à
    l'organisation sont repris (5 = héritée de l'objet ou de l'événement) : la sélection
    ne doit pas élargir les droits de diffusion d'origine. Le TLP est le plus restrictif
    de l'événement et des attributs repris.
    """
    def level(item, inherited: str) -> str:
        own = str(getattr(item, "distribution", "5"))
        return inherited if own == "5" else own

    ev_dist = str(getattr(event, "distribution", "0"))
    if ev_dist == "0":
        raise MispError("diffusion de cet événement limitée à votre organisation dans MISP : il ne peut pas être partagé")
    items = [(a, ev_dist) for a in event.attributes]
    items += [(a, level(o, ev_dist)) for o in event.objects for a in o.attributes]
    iocs: list[IOC] = []
    tags = list(event.tags)
    for attr, inherited in items:
        ioc_type = _MISP_TYPES.get(attr.type)
        if not ioc_type or not attr.to_ids or level(attr, inherited) == "0":
            continue
        iocs.append(IOC(ioc_type, str(attr.value), getattr(attr, "comment", "") or ""))
        tags += attr.tags
    if not iocs:
        raise MispError("aucun indicateur partageable dans cet événement (IP, domaine, URL ou SHA-256 marqué « to_ids »)")
    return event.info, iocs, _tlp_of(tags)


def from_misp_event(misp_url: str, misp_key: str, event_id: str | int,
                    verify_tls: bool = True) -> tuple[str, list[IOC], str | None]:
    """Lit un événement MISP et retourne (titre, IoC, TLP)."""
    misp = _connect(misp_url, misp_key, verify_tls)
    event = misp.get_event(event_id, pythonify=True)
    if isinstance(event, dict):
        raise MispError(f"événement MISP {event_id} introuvable")
    return parse_misp_event(event)


def push_to_misp(misp_url: str, misp_key: str, title: str, iocs: list[IOC], *, event_uuid: str, tlp: str,
                 origin: str, verify_tls: bool = True) -> tuple[str, bool]:
    """Crée l'événement MISP d'un renseignement reçu. Retourne (identifiant, créé).

    L'UUID de l'événement est déterminé par le renseignement : un second import retrouve
    l'événement existant au lieu d'en créer un doublon.
    """
    from pymisp import MISPEvent

    misp = _connect(misp_url, misp_key, verify_tls)
    found = misp.get_event(event_uuid, pythonify=True)
    if not isinstance(found, dict):
        return str(found.id), False

    reverse = {"ipv4": "ip-dst", "domain": "domain", "url": "url", "sha256": "sha256"}
    ev = MISPEvent()
    ev.uuid = event_uuid
    ev.info = title
    ev.distribution = 0  # reste dans l'organisation qui importe, donc jamais republié par erreur
    ev.add_tag(f"tlp:{tlp.lower()}")
    ev.add_tag("cti-chain")
    ev.add_attribute("comment", origin, to_ids=False)
    for i in iocs:
        ev.add_attribute(reverse[i.type], i.value, comment=i.description, to_ids=True)
    created = misp.add_event(ev, pythonify=True)
    if isinstance(created, dict):
        raise MispError(f"MISP a refusé l'événement : {created.get('errors')}")
    return str(created.id), True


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
