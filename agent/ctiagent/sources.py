"""Sources de renseignement : MISP (PyMISP)."""
from __future__ import annotations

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
