"""Normalisation, anonymisation et conversion STIX 2.1 des indicateurs."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import stix2

IOC_TYPES = ("ipv4", "domain", "url", "sha256")

_PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}
_PATTERN_RE = re.compile(
    r"\[(ipv4-addr:value|domain-name:value|url:value|file:hashes\.'SHA-256')\s*=\s*'((?:[^'\\]|\\.)*)'\]"
)
_PATTERN_TO_TYPE = {
    "ipv4-addr:value": "ipv4",
    "domain-name:value": "domain",
    "url:value": "url",
    "file:hashes.'SHA-256'": "sha256",
}
_INTERNAL_SUFFIXES = (".local", ".lan", ".internal", ".corp", ".home", ".intranet", ".localdomain")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")

TLP_MARKINGS = {
    "CLEAR": stix2.TLP_WHITE,  # TLP 2.0 CLEAR ≈ TLP 1.0 WHITE dans la bibliothèque stix2
    "GREEN": stix2.TLP_GREEN,
    "AMBER": stix2.TLP_AMBER,
    "RED": stix2.TLP_RED,
}


@dataclass
class IOC:
    type: str
    value: str
    description: str = ""

    def normalized(self) -> str:
        return f"{self.type}:{self.value}"


@dataclass
class SanitizeResult:
    kept: list[IOC] = field(default_factory=list)
    removed: list[tuple[IOC, str]] = field(default_factory=list)


def normalize(ioc: IOC) -> IOC:
    v = ioc.value.strip()
    if ioc.type in ("domain", "sha256"):
        v = v.lower().rstrip(".")
    elif ioc.type == "url":
        v = v.strip()
    return IOC(ioc.type, v, ioc.description.strip())


def _invalid_reason(ioc: IOC) -> str | None:
    if ioc.type not in IOC_TYPES:
        return f"type non pris en charge : {ioc.type}"
    if ioc.type == "ipv4":
        try:
            ip = ipaddress.IPv4Address(ioc.value)
        except ValueError:
            return "adresse IPv4 invalide"
        if not ip.is_global:
            return "adresse IP interne ou réservée (retirée pour ne pas exposer le réseau du producteur)"
    elif ioc.type == "domain":
        if ioc.value.endswith(_INTERNAL_SUFFIXES):
            return "nom de domaine interne (retiré)"
        if not _DOMAIN_RE.match(ioc.value):
            return "nom de domaine invalide"
    elif ioc.type == "url":
        if not re.match(r"^https?://", ioc.value, re.I):
            return "URL invalide"
    elif ioc.type == "sha256" and not _SHA256_RE.match(ioc.value):
        return "empreinte SHA-256 invalide"
    return None


def sanitize(iocs: list[IOC]) -> SanitizeResult:
    """Normalise, retire les doublons et les éléments internes ou invalides."""
    res = SanitizeResult()
    seen: set[str] = set()
    for raw in iocs:
        ioc = normalize(raw)
        reason = _invalid_reason(ioc)
        if reason:
            res.removed.append((ioc, reason))
        elif ioc.normalized() in seen:
            res.removed.append((ioc, "doublon"))
        else:
            seen.add(ioc.normalized())
            res.kept.append(ioc)
    return res


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("'", "\\'")


def build_bundle(
    iocs: list[IOC],
    *,
    producer_name: str,
    tlp: str,
    title: str,
    description: str = "",
    observed_at: datetime | None = None,
    labels: list[str] | None = None,
) -> stix2.Bundle:
    """Construit un bundle STIX 2.1 : une identité, un rapport et un indicateur par IoC."""
    observed_at = observed_at or datetime.now(timezone.utc)
    marking = TLP_MARKINGS[tlp]
    identity = stix2.Identity(name=producer_name, identity_class="organization")
    indicators = [
        stix2.Indicator(
            name=f"{ioc.type} : {ioc.value}",
            description=ioc.description or None,
            pattern=_PATTERNS[ioc.type].format(v=_escape(ioc.value)),
            pattern_type="stix",
            valid_from=observed_at,
            indicator_types=["malicious-activity"],
            created_by_ref=identity.id,
            object_marking_refs=[marking],
            labels=labels or None,
        )
        for ioc in iocs
    ]
    report = stix2.Report(
        name=title,
        description=description or None,
        published=datetime.now(timezone.utc),
        report_types=["threat-report"],
        object_refs=[i.id for i in indicators],
        created_by_ref=identity.id,
        object_marking_refs=[marking],
    )
    return stix2.Bundle(objects=[identity, report, *indicators, marking], allow_custom=False)


def bundle_to_bytes(bundle: stix2.Bundle) -> bytes:
    return bundle.serialize(sort_keys=True).encode()


def iocs_from_bundle(bundle: dict | str | bytes) -> list[IOC]:
    """Extrait les IoC des indicateurs d'un bundle STIX (dict ou JSON)."""
    if isinstance(bundle, (str, bytes)):
        bundle = json.loads(bundle)
    out: list[IOC] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "indicator":
            continue
        for path, value in _PATTERN_RE.findall(obj.get("pattern", "")):
            out.append(IOC(_PATTERN_TO_TYPE[path], value.replace("\\'", "'").replace("\\\\", "\\"), obj.get("description", "")))
    return out


def report_title(bundle: dict) -> str:
    for obj in bundle.get("objects", []):
        if obj.get("type") == "report":
            return obj.get("name", "")
    return ""


def to_wazuh_cdb(iocs: list[IOC], label: str = "cti-chain") -> str:
    """Liste CDB Wazuh (« clé:valeur » par ligne), utilisable dans une règle de corrélation."""
    return "".join(f"{i.value}:{label}-{i.type}\n" for i in iocs if i.type in ("ipv4", "domain", "sha256"))
