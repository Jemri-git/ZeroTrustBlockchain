"""Primitives cryptographiques de l'agent.

- Paquet :      AES-256-GCM, clé aléatoire par paquet, nonce aléatoire de 96 bits.
- Intégrité :   SHA-256 des octets exacts du paquet chiffré (inscrit sur la chaîne).
- Enveloppes :  ECIES sur secp256k1 (ECDH éphémère + HKDF-SHA256 + AES-256-GCM).
- Doublons :    HMAC-SHA256 avec la clé du consortium sur les IoC normalisés : l'empreinte
                ne permet pas de retrouver un IoC en testant toutes les valeurs possibles.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PACKAGE_MAGIC = b"CTI1"
PACKAGE_AAD = b"cti-chain-package-v1"
ECIES_INFO = b"cti-chain-ecies-v1"
PUBKEY_LEN = 65
NONCE_LEN = 12


class IntegrityError(Exception):
    """Le paquet reçu ne correspond pas à l'empreinte inscrite sur la chaîne."""


# ------------------------------------------------------------------ paquets

def new_package_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_package(plaintext: bytes, key: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return PACKAGE_MAGIC + nonce + AESGCM(key).encrypt(nonce, plaintext, PACKAGE_AAD)


def decrypt_package(package: bytes, key: bytes) -> bytes:
    if not package.startswith(PACKAGE_MAGIC):
        raise ValueError("format de paquet inconnu")
    nonce = package[len(PACKAGE_MAGIC): len(PACKAGE_MAGIC) + NONCE_LEN]
    return AESGCM(key).decrypt(nonce, package[len(PACKAGE_MAGIC) + NONCE_LEN:], PACKAGE_AAD)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def verify_package(package: bytes, expected_hash: bytes) -> None:
    if not hmac.compare_digest(sha256(package), expected_hash):
        raise IntegrityError("empreinte SHA-256 différente de celle du registre : paquet refusé")


# ------------------------------------------------------------------ ECIES

def generate_encryption_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256K1())


def public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def private_key_to_pem(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def private_key_from_pem(pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("clé de chiffrement inattendue")
    return key


def _derive(eph_pub: bytes, shared: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=ECIES_INFO).derive(eph_pub + shared)


def ecies_encrypt(recipient_pub: bytes, plaintext: bytes) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), recipient_pub)
    eph = ec.generate_private_key(ec.SECP256K1())
    eph_pub = public_key_bytes(eph)
    key = _derive(eph_pub, eph.exchange(ec.ECDH(), peer))
    nonce = os.urandom(NONCE_LEN)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, eph_pub)


def ecies_decrypt(private_key: ec.EllipticCurvePrivateKey, envelope: bytes) -> bytes:
    eph_pub = envelope[:PUBKEY_LEN]
    nonce = envelope[PUBKEY_LEN: PUBKEY_LEN + NONCE_LEN]
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), eph_pub)
    key = _derive(eph_pub, private_key.exchange(ec.ECDH(), peer))
    return AESGCM(key).decrypt(nonce, envelope[PUBKEY_LEN + NONCE_LEN:], eph_pub)


# ------------------------------------------------------------------ doublons

def dedup_key(consortium_key: bytes, normalized_iocs: list[str]) -> bytes:
    """Empreinte de déduplication d'un ensemble d'IoC (ordre indifférent)."""
    material = "\n".join(sorted(set(normalized_iocs))).encode()
    return hmac.new(consortium_key, material, hashlib.sha256).digest()
