"""Signature recovery and the secp256k1 envelope used by dstack inference enclaves.

    ECDH(secp256k1) -> HKDF-SHA256(info "ecdsa_encryption") -> AES-256-GCM
    wire, lowercase hex: ephemeral public key (65) | nonce (12) | ciphertext+tag

ECDH, HKDF and AES-GCM come from ``cryptography``; keccak-256 from ``pycryptodome``.
EIP-191 public-key recovery is not offered by either, so it is done here with plain
curve arithmetic (public data only; the recovered key is then checked with
``cryptography``'s own ECDSA verify).
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field

from Crypto.Hash import keccak
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ._hex import from_hex

__all__ = [
    "E2EE_MIN_HEX",
    "E2eeSession",
    "e2ee_decrypt",
    "e2ee_encrypt",
    "eth_address",
    "keccak256",
    "looks_encrypted",
    "new_e2ee_session",
    "normalise_public_key",
    "recover_eip191_signer",
    "sha256_hex",
    "sign_eip191",
]

_CURVE = ec.SECP256K1()
# secp256k1 domain parameters.
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def sha256_hex(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def eth_address(public_key: bytes) -> str:
    """Ethereum address of an uncompressed secp256k1 public key (65 bytes, 04||x||y)."""
    if len(public_key) != 65 or public_key[0] != 4:
        raise ValueError("not an uncompressed secp256k1 key")
    return "0x" + keccak256(public_key[1:])[12:].hex()


def normalise_public_key(value: str | None) -> str | None:
    """Normalise a provider's public key field to 04||x||y hex, or None."""
    if not value or not isinstance(value, str):
        return None
    clean = (value[2:] if value[:2] in ("0x", "0X") else value).lower()
    if len(clean) == 128:
        return "04" + clean
    if len(clean) == 130 and clean.startswith("04"):
        return clean
    return None


def _eip191_digest(text: str) -> bytes:
    message = text.encode()
    return keccak256(f"\x19Ethereum Signed Message:\n{len(message)}".encode() + message)


# ---- minimal affine point arithmetic for recovery (public values only) ----

_Point = tuple[int, int] | None


def _add(a: _Point, b: _Point) -> _Point:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (slope * slope - a[0] - b[0]) % _P
    return (x, (slope * (a[0] - x) - a[1]) % _P)


def _mul(k: int, point: _Point) -> _Point:
    result: _Point = None
    while k:
        if k & 1:
            result = _add(result, point)
        point = _add(point, point)
        k >>= 1
    return result


def _recover(digest: bytes, r: int, s: int, recovery: int) -> bytes:
    if not (0 < r < _N and 0 < s < _N) or recovery not in (0, 1):
        raise ValueError("signature out of range")
    y_squared = (pow(r, 3, _P) + 7) % _P
    y = pow(y_squared, (_P + 1) // 4, _P)
    if y * y % _P != y_squared:
        raise ValueError("r is not on the curve")
    if y & 1 != recovery:
        y = _P - y
    e = int.from_bytes(digest, "big") % _N
    r_inv = pow(r, -1, _N)
    q = _add(_mul(s * r_inv % _N, (r, y)), _mul((-e * r_inv) % _N, _G))
    if q is None:
        raise ValueError("recovered the point at infinity")
    public = b"\x04" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    # Belt and braces: the recovered key must verify the signature under a standard implementation.
    key = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, public)
    try:
        key.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    except InvalidSignature as error:
        raise ValueError("signature does not verify under the recovered key") from error
    return public


def recover_eip191_signer(text: str, signature: str) -> str:
    """Recover the signer address of an EIP-191 personal message.

    ``signature`` is r||s||v hex (65 bytes) with ``v`` in {0, 1, 27, 28}; any other ``v`` is
    malformed. A high-``s`` signature is accepted: ``s`` is normalised to ``n - s`` and the
    recovery parity flipped before recovery (spec/SPEC.md §9).
    """
    raw = from_hex(signature)
    if len(raw) != 65:
        raise ValueError("signature is not 65 bytes")
    v = raw[64]
    if v not in (0, 1, 27, 28):
        raise ValueError(f"signature v {v} is not 0, 1, 27 or 28")
    recovery = v - 27 if v >= 27 else v
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big")
    if 0 < s < _N and s > _N // 2:
        s, recovery = _N - s, recovery ^ 1
    public = _recover(_eip191_digest(text), r, s, recovery)
    return eth_address(public)


def _secret_key(secret: bytes | ec.EllipticCurvePrivateKey) -> ec.EllipticCurvePrivateKey:
    if isinstance(secret, ec.EllipticCurvePrivateKey):
        return secret
    return ec.derive_private_key(int.from_bytes(secret, "big"), _CURVE)


def _public_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def sign_eip191(text: str, secret: bytes | ec.EllipticCurvePrivateKey) -> str:
    """For tests and fixtures: sign as an enclave would (r||s||v hex, v 27/28)."""
    key = _secret_key(secret)
    digest = _eip191_digest(text)
    r, s = decode_dss_signature(key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    public = _public_bytes(key)
    for recovery in (0, 1):
        try:
            if _recover(digest, r, s, recovery) == public:
                return (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + recovery])).hex()
        except ValueError:
            continue
    raise RuntimeError("could not find the recovery id")  # pragma: no cover


def _derive_key(secret: ec.EllipticCurvePrivateKey, peer_public: bytes) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, peer_public)
    shared = secret.exchange(ec.ECDH(), peer)  # the x coordinate, 32 bytes
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ecdsa_encryption").derive(shared)


@dataclass(frozen=True)
class E2eeSession:
    """A fresh key pair for one request: replies are sealed to its public half."""

    secret_key: ec.EllipticCurvePrivateKey = field(repr=False)
    public_key_hex: str  # 04||x||y

    @classmethod
    def from_secret(cls, secret: bytes) -> E2eeSession:
        key = _secret_key(secret)
        return cls(key, _public_bytes(key).hex())


def new_e2ee_session() -> E2eeSession:
    key = ec.generate_private_key(_CURVE)
    return E2eeSession(key, _public_bytes(key).hex())


def e2ee_encrypt(plaintext: str, recipient_public_key_hex: str, aad: bytes | None = None) -> str:
    """Seal one message to an enclave key. A fresh ephemeral key is used per message."""
    recipient = normalise_public_key(recipient_public_key_hex)
    if not recipient:
        raise ValueError("not a secp256k1 public key")
    ephemeral = ec.generate_private_key(_CURVE)
    key = _derive_key(ephemeral, bytes.fromhex(recipient))
    nonce = os.urandom(12)
    body = AESGCM(key).encrypt(nonce, plaintext.encode(), aad or None)
    return (_public_bytes(ephemeral) + nonce + body).hex()


#: 65 + 12 + 16 bytes, as hex: the shortest sealed message.
E2EE_MIN_HEX = 186
_LOWER_HEX = re.compile(r"[0-9a-f]+")


def looks_encrypted(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) >= E2EE_MIN_HEX
        and len(value) % 2 == 0
        and value.startswith("04")
        and _LOWER_HEX.fullmatch(value) is not None
    )


def e2ee_decrypt(payload_hex: str, session: E2eeSession | bytes, aad: bytes | None = None) -> str:
    """Open a message sealed to our session key. Raises ValueError if it was tampered with."""
    secret = session.secret_key if isinstance(session, E2eeSession) else _secret_key(session)
    payload = from_hex(payload_hex)
    if len(payload) < 65 + 12 + 16 or payload[0] != 4:
        raise ValueError("not a sealed message")
    key = _derive_key(secret, payload[:65])
    try:
        return AESGCM(key).decrypt(payload[65:77], payload[77:], aad or None).decode("utf-8", errors="strict")
    except InvalidTag as error:
        raise ValueError("the sealed message did not authenticate") from error
