"""Byte helpers."""

from __future__ import annotations

import os
import re

_HEX = re.compile(r"[0-9a-fA-F]*")


def from_hex(value: str) -> bytes:
    """Strict hex decode (an optional ``0x`` prefix is allowed; nothing else)."""
    clean = value[2:] if value[:2] in ("0x", "0X") else value
    if len(clean) % 2 != 0 or not _HEX.fullmatch(clean):
        raise ValueError("not hex")
    return bytes.fromhex(clean)


def strip0x(value: str) -> str:
    return (value[2:] if value[:2] in ("0x", "0X") else value).lower()


def fresh_nonce() -> str:
    """32 random bytes as lowercase hex: the nonce every attestation commits to."""
    return os.urandom(32).hex()
