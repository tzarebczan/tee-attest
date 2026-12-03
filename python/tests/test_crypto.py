import json
from pathlib import Path

import pytest

from tee_attest import (
    E2eeSession,
    e2ee_decrypt,
    e2ee_encrypt,
    eth_address,
    looks_encrypted,
    new_e2ee_session,
    normalise_public_key,
    recover_eip191_signer,
    sign_eip191,
)

VECTORS = json.loads((Path(__file__).parents[2] / "spec" / "vectors" / "crypto.json").read_text())


@pytest.mark.parametrize("v", VECTORS["eth_address"])
def test_derives_addresses(v):
    assert eth_address(bytes.fromhex(normalise_public_key(v["public_key"]))) == v["address"]


@pytest.mark.parametrize("v", VECTORS["eip191"])
def test_recovers_eip191_signers(v):
    assert recover_eip191_signer(v["text"], v["signature"]) == v["signer"]


@pytest.mark.parametrize("v", VECTORS["e2ee"])
def test_opens_sealed_messages(v):
    aad = bytes.fromhex(v["aad_hex"]) if v["aad_hex"] else None
    assert e2ee_decrypt(v["ciphertext"], bytes.fromhex(v["recipient_secret"]), aad) == v["plaintext"]


@pytest.mark.parametrize("v", VECTORS["e2ee_must_fail"])
def test_refuses_wrong_associated_data(v):
    with pytest.raises(ValueError):
        e2ee_decrypt(v["ciphertext"], bytes.fromhex(v["recipient_secret"]), bytes.fromhex(v["aad_hex"]))


def test_round_trips_and_detects_tampering():
    s = new_e2ee_session()
    sealed = e2ee_encrypt("secret prompt", s.public_key_hex)
    assert looks_encrypted(sealed)
    assert e2ee_decrypt(sealed, s) == "secret prompt"
    flipped = sealed[:-2] + ("01" if sealed.endswith("00") else "00")
    with pytest.raises(ValueError):
        e2ee_decrypt(flipped, s)


def test_aad_round_trip_and_mismatch():
    s = new_e2ee_session()
    sealed = e2ee_encrypt("x", s.public_key_hex[2:], b"label-a")  # 128-hex key form accepted
    assert e2ee_decrypt(sealed, s, b"label-a") == "x"
    with pytest.raises(ValueError):
        e2ee_decrypt(sealed, s, b"label-b")
    with pytest.raises(ValueError):
        e2ee_decrypt(sealed, s)


def test_sign_and_recover_round_trip():
    secret = bytes.fromhex(VECTORS["e2ee"][0]["recipient_secret"])
    session = E2eeSession.from_secret(secret)
    signature = sign_eip191("hello", secret)
    assert recover_eip191_signer("hello", signature) == eth_address(bytes.fromhex(session.public_key_hex))
    assert recover_eip191_signer("hello!", signature) != eth_address(bytes.fromhex(session.public_key_hex))
    # v as 0/1 is accepted too
    v = int(signature[-2:], 16) - 27
    assert recover_eip191_signer("hello", signature[:-2] + f"{v:02x}") == eth_address(bytes.fromhex(session.public_key_hex))


def test_malformed_signatures_raise():
    with pytest.raises(ValueError):
        recover_eip191_signer("x", "00" * 64)
    with pytest.raises(ValueError):
        recover_eip191_signer("x", "00" * 65)


def test_looks_encrypted():
    assert not looks_encrypted("hello")
    assert not looks_encrypted("04" + "AB" * 92)
    assert looks_encrypted("04" + "ab" * 92)
    assert not looks_encrypted(None)


SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _signed(text="hello"):
    secret = bytes.fromhex(VECTORS["e2ee"][0]["recipient_secret"])
    address = eth_address(bytes.fromhex(E2eeSession.from_secret(secret).public_key_hex))
    return sign_eip191(text, secret), address


@pytest.mark.parametrize("v", [2, 3, 26, 29, 35, 255])
def test_refuses_v_outside_0_1_27_28(v):
    signature, _ = _signed()
    with pytest.raises(ValueError, match="v"):
        recover_eip191_signer("hello", signature[:-2] + f"{v:02x}")


def test_accepts_high_s_with_parity_flipped():
    signature, address = _signed()
    raw = bytes.fromhex(signature)
    s = int.from_bytes(raw[32:64], "big")
    v = raw[64]
    high = raw[:32] + (SECP256K1_N - s).to_bytes(32, "big") + bytes([55 - v])  # 27 <-> 28
    assert recover_eip191_signer("hello", high.hex()) == address
    # The same high s without the parity flip recovers someone else (or nobody).
    wrong = raw[:32] + (SECP256K1_N - s).to_bytes(32, "big") + bytes([v])
    try:
        assert recover_eip191_signer("hello", wrong.hex()) != address
    except ValueError:
        pass


def test_session_repr_shows_no_secret():
    session = new_e2ee_session()
    assert "secret" not in repr(session) and session.public_key_hex in repr(session)
