import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tee_attest import NRAS_ISSUER, NRAS_JWKS_URL, NRAS_URL, TeeError, nras_verifier
from tee_attest.verifiers import _looks_like_network

NONCE = "ab" * 32
KEY = ec.generate_private_key(ec.SECP384R1())
OTHER = ec.generate_private_key(ec.SECP384R1())
JWK = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key()))
JWK.update({"kid": "k1", "alg": "ES384", "use": "sig"})


def token(claims, key=KEY, kid="k1"):
    base = {"iss": NRAS_ISSUER, "iat": int(time.time()), "exp": int(time.time()) + 600}
    return jwt.encode({**base, **claims}, key, algorithm="ES384", headers={"kid": kid})


def nras(response, status=200):
    async def handle(request):
        if str(request.url) == NRAS_JWKS_URL:
            return httpx.Response(200, json={"keys": [JWK]})
        assert str(request.url) == NRAS_URL
        return httpx.Response(status, json=response) if status == 200 else httpx.Response(status)

    return nras_verifier(http=httpx.AsyncClient(transport=httpx.MockTransport(handle)))


def payload(nonce=NONCE):
    return json.dumps({"nonce": nonce, "evidence_list": []})


async def test_passes_with_nvidia_signed_tokens():
    overall = token({"x-nvidia-overall-att-result": True, "eat_nonce": NONCE})
    verdict = await nras([["JWT", overall], {"GPU-0": token({"x-nvidia-gpu-attestation-report-nonce-match": True})}])(payload(), NONCE)
    assert verdict.passed, verdict.detail
    assert "2 token(s)" in verdict.detail and "nonce bound" in verdict.detail


@pytest.mark.parametrize(
    ("overall", "why"),
    [
        (lambda: token({"x-nvidia-overall-att-result": False}), "overall result"),
        (lambda: token({"x-nvidia-overall-att-result": True, "eat_nonce": "00" * 32}), "nonce"),
        (lambda: token({"x-nvidia-overall-att-result": True, "iss": "https://evil.example"}), "signature did not verify"),
        (lambda: token({"x-nvidia-overall-att-result": True}, key=OTHER), "signature did not verify"),
        (lambda: token({"x-nvidia-overall-att-result": True}, kid="nope"), "does not publish"),
    ],
)
async def test_refuses_bad_tokens(overall, why):
    verdict = await nras([["JWT", overall()], {}])(payload(), NONCE)
    assert not verdict.passed and why in verdict.detail


async def test_refuses_foreign_nonce_before_asking_nras():
    verdict = await nras([])(payload("00" * 32), NONCE)
    assert not verdict.passed and "nonce" in verdict.detail


async def test_nras_down_is_verifier_unavailable_and_4xx_is_a_verdict():
    with pytest.raises(TeeError) as info:
        await nras(None, status=503)(payload(), NONCE)
    assert info.value.code == "verifier_unavailable" and info.value.retryable
    verdict = await nras(None, status=400)(payload(), NONCE)
    assert not verdict.passed and "HTTP 400" in verdict.detail


def test_collateral_error_classification():
    assert _looks_like_network("Failed to get collateral: error sending request for url (https://x/sgx)")
    assert _looks_like_network("Failed to get collateral: HTTP status 503")
    assert not _looks_like_network("Verification failed: ISV enclave report signature is invalid")
    assert not _looks_like_network("Failed to get collateral: TCBInfo not found (404)")
