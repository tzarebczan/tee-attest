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


def nras(response, status=200, jwks=None):
    async def handle(request):
        if str(request.url) == NRAS_JWKS_URL:
            if isinstance(jwks, httpx.Response):
                return jwks
            return httpx.Response(200, json=jwks if jwks is not None else {"keys": [JWK]})
        assert str(request.url) == NRAS_URL
        return httpx.Response(status, json=response) if status == 200 else httpx.Response(status)

    return nras_verifier(http=httpx.AsyncClient(transport=httpx.MockTransport(handle)))


def gpu_token():
    return token({"x-nvidia-gpu-attestation-report-nonce-match": True})


def good_overall():
    return token({"x-nvidia-overall-att-result": True, "eat_nonce": NONCE})


def payload(nonce=NONCE):
    return json.dumps({"nonce": nonce, "evidence_list": []})


async def test_passes_with_nvidia_signed_tokens():
    verdict = await nras([["JWT", good_overall()], {"GPU-0": gpu_token()}])(payload(), NONCE)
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
    verdict = await nras([["JWT", overall()], {"GPU-0": gpu_token()}])(payload(), NONCE)
    assert not verdict.passed and why in verdict.detail


@pytest.mark.parametrize(
    "response",
    [
        lambda: [["JWT", good_overall()], {}],  # no detached token
        lambda: [["JWT", good_overall()], {"GPU-0": gpu_token(), "GPU-1": 7}],  # a non-string detached entry
        lambda: [["JWT", good_overall()], {"GPU-0": gpu_token(), "GPU-1": None}],
        lambda: [["JWT", good_overall()], [gpu_token()]],  # detached not an object
        lambda: [["JWS", good_overall()], {"GPU-0": gpu_token()}],  # wrong tag
        lambda: [["JWT", good_overall()]],  # one element
        lambda: [["JWT", good_overall()], {"GPU-0": gpu_token()}, {}],  # three elements
        lambda: {"JWT": good_overall()},
    ],
)
async def test_refuses_any_other_response_shape(response):
    verdict = await nras(response())(payload(), NONCE)
    assert not verdict.passed and "NRAS response is not" in verdict.detail


async def test_every_detached_token_must_verify():
    forged = token({"x-nvidia-gpu-attestation-report-nonce-match": True}, key=OTHER)
    verdict = await nras([["JWT", good_overall()], {"GPU-0": gpu_token(), "GPU-1": forged}])(payload(), NONCE)
    assert not verdict.passed and "did not verify" in verdict.detail


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        ({"x-nvidia-overall-att-result": True}, "eat_nonce"),  # nonce required
        ({"x-nvidia-overall-att-result": True, "eat_nonce": 12}, "eat_nonce"),  # and a string
        ({"x-nvidia-overall-att-result": True, "eat_nonce": [NONCE]}, "eat_nonce"),
    ],
)
async def test_eat_nonce_is_required_and_a_string(claims, why):
    verdict = await nras([["JWT", token(claims)], {"GPU-0": gpu_token()}])(payload(), NONCE)
    assert not verdict.passed and why in verdict.detail


async def test_exp_is_required():
    no_exp = jwt.encode(
        {"iss": NRAS_ISSUER, "x-nvidia-overall-att-result": True, "eat_nonce": NONCE}, KEY, algorithm="ES384", headers={"kid": "k1"}
    )
    verdict = await nras([["JWT", no_exp], {"GPU-0": gpu_token()}])(payload(), NONCE)
    assert not verdict.passed and "exp" in verdict.detail


async def test_key_is_chosen_by_kid_never_by_position():
    no_kid = jwt.encode(
        {"iss": NRAS_ISSUER, "exp": int(time.time()) + 600, "x-nvidia-overall-att-result": True, "eat_nonce": NONCE}, KEY, algorithm="ES384"
    )
    verdict = await nras([["JWT", no_kid], {"GPU-0": gpu_token()}])(payload(), NONCE)
    assert not verdict.passed and "names no key" in verdict.detail
    twin = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(OTHER.public_key()))
    twin.update({"kid": "k1", "alg": "ES384", "use": "sig"})
    verdict = await nras([["JWT", good_overall()], {"GPU-0": gpu_token()}], jwks={"keys": [JWK, twin]})(payload(), NONCE)
    assert not verdict.passed and "several" in verdict.detail


@pytest.mark.parametrize(
    "jwks",
    [
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"keys": "nope"}),
        httpx.Response(200, json={"keys": []}),
        httpx.Response(200, json={"keys": [{"kty": "nonsense"}]}),
        httpx.Response(503),
    ],
)
async def test_unusable_key_set_is_verifier_unavailable(jwks):
    with pytest.raises(TeeError) as info:
        await nras([["JWT", good_overall()], {"GPU-0": gpu_token()}], jwks=jwks)(payload(), NONCE)
    assert info.value.code == "verifier_unavailable" and info.value.retryable


async def test_collateral_fetches_are_coalesced_and_failures_evicted(monkeypatch):
    import asyncio

    import dcap_qvl  # type: ignore[import-untyped]

    from tee_attest import dcap_verifier

    calls = []
    fail = {"next": False}

    class Quote:
        @staticmethod
        def parse(raw):
            return Quote()

        def is_tdx(self):
            return True

        def cert_chain_pem_bytes(self):
            return b"chain"

    class Verified:
        status = "UpToDate"
        advisory_ids = []

        def to_json(self):
            td = {"td_attributes": "00" * 8, "report_data": "00" * 64, "rt_mr3": "00" * 48, "mr_config_id": "00" * 48, "mr_td": "00" * 48}
            return json.dumps({"report": {"TD10": td}})

    async def get_collateral(url, raw):
        calls.append(url)
        await asyncio.sleep(0.01)
        if fail["next"]:
            fail["next"] = False
            raise ValueError("Failed to get collateral: error sending request")
        return object()

    monkeypatch.setattr(dcap_qvl, "Quote", Quote)
    monkeypatch.setattr(dcap_qvl, "get_collateral", get_collateral)
    monkeypatch.setattr(dcap_qvl, "verify", lambda raw, collateral, now: Verified())
    verify = dcap_verifier()
    facts = await asyncio.gather(*(verify("00") for _ in range(5)))
    assert len(calls) == 1 and all(f.tcb_status == "UpToDate" for f in facts)

    other = dcap_verifier()
    fail["next"] = True
    with pytest.raises(TeeError) as info:
        await other("00")
    assert info.value.code == "verifier_unavailable"
    await other("00")  # the failed fetch was evicted, so this one fetches again
    assert len(calls) == 3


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
