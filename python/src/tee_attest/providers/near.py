"""NEAR AI Cloud: an attested gateway (its quote binds its TLS key) in front of attested
model enclaves (Intel TDX + NVIDIA GPU, dstack). Model enclaves accept secp256k1 E2EE
(nearai-v3) and sign ``{model}:{sha256(request)}:{sha256(response)}``."""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import httpx

from ..e2ee import NEARAI_V3
from ..enclave import Role
from ..errors import TeeError
from .base import E2eeWire, Evidence, Provider, SignedText, Wire, as_report, bearer, get_json

__all__ = ["NEAR_BASE_URL", "NearProvider", "near"]

NEAR_BASE_URL = "https://cloud-api.near.ai/v1"


def _v3_headers(client: str, model: str) -> dict[str, str]:
    return {
        "x-signing-algo": "ecdsa",
        "x-client-pub-key": client,
        "x-model-pub-key": model[2:] if len(model) == 130 and model.startswith("04") else model,
        "x-encryption-version": "3",
        "x-encrypt-all-fields": "true",
    }


class NearProvider(Provider):
    wires = ("e2ee", "tls-pinned-gateway")
    bytes_preserved = True
    e2ee = E2eeWire(NEARAI_V3, _v3_headers)

    def __init__(self, api_key: str | None = None, base_url: str = NEAR_BASE_URL) -> None:
        self.id = "near"
        self.base_url = base_url.rstrip("/")
        self.headers = bearer(api_key)
        host = urlparse(self.base_url).hostname
        self.gateway_tls_host = "cloud-api.near.ai" if host == "cloud-api.near.ai" else None

    async def _report(self, model: str, nonce: str, tls: bool, http: httpx.AsyncClient) -> dict[str, Any]:
        query = urlencode({"model": model, "nonce": nonce, "signing_algo": "ecdsa", "include_tls_fingerprint": "true" if tls else "false"})
        body = await get_json("near", f"{self.base_url}/attestation/report?{query}", {**self.headers, "x-no-aliasing": "true"}, http)
        return body if isinstance(body, dict) else {}

    async def fetch_evidence(self, model: str, nonce: str, http: httpx.AsyncClient) -> Evidence:
        # The gateway is asked for its TLS binding; model enclaves, which sit behind it, for the plain signer binding.
        bound, plain = await asyncio.gather(self._report(model, nonce, True, http), self._report(model, nonce, False, http))
        gateway = bound.get("gateway_attestation")
        models = plain.get("model_attestations")
        # NEAR always fronts its models with an attested gateway: a model-only answer is not accepted.
        if not isinstance(gateway, dict):
            raise TeeError("evidence_malformed", "near: the response carries no gateway_attestation object")
        if not isinstance(models, list) or not models:
            raise TeeError("evidence_malformed", "near: model_attestations is not a non-empty array")
        return Evidence(gateway=as_report("near", gateway), models=[as_report("near", r) for r in models])

    def signature_url(self, model: str, response_id: str) -> str:
        return f"{self.base_url}/signature/{quote(response_id, safe='')}?{urlencode({'model': model, 'signing_algo': 'ecdsa'})}"

    def signed_text(self, model: str, role: Role, request_hash: str, response_hash: str) -> SignedText:
        # The model enclave prefixes the model id; the gateway signs the two hashes alone.
        return SignedText(exact=f"{request_hash}:{response_hash}" if role == "gateway" else f"{model}:{request_hash}:{response_hash}")

    def request_headers(self, wire: Wire) -> dict[str, str]:
        return {"x-no-aliasing": "true"}


def near(api_key: str | None = None, base_url: str = NEAR_BASE_URL) -> NearProvider:
    return NearProvider(api_key, base_url)
