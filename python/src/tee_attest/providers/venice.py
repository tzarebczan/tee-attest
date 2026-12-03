"""Venice: a relay in front of dstack model enclaves (its ``e2ee-*`` models). No gateway of
its own to attest; prompts are sealed to the model enclave key (dstack-v1)."""

from __future__ import annotations

from urllib.parse import urlencode

import httpx

from ..e2ee import DSTACK_V1
from ..enclave import Role
from .base import E2eeWire, Evidence, Provider, SignedText, as_report, bearer, get_json

__all__ = ["VENICE_BASE_URL", "VeniceProvider", "venice"]

VENICE_BASE_URL = "https://api.venice.ai/api/v1"


def _v1_headers(client: str, model: str) -> dict[str, str]:
    return {
        "x-venice-tee-client-pub-key": client,
        "x-venice-tee-model-pub-key": model,
        "x-venice-tee-signing-algo": "ecdsa",
    }


class VeniceProvider(Provider):
    wires = ("e2ee",)
    bytes_preserved = False
    e2ee = E2eeWire(DSTACK_V1, _v1_headers)

    def __init__(self, api_key: str | None = None, base_url: str = VENICE_BASE_URL) -> None:
        self.id = "venice"
        self.base_url = base_url.rstrip("/")
        self.headers = bearer(api_key)

    async def fetch_evidence(self, model: str, nonce: str, http: httpx.AsyncClient) -> Evidence:
        body = await get_json("venice", f"{self.base_url}/tee/attestation?{urlencode({'model': model, 'nonce': nonce})}", self.headers, http)
        return Evidence(models=[as_report("venice", body)])

    def signature_url(self, model: str, response_id: str) -> str:
        return f"{self.base_url}/tee/signature?{urlencode({'model': model, 'request_id': response_id})}"

    def signed_text(self, model: str, role: Role, request_hash: str, response_hash: str) -> SignedText:
        # Undocumented layout: require that it ends with our two hashes.
        return SignedText(suffix=f"{request_hash}:{response_hash}")


def venice(api_key: str | None = None, base_url: str = VENICE_BASE_URL) -> VeniceProvider:
    return VeniceProvider(api_key, base_url)
