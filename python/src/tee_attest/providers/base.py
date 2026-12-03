"""A provider adapter says where evidence comes from and how this provider's wire works.

The checks, pinning, caching, sealing and signature logic are shared. Add a provider by
subclassing ``Provider`` (see ``near.py``) and filling in the abstract parts.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Literal, Mapping, Sequence

import httpx

from ..e2ee import E2eeCodec
from ..enclave import RawReport, Role
from ..errors import TeeError

__all__ = ["E2eeWire", "Evidence", "Provider", "SignedText", "Wire", "as_report", "bearer", "get_json"]

Wire = Literal["e2ee", "tls-pinned-gateway"]


@dataclass(frozen=True)
class Evidence:
    models: Sequence[RawReport]
    #: The provider's own attested gateway, when it fronts models with one.
    gateway: RawReport | None = None


@dataclass(frozen=True)
class E2eeWire:
    #: Which fields are sealed, and how.
    codec: E2eeCodec
    #: Request headers that tell the enclave which keys to use: (client key as the codec spells it, model 04||x||y).
    headers: Callable[[str, str], dict[str, str]]


@dataclass(frozen=True)
class SignedText:
    """The text an enclave must have signed for one exchange. ``exact`` binds our bytes;
    ``suffix`` is used where the layout is undocumented."""

    exact: str | None = None
    suffix: str | None = None

    def covers(self, text: str) -> bool:
        if self.exact is not None:
            return text == self.exact
        return self.suffix is not None and text.endswith(self.suffix)


class Provider(ABC):
    #: Stable id used in pins, receipts and errors: "near", "venice".
    id: str
    #: OpenAI-compatible base URL, without a trailing slash.
    base_url: str
    #: Headers every call needs (authorization). Never logged.
    headers: Mapping[str, str]
    #: How a prompt is protected on the way.
    wires: tuple[Wire, ...] = ("e2ee",)
    #: Host whose TLS key a gateway quote binds (tls-pinned-gateway).
    gateway_tls_host: str | None = None
    e2ee: E2eeWire | None = None
    #: True when the provider forwards request and response bytes unchanged, so the signed
    #: hashes can equal the hashes of what we sent and received. Informational: the required
    #: binding defaults to ``exact`` for every provider (spec §9).
    bytes_preserved: bool = False

    @abstractmethod
    async def fetch_evidence(self, model: str, nonce: str, http: httpx.AsyncClient) -> Evidence: ...

    @abstractmethod
    def signature_url(self, model: str, response_id: str) -> str: ...

    @abstractmethod
    def signed_text(self, model: str, role: Role, request_hash: str, response_hash: str) -> SignedText: ...

    def request_headers(self, wire: Wire) -> dict[str, str]:
        """Extra headers for an inference call on a given wire."""
        return {}

    def __repr__(self) -> str:  # never show headers: they carry the API key
        return f"{type(self).__name__}(id={self.id!r}, base_url={self.base_url!r})"


def bearer(api_key: str | None) -> dict[str, str]:
    return {"authorization": f"Bearer {api_key}"} if api_key else {}


_RETRYABLE = {408, 425, 429, 500, 502, 503, 504}


async def get_json(provider: str, url: str, headers: Mapping[str, str], http: httpx.AsyncClient) -> Any:
    try:
        response = await http.get(url, headers={"accept": "application/json", **headers})
    except httpx.HTTPError as error:
        raise TeeError("evidence_unavailable", f"{provider}: network error: {error!r}", retryable=True) from error
    if response.status_code < 200 or response.status_code >= 300:
        raise TeeError(
            "evidence_unavailable",
            f"{provider}: HTTP {response.status_code}: {response.text[:200]}",
            retryable=response.status_code in _RETRYABLE,
        )
    try:
        return json.loads(response.content)
    except ValueError:
        raise TeeError("evidence_malformed", f"{provider}: evidence is not JSON") from None


def as_report(provider: str, value: Any) -> RawReport:
    """One enclave's report as returned. Its fields are checked per enclave by ``verify_enclave``
    (spec §3), so one malformed replica fails alone instead of aborting its siblings."""
    return value


