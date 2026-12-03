"""The outside facts verification rests on, as one replaceable object.

    tdx_quote     is this Intel TDX quote genuine, and what is the platform's TCB status? (Intel DCAP)
    gpu_evidence  is this NVIDIA GPU evidence genuine and bound to our nonce? (NVIDIA NRAS)
    tls_spki      which public key does a host actually present over TLS?

Tests replace these; nothing else touches the network to decide a verdict.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import httpx
import jwt

from ._hex import from_hex
from .errors import TeeError

__all__ = [
    "INTEL_PCS_URL",
    "NRAS_ISSUER",
    "NRAS_JWKS_URL",
    "NRAS_URL",
    "GpuVerdict",
    "QuoteFacts",
    "Verifiers",
    "dcap_verifier",
    "default_verifiers",
    "nras_verifier",
]

#: Intel's own Provisioning Certification Service. Not a provider's mirror.
INTEL_PCS_URL = "https://api.trustedservices.intel.com"
NRAS_URL = "https://nras.attestation.nvidia.com/v3/attest/gpu"
NRAS_ISSUER = "https://nras.attestation.nvidia.com"
NRAS_JWKS_URL = "https://nras.attestation.nvidia.com/.well-known/jwks.json"


@dataclass(frozen=True)
class QuoteFacts:
    tcb_status: str
    advisory_ids: tuple[str, ...]
    debug_enabled: bool
    report_data: bytes  # 64
    mr_td: bytes  # 48
    mr_config_id: bytes  # 48
    rt_mr3: bytes  # 48


@dataclass(frozen=True)
class GpuVerdict:
    passed: bool
    detail: str


TdxQuoteVerifier = Callable[[str], Awaitable[QuoteFacts]]
GpuEvidenceVerifier = Callable[[str, str], Awaitable[GpuVerdict]]
TlsSpkiObserver = Callable[[str], Awaitable[str]]


@dataclass(frozen=True)
class Verifiers:
    """``tdx_quote`` raises ``TeeError('verifier_unavailable')`` only when collateral cannot be had;
    any other exception is a bad quote. ``tls_spki`` returns the SHA-256 (hex) of the SPKI a host presents."""

    tdx_quote: TdxQuoteVerifier
    gpu_evidence: GpuEvidenceVerifier
    tls_spki: TlsSpkiObserver | None = None


_NETWORK = re.compile(
    r"error sending request|network|timeout|timed out|connect|dns|resolve|ECONN|ENOTFOUND|EAI_AGAIN|socket|"
    r"\b(?:5\d\d|429)\b",
    re.IGNORECASE,
)


def _looks_like_network(message: str) -> bool:
    return _NETWORK.search(message) is not None


def dcap_verifier(pccs_url: str = INTEL_PCS_URL, collateral_ttl: float = 3600.0) -> TdxQuoteVerifier:
    """Intel DCAP quote verification with Phala's ``dcap-qvl`` (Rust, with Python bindings).

    Collateral comes from Intel's PCS by default and is reused per platform (PCK chain) for
    ``collateral_ttl`` seconds; 0 disables the cache.
    """
    import dcap_qvl  # type: ignore[import-untyped]

    cache: dict[str, tuple[float, Any]] = {}
    lock = asyncio.Lock()

    async def collateral_for(raw: bytes, key: str) -> Any:
        async with lock:
            hit = cache.get(key)
            if hit and time.monotonic() - hit[0] <= collateral_ttl:
                return hit[1]
        try:
            collateral = await dcap_qvl.get_collateral(pccs_url, raw)
        except Exception as error:  # dcap-qvl surfaces every failure as ValueError
            message = str(error)
            if _looks_like_network(message):
                raise TeeError("verifier_unavailable", f"Intel collateral unavailable: {message}", retryable=True) from error
            raise ValueError(message) from error
        if collateral_ttl > 0:
            async with lock:
                cache[key] = (time.monotonic(), collateral)
        return collateral

    async def verify(quote_hex: str) -> QuoteFacts:
        raw = from_hex(quote_hex)
        quote = dcap_qvl.Quote.parse(raw)  # ValueError on a malformed quote: a bad quote
        if not quote.is_tdx():
            raise ValueError("not a TDX quote")
        chain = quote.cert_chain_pem_bytes() or raw
        collateral = await collateral_for(raw, hashlib.sha256(chain).hexdigest())
        verified = dcap_qvl.verify(raw, collateral, int(time.time()))  # ValueError when Intel's checks fail
        report = json.loads(verified.to_json()).get("report", {})
        td = report.get("TD10") or (report.get("TD15") or {}).get("base") or report.get("TD15")
        if not isinstance(td, dict) or not all(k in td for k in ("td_attributes", "report_data", "rt_mr3", "mr_config_id", "mr_td")):
            raise ValueError("not a TDX TD report")
        attributes = bytes.fromhex(td["td_attributes"])
        return QuoteFacts(
            tcb_status=str(verified.status),
            advisory_ids=tuple(verified.advisory_ids or ()),
            # TDATTRIBUTES bit 0 is TUD.DEBUG.
            debug_enabled=(attributes[0] & 1) == 1 if attributes else True,
            report_data=bytes.fromhex(td["report_data"]),
            mr_td=bytes.fromhex(td["mr_td"]),
            mr_config_id=bytes.fromhex(td["mr_config_id"]),
            rt_mr3=bytes.fromhex(td["rt_mr3"]),
        )

    return verify


def nras_verifier(
    url: str = NRAS_URL,
    jwks_url: str = NRAS_JWKS_URL,
    http: httpx.AsyncClient | None = None,
    jwks_ttl: float = 3600.0,
) -> GpuEvidenceVerifier:
    """NVIDIA Remote Attestation Service.

    Every returned token is checked here against NVIDIA's published JWKS (ES384, fixed issuer),
    the overall result must be true, and the token's ``eat_nonce`` (when present) must be ours.
    """
    jwks_cache: dict[str, tuple[float, jwt.PyJWKSet]] = {}

    def client() -> httpx.AsyncClient:
        return http if http is not None else httpx.AsyncClient(timeout=60.0)

    async def keys(c: httpx.AsyncClient, refresh: bool = False) -> jwt.PyJWKSet:
        hit = jwks_cache.get(jwks_url)
        if hit and not refresh and time.monotonic() - hit[0] < jwks_ttl:
            return hit[1]
        try:
            response = await c.get(jwks_url, headers={"accept": "application/json"})
        except httpx.HTTPError as error:
            raise TeeError("verifier_unavailable", f"NVIDIA JWKS unreachable: {error!r}", retryable=True) from error
        if response.status_code != 200:
            raise TeeError("verifier_unavailable", f"NVIDIA JWKS HTTP {response.status_code}", retryable=True)
        key_set = jwt.PyJWKSet.from_dict(response.json())
        jwks_cache[jwks_url] = (time.monotonic(), key_set)
        return key_set

    def key_for(key_set: jwt.PyJWKSet, token: str) -> jwt.PyJWK | None:
        kid = jwt.get_unverified_header(token).get("kid")
        for key in key_set.keys:
            if kid is None or key.key_id == kid:
                return key
        return None

    async def verify(payload: str, nonce: str) -> GpuVerdict:
        try:
            evidence = json.loads(payload)
        except ValueError:
            return GpuVerdict(False, "GPU evidence is not JSON")
        evidence_nonce = evidence.get("nonce") if isinstance(evidence, dict) else None
        if not isinstance(evidence_nonce, str) or evidence_nonce.lower() != nonce:
            return GpuVerdict(False, "GPU evidence nonce is not ours")
        c = client()
        try:
            try:
                response = await c.post(url, content=payload.encode(), headers={"content-type": "application/json", "accept": "application/json"})
            except httpx.HTTPError as error:
                raise TeeError("verifier_unavailable", f"NRAS unreachable: {error!r}", retryable=True) from error
            if response.status_code >= 500 or response.status_code == 429:
                raise TeeError("verifier_unavailable", f"NRAS HTTP {response.status_code}", retryable=True)
            if response.status_code != 200:
                return GpuVerdict(False, f"NRAS rejected the evidence (HTTP {response.status_code})")
            try:
                # [["JWT", overall], {"GPU-0": token, ...}]
                parsed = response.json()
                overall = parsed[0][1]
                detached = list((parsed[1] if len(parsed) > 1 else {}).values())
                if not isinstance(overall, str):
                    raise ValueError("no overall token")
                tokens = [overall, *(t for t in detached if isinstance(t, str))]
            except (ValueError, TypeError, KeyError, IndexError, AttributeError):
                return GpuVerdict(False, "NRAS response was not understood")
            key_set = await keys(c)
            claims: dict[str, Any] = {}
            for i, token in enumerate(tokens):
                try:
                    key = key_for(key_set, token)
                    if key is None:  # NVIDIA may have rotated: refresh once
                        key_set = await keys(c, refresh=True)
                        key = key_for(key_set, token)
                    if key is None:
                        return GpuVerdict(False, "an NRAS token names a key NVIDIA does not publish")
                    decoded = jwt.decode(
                        token,
                        key=key,
                        algorithms=["ES384"],
                        issuer=NRAS_ISSUER,
                        options={"verify_aud": False, "require": ["iss"]},
                        leeway=60,
                    )
                except jwt.PyJWTError as error:
                    return GpuVerdict(False, f"an NRAS token's signature did not verify against NVIDIA's keys: {error}")
                if i == 0:
                    claims = decoded
        finally:
            if http is None:
                await c.aclose()
        if claims.get("x-nvidia-overall-att-result") is not True:
            return GpuVerdict(False, "NRAS overall result is not true")
        token_nonce = claims.get("eat_nonce")
        token_nonce = token_nonce.lower() if isinstance(token_nonce, str) else None
        if token_nonce is not None and token_nonce != nonce:
            return GpuVerdict(False, "NRAS token nonce is not ours")
        return GpuVerdict(True, f"NRAS overall result true; {len(tokens)} token(s) signed by NVIDIA{', nonce bound' if token_nonce else ''}")

    return verify


def default_verifiers(
    *,
    pccs_url: str = INTEL_PCS_URL,
    nras_url: str = NRAS_URL,
    nras_jwks_url: str = NRAS_JWKS_URL,
    observe_tls: bool = True,
    http: httpx.AsyncClient | None = None,
) -> Verifiers:
    """Intel DCAP (collateral from Intel PCS) and NVIDIA NRAS, both checked locally, plus TLS key observation."""
    from .tls import tls_spki

    return Verifiers(
        tdx_quote=dcap_verifier(pccs_url),
        gpu_evidence=nras_verifier(nras_url, nras_jwks_url, http),
        tls_spki=tls_spki if observe_tls else None,
    )
