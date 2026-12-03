"""The Attestor: fresh nonce, every check on every enclave, measurement policy, and a
short-lived cache with single flight (spec/SPEC.md §7). It never sends a prompt."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Literal, Sequence, Union

import httpx

from ._hex import fresh_nonce
from .enclave import DEFAULT_POLICY, Check, Policy, RawReport, Role, VerifiedEnclave, verify_enclave
from .errors import AttestationRejected
from .pins import MeasurementPolicy, MemoryPins, PinStore, judge_measurements
from .providers.base import Provider
from .verifiers import Verifiers, default_verifiers

__all__ = ["Attestation", "AttestationReceipt", "Attestor", "Receipt", "ReplyReceipt", "format_attestation"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Attestation:
    provider: str
    model: str
    nonce: str
    verified_at: str
    models: tuple[VerifiedEnclave, ...]
    #: Enclaves that passed. Only these are encrypted to or accepted as signers.
    trusted: tuple[VerifiedEnclave, ...]
    gateway: VerifiedEnclave | None = None
    report: str = ""


@dataclass(frozen=True)
class AttestationReceipt:
    at: str
    ok: bool
    provider: str
    model: str
    nonce: str
    failures: tuple[str, ...]
    report: str
    kind: Literal["attestation"] = "attestation"


@dataclass(frozen=True)
class ReplyReceipt:
    at: str
    ok: bool
    provider: str
    model: str
    binding: Literal["exact", "signer", "none"]
    detail: str
    response_id: str | None = None
    signer: str | None = None
    request_hash: str | None = None
    response_hash: str | None = None
    kind: Literal["reply"] = "reply"


Receipt = Union[AttestationReceipt, ReplyReceipt]


def format_attestation(
    provider: str, model: str, nonce: str, gateway: VerifiedEnclave | None, models: Sequence[VerifiedEnclave], ok: bool
) -> str:
    lines = [f"{provider} {model}: {'VERIFIED' if ok else 'REJECTED'}  (nonce {nonce[:16]}…)"]
    for e in ([gateway] if gateway else []) + list(models):
        lines.append(f"  {e.role} {e.signing_address}  compose {e.measurements.compose_hash[:16]}  {'ok' if e.ok else 'REJECTED'}")
        for c in e.checks:
            status = "pass" if c.ok else "skip" if c.optional else "FAIL"
            lines.append(f"    {status}  {c.name.ljust(15)} {c.detail}")
    return "\n".join(lines)


class Attestor:
    def __init__(
        self,
        *,
        verifiers: Verifiers | None = None,
        policy: Policy = DEFAULT_POLICY,
        measurements: MeasurementPolicy | None = None,
        http: httpx.AsyncClient | None = None,
        on_receipt: Callable[[Receipt], None] | None = None,
        observe_gateway_tls: bool | None = None,
    ) -> None:
        """
        :param verifiers: Intel / NVIDIA / TLS verifiers. Default: ``default_verifiers()``.
        :param measurements: allowlist / pins / decide. Default: in-memory pins.
        :param http: client used for evidence. Default: a new ``httpx.AsyncClient``.
        :param observe_gateway_tls: ask the TLS-binding question for gateways. Default: when ``verifiers.tls_spki`` exists.
        """
        self.verifiers = verifiers if verifiers is not None else default_verifiers()
        self.policy = policy
        self.measurements = measurements or MeasurementPolicy()
        pins = self.measurements.pins
        self._pins: PinStore | None = None if pins == "off" else (pins if pins is not None else MemoryPins())
        self._http = http
        self._on_receipt = on_receipt
        self._observe_tls = observe_gateway_tls if observe_gateway_tls is not None else self.verifiers.tls_spki is not None
        self._cache: dict[str, tuple[float, Attestation]] = {}
        self._inflight: dict[str, asyncio.Task[Attestation]] = {}

    @property
    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=60.0)
        return self._http

    def receipt(self, receipt: Receipt) -> None:
        if self._on_receipt is None:
            return
        try:
            self._on_receipt(receipt)
        except Exception:
            pass  # a receipt sink's failure is not a verdict

    async def attest(self, provider: Provider, model: str) -> Attestation:
        """Verify now, with a fresh nonce. Returns only when the gateway (if any) and at least one model enclave pass."""
        nonce = fresh_nonce()
        evidence = await provider.fetch_evidence(model, nonce, self.http)

        async def verify(role: Role, raw: RawReport) -> VerifiedEnclave:
            tls_host = provider.gateway_tls_host if role == "gateway" and self._observe_tls else None
            return await verify_enclave(raw, role, nonce, self.verifiers, self.policy, tls_host)

        jobs = [verify("model", raw) for raw in evidence.models]
        if evidence.gateway is not None:
            jobs.insert(0, verify("gateway", evidence.gateway))
        results = await asyncio.gather(*jobs)
        gateway = results[0] if evidence.gateway is not None else None
        models = results[1:] if evidence.gateway is not None else results

        everything = ([gateway] if gateway else []) + list(models)
        passing = [e for e in everything if e.ok]
        verdicts = await judge_measurements(
            self.measurements, self._pins, provider.id, model, [(e.role, e.measurements) for e in passing]
        )
        judged = {id(e): v for e, v in zip(passing, verdicts)}

        def with_measurements(e: VerifiedEnclave) -> VerifiedEnclave:
            verdict = judged.get(id(e))
            if verdict is None:
                return e
            return replace(e, checks=(*e.checks, Check("measurements", verdict.ok, verdict.detail)), ok=verdict.ok)

        final_gateway = with_measurements(gateway) if gateway else None
        final_models = tuple(with_measurements(e) for e in models)
        final_all = ([final_gateway] if final_gateway else []) + list(final_models)
        trusted = tuple(e for e in final_all if e.ok)
        # A gateway that is present must pass; models need at least one passing replica.
        ok = (final_gateway.ok if final_gateway else True) and any(e.ok for e in final_models)
        report = format_attestation(provider.id, model, nonce, final_gateway, final_models, ok)
        at = _now()
        if not ok:
            failures = [
                f"{e.role} {e.signing_address}: {c.name}: {c.detail}" for e in final_all for c in e.checks if not c.ok and not c.optional
            ]
            if not final_models:
                failures.append("the provider returned no model enclave evidence")
            changed = bool(failures) and all(": measurements: " in f for f in failures)
            self.receipt(AttestationReceipt(at, False, provider.id, model, nonce, tuple(failures), report))
            raise AttestationRejected(provider.id, model, failures, report, "measurements_changed" if changed else "attestation_rejected")
        self.receipt(AttestationReceipt(at, True, provider.id, model, nonce, (), report))
        return Attestation(provider.id, model, nonce, at, final_models, trusted, final_gateway, report)

    @staticmethod
    def _key(provider: Provider, model: str) -> str:
        return f"{provider.id}:{provider.base_url}:{model}"

    async def attest_cached(self, provider: Provider, model: str, ttl: float) -> Attestation:
        """As ``attest``, reusing a passing result younger than ``ttl`` seconds. Concurrent callers
        share one check. Rejections are never cached."""
        key = self._key(provider, model)
        hit = self._cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        task = self._inflight.get(key)
        if task is None:

            async def run() -> Attestation:
                try:
                    value = await self.attest(provider, model)
                    self._cache[key] = (time.monotonic(), value)
                    return value
                finally:
                    self._inflight.pop(key, None)

            task = asyncio.ensure_future(run())
            self._inflight[key] = task
        # shield: one caller giving up must not cancel the check the others wait on.
        return await asyncio.shield(task)

    def invalidate(self, provider: Provider | None = None, model: str | None = None) -> None:
        """Forget cached results (e.g. after a reply failed its signature check).
        With a provider and no model, every model of that provider is forgotten."""
        if provider is None:
            self._cache.clear()
        elif model is None:
            prefix = f"{provider.id}:{provider.base_url}:"
            for key in [k for k in self._cache if k.startswith(prefix)]:
                del self._cache[key]
        else:
            self._cache.pop(self._key(provider, model), None)

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()
