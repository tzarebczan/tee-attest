"""The Attestor: fresh nonce, every check on every enclave, measurement policy, and a
short-lived cache with single flight (spec/SPEC.md §7). It never sends a prompt."""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable, Literal, Sequence, Union

import httpx

from ._hex import fresh_nonce
from .enclave import DEFAULT_POLICY, Check, Policy, RawReport, Role, VerifiedEnclave, malformed_enclave, verify_enclave
from .errors import AttestationRejected, ErrorCode, TeeError
from .pins import Judgement, MeasurementPolicy, MeasurementVerdict, MemoryPins, PinStore, judge_measurements, pin_lock
from .providers.base import Evidence, Provider
from .verifiers import Verifiers, default_verifiers

__all__ = ["Attestation", "AttestationReceipt", "Attestor", "Receipt", "ReplyReceipt", "format_attestation"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Attestation:
    """Immutable: every field is a frozen dataclass, a tuple or a string, so a caller cannot
    change the keys later requests trust."""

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


_CacheKey = tuple[str, str, str, bool]


def _valid_ttl(ttl: Any) -> float:
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or math.isnan(ttl) or ttl < 0:
        raise TeeError("unsupported_request", f"ttl must be a number of seconds >= 0, not {ttl!r}")
    return float(ttl)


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
        :param measurements: allowlist / pins / decide. Default: in-memory pins (reset when the process exits).
        :param http: client used for evidence. Default: a new ``httpx.AsyncClient``.
        :param observe_gateway_tls: ask the TLS-binding question for gateways when ``attest`` is
            not told either way. Default: when ``verifiers.tls_spki`` exists.
        """
        if not isinstance(policy, Policy):
            raise TeeError("unsupported_request", "policy must be a Policy")
        self.verifiers = verifiers if verifiers is not None else default_verifiers()
        self.policy = policy
        self.measurements = measurements or MeasurementPolicy()
        pins = self.measurements.pins
        self._pins: PinStore | None = None if pins == "off" else (pins if pins is not None else MemoryPins())
        self._http = http
        self._on_receipt = on_receipt
        self._observe_tls = observe_gateway_tls if observe_gateway_tls is not None else self.verifiers.tls_spki is not None
        self._cache: dict[_CacheKey, tuple[float, int, Attestation]] = {}
        self._inflight: dict[_CacheKey, tuple[int, asyncio.Task[Attestation]]] = {}
        #: Strong references: a flight belongs to the attestor, not to its waiters.
        self._flights: set[asyncio.Task[Attestation]] = set()
        self._generation = 0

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

    def _tls(self, observe_tls: bool | None) -> bool:
        return self._observe_tls if observe_tls is None else bool(observe_tls)

    async def attest(self, provider: Provider, model: str, *, observe_tls: bool | None = None) -> Attestation:
        """Verify now, with a fresh nonce. Returns only when the gateway (if any) and at least
        one model enclave pass. Every attempt emits exactly one attestation receipt.

        :param observe_tls: observe the gateway's TLS key and require it bound (``tls-observed``);
            needed only to pin TLS to it. Default: the attestor's ``observe_gateway_tls``.
        """
        nonce = fresh_nonce()
        try:
            return await self._attest(provider, model, nonce, self._tls(observe_tls))
        except AttestationRejected:
            raise  # its receipt was emitted with the full report
        except TeeError as error:
            self.receipt(AttestationReceipt(_now(), False, provider.id, model, nonce, (f"{error.code}: {error}",), ""))
            raise
        except Exception as error:  # a pin store's or provider adapter's failure
            self.receipt(AttestationReceipt(_now(), False, provider.id, model, nonce, (f"error: {type(error).__name__}: {error}",), ""))
            raise

    async def _fetch(self, provider: Provider, model: str, nonce: str) -> Evidence:
        try:
            evidence = await provider.fetch_evidence(model, nonce, self.http)
        except TeeError:
            raise
        except httpx.HTTPError as error:
            raise TeeError("evidence_unavailable", f"{provider.id}: network error: {error!r}", retryable=True, cause=error) from error
        except (ValueError, TypeError, KeyError, IndexError, AttributeError) as error:
            raise TeeError("evidence_malformed", f"{provider.id}: evidence could not be read: {error}", cause=error) from error
        if not isinstance(evidence, Evidence) or isinstance(evidence.models, (str, bytes)):
            raise TeeError("evidence_malformed", f"{provider.id}: the adapter returned no evidence")
        return evidence

    async def _attest(self, provider: Provider, model: str, nonce: str, observe_tls: bool) -> Attestation:
        evidence = await self._fetch(provider, model, nonce)

        async def verify(role: Role, raw: RawReport) -> VerifiedEnclave:
            tls_host = provider.gateway_tls_host if role == "gateway" and observe_tls else None
            try:
                return await verify_enclave(raw, role, nonce, self.verifiers, self.policy, tls_host)
            except TeeError as error:
                if error.code != "evidence_malformed":
                    raise
                # One bad replica fails alone; its siblings are still judged.
                return malformed_enclave(raw, role, error)

        jobs = [verify("model", raw) for raw in evidence.models]
        if evidence.gateway is not None:
            jobs.insert(0, verify("gateway", evidence.gateway))
        results = await asyncio.gather(*jobs)
        gateway = results[0] if evidence.gateway is not None else None
        models = results[1:] if evidence.gateway is not None else results

        if self._pins is None:
            return self._decide(provider, model, nonce, gateway, models, await self._judge(provider, model, gateway, models))
        # Read, judge and write the pins as one step, and write only for an accepted attestation.
        async with pin_lock(self._pins):
            judged = await self._judge(provider, model, gateway, models)
            attestation = self._decide(provider, model, nonce, gateway, models, judged)
            await judged[1].commit(self._pins)
            return attestation

    async def _judge(
        self, provider: Provider, model: str, gateway: VerifiedEnclave | None, models: Sequence[VerifiedEnclave]
    ) -> tuple[dict[int, MeasurementVerdict], Judgement]:
        everything = ([gateway] if gateway else []) + list(models)
        passing = [e for e in everything if e.ok]
        judgement = await judge_measurements(self.measurements, self._pins, provider.id, model, [(e.role, e.measurements) for e in passing])
        return {id(e): v for e, v in zip(passing, judgement.verdicts, strict=True)}, judgement

    def _decide(
        self,
        provider: Provider,
        model: str,
        nonce: str,
        gateway: VerifiedEnclave | None,
        models: Sequence[VerifiedEnclave],
        judged: tuple[dict[int, MeasurementVerdict], Judgement],
    ) -> Attestation:
        """Apply the verdicts. Raises ``AttestationRejected`` (after its receipt) when not accepted."""
        verdicts = judged[0]

        def with_measurements(e: VerifiedEnclave) -> VerifiedEnclave:
            verdict = verdicts.get(id(e))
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
            failed = [(e, c) for e in final_all for c in e.checks if not c.ok and not c.optional]
            failures = [f"{e.role} {e.signing_address}: {c.name}: {c.detail}" for e, c in failed]
            if not final_models:
                failures.append("the provider returned no model enclave evidence")
            code: ErrorCode = "attestation_rejected"
            if failed and len(failed) == len(failures):
                if all(c.name == "measurements" for _, c in failed):
                    code = "measurements_changed"
                elif all(e.malformed for e, _ in failed):
                    code = "evidence_malformed"
            self.receipt(AttestationReceipt(at, False, provider.id, model, nonce, tuple(failures), report))
            raise AttestationRejected(provider.id, model, failures, report, code)
        self.receipt(AttestationReceipt(at, True, provider.id, model, nonce, (), report))
        return Attestation(provider.id, model, nonce, at, final_models, trusted, final_gateway, report)

    @staticmethod
    def _key(provider: Provider, model: str, tls: bool) -> _CacheKey:
        return (provider.id, provider.base_url, model, tls)

    async def attest_cached(self, provider: Provider, model: str, ttl: float, *, observe_tls: bool | None = None) -> Attestation:
        """As ``attest``, reusing a passing result younger than ``ttl`` seconds. Concurrent callers
        share one check. Rejections are never cached. ``ttl=0`` never reuses anything."""
        ttl = _valid_ttl(ttl)
        if ttl == 0:
            return await self.attest(provider, model, observe_tls=observe_tls)
        key = self._key(provider, model, self._tls(observe_tls))
        # Lookup and flight registration happen with no await between them: one atomic step.
        hit = self._cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[2]
        flight = self._inflight.get(key)
        if flight is None or flight[0] != self._generation:
            generation = self._generation

            async def run() -> Attestation:
                try:
                    value = await self.attest(provider, model, observe_tls=key[3])
                    # An invalidate() since this flight started: answer its waiters, cache nothing.
                    if generation == self._generation:
                        self._cache[key] = (time.monotonic(), generation, value)
                    return value
                finally:
                    if self._inflight.get(key, (None, None))[1] is task:
                        del self._inflight[key]

            task = asyncio.ensure_future(run())
            self._flights.add(task)
            task.add_done_callback(self._flights.discard)
            # A flight's exception is its waiters' to see; never "never retrieved" if all left.
            task.add_done_callback(lambda t: t.cancelled() or t.exception())
            flight = (generation, task)
            self._inflight[key] = flight
        # shield: one caller giving up must not cancel the check the others wait on.
        return await asyncio.shield(flight[1])

    def invalidate(self, provider: Provider | None = None, model: str | None = None) -> None:
        """Forget cached results (e.g. after a reply failed its signature check).
        With a provider and no model, every model of that provider is forgotten. A flight
        already running still answers its waiters but its result is not cached."""
        self._generation += 1
        for key in list(self._cache):
            if provider is None or (key[0] == provider.id and key[1] == provider.base_url and (model is None or key[2] == model)):
                del self._cache[key]

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()
