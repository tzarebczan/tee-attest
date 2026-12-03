"""Every check on one enclave's evidence (spec/SPEC.md §5).

A provider's own ``verified: true`` is never read. Check names are stable across languages:

    quote           Intel's signature chain on the TDX quote is genuine (DCAP)
    tcb             the platform's TCB status is one the policy accepts
    no-debug        the TD is not a debug enclave (its host could read its memory)
    nonce           the quote commits to the nonce we just made: not a replay
    signer-binding  the quote commits to the enclave's signing address (gateway: and to its TLS key)
    key-binding     the key we encrypt to is the key behind that bound address
    tls-observed    gateway: the key we saw on the wire is the TLS key the quote binds
    rtmr3           the runtime event log replays to the quote's RTMR3
    compose         the app compose hash is bound in MRCONFIGID and the event log
    gpu             NVIDIA evidence carries our nonce and passes NRAS
    measurements    the measured software is one the policy accepts (added by the Attestor)

A policy may mark ``tcb``, ``rtmr3``, ``compose`` or ``gpu`` optional; every other check
must pass (the trust anchors cannot be made optional).

Measurements are measured values only: ``mr_td`` from the quote, ``compose_hash`` only when
``rtmr3`` and ``compose`` passed, ``os_image_hash`` / ``app_id`` only from a replayed log.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Literal, Mapping

from ._hex import from_hex, strip0x
from .crypto import eth_address, normalise_public_key
from .dstack import compose_hash_of, decode_event_log, event_value, replay_rtmr3
from .errors import TeeError
from .verifiers import QuoteFacts, Verifiers

__all__ = [
    "DEFAULT_POLICY",
    "Check",
    "CheckName",
    "Measurements",
    "Policy",
    "RawReport",
    "Role",
    "OPTIONAL_ALLOWED",
    "VerifiedEnclave",
    "check_shape",
    "malformed_enclave",
    "verify_enclave",
]

Role = Literal["model", "gateway"]
CheckName = Literal[
    "quote",
    "tcb",
    "no-debug",
    "nonce",
    "signer-binding",
    "key-binding",
    "tls-observed",
    "rtmr3",
    "compose",
    "gpu",
    "measurements",
]
#: One dstack enclave's evidence, as the provider returned it (spec §3).
RawReport = Mapping[str, Any]


@dataclass(frozen=True)
class Check:
    name: CheckName
    ok: bool
    detail: str
    #: A failed check the policy marked optional: reported, not fatal.
    optional: bool = False


@dataclass(frozen=True)
class Measurements:
    mr_td: str
    compose_hash: str
    os_image_hash: str
    app_id: str


_EMPTY = Measurements("", "", "", "")


@dataclass(frozen=True)
class VerifiedEnclave:
    role: Role
    signing_address: str  # 0x + 40 lowercase hex
    #: Uncompressed secp256k1 key (04||x||y hex): the encryption target. None when not published.
    signing_public_key: str | None
    tcb_status: str
    advisory_ids: tuple[str, ...]
    measurements: Measurements
    checks: tuple[Check, ...]
    ok: bool
    #: Gateway only: SHA-256 of the TLS SPKI observed and found bound in the quote.
    tls_spki_sha256: str | None = None
    #: The evidence broke the shape rules (spec §3); its one check says why.
    malformed: bool = False

    def with_check(self, check: Check) -> VerifiedEnclave:
        return replace(self, checks=(*self.checks, check), ok=self.ok and (check.ok or check.optional))


#: Checks a policy may mark optional. The rest are trust anchors (spec/SPEC.md §5).
OPTIONAL_ALLOWED: frozenset[str] = frozenset({"tcb", "rtmr3", "compose", "gpu"})


@dataclass(frozen=True)
class Policy:
    #: Intel TCB statuses accepted.
    allowed_tcb_statuses: tuple[str, ...] = ("UpToDate",)
    #: Require NVIDIA GPU evidence on model enclaves.
    require_gpu: bool = True
    #: Checks that may fail without rejecting the enclave (reported either way). Only
    #: ``tcb``, ``rtmr3``, ``compose`` and ``gpu``; naming a trust anchor is ``unsupported_request``.
    optional_checks: tuple[CheckName, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if isinstance(self.optional_checks, str):
            raise TeeError("unsupported_request", "optional_checks is a sequence of check names, not one string")
        object.__setattr__(self, "optional_checks", tuple(self.optional_checks))
        anchors = [name for name in self.optional_checks if name not in OPTIONAL_ALLOWED]
        if anchors:
            raise TeeError(
                "unsupported_request",
                f"{', '.join(map(str, anchors))} cannot be optional: only {', '.join(sorted(OPTIONAL_ALLOWED))} may be",
            )
        if isinstance(self.allowed_tcb_statuses, str):
            raise TeeError("unsupported_request", "allowed_tcb_statuses is a sequence of statuses, not one string")
        object.__setattr__(self, "allowed_tcb_statuses", tuple(self.allowed_tcb_statuses))


DEFAULT_POLICY = Policy()
_FP = re.compile(r"[0-9a-f]{64}")
_ADDRESS = re.compile(r"[0-9a-f]{40}")


def _maybe_json(value: Any) -> Any:
    return json.loads(value) if isinstance(value, str) else value


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _malformed(why: str) -> TeeError:
    return TeeError("evidence_malformed", f"the enclave's evidence is malformed: {why}")


def _required(report: RawReport, *names: str) -> str:
    """A required string field; the first name present wins (an alias is read only when the
    primary is absent), and a missing, empty or non-string value is malformed."""
    for name in names:
        if name in report and report[name] is not None:
            value = report[name]
            if not isinstance(value, str) or not value:
                raise _malformed(f"{name} is {'empty' if value == '' else 'not a string'}")
            return value
    raise _malformed(f"{names[0]} is missing")


def _optional(report: RawReport, *names: str) -> str | None:
    for name in names:
        if name in report and report[name] is not None:
            value = report[name]
            if not isinstance(value, str):
                raise _malformed(f"{name} is not a string")
            return value
    return None


def _fingerprint(value: str | None) -> str | None:
    """A fingerprint as 64 lowercase hex, or None when it is not one (never displayed raw)."""
    if value is None:
        return None
    clean = strip0x(value)
    return clean if _FP.fullmatch(clean) else None


def check_shape(report: Any) -> None:
    """Shape rules of spec §3. Raises ``TeeError('evidence_malformed')``."""
    if not isinstance(report, Mapping):
        raise _malformed("the report is not an object")
    address = strip0x(_required(report, "signing_address"))
    if not _ADDRESS.fullmatch(address):
        raise _malformed("signing_address is not 0x + 40 hex")
    _required(report, "intel_quote")
    _required(report, "request_nonce", "nonce")
    _optional(report, "signing_public_key", "signing_key")
    _optional(report, "tls_cert_fingerprint")
    payload = report.get("nvidia_payload")
    if payload is not None and not isinstance(payload, str):
        raise _malformed("nvidia_payload is neither JSON text nor null")


def malformed_enclave(report: Any, role: Role, error: TeeError) -> VerifiedEnclave:
    """A failed enclave for evidence that broke the shape rules: its siblings are still judged."""
    raw = report.get("signing_address") if isinstance(report, Mapping) else None
    address = strip0x(raw) if isinstance(raw, str) and _ADDRESS.fullmatch(strip0x(raw)) else "?"
    return VerifiedEnclave(
        role=role,
        signing_address=f"0x{address}" if address != "?" else "(unknown)",
        signing_public_key=None,
        tcb_status="unverified",
        advisory_ids=(),
        measurements=_EMPTY,
        checks=(Check("quote", False, f"evidence_malformed: {error}"),),
        ok=False,
        malformed=True,
    )


async def verify_enclave(
    report: RawReport,
    role: Role,
    nonce: str,
    verifiers: Verifiers,
    policy: Policy = DEFAULT_POLICY,
    tls_host: str | None = None,
) -> VerifiedEnclave:
    """Run every check. Never raises for a bad enclave (it returns the failed checks); raises
    ``TeeError('verifier_unavailable')`` when an outside verifier cannot answer, and
    ``TeeError('evidence_malformed')`` for a report that breaks the shape rules of spec §3."""
    check_shape(report)
    checks: list[Check] = []

    def add(name: CheckName, ok: bool, detail: str) -> None:
        checks.append(Check(name, ok, detail, optional=(not ok and name in policy.optional_checks)))

    def passed(name: CheckName) -> bool:
        return any(c.name == name and c.ok for c in checks)

    address = strip0x(_required(report, "signing_address"))
    public_key = normalise_public_key(_optional(report, "signing_public_key", "signing_key"))
    raw_info = report.get("info")
    info: Mapping[str, Any] = raw_info if isinstance(raw_info, Mapping) else {}

    def finish(tcb_status: str, advisory_ids: tuple[str, ...], measurements: Measurements, tls: str | None = None) -> VerifiedEnclave:
        return VerifiedEnclave(
            role=role,
            signing_address=f"0x{address}",
            signing_public_key=public_key,
            tcb_status=tcb_status,
            advisory_ids=advisory_ids,
            measurements=measurements,
            checks=tuple(checks),
            ok=all(c.ok or c.optional for c in checks),
            tls_spki_sha256=tls,
        )

    # 1. quote
    try:
        facts: QuoteFacts = await verifiers.tdx_quote(_required(report, "intel_quote"))
    except TeeError as error:
        if error.code == "verifier_unavailable":
            raise
        add("quote", False, f"Intel's check of the quote failed: {error}")
        return finish("unverified", (), _EMPTY)
    except Exception as error:
        add("quote", False, f"Intel's check of the quote failed: {error}")
        return finish("unverified", (), _EMPTY)
    report_data = facts.report_data.hex()
    mr_config_id = facts.mr_config_id.hex()
    add("quote", True, "Intel DCAP signature chain verified")

    # 2. tcb, 3. no-debug
    advisories = f", advisories {','.join(facts.advisory_ids)}" if facts.advisory_ids else ""
    add("tcb", facts.tcb_status in policy.allowed_tcb_statuses, f"TCB status {facts.tcb_status}{advisories}")
    add("no-debug", not facts.debug_enabled, "a DEBUG enclave" if facts.debug_enabled else "debug bit clear")

    # 4. nonce
    echoed = _required(report, "request_nonce", "nonce").lower()
    add("nonce", echoed == nonce and report_data[64:128] == nonce, "our nonce is in the quote's report data")

    # 5. signer-binding (and 7. tls-observed for a gateway asked to pin TLS)
    tls_bound: str | None = None
    raw_fp = _optional(report, "tls_cert_fingerprint")
    claimed_fp = _fingerprint(raw_fp)

    def bound_to_fp(fp: str | None) -> bool:
        if fp is None:
            return False
        return report_data[0:64] == hashlib.sha256(from_hex(address) + from_hex(fp)).hexdigest()

    if role == "gateway" and (tls_host or raw_fp):
        observed: str | None = None
        observed_raw: str | None = None
        if tls_host and verifiers.tls_spki is not None:
            observed_raw = await verifiers.tls_spki(tls_host)
            observed = _fingerprint(observed_raw)
        fp = observed if observed_raw is not None else claimed_fp
        source = "observed" if observed_raw is not None else "claimed"
        add(
            "signer-binding",
            bound_to_fp(fp),
            f"signing address and {source} TLS key {fp[:16]}… bound in report data"
            if fp
            else f"the {source} TLS key fingerprint is not 64 hex characters",
        )
        # Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
        if tls_host:
            # Ok only when a key was seen on the wire AND the quote binds that very key.
            seen_and_bound = observed is not None and bound_to_fp(observed)
            if seen_and_bound:
                tls_bound = observed
            add(
                "tls-observed",
                seen_and_bound,
                f"the key {tls_host} presented to us is the bound one"
                if seen_and_bound
                else f"the key {tls_host} presented to us is not the one the quote binds"
                if observed_raw is not None
                else "the TLS key could not be observed here (a browser cannot see it)",
            )
    else:
        add(
            "signer-binding",
            report_data[0:64] == address.ljust(64, "0"),
            f"signing address 0x{address} bound in report data",
        )

    # 6. key-binding
    if role == "model":
        try:
            key_bound = public_key is not None and strip0x(eth_address(bytes.fromhex(public_key))) == address
        except ValueError:
            key_bound = False
        add(
            "key-binding",
            key_bound,
            "the encryption key is the key behind the bound address" if public_key else "the enclave published no encryption key",
        )

    # 8. rtmr3, 9. compose. Measurements are measured values only: the report's info.* fields
    # are claims and only ever appear in a check detail, labelled as such.
    claimed_compose = _str(info.get("compose_hash"))
    compose_hash = os_image_hash = app_id = ""
    tcb_info: Mapping[str, Any] = {}
    try:
        parsed_tcb = _maybe_json(info.get("tcb_info"))
        if isinstance(parsed_tcb, Mapping):
            tcb_info = parsed_tcb
        log = report.get("event_log")
        events = decode_event_log(log if log is not None else tcb_info.get("event_log"))
        replayed = replay_rtmr3(events)
    except Exception as error:
        add("rtmr3", False, f"event log check failed: {error}")
        add("compose", False, "no replayable event log, so the compose hash is unbound")
    else:
        add("rtmr3", replayed == facts.rt_mr3.hex(), "event log replays to the quote's RTMR3")
        logged = event_value(events, "compose-hash")
        app_compose = tcb_info.get("app_compose")
        computed = compose_hash_of(app_compose) if isinstance(app_compose, str) else None
        compose_ok = computed is not None and computed == logged and mr_config_id == f"01{computed}".ljust(96, "0")
        if computed is None:
            detail = "the report carries no app compose text"
        else:
            detail = f"app compose hash {computed[:16]}… bound in MRCONFIGID and RTMR3"
            if not compose_ok and _FP.fullmatch(strip0x(claimed_compose)):
                detail += f" (the report claims {strip0x(claimed_compose)[:16]}…)"
        add("compose", compose_ok, detail)
        if passed("rtmr3"):
            os_image_hash = event_value(events, "os-image-hash") or ""
            app_id = event_value(events, "app-id") or ""
            if compose_ok and computed is not None:
                compose_hash = computed

    # 10. gpu
    payload = report.get("nvidia_payload")
    if role == "model" and (policy.require_gpu or payload):
        if not payload or not isinstance(payload, str):
            add("gpu", False, "no GPU evidence in the report")
        else:
            verdict = await verifiers.gpu_evidence(payload, nonce)
            add("gpu", verdict.passed, verdict.detail)

    return finish(
        facts.tcb_status,
        tuple(facts.advisory_ids),
        Measurements(facts.mr_td.hex(), compose_hash, os_image_hash, app_id),
        tls_bound,
    )
