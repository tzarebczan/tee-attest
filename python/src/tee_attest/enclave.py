"""Every check on one enclave's evidence (spec/SPEC.md §5).

A provider's own ``verified: true`` is never read. Check names are stable across languages:

    quote           Intel's signature chain on the TDX quote is genuine (DCAP)
    tcb             the platform's TCB status is one the policy accepts
    no-debug        the TD is not a debug enclave (its host could read its memory)
    nonce           the quote commits to the nonce we just made: not a replay
    signer-binding  the quote commits to the enclave's signing address (gateway: and to its TLS key)
    key-binding     the key we encrypt to is the key behind that bound address
    tls-observed    gateway: the TLS key bound is the key we actually saw on the wire
    rtmr3           the runtime event log replays to the quote's RTMR3
    compose         the app compose hash is bound in MRCONFIGID and the event log
    gpu             NVIDIA evidence carries our nonce and passes NRAS
    measurements    the measured software is one the policy accepts (added by the Attestor)

A policy may mark a check optional; every other check must pass.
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
    "VerifiedEnclave",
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

    def with_check(self, check: Check) -> VerifiedEnclave:
        return replace(self, checks=(*self.checks, check), ok=self.ok and (check.ok or check.optional))


@dataclass(frozen=True)
class Policy:
    #: Intel TCB statuses accepted.
    allowed_tcb_statuses: tuple[str, ...] = ("UpToDate",)
    #: Require NVIDIA GPU evidence on model enclaves.
    require_gpu: bool = True
    #: Checks that may fail without rejecting the enclave (reported either way).
    optional_checks: tuple[CheckName, ...] = field(default_factory=tuple)


DEFAULT_POLICY = Policy()
_FP = re.compile(r"[0-9a-f]{64}")


def _maybe_json(value: Any) -> Any:
    return json.loads(value) if isinstance(value, str) else value


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


async def verify_enclave(
    report: RawReport,
    role: Role,
    nonce: str,
    verifiers: Verifiers,
    policy: Policy = DEFAULT_POLICY,
    tls_host: str | None = None,
) -> VerifiedEnclave:
    """Run every check. Never raises for a bad enclave (it returns the failed checks);
    raises only ``TeeError('verifier_unavailable')``."""
    checks: list[Check] = []

    def add(name: CheckName, ok: bool, detail: str) -> None:
        checks.append(Check(name, ok, detail, optional=(not ok and name in policy.optional_checks)))

    address = strip0x(_str(report.get("signing_address")))
    public_key = normalise_public_key(report.get("signing_public_key") or report.get("signing_key"))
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
        facts: QuoteFacts = await verifiers.tdx_quote(_str(report.get("intel_quote")))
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
    echoed = _str(report.get("request_nonce") or report.get("nonce")).lower()
    add("nonce", echoed == nonce and report_data[64:128] == nonce, "our nonce is in the quote's report data")

    # 5. signer-binding (and 7. tls-observed for a gateway asked to pin TLS)
    tls_bound: str | None = None
    claimed_fp = strip0x(_str(report.get("tls_cert_fingerprint"))) or None

    def bound_to_fp(fp: str) -> bool:
        if len(address) != 40 or not _FP.fullmatch(fp):
            return False
        try:
            return report_data[0:64] == hashlib.sha256(from_hex(address) + from_hex(fp)).hexdigest()
        except ValueError:
            return False

    if role == "gateway" and (tls_host or claimed_fp):
        observed: str | None = None
        if tls_host and verifiers.tls_spki is not None:
            observed = (await verifiers.tls_spki(tls_host)).lower()
        fp = observed or claimed_fp or ""
        add("signer-binding", bound_to_fp(fp), f"signing address and TLS key {fp[:16]}… bound in report data")
        # Only asked for when the caller will pin TLS to this key; an E2EE wire does not need it.
        if tls_host:
            if observed:
                tls_bound = observed
            add(
                "tls-observed",
                observed is not None,
                f"the key {tls_host} presented to us is the bound one"
                if observed
                else "the TLS key could not be observed here (a browser cannot see it)",
            )
    else:
        add(
            "signer-binding",
            len(address) == 40 and report_data[0:64] == address.ljust(64, "0"),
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

    # 8. rtmr3, 9. compose
    compose_hash = strip0x(_str(info.get("compose_hash")) or mr_config_id[2:66])
    os_image_hash = strip0x(_str(info.get("os_image_hash")))
    app_id = strip0x(_str(info.get("app_id")))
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
        # Values taken from a replayed log are measured; the report's own fields are only claims.
        logged = event_value(events, "compose-hash")
        os_image_hash = event_value(events, "os-image-hash") or os_image_hash
        app_id = event_value(events, "app-id") or app_id
        app_compose = tcb_info.get("app_compose")
        computed = compose_hash_of(app_compose) if isinstance(app_compose, str) and app_compose else None
        if computed:
            compose_hash = computed
        add(
            "compose",
            computed is not None and computed == logged and mr_config_id == f"01{computed}".ljust(96, "0"),
            f"app compose hash {computed[:16] if computed else 'missing'} bound in MRCONFIGID and RTMR3",
        )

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
