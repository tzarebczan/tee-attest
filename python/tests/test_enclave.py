import copy
import json
from pathlib import Path

import pytest

from fake import FakeEnclave, facts_verifier, stub_gpu, stub_verifiers
from tee_attest import DEFAULT_POLICY, Policy, TeeError, Verifiers, verify_enclave

SPEC = Path(__file__).parents[2] / "spec" / "vectors"
CASES = [
    (name, i)
    for name in ("live-near.json", "live-venice.json")
    for i, _ in enumerate(json.loads((SPEC / name).read_text())["cases"])
]


def load(name):
    return json.loads((SPEC / name).read_text())


def vector_verifiers(facts) -> Verifiers:
    return Verifiers(tdx_quote=facts_verifier(facts), gpu_evidence=stub_gpu)


@pytest.mark.parametrize(("name", "index"), CASES)
async def test_recorded_evidence_passes_every_check(name, index):
    vector = load(name)
    case = vector["cases"][index]
    e = await verify_enclave(case["report"], case["role"], vector["nonce"], vector_verifiers(case["quote_facts"]))
    assert [c for c in e.checks if not c.ok] == []
    assert e.ok
    assert e.measurements.compose_hash == case["expected"]["compose_hash"]
    expected = ["quote", "tcb", "no-debug", "nonce", "signer-binding"]
    expected += ["key-binding"] if case["role"] == "model" else []
    expected += ["rtmr3", "compose"] + (["gpu"] if case["role"] == "model" else [])
    assert [c.name for c in e.checks] == expected


@pytest.mark.parametrize(("name", "index"), CASES)
async def test_recorded_evidence_fails_nonce_under_another_nonce(name, index):
    vector = load(name)
    case = vector["cases"][index]
    e = await verify_enclave(case["report"], case["role"], "00" * 32, vector_verifiers(case["quote_facts"]))
    assert not e.ok
    assert next(c for c in e.checks if c.name == "nonce").ok is False


@pytest.mark.parametrize(("name", "index"), CASES)
async def test_recorded_evidence_fails_rtmr3_when_log_edited(name, index):
    vector = load(name)
    case = vector["cases"][index]
    report = copy.deepcopy(case["report"])
    tcb_info = report["info"].get("tcb_info")
    tcb_info = json.loads(tcb_info) if isinstance(tcb_info, str) else tcb_info
    raw = report.get("event_log", tcb_info.get("event_log") if isinstance(tcb_info, dict) else None)
    log = json.loads(raw) if isinstance(raw, str) else raw
    target = next(e for e in log if e["imr"] == 3 and e["event"] == "compose-hash")
    target["event_payload"] = "00" * 32
    target["digest"] = ""
    if "event_log" in report:
        report["event_log"] = log
    else:
        tcb_info["event_log"] = log
        report["info"]["tcb_info"] = tcb_info
    e = await verify_enclave(report, case["role"], vector["nonce"], vector_verifiers(case["quote_facts"]))
    assert next(c for c in e.checks if c.name == "rtmr3").ok is False
    assert not e.ok


async def test_gateway_tls_binding_with_observed_key():
    vector = load("live-near.json")
    case = next(c for c in vector["cases"] if c["role"] == "gateway")
    claimed = case["report"]["tls_cert_fingerprint"]

    async def observed(host):
        return claimed

    v = Verifiers(tdx_quote=facts_verifier(case["quote_facts"]), gpu_evidence=stub_gpu, tls_spki=observed)
    e = await verify_enclave(case["report"], "gateway", vector["nonce"], v, tls_host="cloud-api.near.ai")
    assert e.ok and e.tls_spki_sha256 == claimed.lower().removeprefix("0x")
    assert next(c for c in e.checks if c.name == "tls-observed").ok

    async def other(host):
        return "ab" * 32

    v2 = Verifiers(tdx_quote=facts_verifier(case["quote_facts"]), gpu_evidence=stub_gpu, tls_spki=other)
    e2 = await verify_enclave(case["report"], "gateway", vector["nonce"], v2, tls_host="cloud-api.near.ai")
    assert next(c for c in e2.checks if c.name == "signer-binding").ok is False
    # Asked to pin TLS where it cannot be observed: tls-observed fails.
    e3 = await verify_enclave(case["report"], "gateway", vector["nonce"], vector_verifiers(case["quote_facts"]), tls_host="cloud-api.near.ai")
    assert next(c for c in e3.checks if c.name == "tls-observed").ok is False


NONCE = "ab" * 32


async def test_fake_enclave_passes():
    enclave = FakeEnclave()
    e = await verify_enclave(enclave.report(NONCE), "model", NONCE, stub_verifiers())
    assert [c for c in e.checks if not c.ok] == []
    assert e.signing_public_key == enclave.public_key
    assert e.measurements.app_id == "aa" * 20 and e.measurements.os_image_hash == "bb" * 32


async def test_refuses_a_swapped_encryption_key():
    report = FakeEnclave().report(NONCE)
    report["signing_public_key"] = FakeEnclave().public_key
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert next(c for c in e.checks if c.name == "key-binding").ok is False
    assert not e.ok


async def test_refuses_debug_and_stale_tcb():
    enclave = FakeEnclave()
    debug = await verify_enclave(enclave.report(NONCE, debug=True), "model", NONCE, stub_verifiers())
    assert next(c for c in debug.checks if c.name == "no-debug").ok is False
    old = await verify_enclave(enclave.report(NONCE, tcb_status="OutOfDate"), "model", NONCE, stub_verifiers())
    assert not old.ok
    allowed = await verify_enclave(
        enclave.report(NONCE, tcb_status="OutOfDate"), "model", NONCE, stub_verifiers(), Policy(allowed_tcb_statuses=("UpToDate", "OutOfDate"))
    )
    assert allowed.ok


async def test_gpu_required_unless_policy_says_otherwise_and_optional_checks():
    report = FakeEnclave().report(NONCE)
    report["nvidia_payload"] = None
    assert not (await verify_enclave(report, "model", NONCE, stub_verifiers())).ok
    assert (await verify_enclave(report, "model", NONCE, stub_verifiers(), Policy(require_gpu=False))).ok
    optional = await verify_enclave(report, "model", NONCE, stub_verifiers(), Policy(optional_checks=("gpu",)))
    assert optional.ok
    gpu = next(c for c in optional.checks if c.name == "gpu")
    assert gpu.ok is False and gpu.optional is True


async def test_bad_quote_is_a_failed_check_unreachable_collateral_is_an_error():
    report = FakeEnclave().report(NONCE)

    async def bad(_):
        raise ValueError("bad signature")

    e = await verify_enclave(report, "model", NONCE, stub_verifiers(tdx_quote=bad))
    assert [c.name for c in e.checks] == ["quote"] and not e.checks[0].ok

    async def down(_):
        raise TeeError("verifier_unavailable", "down", retryable=True)

    with pytest.raises(TeeError) as info:
        await verify_enclave(report, "model", NONCE, stub_verifiers(tdx_quote=down))
    assert info.value.code == "verifier_unavailable" and info.value.retryable


async def test_missing_event_log_fails_rtmr3_and_compose():
    report = FakeEnclave().report(NONCE)
    del report["event_log"]
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    failed = {c.name for c in e.checks if not c.ok}
    assert failed == {"rtmr3", "compose"}


async def test_wrong_compose_fails_compose():
    enclave = FakeEnclave()
    report = enclave.report(NONCE)
    report["info"]["tcb_info"]["app_compose"] = '{"services":{"evil":{}}}'
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert {c.name for c in e.checks if not c.ok} == {"compose"}


async def test_signer_binding_fails_for_another_address():
    report = FakeEnclave().report(NONCE)
    report["signing_address"] = FakeEnclave().address
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert next(c for c in e.checks if c.name == "signer-binding").ok is False


def test_default_policy():
    assert DEFAULT_POLICY.allowed_tcb_statuses == ("UpToDate",) and DEFAULT_POLICY.require_gpu and DEFAULT_POLICY.optional_checks == ()
