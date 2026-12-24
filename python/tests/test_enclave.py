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
    # Observed but not the bound key: tls-observed fails and no pin is exposed.
    assert next(c for c in e2.checks if c.name == "tls-observed").ok is False
    assert e2.tls_spki_sha256 is None and not e2.ok
    # Asked to pin TLS where it cannot be observed: tls-observed fails.
    e3 = await verify_enclave(case["report"], "gateway", vector["nonce"], vector_verifiers(case["quote_facts"]), tls_host="cloud-api.near.ai")
    assert next(c for c in e3.checks if c.name == "tls-observed").ok is False
    assert e3.tls_spki_sha256 is None


async def test_gateway_claimed_fingerprint_must_be_64_hex():
    vector = load("live-near.json")
    case = next(c for c in vector["cases"] if c["role"] == "gateway")
    report = copy.deepcopy(case["report"])
    report["tls_cert_fingerprint"] = "<script>" + "a" * 56
    e = await verify_enclave(report, "gateway", vector["nonce"], vector_verifiers(case["quote_facts"]))
    check = next(c for c in e.checks if c.name == "signer-binding")
    assert not check.ok and "<script>" not in check.detail and "64 hex" in check.detail


NONCE = "ab" * 32


async def test_fake_enclave_passes():
    enclave = FakeEnclave()
    e = await verify_enclave(enclave.report(NONCE), "model", NONCE, stub_verifiers())
    assert [c for c in e.checks if not c.ok] == []
    assert e.signing_public_key == enclave.public_key
    assert e.measurements.app_id == "aa" * 20 and e.measurements.os_image_hash == "bb" * 32
    assert e.measurements.compose_hash == enclave.compose_hash and e.measurements.mr_td == "11" * 48


def _with_events(enclave, events):
    """A report whose quote's RTMR3 is the replay of ``events``."""
    import hashlib

    report = enclave.report(NONCE)
    rtmr = bytes(48)
    for event in events:
        rtmr = hashlib.sha384(rtmr + bytes.fromhex(event["digest"])).digest()
    facts = json.loads(bytes.fromhex(report["intel_quote"]))
    facts["rt_mr3"] = rtmr.hex()
    report["intel_quote"] = json.dumps(facts).encode().hex()
    report["event_log"] = events
    return report


async def test_measurements_are_measured_values_never_claims():
    from fake import _event

    enclave = FakeEnclave()
    # No os-image-hash / app-id events: the report's claims never fill them in.
    report = _with_events(enclave, [e for e in enclave.events if e["event"] == "compose-hash"])
    report["info"]["os_image_hash"] = "cc" * 32
    report["info"]["app_id"] = "dd" * 20
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert e.ok and e.measurements.os_image_hash == "" and e.measurements.app_id == ""
    # An event present with an empty payload is the empty string, not the claim.
    report = _with_events(enclave, [_event("os-image-hash", ""), *[x for x in enclave.events if x["event"] != "os-image-hash"]])
    report["info"]["os_image_hash"] = "cc" * 32
    e = await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert e.measurements.os_image_hash == ""


async def test_failed_rtmr3_or_compose_leaves_measurements_empty():
    enclave = FakeEnclave()
    report = enclave.report(NONCE)
    report["info"]["tcb_info"]["app_compose"] = '{"services":{"evil":{}}}'
    e = await verify_enclave(report, "model", NONCE, stub_verifiers(), Policy(optional_checks=("compose",)))
    assert e.ok and e.measurements.compose_hash == "" and e.measurements.os_image_hash == "bb" * 32
    report = enclave.report(NONCE)
    facts = json.loads(bytes.fromhex(report["intel_quote"]))
    facts["rt_mr3"] = "00" * 48
    report["intel_quote"] = json.dumps(facts).encode().hex()
    e = await verify_enclave(report, "model", NONCE, stub_verifiers(), Policy(optional_checks=("rtmr3",)))
    assert e.measurements.compose_hash == e.measurements.os_image_hash == e.measurements.app_id == ""
    assert e.measurements.mr_td == "11" * 48


@pytest.mark.parametrize("anchor", ["quote", "no-debug", "nonce", "signer-binding", "key-binding", "tls-observed", "measurements", "bogus"])
def test_trust_anchors_cannot_be_optional(anchor):
    with pytest.raises(TeeError) as info:
        Policy(optional_checks=(anchor,))
    assert info.value.code == "unsupported_request"


def test_optional_checks_allowed():
    assert Policy(optional_checks=("tcb", "rtmr3", "compose", "gpu")).optional_checks == ("tcb", "rtmr3", "compose", "gpu")


@pytest.mark.parametrize(
    ("mutate", "why"),
    [
        (lambda r: r.pop("signing_address"), "signing_address is missing"),
        (lambda r: r.update(signing_address=""), "signing_address is empty"),
        (lambda r: r.update(signing_address=42), "signing_address is not a string"),
        (lambda r: r.update(signing_address="0x1234"), "40 hex"),
        (lambda r: r.update(intel_quote=None), "intel_quote is missing"),
        (lambda r: r.update(nvidia_payload={"nonce": NONCE}), "nvidia_payload"),
        (lambda r: r.update(signing_public_key=1234), "signing_public_key is not a string"),
        # The primary name wins over its alias even when empty.
        (lambda r: r.update(request_nonce="", nonce=NONCE), "request_nonce is empty"),
    ],
)
async def test_shape_rules_are_evidence_malformed(mutate, why):
    report = FakeEnclave().report(NONCE)
    mutate(report)
    with pytest.raises(TeeError) as info:
        await verify_enclave(report, "model", NONCE, stub_verifiers())
    assert info.value.code == "evidence_malformed" and why in str(info.value)


async def test_not_a_report_is_evidence_malformed():
    with pytest.raises(TeeError) as info:
        await verify_enclave(["nope"], "model", NONCE, stub_verifiers())
    assert info.value.code == "evidence_malformed"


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


def _log_event(**overrides):
    from fake import _event

    event = _event("compose-hash", "ab" * 32)
    event.update(overrides)
    return event


@pytest.mark.parametrize(
    "event",
    [
        _log_event(imr=3.5),
        _log_event(imr=4),
        _log_event(imr=-1),
        _log_event(imr=True),
        _log_event(event_type=2**32),
        _log_event(event_type=-1),
        _log_event(event_type=1.5),
        _log_event(event_payload="zz"),
        _log_event(digest=7),
    ],
)
def test_event_log_rules_refuse(event):
    from tee_attest import decode_event_log

    with pytest.raises(ValueError):
        decode_event_log([event])


def test_event_log_rules_accept_integral_numbers_and_0x():
    from tee_attest import decode_event_log, replay_rtmr3

    plain = _log_event()
    shaped = _log_event(imr=3.0, event_type=float(plain["event_type"]), event_payload="0x" + "AB" * 32, digest="0x" + plain["digest"].upper())
    assert replay_rtmr3(decode_event_log([shaped])) == replay_rtmr3(decode_event_log([plain]))
    with pytest.raises(ValueError):
        decode_event_log("null")


def test_event_log_that_reads_two_ways_is_refused():
    """SPEC §5.8: an event is hashed as type ":" name ":" payload, so a colon in a name is ambiguous."""
    import hashlib
    import struct

    from fake import _event
    from tee_attest import decode_event_log, replay_rtmr3

    def digest(name: str, payload: bytes) -> str:
        return hashlib.sha384(struct.pack("<I", 0x08000001) + b":" + name.encode() + b":" + payload).hexdigest()

    # ("app-id", 3a ‖ rest) and ("app-id:", rest) extend RTMR3 with the same value.
    rest = bytes.fromhex("11" * 19)
    assert digest("app-id", b":" + rest) == digest("app-id:", rest)
    relabelled = _event("app-id:", rest.hex())
    with pytest.raises(ValueError, match="colon"):
        decode_event_log([relabelled])
    # A caller that builds the events itself gets the same answer from the replay.
    events = decode_event_log([_event("app-id", "3a" + rest.hex())])
    events[0] = type(events[0])(events[0].imr, events[0].event_type, "", "app-id:", rest.hex())
    with pytest.raises(ValueError, match="colon"):
        replay_rtmr3(events)
    for name in ("app-id", "compose-hash", "os-image-hash"):
        with pytest.raises(ValueError, match="more than one"):
            decode_event_log([_event(name, "aa"), _event(name, "bb")])
    # Other names may repeat, and the firmware's registers are not read by name.
    assert len(decode_event_log([_event("instance-id", "aa"), _event("instance-id", "bb")])) == 2
    firmware = _event("a:b", "aa")
    firmware["imr"] = 0
    assert len(decode_event_log([firmware])) == 1


async def test_empty_app_compose_is_hashed_like_any_other():
    enclave = FakeEnclave(compose="")
    e = await verify_enclave(enclave.report(NONCE), "model", NONCE, stub_verifiers())
    assert e.ok and next(c for c in e.checks if c.name == "compose").ok
    assert e.measurements.compose_hash == enclave.compose_hash
