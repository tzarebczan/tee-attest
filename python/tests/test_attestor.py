"""Attestor and measurement policy (spec §6, §7): pins, receipts, cache, malformed replicas."""

import asyncio
import dataclasses
import hashlib
import json

import httpx
import pytest

from fake import FakeEnclave, FakeProvider, FakeServer, stub_verifiers
from tee_attest import (
    AllowRule,
    Attestor,
    Evidence,
    FilePins,
    GpuVerdict,
    MeasurementPolicy,
    MemoryPins,
    NearProvider,
    Pin,
    TeeError,
)

def attestor_for(server, **kwargs):
    receipts = []
    kwargs.setdefault("verifiers", stub_verifiers())
    return Attestor(http=server.http, on_receipt=receipts.append, **kwargs), receipts


class GatewayProvider(FakeProvider):
    """The fake provider with a gateway in front (plain signer binding)."""

    def __init__(self, codec, gateway, models, bad_gateway=False):
        super().__init__(codec)
        self.gateway = gateway
        self.models = models
        self.bad_gateway = bad_gateway

    async def fetch_evidence(self, model, nonce, http):
        g = self.gateway.report(nonce, debug=self.bad_gateway)
        return Evidence(models=[m.report(nonce) for m in self.models], gateway=g)


def gateway_setup(bad_gateway=False):
    from fake import NEARAI_V3

    server = FakeServer(FakeEnclave())
    provider = GatewayProvider(NEARAI_V3, FakeEnclave('{"services":{"gw":{}}}'), [server.enclave], bad_gateway)
    return server, provider


# ---- pins ----


async def test_first_use_is_decided_per_pin_key():
    server, provider = gateway_setup()
    pins = MemoryPins()
    # The model is already pinned; the gateway is new.
    first = Attestor(verifiers=stub_verifiers(), http=server.http, measurements=MeasurementPolicy(pins=pins))
    await first.attest(provider, "m")
    del pins._pins["fake:gateway:m"]
    seen = {}

    def decide(i):
        seen[i.role] = i.first_use
        return True

    await Attestor(verifiers=stub_verifiers(), http=server.http, measurements=MeasurementPolicy(pins=pins, decide=decide)).attest(provider, "m")
    assert seen == {"gateway": True, "model": False}


async def test_pins_are_not_written_for_a_rejected_attestation():
    server, provider = gateway_setup(bad_gateway=True)  # the gateway fails no-debug; the model passes
    pins = MemoryPins()
    attestor, receipts = attestor_for(server, measurements=MeasurementPolicy(pins=pins))
    with pytest.raises(TeeError) as info:
        await attestor.attest(provider, "m")
    assert info.value.code == "attestation_rejected"
    assert pins.get("fake:model:m") is None and pins.get("fake:gateway:m") is None
    assert len(receipts) == 1 and not receipts[0].ok


async def test_concurrent_first_use_is_serialised():
    """Two attestations of different builds race on an empty store: one pins, the other is a change."""

    class SlowPins(MemoryPins):
        async def get(self, key):
            await asyncio.sleep(0.01)
            return super().get(key)

        async def set(self, key, pins):
            await asyncio.sleep(0.01)
            super().set(key, pins)

    pins = SlowPins()
    a, b = FakeServer(FakeEnclave()), FakeServer(FakeEnclave('{"services":{"other":{}}}'))
    results = await asyncio.gather(
        Attestor(verifiers=stub_verifiers(), http=a.http, measurements=MeasurementPolicy(pins=pins)).attest(a.provider, "m"),
        Attestor(verifiers=stub_verifiers(), http=b.http, measurements=MeasurementPolicy(pins=pins)).attest(b.provider, "m"),
        return_exceptions=True,
    )
    assert sum(isinstance(r, TeeError) and r.code == "measurements_changed" for r in results) == 1
    assert len(await pins.get("fake:model:m")) == 1


async def test_file_pins_read_camel_case_and_write_snake_case(tmp_path):
    server = FakeServer(FakeEnclave())
    path = tmp_path / "pins.tmp"  # a name ending in .tmp must not collide with the temp file
    probe, _ = attestor_for(server, measurements=MeasurementPolicy(pins="off"))
    m = (await probe.attest(server.provider, "m")).models[0].measurements
    path.write_text(json.dumps({"fake:model:m": [{"mrTd": m.mr_td, "composeHash": m.compose_hash, "osImageHash": m.os_image_hash, "pinnedAt": "2026-01-01T00:00:00.000Z"}]}))
    pins = FilePins(path)
    assert pins.get("fake:model:m") == [Pin(m.mr_td, m.compose_hash, m.os_image_hash, "2026-01-01T00:00:00.000Z")]
    attestor, _ = attestor_for(server, measurements=MeasurementPolicy(pins=pins))
    a = await attestor.attest(server.provider, "m")
    assert "matches pinned" in a.models[0].checks[-1].detail
    other = FakeServer(FakeEnclave('{"services":{"new":{}}}'))
    accept, _ = attestor_for(other, measurements=MeasurementPolicy(pins=pins, accept_new=True))
    await accept.attest(other.provider, "m")
    saved = json.loads(path.read_text())
    assert [set(p) for p in saved["fake:model:m"]] == [{"mr_td", "compose_hash", "os_image_hash", "pinned_at"}] * 2
    assert sorted(f.name for f in tmp_path.iterdir()) == ["pins.tmp"]  # no temp file left behind


def test_allow_rule_needs_a_field():
    with pytest.raises(TeeError) as info:
        AllowRule()
    assert info.value.code == "unsupported_request"


async def test_allow_rule_never_matches_an_unmeasured_value():
    enclave = FakeEnclave()
    enclave.events = [e for e in enclave.events if e["event"] != "os-image-hash"]
    rtmr = bytes(48)
    for e in enclave.events:
        rtmr = hashlib.sha384(rtmr + bytes.fromhex(e["digest"])).digest()
    enclave.rtmr3 = rtmr.hex()
    server = FakeServer(enclave)  # its report still claims info.os_image_hash = "bb" * 32
    for rule in (AllowRule(os_image_hash="bb" * 32), AllowRule(os_image_hash="")):
        attestor, _ = attestor_for(server, measurements=MeasurementPolicy(pins="off", allow=[rule]))
        with pytest.raises(TeeError) as info:
            await attestor.attest(server.provider, "m")
        assert info.value.code == "measurements_changed"


async def test_measurements_changed_is_decided_from_check_names_not_text():
    server = FakeServer(FakeEnclave())

    async def gpu(payload, nonce):
        return GpuVerdict(False, "model 0x00: measurements: looks like one")

    attestor, _ = attestor_for(server, verifiers=stub_verifiers(gpu_evidence=gpu))
    with pytest.raises(TeeError) as info:
        await attestor.attest(server.provider, "m")
    assert info.value.code == "attestation_rejected"


# ---- receipts ----


@pytest.mark.parametrize(
    ("status", "code"),
    [(503, "evidence_unavailable"), (200, "evidence_malformed")],
)
async def test_every_attempt_emits_one_receipt(status, code):
    from tee_attest import venice

    async def handle(request):
        return httpx.Response(status, text="not json")

    receipts = []
    attestor = Attestor(verifiers=stub_verifiers(), http=httpx.AsyncClient(transport=httpx.MockTransport(handle)), on_receipt=receipts.append)
    with pytest.raises(TeeError) as info:
        await attestor.attest(venice("k"), "m")
    assert info.value.code == code
    assert len(receipts) == 1 and not receipts[0].ok and receipts[0].failures[0].startswith(f"{code}: ")


async def test_verifier_unavailable_and_pin_store_errors_emit_receipts():
    server = FakeServer(FakeEnclave())

    async def down(_):
        raise TeeError("verifier_unavailable", "Intel PCS down", retryable=True)

    attestor, receipts = attestor_for(server, verifiers=stub_verifiers(tdx_quote=down))
    with pytest.raises(TeeError):
        await attestor.attest(server.provider, "m")
    assert len(receipts) == 1 and receipts[0].failures[0].startswith("verifier_unavailable: ")

    class Broken(MemoryPins):
        def get(self, key):
            raise ValueError("pin file is malformed")

    attestor, receipts = attestor_for(server, measurements=MeasurementPolicy(pins=Broken()))
    with pytest.raises(ValueError):
        await attestor.attest(server.provider, "m")
    assert len(receipts) == 1 and not receipts[0].ok and "pin file is malformed" in receipts[0].failures[0]


# ---- malformed evidence ----


class Replicas(FakeProvider):
    def __init__(self, codec, good, broken):
        super().__init__(codec)
        self.good, self.broken = good, broken

    async def fetch_evidence(self, model, nonce, http):
        return Evidence(models=[*([self.good.report(nonce)] if self.good else []), *self.broken(nonce)])


async def test_one_malformed_replica_does_not_abort_its_siblings():
    from fake import NEARAI_V3

    server = FakeServer(FakeEnclave())
    bad = FakeEnclave().report
    provider = Replicas(NEARAI_V3, server.enclave, lambda n: [{**bad(n), "signing_address": None}, "not even an object"])
    attestor, receipts = attestor_for(server)
    a = await attestor.attest(provider, "m")
    assert len(a.trusted) == 1 and len(a.models) == 3
    assert [m.malformed for m in a.models] == [False, True, True]
    assert receipts[-1].ok

    only_bad = Replicas(NEARAI_V3, None, lambda n: [{**bad(n), "intel_quote": ""}])
    with pytest.raises(TeeError) as info:
        await attestor.attest(only_bad, "m")
    assert info.value.code == "evidence_malformed" and "intel_quote is empty" in str(info.value)
    assert not receipts[-1].ok


@pytest.mark.parametrize(
    "body",
    [
        {"model_attestations": []},  # model-only (gateway missing) is not accepted for NEAR
        {"gateway_attestation": {"signing_address": "0x00"}, "model_attestations": []},
        {"gateway_attestation": {"signing_address": "0x00"}, "model_attestations": {"a": 1}},
        {"gateway_attestation": "x", "model_attestations": [{}]},
        ["not", "an", "object"],
    ],
)
async def test_near_envelope_must_carry_a_gateway_and_models(body):
    async def handle(request):
        return httpx.Response(200, json=body)

    attestor = Attestor(verifiers=stub_verifiers(), http=httpx.AsyncClient(transport=httpx.MockTransport(handle)))
    with pytest.raises(TeeError) as info:
        await attestor.attest(NearProvider("k"), "m")
    assert info.value.code == "evidence_malformed"


async def test_provider_adapter_network_failure_is_evidence_unavailable():
    async def handle(request):
        raise httpx.ConnectError("refused")

    server = FakeServer(FakeEnclave())
    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor, _ = attestor_for(server)
    with pytest.raises(TeeError) as info:
        await attestor.attest(server.provider, "m")
    assert info.value.code == "evidence_unavailable" and info.value.retryable and isinstance(info.value.__cause__, httpx.ConnectError)


# ---- cache ----


async def test_ttl_zero_never_reuses():
    server = FakeServer(FakeEnclave())
    attestor, _ = attestor_for(server)
    await asyncio.gather(attestor.attest_cached(server.provider, "m", 0), attestor.attest_cached(server.provider, "m", 0))
    assert server.calls.evidence == 2
    with pytest.raises(TeeError):
        await attestor.attest_cached(server.provider, "m", -1)


async def test_invalidate_during_a_flight_keeps_its_result_out_of_the_cache():
    server = FakeServer(FakeEnclave())
    gate = asyncio.Event()
    original = server.handle

    async def handle(request):
        if request.url.path.endswith("/attestation"):
            await gate.wait()
        return await original(request)

    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor, _ = attestor_for(server)
    first = asyncio.ensure_future(attestor.attest_cached(server.provider, "m", 60))
    await asyncio.sleep(0)
    attestor.invalidate(server.provider)
    late = asyncio.ensure_future(attestor.attest_cached(server.provider, "m", 60))  # does not join the old flight
    await asyncio.sleep(0)
    gate.set()
    await first
    await late
    assert server.calls.evidence == 2
    await attestor.attest_cached(server.provider, "m", 60)  # the new flight's result was cached
    assert server.calls.evidence == 2


async def test_a_flight_finishes_when_every_waiter_cancels():
    server = FakeServer(FakeEnclave())
    gate = asyncio.Event()
    original = server.handle

    async def handle(request):
        await gate.wait()
        return await original(request)

    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor, receipts = attestor_for(server)
    waiter = asyncio.ensure_future(attestor.attest_cached(server.provider, "m", 60))
    await asyncio.sleep(0)
    waiter.cancel()
    gate.set()
    for _ in range(50):
        await asyncio.sleep(0.001)
        if receipts:
            break
    assert receipts and receipts[0].ok
    await attestor.attest_cached(server.provider, "m", 60)
    assert server.calls.evidence == 1


async def test_returned_attestations_are_immutable():
    server = FakeServer(FakeEnclave())
    attestor, _ = attestor_for(server)
    a = await attestor.attest_cached(server.provider, "m", 60)
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.trusted[0].signing_public_key = "04" + "00" * 64
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.trusted = ()
    assert isinstance(a.trusted, tuple) and isinstance(a.models, tuple)


def test_provider_repr_shows_no_credentials():
    assert "Bearer" not in repr(NearProvider("sk-secret")) and "sk-secret" not in repr(NearProvider("sk-secret"))
