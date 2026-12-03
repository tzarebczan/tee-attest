import asyncio
import json

import httpx
import pytest

from fake import BASE, DSTACK_V1, NEARAI_V3, FakeEnclave, FakeServer, stub_verifiers
from tee_attest import (
    AllowRule,
    AttestedClient,
    Attestor,
    FilePins,
    GpuVerdict,
    MeasurementPolicy,
    MemoryPins,
    TeeError,
    aggregate_sse,
)

CHAT = f"{BASE}/chat/completions"


def chat(content="the secret is 42", **extra):
    return {"model": "m", "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": content}], **extra}


def setup(attestor_kwargs=None, **server_kwargs):
    enclave = FakeEnclave()
    server = FakeServer(enclave, **server_kwargs)
    receipts = []
    kwargs = {"verifiers": stub_verifiers(), "http": server.http, "on_receipt": receipts.append, **(attestor_kwargs or {})}
    attestor = Attestor(**kwargs)
    return enclave, server, attestor, receipts


def client(server, attestor, **kwargs):
    kwargs.setdefault("signature_waits", (0.001, 0.001))
    return AttestedClient(attestor, server.provider, http=server.http, **kwargs)


@pytest.mark.parametrize("codec", [NEARAI_V3, DSTACK_V1], ids=lambda c: c.id)
class TestOverCodec:
    async def test_seals_prompt_opens_reply_binds_by_signature(self, codec):
        _, server, attestor, receipts = setup(codec=codec)
        c = client(server, attestor)
        body = await c.chat_completions(chat())
        assert "the secret is 42" in body["choices"][0]["message"]["content"]
        assert "secret" not in server.calls.last_body
        assert c.last is not None and c.last.binding == "exact"
        assert [r.kind for r in receipts] == ["attestation", "reply"]
        assert receipts[1].ok and receipts[1].response_id == "chatcmpl-1"

    async def test_streaming_hands_over_opened_chunks(self, codec):
        _, server, attestor, _ = setup(codec=codec)
        c = client(server, attestor)
        chunks = [chunk async for chunk in c.stream_chat_completions(chat())]
        text = "".join(ch["choices"][0]["delta"].get("content") or "" for ch in chunks)
        assert "the secret is 42" in text and c.last.binding == "exact"

    async def test_refuses_reply_changed_after_signing(self, codec):
        _, server, attestor, _ = setup(codec=codec, tamper=True)
        with pytest.raises(TeeError) as info:
            await client(server, attestor).chat_completions(chat())
        assert info.value.code == "signature_mismatch"

    async def test_refuses_reply_signed_by_unattested_key(self, codec):
        _, server, attestor, _ = setup(codec=codec, rogue_signer=True)
        with pytest.raises(TeeError) as info:
            await client(server, attestor).chat_completions(chat())
        assert info.value.code == "signature_unavailable"

    async def test_refuses_unsealed_reply_text(self, codec):
        _, server, attestor, _ = setup(codec=codec, plaintext_reply=True)
        with pytest.raises(TeeError) as info:
            await client(server, attestor).chat_completions(chat())
        assert info.value.code == "reply_unsealed"


async def test_tool_call_over_nearai_v3():
    _, server, attestor, _ = setup(codec=NEARAI_V3, tool_call=True)
    c = client(server, attestor)
    tools = [{"type": "function", "function": {"name": "read", "description": "read a file", "parameters": {"type": "object"}}}]
    body = await c.chat_completions(chat("read a.txt", tools=tools, tool_choice={"type": "function", "function": {"name": "read"}}))
    call = body["choices"][0]["message"]["tool_calls"][0]
    assert call["function"]["name"] == "read"
    assert json.loads(call["function"]["arguments"]) == {"path": "a.txt"}
    assert body["choices"][0]["finish_reason"] == "tool_calls"
    assert "read a file" not in server.calls.last_body and '"type":"object"' not in server.calls.last_body
    assert c.last.binding == "exact"


async def test_dstack_v1_refuses_requests_carrying_tools():
    _, server, attestor, _ = setup(codec=DSTACK_V1)
    c = client(server, attestor)
    tools = [{"type": "function", "function": {"name": "read", "parameters": {}}}]
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat(tools=tools))
    assert info.value.code == "unsupported_request"
    history = chat()
    history["messages"].append({"role": "assistant", "content": None, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]})
    with pytest.raises(TeeError) as info:
        await c.chat_completions(history)
    assert info.value.code == "unsupported_request"
    assert server.calls.chat == 0


async def test_dstack_v1_refuses_relay_written_tool_calls():
    _, server, attestor, _ = setup(codec=DSTACK_V1, relay_tool_call=True)
    with pytest.raises(TeeError) as info:
        await client(server, attestor).chat_completions(chat())
    assert info.value.code == "reply_unsealed"


async def test_nearai_v3_refuses_unsealed_tool_call():
    _, server, attestor, _ = setup(codec=NEARAI_V3, relay_tool_call=True)
    with pytest.raises(TeeError) as info:
        await client(server, attestor).chat_completions(chat())
    assert info.value.code == "reply_unsealed"


async def test_per_call_vs_ttl_attestation_counts():
    _, server, attestor, _ = setup()
    per_call = client(server, attestor, attest="per-call")
    await per_call.chat_completions(chat())
    await per_call.chat_completions(chat())
    assert server.calls.evidence == 2
    cached = client(server, attestor, attest=60.0)
    await asyncio.gather(cached.chat_completions(chat()), cached.chat_completions(chat()))
    await cached.chat_completions(chat())
    assert server.calls.evidence == 3


async def test_attest_cached_single_flight_and_rejections_not_cached():
    _, server, attestor, _ = setup()
    results = await asyncio.gather(*(attestor.attest_cached(server.provider, "m", 60) for _ in range(5)))
    assert server.calls.evidence == 1 and all(r is results[0] for r in results)

    _, server2, _, _ = setup()
    failing = Attestor(verifiers=stub_verifiers(gpu_evidence=_gpu_fail), http=server2.http)
    for _ in range(2):
        with pytest.raises(TeeError):
            await failing.attest_cached(server2.provider, "m", 60)
    assert server2.calls.evidence == 2


async def _gpu_fail(payload, nonce):
    return GpuVerdict(False, "nope")


async def test_pins_first_use_then_measurements_changed_until_accepted(tmp_path):
    for pins in (MemoryPins(), FilePins(tmp_path / "pins.json")):
        _, first, _, _ = setup()
        await Attestor(verifiers=stub_verifiers(), http=first.http, measurements=MeasurementPolicy(pins=pins)).attest(first.provider, "m")
        changed = FakeServer(FakeEnclave('{"services":{"evil":{}}}'))
        attestor = Attestor(verifiers=stub_verifiers(), http=changed.http, measurements=MeasurementPolicy(pins=pins))
        with pytest.raises(TeeError) as info:
            await attestor.attest(changed.provider, "m")
        assert info.value.code == "measurements_changed"
        accepting = Attestor(verifiers=stub_verifiers(), http=changed.http, measurements=MeasurementPolicy(pins=pins, accept_new=True))
        await accepting.attest(changed.provider, "m")
        await attestor.attest(changed.provider, "m")
        assert len(pins.get("fake:model:m")) == 2
    saved = json.loads((tmp_path / "pins.json").read_text())
    assert set(saved["fake:model:m"][0]) == {"mr_td", "compose_hash", "os_image_hash", "pinned_at"}


async def test_corrupt_pin_file_is_an_error(tmp_path):
    path = tmp_path / "pins.json"
    path.write_text("{not json")
    with pytest.raises(ValueError, match="malformed"):
        FilePins(path).get("x")


async def test_allowlist():
    _, server, _, _ = setup()
    ok = Attestor(verifiers=stub_verifiers(), http=server.http, measurements=MeasurementPolicy(pins="off", allow=[AllowRule(mr_td="11" * 48)]))
    await ok.attest(server.provider, "m")
    no = Attestor(verifiers=stub_verifiers(), http=server.http, measurements=MeasurementPolicy(pins="off", allow=[AllowRule(mr_td="22" * 48)]))
    with pytest.raises(TeeError, match="allowlist") as info:
        await no.attest(server.provider, "m")
    assert info.value.code == "measurements_changed"


async def test_decide_callback_has_final_say():
    _, server, _, _ = setup()
    seen = []

    async def decide(i):
        seen.append(i)
        return False

    attestor = Attestor(verifiers=stub_verifiers(), http=server.http, measurements=MeasurementPolicy(decide=decide))
    with pytest.raises(TeeError, match="callback"):
        await attestor.attest(server.provider, "m")
    assert seen and seen[0].first_use and seen[0].role == "model"


async def test_nothing_sent_when_attestation_fails():
    _, server, attestor, receipts = setup({"verifiers": stub_verifiers(gpu_evidence=_gpu_fail)})
    with pytest.raises(TeeError) as info:
        await client(server, attestor).chat_completions(chat())
    assert info.value.code == "attestation_rejected"
    assert "model 0x" in info.value.failures[0] and ": gpu: nope" in info.value.failures[0]
    assert server.calls.chat == 0
    assert receipts[0].kind == "attestation" and not receipts[0].ok


async def test_background_hands_over_then_latches_shut():
    _, server, attestor, receipts = setup(tamper=True)
    c = client(server, attestor, signatures="background")
    body = await c.chat_completions(chat())
    assert "the secret is 42" in body["choices"][0]["message"]["content"]
    stats = await c.settle()
    assert stats.signer == 1
    assert any(r.kind == "reply" and not r.ok for r in receipts)
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "transport_stopped"


async def test_signatures_off_and_warn():
    _, server, attestor, _ = setup(tamper=True)
    off = client(server, attestor, signatures="off")
    await off.chat_completions(chat())
    assert server.calls.signature == 0
    warn = client(server, attestor, signatures="background", on_unverified="warn")
    await warn.chat_completions(chat())
    await warn.settle()
    await warn.chat_completions(chat())


async def test_require_signer_accepts_signer_binding():
    _, server, attestor, _ = setup(tamper=True)
    c = client(server, attestor, require="signer")
    await c.chat_completions(chat())
    assert c.last.binding == "signer"


async def test_only_carries_chat_completions_to_attested_origin():
    _, server, attestor, _ = setup()
    c = client(server, attestor)
    for url in ("https://elsewhere.example/v1/chat/completions", f"{BASE}/embeddings"):
        with pytest.raises(TeeError) as info:
            await c.send(url, json.dumps(chat()))
        assert info.value.code == "unsupported_request"
    assert server.calls.evidence == 0


async def test_as_an_httpx_transport():
    _, server, attestor, _ = setup()
    c = client(server, attestor)
    async with httpx.AsyncClient(transport=c.transport()) as http:
        r = await http.post(CHAT, json=chat())
        assert r.status_code == 200
        assert "the secret is 42" in r.json()["choices"][0]["message"]["content"]
        r = await http.post(CHAT, json=chat(stream=True))
        assert r.headers["content-type"] == "text/event-stream" and r.text.endswith("data: [DONE]\n\n")


async def test_upstream_error_status_is_returned():
    enclave = FakeEnclave()
    server = FakeServer(enclave)
    original = server.handle

    async def handle(request):
        if request.url.path.endswith("/chat/completions"):
            return httpx.Response(402, json={"error": "no credit"})
        return await original(request)

    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http)
    c = client(server, attestor)
    r = await c.post_chat(chat())
    assert r.status_code == 402
    with pytest.raises(httpx.HTTPStatusError):
        await c.chat_completions(chat())


async def test_tls_pinned_gateway_wire_uses_pinned_client():
    """A fake gateway whose observed TLS key is bound; the pinned client factory gets that key."""
    import hashlib

    from tee_attest import Evidence, Verifiers

    gateway = FakeEnclave()
    model_enclave = FakeEnclave()
    spki = "cd" * 32
    server = FakeServer(model_enclave)

    class GatewayProvider(type(server.provider)):
        wires = ("e2ee", "tls-pinned-gateway")
        gateway_tls_host = "fake.example"

        async def fetch_evidence(self, model, nonce, http):
            g = gateway.report(nonce)
            facts = json.loads(bytes.fromhex(g["intel_quote"]))
            facts["report_data"] = hashlib.sha256(bytes.fromhex(gateway.address[2:]) + bytes.fromhex(spki)).hexdigest() + nonce
            g["intel_quote"] = json.dumps(facts).encode().hex()
            g["tls_cert_fingerprint"] = spki
            return Evidence(models=[model_enclave.report(nonce)], gateway=g)

        def signed_text(self, model, role, request_hash, response_hash):
            from tee_attest import SignedText

            return SignedText(exact=f"{request_hash}:{response_hash}")

    provider = GatewayProvider(NEARAI_V3)
    signed = {}

    async def plain_upstream(request):
        if "/signature/" in request.url.path:
            s = signed.get(request.url.path.rsplit("/", 1)[1])
            return httpx.Response(200, json=s) if s else httpx.Response(404)
        return await server.handle(request)

    async def pinned_upstream(request):
        from tee_attest import sha256_hex, sign_eip191

        body = json.dumps({"id": "r1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}}]}).encode()
        text = f"{sha256_hex(request.content)}:{sha256_hex(body)}"
        signed["r1"] = {"text": text, "signature": sign_eip191(text, gateway.secret)}
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    asked = []

    def factory(key):
        asked.append(key)
        return httpx.AsyncClient(transport=httpx.MockTransport(pinned_upstream))

    async def observe(host):
        return spki

    base = stub_verifiers()
    verifiers = Verifiers(tdx_quote=base.tdx_quote, gpu_evidence=base.gpu_evidence, tls_spki=observe)
    plain = httpx.AsyncClient(transport=httpx.MockTransport(plain_upstream))
    attestor = Attestor(verifiers=verifiers, http=plain)
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=plain, pinned_client_factory=factory, signature_waits=(0.001,))
    body = await c.chat_completions(chat())
    assert body["choices"][0]["message"]["content"] == "hi"
    assert asked == [spki] and c.last.binding == "exact"
    assert c.attestation.gateway.tls_spki_sha256 == spki

    bg = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=plain, pinned_client_factory=factory, signatures="background", signature_waits=(0.001,))
    r = await bg.post_chat(chat())
    await r.aread()
    assert (await bg.settle()).exact == 1


def test_aggregate_sse_folds_chunks():
    sse = (
        'data: {"id":"a","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}\n\n'
        'data: {"id":"a","choices":[{"index":0,"delta":{"content":"lo","reasoning_content":"r"}}]}\n\n'
        'data: {"id":"a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t","function":{"name":"f","arguments":"{\\"a\\""}}]}}]}\n\n'
        'data: {"id":"a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]},"finish_reason":"tool_calls"}],"usage":{"total_tokens":3}}\n\n'
        "data: [DONE]\n\n"
    )
    out = aggregate_sse(sse)
    m = out["choices"][0]["message"]
    assert out["object"] == "chat.completion" and out["id"] == "a" and out["usage"] == {"total_tokens": 3}
    assert m["content"] == "Hello" and m["reasoning_content"] == "r"
    assert m["tool_calls"] == [{"type": "function", "id": "t", "function": {"name": "f", "arguments": '{"a":1}'}}]
    assert out["choices"][0]["finish_reason"] == "tool_calls"


async def test_openai_sdk_through_the_transport():
    openai = pytest.importorskip("openai")
    _, server, attestor, _ = setup()
    c = client(server, attestor)
    oa = openai.AsyncOpenAI(base_url=BASE, api_key="test", http_client=httpx.AsyncClient(transport=c.transport()), max_retries=0)
    r = await oa.chat.completions.create(model="m", messages=[{"role": "user", "content": "secret 42"}])
    assert "secret 42" in r.choices[0].message.content and c.last.binding == "exact"
