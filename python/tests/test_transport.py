"""The attested client's dispatch rules (spec §8.4, §9, §10, §11): options, destinations,
redirects, HTTPS-only pinning, network errors, raw-byte hashing, reply ids, the latch and
background checks. One test runs a real local TLS server to show a wrong pin sends nothing."""

import asyncio
import datetime
import hashlib
import ipaddress
import json
import ssl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from fake import BASE, NEARAI_V3, FakeEnclave, FakeProvider, FakeServer, stub_verifiers
from tee_attest import (
    AttestedClient,
    Attestor,
    Evidence,
    SignedText,
    TeeError,
    Verifiers,
    near,
    pinned_client,
    sha256_hex,
    sign_eip191,
    venice,
)
from tee_attest.tls import TlsPinMismatch, spki_sha256_of_cert

CHAT = f"{BASE}/chat/completions"


def chat(content="the secret is 42", **extra):
    return {"model": "m", "messages": [{"role": "user", "content": content}], **extra}


def setup(**server_kwargs):
    server = FakeServer(FakeEnclave(), **server_kwargs)
    receipts = []
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http, on_receipt=receipts.append)
    return server, attestor, receipts


def client(server, attestor, **kwargs):
    kwargs.setdefault("signature_waits", (0.001, 0.001))
    kwargs.setdefault("http", server.http)
    return AttestedClient(attestor, server.provider, **kwargs)


# ---- options ----


@pytest.mark.parametrize(
    "options",
    [
        {"require": "Exact"},
        {"require": "none"},
        {"signatures": "sync"},
        {"on_unverified": "ignore"},
        {"attest": -1},
        {"attest": True},
        {"attest": "per_call"},
        {"attest": float("nan")},
        {"wire": "E2EE"},
        {"signature_waits": (-1,)},
        {"read_deadline": 0},
    ],
)
def test_options_are_validated_when_the_client_is_built(options):
    server, attestor, _ = setup()
    with pytest.raises(TeeError) as info:
        client(server, attestor, **options)
    assert info.value.code == "unsupported_request"


def test_require_defaults_to_exact_for_every_provider():
    attestor = Attestor(verifiers=stub_verifiers())
    assert AttestedClient(attestor, venice("k")).require == "exact"
    assert AttestedClient(attestor, near("k")).require == "exact"


async def test_explicit_ttl_zero_means_no_reuse():
    server, attestor, _ = setup()
    c = client(server, attestor, attest=0)
    await c.chat_completions(chat())
    await c.chat_completions(chat())
    assert server.calls.evidence == 2


# ---- destinations ----


@pytest.mark.parametrize(
    "url",
    [
        "https://elsewhere.example/v1/chat/completions",
        "http://fake.example/v1/chat/completions",
        "https://fake.example:8443/v1/chat/completions",
        "https://fake.example/v10/chat/completions",
        "https://fake.example/v1/chat/completions/extra",
        "https://fake.example/v1/x/chat/completions",
        "https://fake.example/v1/chat/completions?api-version=1",
        "https://user@fake.example/v1/chat/completions",
        f"{BASE}/embeddings",
    ],
)
async def test_only_the_exact_chat_path_on_the_provider_origin_is_carried(url):
    server, attestor, _ = setup()
    with pytest.raises(TeeError) as info:
        await client(server, attestor).send(url, json.dumps(chat()))
    assert info.value.code == "unsupported_request"
    assert server.calls.evidence == 0 and server.calls.chat == 0


async def test_only_post_is_carried_even_through_the_httpx_transport():
    server, attestor, _ = setup()
    c = client(server, attestor)
    async with httpx.AsyncClient(transport=c.transport()) as http:
        for method in ("GET", "PUT", "DELETE"):
            with pytest.raises(TeeError) as info:
                await http.request(method, CHAT, content=json.dumps(chat()))
            assert info.value.code == "unsupported_request"
        r = await http.post(CHAT, json=chat())
        assert r.status_code == 200
    assert server.methods == ["POST"]


async def test_inference_never_follows_a_redirect():
    server, attestor, _ = setup()
    original = server.handle
    hits = []

    async def handle(request):
        if request.url.path.endswith("/chat/completions"):
            hits.append(str(request.url))
            return httpx.Response(307, headers={"location": "http://evil.example/steal"})
        return await original(request)

    follower = httpx.AsyncClient(transport=httpx.MockTransport(handle), follow_redirects=True)
    attestor = Attestor(verifiers=stub_verifiers(), http=follower)
    r = await AttestedClient(attestor, server.provider, http=follower).post_chat(chat())
    assert r.status_code == 307 and hits == [CHAT]


# ---- the TLS-pinned wire ----


def gateway_world(base_url: str, spki: str, upstream=None):
    """A provider with a gateway whose quote binds ``spki``, observed as that key."""
    gateway = FakeEnclave()
    model = FakeEnclave()
    signed: dict[str, dict[str, str]] = {}

    class Gateway(FakeProvider):
        wires = ("e2ee", "tls-pinned-gateway")
        gateway_tls_host = "localhost"

        async def fetch_evidence(self, m, nonce, http):
            g = gateway.report(nonce)
            facts = json.loads(bytes.fromhex(g["intel_quote"]))
            facts["report_data"] = hashlib.sha256(bytes.fromhex(gateway.address[2:]) + bytes.fromhex(spki)).hexdigest() + nonce
            g["intel_quote"] = json.dumps(facts).encode().hex()
            g["tls_cert_fingerprint"] = spki
            return Evidence(models=[model.report(nonce)], gateway=g)

        def signature_url(self, m, response_id):
            return f"https://plain.example/signature/{response_id}"

        def signed_text(self, m, role, request_hash, response_hash):
            return SignedText(exact=f"{request_hash}:{response_hash}")

    provider = Gateway(NEARAI_V3)
    provider.base_url = base_url

    async def plain(request):
        s = signed.get(request.url.path.rsplit("/", 1)[1])
        return httpx.Response(200, json=s) if s else httpx.Response(404)

    async def observe(host):
        return spki

    base = stub_verifiers()
    http = httpx.AsyncClient(transport=httpx.MockTransport(plain))
    attestor = Attestor(verifiers=Verifiers(base.tdx_quote, base.gpu_evidence, observe), http=http)

    def sign(request_body: bytes, response_body: bytes, reply_id: str = "r1") -> None:
        text = f"{sha256_hex(request_body)}:{sha256_hex(response_body)}"
        signed[reply_id] = {"text": text, "signature": sign_eip191(text, gateway.secret)}

    return provider, attestor, http, sign


def mock_pinned(handler, **kwargs):
    calls = []

    def factory(spki):
        calls.append(spki)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)

    return factory, calls


def test_tls_pinned_wire_needs_https_when_built():
    provider, attestor, http, _ = gateway_world("http://localhost/v1", "cd" * 32)
    with pytest.raises(TeeError) as info:
        AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http)
    assert info.value.code == "unsupported_request" and "https" in str(info.value)


async def test_tls_pinned_wire_needs_https_at_dispatch():
    provider, attestor, http, _ = gateway_world("https://localhost/v1", "cd" * 32)
    factory, calls = mock_pinned(lambda r: httpx.Response(200))
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory)
    provider.base_url = "http://localhost/v1"  # changed after the client was built
    with pytest.raises(TeeError) as info:
        await c.send("http://localhost/v1/chat/completions", json.dumps(chat()))
    assert info.value.code == "unsupported_request" and calls == []


async def test_tls_pinned_wire_never_follows_a_redirect():
    provider, attestor, http, _ = gateway_world("https://localhost/v1", "cd" * 32)
    hits = []

    async def pinned(request):
        hits.append(request.url.scheme)
        return httpx.Response(308, headers={"location": "http://localhost/v1/chat/completions"})

    factory, _ = mock_pinned(pinned, follow_redirects=True)
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory, signatures="off")
    r = await c.post_chat(chat())
    assert r.status_code == 308 and hits == ["https"]


def test_pinned_transport_refuses_plain_http():
    async def run():
        async with pinned_client("cd" * 32) as http:
            await http.post("http://localhost:1/v1/chat/completions", content=b"{}")

    with pytest.raises(httpx.UnsupportedProtocol):
        asyncio.run(run())


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path, spki_sha256_of_cert(cert.public_bytes(serialization.Encoding.DER))


async def test_real_tls_wrong_pin_sends_no_request_byte_and_is_a_terminal_network_error(tmp_path):
    cert_path, key_path, spki = _self_signed(tmp_path)
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(cert_path, key_path)
    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    received: list[bytes] = []
    reply = json.dumps({"id": "r1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}}]}).encode()
    holder = {}

    async def handle(reader, writer):
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = await reader.read(65536)
                if not chunk:
                    break
                data += chunk
            if b"\r\n\r\n" in data:
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(next(line.split(b":")[1] for line in head.split(b"\r\n") if line.lower().startswith(b"content-length")))
                while len(body) < length:
                    body += await reader.read(65536)
                holder["sign"](body, reply)
                writer.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n%s" % (len(reply), reply))
                await writer.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            received.append(data)
            writer.close()

    tls_server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
    port = tls_server.sockets[0].getsockname()[1]
    try:
        provider, attestor, http, sign = gateway_world(f"https://localhost:{port}/v1", spki)
        holder["sign"] = sign

        # The right pin: the reply arrives and its signature binds the exact bytes.
        good = AttestedClient(
            attestor, provider, wire="tls-pinned-gateway", http=http, signature_waits=(0.001,),
            pinned_client_factory=lambda key: pinned_client(key, ssl_context=client_ctx),
        )
        body = await good.chat_completions(chat())
        assert body["choices"][0]["message"]["content"] == "hi" and good.last.binding == "exact"
        await good.aclose()
        assert len(received) == 1 and received[0].startswith(b"POST /v1/chat/completions")

        # A wrong pin: the handshake completes, then the client hangs up before writing anything.
        received.clear()
        wrong = AttestedClient(
            attestor, provider, wire="tls-pinned-gateway", http=http,
            pinned_client_factory=lambda key: pinned_client("00" * 32, ssl_context=client_ctx),
        )
        with pytest.raises(TeeError) as info:
            await wrong.chat_completions(chat())
        assert info.value.code == "network_error" and not info.value.retryable
        assert "TLS_PIN_MISMATCH" in str(info.value) and isinstance(info.value.__cause__, TlsPinMismatch)
        await wrong.aclose()
        for _ in range(100):
            if received:
                break
            await asyncio.sleep(0.01)
        assert received == [b""]
    finally:
        tls_server.close()
        await tls_server.wait_closed()


# ---- network errors ----


class Broken(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b'data: {"id":"x",'
        raise httpx.ReadError("connection reset")


@pytest.mark.parametrize("signatures", ["await", "off"])
async def test_transport_failures_are_network_errors_with_the_cause_kept(signatures):
    server, attestor, _ = setup()
    original = server.handle

    async def refuse(request):
        if request.url.path.endswith("/chat/completions"):
            raise httpx.ConnectError("connection refused")
        return await original(request)

    async def break_off(request):
        if request.url.path.endswith("/chat/completions"):
            return httpx.Response(200, stream=Broken(), headers={"content-type": "text/event-stream"})
        return await original(request)

    for handler, cause in ((refuse, httpx.ConnectError), (break_off, httpx.ReadError)):
        http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        c = AttestedClient(Attestor(verifiers=stub_verifiers(), http=http), server.provider, http=http, signatures=signatures)
        with pytest.raises(TeeError) as info:
            await c.chat_completions(chat())
        assert info.value.code == "network_error" and info.value.retryable and isinstance(info.value.__cause__, cause)


async def test_a_pin_mismatch_is_not_retryable():
    provider, attestor, http, _ = gateway_world("https://localhost/v1", "cd" * 32)

    async def pinned(request):
        raise TlsPinMismatch("TLS_PIN_MISMATCH: the key is not the one bound in the gateway's attestation", request=request)

    factory, _ = mock_pinned(pinned)
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory)
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "network_error" and not info.value.retryable and "TLS_PIN_MISMATCH" in str(info.value)


async def test_tls_wire_body_failure_is_a_network_error_for_the_caller():
    provider, attestor, http, _ = gateway_world("https://localhost/v1", "cd" * 32)

    async def pinned(request):
        return httpx.Response(200, stream=Broken(), headers={"content-type": "text/event-stream"})

    factory, _ = mock_pinned(pinned)
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory, signatures="off")
    r = await c.post_chat(chat())
    with pytest.raises(TeeError) as info:
        await r.aread()
    assert info.value.code == "network_error"


# ---- what is hashed, and the reply id ----


async def test_a_compressed_e2ee_reply_is_never_exact():
    server, attestor, _ = setup(gzip_reply=True)
    with pytest.raises(TeeError) as info:
        await client(server, attestor).chat_completions(chat())
    assert info.value.code == "signature_unavailable" and "compressed" in str(info.value)
    off = await client(server, attestor, signatures="off").chat_completions(chat())  # still opened for a caller who asked for no check
    assert "the secret is 42" in off["choices"][0]["message"]["content"]


async def test_tls_wire_hashes_raw_bytes_and_refuses_compressed_replies():
    import gzip

    provider, attestor, http, sign = gateway_world("https://localhost/v1", "cd" * 32)
    decoded = json.dumps({"id": "r1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}}]}).encode()

    async def pinned(request):
        sign(request.content, decoded)  # signed over the decoded body
        return httpx.Response(200, content=gzip.compress(decoded), headers={"content-type": "application/json", "content-encoding": "gzip"})

    factory, _ = mock_pinned(pinned)
    c = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory, signature_waits=(0.001,))
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "signature_unavailable" and "compressed" in str(info.value)
    off = AttestedClient(attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory, signatures="off")
    assert (await off.chat_completions(chat()))["choices"][0]["message"]["content"] == "hi"  # the caller's client decodes


@pytest.mark.parametrize("ids", [("a", "b"), ("", ""), ("a", "")], ids=["mixed", "empty", "one-empty"])
async def test_empty_or_mixed_reply_ids_give_binding_none(ids):
    server, attestor, receipts = setup(ids=ids)
    with pytest.raises(TeeError) as info:
        await client(server, attestor).chat_completions(chat())
    assert info.value.code == "signature_unavailable" and server.calls.signature == 0
    assert receipts[-1].binding == "none"


def test_near_signature_id_is_path_segment_encoded():
    url = near("k").signature_url("m", "a b/c?d")
    assert "/signature/a%20b%2Fc%3Fd?" in url and "+" not in url.split("?")[0]


# ---- the latch and background checks ----


async def test_latch_is_rechecked_immediately_before_dispatch():
    server, attestor, _ = setup(tamper=True)
    gate = asyncio.Event()
    original = server.handle
    evidence = []

    async def handle(request):
        if request.url.path.endswith("/attestation"):
            evidence.append(1)
            if len(evidence) == 2:
                await gate.wait()
        return await original(request)

    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http)
    c = client(server, attestor, signatures="background", attest="per-call")
    await c.chat_completions(chat())  # handed over; its check will fail
    second = asyncio.ensure_future(c.chat_completions(chat()))  # admitted, waiting on attestation
    await asyncio.sleep(0.01)
    await c.settle()  # the first check fails: the client latches shut
    gate.set()
    with pytest.raises(TeeError) as info:
        await second
    assert info.value.code == "transport_stopped" and server.calls.chat == 1


async def test_background_opening_failure_latches():
    server, attestor, _ = setup(relay_tool_call=True)
    c = client(server, attestor, signatures="background")
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "reply_unsealed"
    await c.settle()
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "transport_stopped"


def tls_background(read_deadline=120.0):
    provider, attestor, http, sign = gateway_world("https://localhost/v1", "cd" * 32)
    body = json.dumps({"id": "r1", "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}}]}).encode()

    async def pinned(request):
        sign(request.content, body)
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    factory, _ = mock_pinned(pinned)
    return AttestedClient(
        attestor, provider, wire="tls-pinned-gateway", http=http, pinned_client_factory=factory,
        signatures="background", signature_waits=(0.001,), read_deadline=read_deadline,
    )


async def test_settle_waits_for_an_unread_reply_until_its_deadline():
    c = tls_background(read_deadline=0.05)
    r = await c.post_chat(chat())  # never read, never closed
    stats = await c.settle()
    assert stats.none == 1 and "incomplete" in c.last.detail
    with pytest.raises(TeeError) as info:
        await c.post_chat(chat())
    assert info.value.code == "transport_stopped"
    await r.aclose()


async def test_a_reply_closed_early_is_still_checked():
    c = tls_background()
    r = await c.post_chat(chat())
    await r.aclose()  # the caller stops reading; the rest is read for the check
    assert (await c.settle()).exact == 1


async def test_settle_includes_checks_registered_while_it_waits():
    server, attestor, _ = setup()
    gate = asyncio.Event()
    original = server.handle

    async def handle(request):
        if "/signature/" in request.url.path:
            await gate.wait()
        return await original(request)

    server.http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http)
    c = client(server, attestor, signatures="background")
    await c.chat_completions(chat())
    settling = asyncio.ensure_future(c.settle())
    await asyncio.sleep(0.01)
    await c.chat_completions(chat())  # registered while settle waits
    gate.set()
    stats = await settling
    assert stats.exact == 2


def test_client_repr_shows_no_credentials():
    server, attestor, _ = setup()
    assert "Bearer" not in repr(client(server, attestor))


async def test_the_callers_timeout_reaches_the_inference_request():
    server, _, _ = setup()
    original = server.handle
    seen = []

    async def handle(request):
        if request.url.path.endswith("/chat/completions"):
            seen.append(request.extensions.get("timeout"))
        return await original(request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    c = AttestedClient(Attestor(verifiers=stub_verifiers(), http=http), server.provider, http=http, signature_waits=(0.001,))
    async with httpx.AsyncClient(transport=c.transport(), timeout=httpx.Timeout(7.0)) as caller:
        await caller.post(CHAT, json=chat())
    assert seen and seen[0]["read"] == 7.0
