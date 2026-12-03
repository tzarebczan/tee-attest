"""A fake dstack enclave and provider for tests: real keys, real report-data binding, a real
event log; only Intel's and NVIDIA's signatures are stubbed."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tee_attest import (
    DSTACK_V1,
    NEARAI_V3,
    E2eeCodec,
    E2eeWire,
    Evidence,
    GpuVerdict,
    Provider,
    QuoteFacts,
    SignedText,
    Verifiers,
    e2ee_decrypt,
    e2ee_encrypt,
    eth_address,
    sha256_hex,
    sign_eip191,
)
from tee_attest.e2ee import nearai_v3_request_aad

BASE = "https://fake.example/v1"


def _event(name: str, payload: str) -> dict[str, Any]:
    digest = hashlib.sha384(struct.pack("<I", 0x08000001) + b":" + name.encode() + b":" + bytes.fromhex(payload)).hexdigest()
    return {"imr": 3, "event_type": 0x08000001, "digest": digest, "event": name, "event_payload": payload}


@dataclass
class FakeEnclave:
    compose: str = '{"services":{"vllm":{}}}'
    secret: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256K1()))

    def __post_init__(self) -> None:
        self.public_key = self.secret.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
        self.address = eth_address(bytes.fromhex(self.public_key))
        self.compose_hash = hashlib.sha256(self.compose.encode()).hexdigest()
        self.events = [_event("app-id", "aa" * 20), _event("compose-hash", self.compose_hash), _event("os-image-hash", "bb" * 32)]
        rtmr = bytes(48)
        for e in self.events:
            rtmr = hashlib.sha384(rtmr + bytes.fromhex(e["digest"])).digest()
        self.rtmr3 = rtmr.hex()

    def report(self, nonce: str, *, tcb_status: str = "UpToDate", debug: bool = False, mr_td: str = "11" * 48) -> dict[str, Any]:
        facts = {
            "tcb_status": tcb_status,
            "advisory_ids": [],
            "debug_enabled": debug,
            "report_data": self.address[2:].ljust(64, "0") + nonce,
            "mr_td": mr_td,
            "mr_config_id": f"01{self.compose_hash}".ljust(96, "0"),
            "rt_mr3": self.rtmr3,
        }
        return {
            "signing_address": self.address,
            "signing_public_key": self.public_key[2:],
            "request_nonce": nonce,
            # The stub quote verifier reads the facts straight out of the "quote".
            "intel_quote": json.dumps(facts).encode().hex(),
            "nvidia_payload": json.dumps({"nonce": nonce}),
            "event_log": self.events,
            "info": {"tcb_info": {"app_compose": self.compose}, "compose_hash": self.compose_hash, "os_image_hash": "bb" * 32},
        }


def facts_verifier(facts: dict[str, Any]):
    async def verify(_: str) -> QuoteFacts:
        return QuoteFacts(
            tcb_status=facts["tcb_status"],
            advisory_ids=tuple(facts["advisory_ids"]),
            debug_enabled=facts["debug_enabled"],
            report_data=bytes.fromhex(facts["report_data"]),
            mr_td=bytes.fromhex(facts["mr_td"]),
            mr_config_id=bytes.fromhex(facts["mr_config_id"]),
            rt_mr3=bytes.fromhex(facts["rt_mr3"]),
        )

    return verify


async def stub_gpu(payload: str, nonce: str) -> GpuVerdict:
    ok = json.loads(payload).get("nonce") == nonce
    return GpuVerdict(ok, "stub NRAS pass" if ok else "GPU evidence nonce is not ours")


def stub_verifiers(**overrides: Any) -> Verifiers:
    async def tdx(quote_hex: str) -> QuoteFacts:
        return await facts_verifier(json.loads(bytes.fromhex(quote_hex)))(quote_hex)

    return Verifiers(tdx_quote=overrides.get("tdx_quote", tdx), gpu_evidence=overrides.get("gpu_evidence", stub_gpu), tls_spki=overrides.get("tls_spki"))


class FakeProvider(Provider):
    bytes_preserved = True

    def __init__(self, codec: E2eeCodec) -> None:
        self.id = "fake"
        self.base_url = BASE
        self.headers = {"authorization": "Bearer test"}
        self.e2ee = E2eeWire(codec, lambda client, model: {"x-client-pub-key": client, "x-model-pub-key": model})

    async def fetch_evidence(self, model: str, nonce: str, http: httpx.AsyncClient) -> Evidence:
        r = await http.get(f"{BASE}/attestation", params={"nonce": nonce, "model": model})
        return Evidence(models=[r.json()])

    def signature_url(self, model: str, response_id: str) -> str:
        return f"{BASE}/signature/{response_id}?model={model}"

    def signed_text(self, model: str, role: Any, request_hash: str, response_hash: str) -> SignedText:
        return SignedText(exact=f"{model}:{request_hash}:{response_hash}")


@dataclass
class Calls:
    evidence: int = 0
    chat: int = 0
    signature: int = 0
    last_body: str = ""


class FakeServer:
    """A provider plus the httpx client that serves it: evidence, sealed chat, signatures."""

    def __init__(
        self,
        enclave: FakeEnclave,
        *,
        codec: E2eeCodec = NEARAI_V3,
        tamper: bool = False,
        rogue_signer: bool = False,
        plaintext_reply: bool = False,
        tool_call: bool = False,
        relay_tool_call: bool = False,
        ids: tuple[str | None, str | None] | None = None,
        gzip_reply: bool = False,
        raw_reply: bytes | None = None,
    ) -> None:
        self.enclave = enclave
        self.codec = codec
        self.options: dict[str, Any] = {
            "tamper": tamper,
            "rogue": rogue_signer,
            "plain": plaintext_reply,
            "tool": tool_call,
            "relay_tool": relay_tool_call,
            "ids": ids,
            "gzip": gzip_reply,
            "raw": raw_reply,
        }
        self.methods: list[str] = []
        self.provider = FakeProvider(codec)
        self.calls = Calls()
        self.signatures: dict[str, dict[str, str]] = {}
        self.rogue = ec.generate_private_key(ec.SECP256K1())
        self.http = httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    async def handle(self, request: httpx.Request) -> httpx.Response:
        url = urlsplit(str(request.url))
        if url.path.endswith("/attestation"):
            self.calls.evidence += 1
            return httpx.Response(200, json=self.enclave.report(parse_qs(url.query)["nonce"][0]))
        if "/signature/" in url.path:
            self.calls.signature += 1
            s = self.signatures.get(url.path.rsplit("/", 1)[1])
            return httpx.Response(200, json=s) if s else httpx.Response(404, text="not yet")
        self.calls.chat += 1
        self.methods.append(request.method)
        body = request.content
        self.calls.last_body = body.decode()
        client_key = request.headers["x-client-pub-key"]
        self.last_client_key = client_key
        req = json.loads(body)
        last = req["messages"][-1]["content"]
        try:
            if self.codec.id == "nearai-v3":
                heard = e2ee_decrypt(last, self.enclave.secret.private_numbers().private_value.to_bytes(32, "big"), nearai_v3_request_aad(client_key, "messages[].content"))
            else:
                heard = e2ee_decrypt(last, self.enclave.secret.private_numbers().private_value.to_bytes(32, "big"))
        except ValueError:
            return httpx.Response(400, text="cannot open")
        reply_id = f"chatcmpl-{self.calls.chat}"
        full_key = client_key if len(client_key) == 130 else "04" + client_key

        def word(t: str) -> str:
            return t if self.options["plain"] else e2ee_encrypt(t, full_key)

        chunks: list[Any] = []
        if self.options["relay_tool"]:
            chunks.append({"id": reply_id, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]}}]})
        elif self.options["tool"]:
            chunks.append({"id": reply_id, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": word("read"), "arguments": word('{"path":"a.txt"}')}}]}}]})
        else:
            chunks.append({"id": reply_id, "choices": [{"index": 0, "delta": {"role": "assistant", "content": word(f"you said: {heard[-40:]}")}}]})
        chunks.append({"id": reply_id, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if self.options["tool"] else "stop"}]})
        if self.options["ids"] is not None:
            for chunk, chunk_id in zip(chunks, self.options["ids"]):
                chunk["id"] = chunk_id
        sse = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
        text = f"{req['model']}:{sha256_hex(body)}:{sha256_hex(sse)}"
        self.signatures[reply_id] = {"text": text, "signature": sign_eip191(text, self.rogue if self.options["rogue"] else self.enclave.secret)}
        if self.options["raw"] is not None:
            return httpx.Response(200, content=self.options["raw"], headers={"content-type": "text/event-stream"})
        if self.options["gzip"]:
            # Signed over the decoded text, sent compressed: never "exact".
            return httpx.Response(200, content=gzip.compress(sse.encode()), headers={"content-type": "text/event-stream", "content-encoding": "gzip"})
        sent = sse.replace("[DONE]", "[DONE]\n\n") if self.options["tamper"] else sse
        return httpx.Response(200, text=sent, headers={"content-type": "text/event-stream"})


__all__ = ["BASE", "DSTACK_V1", "NEARAI_V3", "FakeEnclave", "FakeProvider", "FakeServer", "facts_verifier", "os", "stub_verifiers"]
