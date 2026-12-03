"""The attested client for OpenAI-compatible chat completions (spec/SPEC.md §8-§10).

Per call it

1. attests (a fresh nonce every call, or a passing result younger than a TTL),
2. seals the request to the attested model enclave key (``e2ee``), or sends it over TLS
   pinned to the key the provider's gateway enclave attested (``tls-pinned-gateway``),
3. opens the reply, refusing anything in it that was not sealed to this request,
4. fetches the enclave's signature for the exchange and checks who signed it and what:

       exact   the signed hashes are of the very bytes we sent and received
       signer  an attested enclave signed for this reply id, but over bytes a relay re-serialized
       none    no signature, or not from an attested enclave

   and, by mode, holds the reply until that is known (``await``), checks it after handing
   it over (``background``), or skips it (``off``).

Use it directly (``chat_completions``, ``stream_chat_completions``) or hand
``client.transport()`` to ``httpx.AsyncClient(transport=...)``, e.g. for
``openai.AsyncOpenAI(base_url=provider.base_url, http_client=...)``.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, AsyncIterator, Callable, Literal, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from .attestor import Attestation, Attestor, ReplyReceipt, _now
from .crypto import recover_eip191_signer, sha256_hex
from .errors import TeeError
from .providers.base import Provider, Wire
from .sse import ReplyEvent, ReplyReader, canonical, dumps, read_reply, top_id
from .tls import pinned_client

__all__ = [
    "AttestedClient",
    "AttestedTransport",
    "Binding",
    "ReplyProof",
    "Stats",
    "aggregate_sse",
    "check_reply_signature",
]

Binding = Literal["exact", "signer", "none"]
SignatureMode = Literal["await", "background", "off"]
_RANK: dict[str, int] = {"none": 0, "signer": 1, "exact": 2}
DEFAULT_WAITS: tuple[float, ...] = (0.5, 1, 2, 3, 5, 8, 13)
DEFAULT_TTL = 600.0
# Headers that describe the caller's body or connection, not ours.
_DROP_REQUEST = {"content-length", "host", "transfer-encoding", "accept-encoding", "connection"}
_DROP_RESPONSE = {"content-length", "content-encoding", "transfer-encoding"}


@dataclass(frozen=True)
class ReplyProof:
    response_id: str | None
    binding: Binding
    request_hash: str
    response_hash: str
    detail: str
    signer: str | None = None


@dataclass
class Stats:
    exact: int = 0
    signer: int = 0
    none: int = 0


def aggregate_sse(sse: str) -> dict[str, Any]:
    """Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects."""
    events, _ = read_reply(sse)
    base: dict[str, Any] = {}
    choices: dict[int, dict[str, Any]] = {}
    usage: Any = None
    for event in events:
        if event.done or not isinstance(event.value, dict):
            continue
        value = dict(event.value)
        parts = value.pop("choices", None) or []
        u = value.pop("usage", None)
        base.update(value)
        if u:
            usage = u
        for part in parts:
            if not isinstance(part, dict):
                continue
            index = part.get("index") or 0
            c = choices.setdefault(index, {"content": "", "reasoning": "", "tool_calls": {}, "finish_reason": None})
            d = part.get("delta") or {}
            if isinstance(d.get("content"), str):
                c["content"] += d["content"]
            if isinstance(d.get("reasoning_content"), str):
                c["reasoning"] += d["reasoning_content"]
            for call in d.get("tool_calls") or []:
                i = call.get("index") or 0
                t = c["tool_calls"].setdefault(i, {"type": "function", "function": {"name": "", "arguments": ""}})
                if call.get("id"):
                    t["id"] = call["id"]
                fn = call.get("function") or {}
                t["function"]["name"] += fn.get("name") or ""
                t["function"]["arguments"] += fn.get("arguments") or ""
            if part.get("finish_reason"):
                c["finish_reason"] = part["finish_reason"]
    out: dict[str, Any] = {**base, "object": "chat.completion", "choices": []}
    for index, c in choices.items():
        message: dict[str, Any] = {"role": "assistant", "content": c["content"]}
        if c["reasoning"]:
            message["reasoning_content"] = c["reasoning"]
        if c["tool_calls"]:
            message["tool_calls"] = list(c["tool_calls"].values())
        out["choices"].append({"index": index, "message": message, "finish_reason": c["finish_reason"]})
    if usage:
        out["usage"] = usage
    return out


async def check_reply_signature(
    *,
    provider: Provider,
    model: str,
    attestation: Attestation,
    response_id: str,
    request_hash: str,
    response_hash: str,
    http: httpx.AsyncClient,
    waits: Sequence[float] = DEFAULT_WAITS,
) -> ReplyProof:
    """Fetch the enclave signature for one exchange and judge it. Never raises."""

    def proof(binding: Binding, detail: str, signer: str | None = None) -> ReplyProof:
        return ReplyProof(response_id, binding, request_hash, response_hash, detail, signer)

    last = "no signature"
    for attempt in range(len(waits) + 1):
        try:
            response = await http.get(provider.signature_url(model, response_id), headers={"accept": "application/json", **provider.headers})
            if 200 <= response.status_code < 300:
                body = response.json()
                text, signature = (body.get("text"), body.get("signature")) if isinstance(body, dict) else (None, None)
                error_code = body.get("error_code") if isinstance(body, dict) else None
                if isinstance(text, str) and text and isinstance(signature, str) and signature and not error_code:
                    try:
                        signer = recover_eip191_signer(text, signature).lower()
                    except ValueError:
                        return proof("none", "the signature is malformed")
                    enclave = next((e for e in attestation.trusted if e.signing_address.lower() == signer), None)
                    if enclave is None:
                        return proof("none", f"signer {signer} is not an attested enclave", signer)
                    if provider.signed_text(model, enclave.role, request_hash, response_hash).covers(text):
                        return proof("exact", f"the {enclave.role} enclave signed the hashes of the bytes exchanged", signer)
                    return proof("signer", f"the {enclave.role} enclave signed for this reply, over other bytes (signed …{text[-40:]})", signer)
                last = f"provider reported {error_code}" if error_code else "empty signature"
            else:
                last = f"HTTP {response.status_code}"
                if response.status_code not in (404, 429) and response.status_code < 500:
                    break
                if response.status_code == 429:
                    try:
                        wait = min(float(response.headers.get("retry-after") or 0), 30.0)
                    except ValueError:
                        wait = 0.0
                    if wait > 0:
                        await asyncio.sleep(wait)
        except (httpx.HTTPError, ValueError) as error:
            last = repr(error)
        if attempt >= len(waits):
            break
        await asyncio.sleep(waits[attempt])
    return proof("none", f"no signature could be had: {last}")


class _CheckedStream(httpx.AsyncByteStream):
    """Hands the reply over as it arrives and checks it once it has all been read."""

    def __init__(self, upstream: httpx.Response, done: Callable[[bytes | None], None]) -> None:
        self._upstream = upstream
        self._done = done
        self._chunks: list[bytes] = []
        self._finished = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._upstream.aiter_bytes():
            self._chunks.append(chunk)
            yield chunk
        if not self._finished:
            self._finished = True
            self._done(b"".join(self._chunks))

    async def aclose(self) -> None:
        if not self._finished:
            self._finished = True
            self._done(None)
        await self._upstream.aclose()


class _PassStream(httpx.AsyncByteStream):
    def __init__(self, upstream: httpx.Response) -> None:
        self._upstream = upstream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._upstream.aiter_bytes():
            yield chunk

    async def aclose(self) -> None:
        await self._upstream.aclose()


def _response_headers(upstream: httpx.Response, content_type: str | None = None) -> list[tuple[str, str]]:
    headers = [(k, v) for k, v in upstream.headers.items() if k.lower() not in _DROP_RESPONSE and not (content_type and k.lower() == "content-type")]
    if content_type:
        headers.append(("content-type", content_type))
    return headers


class AttestedClient:
    def __init__(
        self,
        attestor: Attestor,
        provider: Provider,
        *,
        wire: Wire | None = None,
        attest: Literal["per-call"] | float = DEFAULT_TTL,
        signatures: SignatureMode = "await",
        require: Literal["exact", "signer"] | None = None,
        on_unverified: Literal["stop", "warn"] = "stop",
        http: httpx.AsyncClient | None = None,
        pinned_client_factory: Callable[[str], httpx.AsyncClient] | None = None,
        signature_waits: Sequence[float] = DEFAULT_WAITS,
    ) -> None:
        """
        :param wire: ``e2ee`` (default when offered) or ``tls-pinned-gateway``.
        :param attest: ``"per-call"`` for a fresh attestation before every request, or a TTL in seconds (default 600).
        :param signatures: ``await`` (default: hold the reply until checked), ``background`` or ``off``.
        :param require: weakest binding accepted. Default ``exact`` where the provider preserves bytes, else ``signer``.
        :param on_unverified: background mode: ``stop`` latches this client shut on a failed check (default), ``warn`` only records it.
        :param http: client used for e2ee inference and signature fetches. Default: the attestor's.
        :param pinned_client_factory: tls-pinned-gateway: makes a client bound to an SPKI sha256. Default ``tls.pinned_client``.
        """
        self.attestor = attestor
        self.provider = provider
        self.wire: Wire = wire or ("e2ee" if "e2ee" in provider.wires else "tls-pinned-gateway")
        if self.wire not in provider.wires:
            raise TeeError("unsupported_request", f"{provider.id} does not offer the {self.wire} wire")
        if self.wire == "e2ee" and provider.e2ee is None:
            raise TeeError("unsupported_request", f"{provider.id} has no e2ee adapter")
        self.attest_mode = attest
        self.signatures = signatures
        self.require: Literal["exact", "signer"] = require or ("exact" if provider.bytes_preserved else "signer")
        self.on_unverified = on_unverified
        self._http = http
        self._pinned_factory = pinned_client_factory or pinned_client
        self._pinned: dict[str, httpx.AsyncClient] = {}
        self._waits = tuple(signature_waits)
        self._pending: set[asyncio.Task[Any]] = set()
        self._stopped: str | None = None
        self.stats = Stats()
        #: The proof for the most recent reply whose check finished.
        self.last: ReplyProof | None = None
        #: The attestation the most recent request was sent under.
        self.attestation: Attestation | None = None

    @property
    def http(self) -> httpx.AsyncClient:
        return self._http if self._http is not None else self.attestor.http

    # ---- attestation and judging ----

    async def _ensure(self, model: str) -> Attestation:
        if self._stopped is not None:
            raise TeeError("transport_stopped", f"stopped: {self._stopped}")
        if self.attest_mode == "per-call":
            attestation = await self.attestor.attest(self.provider, model)
        else:
            attestation = await self.attestor.attest_cached(self.provider, model, float(self.attest_mode))
        self.attestation = attestation
        return attestation

    def _record(self, model: str, p: ReplyProof) -> ReplyProof:
        self.last = p
        setattr(self.stats, p.binding, getattr(self.stats, p.binding) + 1)
        self.attestor.receipt(
            ReplyReceipt(
                at=_now(),
                ok=_RANK[p.binding] >= _RANK[self.require],
                provider=self.provider.id,
                model=model,
                binding=p.binding,
                detail=p.detail,
                response_id=p.response_id,
                signer=p.signer,
                request_hash=p.request_hash,
                response_hash=p.response_hash,
            )
        )
        return p

    async def _judge(self, model: str, attestation: Attestation, response_id: str | None, request_hash: str, response_hash: str) -> ReplyProof:
        if not response_id:
            return self._record(model, ReplyProof(None, "none", request_hash, response_hash, "the reply carried no id to check its signature by"))
        return self._record(
            model,
            await check_reply_signature(
                provider=self.provider,
                model=model,
                attestation=attestation,
                response_id=response_id,
                request_hash=request_hash,
                response_hash=response_hash,
                http=self.http,
                waits=self._waits,
            ),
        )

    def _refuse(self, p: ReplyProof) -> TeeError:
        # A reply that fails its check means the cached attestation should not be trusted to keep going.
        self.attestor.invalidate(self.provider)
        return TeeError(
            "signature_unavailable" if p.binding == "none" else "signature_mismatch",
            f"The reply was not shown to be the attested enclave's answer to this request ({p.binding}, needed {self.require}): {p.detail}",
        )

    def _afterwards(self, run: Any) -> None:
        async def track() -> None:
            p: ReplyProof = await run
            if _RANK[p.binding] < _RANK[self.require] and self.on_unverified == "stop":
                self._stopped = p.detail

        task = asyncio.ensure_future(track())
        self._pending.add(task)
        task.add_done_callback(self._pending.discard)

    async def settle(self) -> Stats:
        """Wait for background checks; returns the totals."""
        while self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)
        return Stats(self.stats.exact, self.stats.signer, self.stats.none)

    # ---- the request ----

    def _check_url(self, url: str) -> None:
        target, base = urlsplit(url), urlsplit(self.provider.base_url)
        if (target.scheme, target.netloc) != (base.scheme, base.netloc) or not target.path.startswith(base.path):
            raise TeeError("unsupported_request", f"{target.scheme}://{target.netloc}{target.path} is not under the attested provider's {self.provider.base_url}")
        if not target.path.endswith("/chat/completions"):
            raise TeeError("unsupported_request", f"only chat completions are carried, not {target.path}")

    async def send(self, url: str, body: bytes | str, headers: Mapping[str, str] | None = None) -> httpx.Response:
        """Carry one chat-completions request (JSON body) to ``url`` under the provider's base URL."""
        self._check_url(url)
        try:
            payload = json.loads(body)
        except ValueError:
            raise TeeError("unsupported_request", "the request body must be JSON text") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("model"), str):
            raise TeeError("unsupported_request", "the request names no model")
        model: str = payload["model"]
        wanted_stream = payload.get("stream") is True
        attestation = await self._ensure(model)

        out_headers: dict[str, str] = {k.lower(): v for k, v in (headers or {}).items() if k.lower() not in _DROP_REQUEST}
        out_headers["content-type"] = "application/json"
        out_headers["accept-encoding"] = "identity"
        for k, v in self.provider.headers.items():
            out_headers.setdefault(k.lower(), v)
        out_headers.update(self.provider.request_headers(self.wire))

        session = None
        codec = None
        client = self.http
        if self.wire == "e2ee":
            assert self.provider.e2ee is not None
            enclave = next((e for e in attestation.trusted if e.role == "model" and e.signing_public_key), None)
            if enclave is None or enclave.signing_public_key is None:
                raise TeeError("e2ee_failed", "no attested model enclave key to seal to")
            codec = self.provider.e2ee.codec
            sealed = codec.seal(payload, enclave.signing_public_key)
            session = sealed.session
            sent = dumps(sealed.body).encode()
            out_headers.update(self.provider.e2ee.headers(sealed.client_public_key, enclave.signing_public_key))
        else:
            spki = attestation.gateway.tls_spki_sha256 if attestation.gateway else None
            if not spki:
                raise TeeError("unsupported_request", "no TLS key observed in the gateway's attestation to pin to")
            client = self._pinned.get(spki) or self._pinned.setdefault(spki, self._pinned_factory(spki))
            sent = body.encode() if isinstance(body, str) else bytes(body)

        request_hash = sha256_hex(sent)
        request = client.build_request("POST", url, content=sent, headers=out_headers)
        upstream = await client.send(request, stream=True)
        if not 200 <= upstream.status_code < 300:
            content = await upstream.aread()
            await upstream.aclose()
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream), content=content, request=request)

        if session is not None and codec is not None:
            # A sealed reply is read whole: it is opened, checked and only then handed over.
            try:
                raw = await upstream.aread()
            finally:
                await upstream.aclose()
            response_hash = sha256_hex(raw)
            open_event = codec.opener(session)
            reader = ReplyReader()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                raise TeeError("reply_unsealed", "The reply was refused: it is not UTF-8 text.") from None
            events: list[ReplyEvent] = reader.feed(text, final=True)
            opened = "".join(canonical(e if e.done else ReplyEvent(False, open_event(e.value))) for e in events)
            reply_id = reader.id

            def out() -> httpx.Response:
                if wanted_stream:
                    return httpx.Response(upstream.status_code, headers=_response_headers(upstream, "text/event-stream"), content=opened.encode(), request=request)
                return httpx.Response(
                    upstream.status_code, headers=_response_headers(upstream, "application/json"), content=dumps(aggregate_sse(opened)).encode(), request=request
                )

            if self.signatures == "off":
                return out()
            if self.signatures == "background":
                self._afterwards(self._judge(model, attestation, reply_id, request_hash, response_hash))
                return out()
            p = await self._judge(model, attestation, reply_id, request_hash, response_hash)
            if _RANK[p.binding] < _RANK[self.require]:
                raise self._refuse(p)
            return out()

        is_json = "json" in upstream.headers.get("content-type", "")

        def reply_id_of(raw: bytes) -> str | None:
            text = raw.decode("utf-8", errors="replace")
            return top_id(json.loads(text)) if is_json else read_reply(text)[1]

        if self.signatures == "off":
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream), stream=_PassStream(upstream), request=request)
        if self.signatures == "await":
            try:
                raw = await upstream.aread()
            finally:
                await upstream.aclose()
            p = await self._judge(model, attestation, reply_id_of(raw), request_hash, sha256_hex(raw))
            if _RANK[p.binding] < _RANK[self.require]:
                raise self._refuse(p)
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream), content=raw, request=request)

        def done(raw: bytes | None) -> None:
            if raw is None:
                self._afterwards(_ready(self._record(model, ReplyProof(None, "none", request_hash, "", "the reply was closed before its end"))))
                return
            try:
                reply_id = reply_id_of(raw)
            except (ValueError, TeeError):
                reply_id = None
            self._afterwards(self._judge(model, attestation, reply_id, request_hash, sha256_hex(raw)))

        return httpx.Response(upstream.status_code, headers=_response_headers(upstream), stream=_CheckedStream(upstream, done), request=request)

    # ---- conveniences ----

    @property
    def chat_url(self) -> str:
        return f"{self.provider.base_url}/chat/completions"

    async def post_chat(self, body: Mapping[str, Any]) -> httpx.Response:
        return await self.send(self.chat_url, dumps(dict(body)))

    async def chat_completions(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """One non-streaming chat completion. Raises ``httpx.HTTPStatusError`` on a non-2xx reply."""
        if body.get("stream") is True:
            raise TeeError("unsupported_request", "use stream_chat_completions for stream=True")
        response = await self.post_chat(body)
        await response.aread()
        response.raise_for_status()
        reply: dict[str, Any] = response.json()
        return reply

    async def stream_chat_completions(self, body: Mapping[str, Any]) -> AsyncIterator[dict[str, Any]]:
        """Stream chat-completion chunks (already opened and, in ``await`` mode, already checked)."""
        response = await self.post_chat({**body, "stream": True})
        if not response.is_success:
            await response.aread()
            response.raise_for_status()
        reader = ReplyReader()
        try:
            async for text in response.aiter_text():
                for event in reader.feed(text):
                    if not event.done:
                        yield event.value
            for event in reader.feed("", final=True):
                if not event.done:
                    yield event.value
        finally:
            await response.aclose()

    def transport(self) -> AttestedTransport:
        return AttestedTransport(self)

    async def aclose(self) -> None:
        await self.settle()
        for client in self._pinned.values():
            await client.aclose()
        self._pinned.clear()


async def _ready(value: ReplyProof) -> ReplyProof:
    return value


class AttestedTransport(httpx.AsyncBaseTransport):
    """An httpx transport that carries chat completions through an ``AttestedClient``.

    Anything else (another path or host) is refused with ``unsupported_request``.
    """

    def __init__(self, client: AttestedClient) -> None:
        self.client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        return await self.client.send(str(request.url), body, dict(request.headers))

    async def aclose(self) -> None:
        await self.client.aclose()
