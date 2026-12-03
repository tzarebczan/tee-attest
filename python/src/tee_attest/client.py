"""The attested client for OpenAI-compatible chat completions (spec/SPEC.md §8-§10).

Per call it

1. attests (a fresh nonce every call, or a passing result younger than a TTL),
2. seals the request to the attested model enclave key (``e2ee``), or sends it over TLS
   pinned to the key the provider's gateway enclave attested (``tls-pinned-gateway``),
3. opens the reply, refusing anything in it that was not sealed to this request,
4. fetches the enclave's signature for the exchange and checks who signed it and what:

       exact   the signed hashes are of the very bytes we sent and received
       signer  an attested enclave key signed the returned text, which does not commit to our
               bytes; the relay chose the id and the endpoint, so this proves only that the
               key is alive, not that this reply came from it (never act on tool calls on it)
       none    no signature, or not from an attested enclave

   and, by mode, holds the reply until that is known (``await``), checks it after handing
   it over (``background``), or skips it (``off``).

Only ``POST {base path}/chat/completions`` on the provider's origin is carried, never
following a redirect. Options are validated when the client is built.

Use it directly (``chat_completions``, ``stream_chat_completions``) or hand
``client.transport()`` to ``httpx.AsyncClient(transport=...)``, e.g. for
``openai.AsyncOpenAI(base_url=provider.base_url, http_client=..., max_retries=0)``.
"""

from __future__ import annotations

import asyncio
import json
import math
import ssl
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Literal, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from .attestor import Attestation, Attestor, ReplyReceipt, _now
from .crypto import recover_eip191_signer, sha256_hex
from .errors import TeeError
from .providers.base import Provider, Wire
from .sse import ReplyEvent, ReplyReader, canonical, dumps, read_reply, top_id
from .tls import PIN_MISMATCH, TlsPinMismatch, pinned_client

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
_WIRES = ("e2ee", "tls-pinned-gateway")
_SIGNATURES = ("await", "background", "off")
_REQUIRES = ("exact", "signer")
_ON_UNVERIFIED = ("stop", "warn")
DEFAULT_WAITS: tuple[float, ...] = (0.5, 1, 2, 3, 5, 8, 13)
DEFAULT_TTL = 600.0
#: Background mode: how long reading a reply may take before its check ends as "incomplete".
DEFAULT_READ_DEADLINE = 120.0
# Headers that describe the caller's body or connection, not ours.
_DROP_REQUEST = {"content-length", "host", "transfer-encoding", "accept-encoding", "connection"}
# Raw bytes are handed over as received, so content-encoding stays and the caller's client decodes.
_DROP_RAW = {"content-length", "transfer-encoding"}
_DROP_NEW = {"content-length", "content-encoding", "transfer-encoding"}
# A transport failure surfaces as network_error, never as the native exception.
_TRANSPORT_ERRORS = (httpx.HTTPError, OSError, ssl.SSLError)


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


def _unsealed(why: str) -> TeeError:
    return TeeError("reply_unsealed", f"The reply was refused: {why}")


def _index(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _unsealed(f"an index {value!r} is not a non-negative integer.")
    return value


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str))
    return ""


def aggregate_sse(sse: str) -> dict[str, Any]:
    """Fold an SSE chat-completion stream into the one JSON object a non-streaming caller
    expects (spec §10): each event's ``choices[].delta`` or ``choices[].message`` contributes."""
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
        if not isinstance(parts, list):
            raise _unsealed("choices that are not an array.")
        for part in parts:
            if not isinstance(part, dict):
                continue
            c = choices.setdefault(
                _index(part.get("index")),
                {
                    "role": "assistant",
                    "content": "",
                    "reasoning_content": "",
                    "reasoning": "",
                    "refusal": "",
                    "tool_calls": {},
                    "function_call": None,
                    "audio": None,
                    "nearai_tool_result": None,
                    "finish_reason": None,
                },
            )
            for holder in (part.get("message"), part.get("delta")):
                if isinstance(holder, dict):
                    _fold(c, holder)
            if part.get("finish_reason") is not None:
                c["finish_reason"] = part["finish_reason"]
    out: dict[str, Any] = {**base, "object": "chat.completion", "choices": []}
    for index in sorted(choices):
        c = choices[index]
        message: dict[str, Any] = {"role": c["role"], "content": c["content"]}
        for key in ("reasoning_content", "reasoning", "refusal"):
            if c[key]:
                message[key] = c[key]
        if c["tool_calls"]:
            message["tool_calls"] = [c["tool_calls"][i] for i in sorted(c["tool_calls"])]
        for key in ("function_call", "audio", "nearai_tool_result"):
            if c[key] is not None:
                message[key] = c[key]
        out["choices"].append({"index": index, "message": message, "finish_reason": c["finish_reason"]})
    if usage:
        out["usage"] = usage
    return out


def _fold(c: dict[str, Any], d: Mapping[str, Any]) -> None:
    if isinstance(d.get("role"), str) and d["role"]:
        c["role"] = d["role"]
    c["content"] += _text_of(d.get("content"))
    for key in ("reasoning_content", "reasoning", "refusal"):
        if isinstance(d.get(key), str):
            c[key] += d[key]
    calls = d.get("tool_calls")
    for call in calls if isinstance(calls, list) else []:
        if not isinstance(call, dict):
            continue
        t = c["tool_calls"].setdefault(_index(call.get("index")), {"id": "", "type": "function", "function": {"name": "", "arguments": ""}})
        if isinstance(call.get("id"), str):
            t["id"] += call["id"]
        if isinstance(call.get("type"), str) and call["type"]:
            t["type"] = call["type"]
        fn: Mapping[str, Any] = call["function"] if isinstance(call.get("function"), dict) else {}
        t["function"]["name"] += fn.get("name") if isinstance(fn.get("name"), str) else ""
        t["function"]["arguments"] += fn.get("arguments") if isinstance(fn.get("arguments"), str) else ""
    fc = d.get("function_call")
    if isinstance(fc, dict):
        acc = c["function_call"] = c["function_call"] or {"name": "", "arguments": ""}
        acc["name"] += fc.get("name") if isinstance(fc.get("name"), str) else ""
        acc["arguments"] += fc.get("arguments") if isinstance(fc.get("arguments"), str) else ""
    audio = d.get("audio")
    if isinstance(audio, dict):
        acc = c["audio"] = c["audio"] or {"data": ""}
        if audio.get("id") is not None:
            acc["id"] = audio["id"]
        acc["data"] += audio.get("data") if isinstance(audio.get("data"), str) else ""
    if isinstance(d.get("nearai_tool_result"), dict):
        c["nearai_tool_result"] = dict(d["nearai_tool_result"])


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
            response = await http.get(
                provider.signature_url(model, response_id), headers={"accept": "application/json", **provider.headers}, follow_redirects=False
            )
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
                    return proof(
                        "signer",
                        f"an attested {enclave.role} key signed the returned text, which does not commit to these bytes; "
                        f"this reply is not shown to be its answer (signed …{text[-40:]})",
                        signer,
                    )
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
        except (*_TRANSPORT_ERRORS, ValueError) as error:
            last = repr(error)
        if attempt >= len(waits):
            break
        await asyncio.sleep(waits[attempt])
    return proof("none", f"no signature could be had: {last}")


def _network(error: BaseException) -> TeeError:
    """``network_error`` for a failed inference request, the original kept as the cause."""
    seen: BaseException | None = error
    while seen is not None:
        if isinstance(seen, TlsPinMismatch) or PIN_MISMATCH in str(seen):
            return TeeError(
                "network_error",
                f"{PIN_MISMATCH}: the server's TLS key is not the one the gateway attested; no request byte was sent",
                retryable=False,
                cause=error,
            )
        seen = seen.__cause__ or seen.__context__
    return TeeError("network_error", f"the inference request failed: {type(error).__name__}: {error}", retryable=True, cause=error)


def _compressed(upstream: httpx.Response) -> bool:
    return upstream.headers.get("content-encoding", "").strip().lower() not in ("", "identity")


def _response_headers(upstream: httpx.Response, content_type: str | None = None, *, raw: bool) -> list[tuple[str, str]]:
    drop = _DROP_RAW if raw else _DROP_NEW
    headers = [(k, v) for k, v in upstream.headers.items() if k.lower() not in drop and not (content_type and k.lower() == "content-type")]
    if content_type:
        headers.append(("content-type", content_type))
    return headers


def _raw(upstream: httpx.Response) -> AsyncIterator[bytes]:
    """The body's bytes exactly as received, never content-decoded. A transport that handed
    over its body already loaded (e.g. ``httpx.MockTransport``) is read from its stream."""
    if upstream.is_stream_consumed and isinstance(upstream.stream, httpx.AsyncByteStream):
        return upstream.stream.__aiter__()
    return upstream.aiter_raw()


async def _read_raw(upstream: httpx.Response) -> bytes:
    """The body exactly as received: no content decoding (hashes are over wire bytes)."""
    chunks: list[bytes] = []
    try:
        async for chunk in _raw(upstream):
            chunks.append(chunk)
    except _TRANSPORT_ERRORS as error:
        raise _network(error) from error
    finally:
        await upstream.aclose()
    return b"".join(chunks)


@dataclass
class _Check:
    """A background check, tracked from dispatch until its verdict."""

    slot: asyncio.Future[Any]
    deadline_at: float
    on_expire: list[Callable[[], Any]] = field(default_factory=list)

    def resolve(self, outcome: Any) -> None:
        if not self.slot.done():
            self.slot.set_result(outcome)

    def remaining(self) -> float:
        return max(0.0, self.deadline_at - asyncio.get_running_loop().time())


class _CheckedStream(httpx.AsyncByteStream):
    """Hands the reply over as it arrives (raw bytes) and checks it once it has all been read.
    Closed early, it reads the rest itself, within the deadline, so the check still runs."""

    def __init__(self, upstream: httpx.Response, check: _Check, done: Callable[[bytes], Any]) -> None:
        self._upstream = upstream
        self._check = check
        self._done = done
        self._chunks: list[bytes] = []
        self._finished = False
        self._iterator: AsyncIterator[bytes] | None = None
        self._drain: asyncio.Task[None] | None = None
        check.on_expire.append(self._expire)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self._iterator = _raw(self._upstream)
        try:
            async for chunk in self._iterator:
                self._chunks.append(chunk)
                yield chunk
        except _TRANSPORT_ERRORS as error:
            self._finish_with(ReplyProof(None, "none", "", "", f"the reply broke off: {type(error).__name__}"))
            raise _network(error) from error
        self._finish(b"".join(self._chunks))

    def _finish(self, raw: bytes) -> None:
        if not self._finished:
            self._finished = True
            self._check.resolve(self._done(raw))

    def _finish_with(self, outcome: Any) -> None:
        if not self._finished:
            self._finished = True
            self._check.resolve(outcome)

    async def _read_rest(self) -> None:
        try:
            async for chunk in self._iterator if self._iterator is not None else _raw(self._upstream):
                self._chunks.append(chunk)
            self._finish(b"".join(self._chunks))
        except Exception as error:  # a broken remainder is a failed check, not an exception
            self._finish_with(ReplyProof(None, "none", "", "", f"the reply broke off: {type(error).__name__}"))
        finally:
            await self._upstream.aclose()

    def _expire(self) -> None:
        if self._drain is not None:
            self._drain.cancel()

    async def aclose(self) -> None:
        if self._finished:
            await self._upstream.aclose()
            return
        # The caller stopped reading: read the remainder ourselves so the check still runs.
        self._drain = asyncio.ensure_future(self._read_rest())


class _PassStream(httpx.AsyncByteStream):
    def __init__(self, upstream: httpx.Response) -> None:
        self._upstream = upstream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in _raw(self._upstream):
                yield chunk
        except _TRANSPORT_ERRORS as error:
            raise _network(error) from error

    async def aclose(self) -> None:
        await self._upstream.aclose()


def _port(url: Any) -> int | None:
    try:
        port: int | None = url.port
    except ValueError:
        return -1
    return port if port is not None else {"https": 443, "http": 80}.get(url.scheme.lower())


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
        read_deadline: float = DEFAULT_READ_DEADLINE,
    ) -> None:
        """
        :param wire: ``e2ee`` (default when offered) or ``tls-pinned-gateway`` (needs an ``https`` base URL).
        :param attest: ``"per-call"`` for a fresh attestation before every request, or a TTL in
            seconds (default 600: one attestation is reused for 10 minutes; 0: no reuse).
        :param signatures: ``await`` (default: hold the reply until checked), ``background`` or ``off``.
        :param require: weakest binding accepted: ``exact`` (default, every provider) or ``signer``.
        :param on_unverified: background mode: ``stop`` latches this client shut on a failed check (default), ``warn`` only records it.
        :param http: client used for e2ee inference and signature fetches. Default: the attestor's.
        :param pinned_client_factory: tls-pinned-gateway: makes a client bound to an SPKI sha256. Default ``tls.pinned_client``.
        :param signature_waits: seconds between signature polls.
        :param read_deadline: background mode: seconds from dispatch for the reply to be read before its check ends ``none`` ("incomplete").

        Every option is validated here; a bad value is ``TeeError('unsupported_request')``.
        """
        self.attestor = attestor
        self.provider = provider
        if wire is not None and wire not in _WIRES:
            raise TeeError("unsupported_request", f"wire must be one of {', '.join(_WIRES)}, not {wire!r}")
        self.wire: Wire = wire or ("e2ee" if "e2ee" in provider.wires else "tls-pinned-gateway")
        if self.wire not in provider.wires:
            raise TeeError("unsupported_request", f"{provider.id} does not offer the {self.wire} wire")
        if self.wire == "e2ee" and provider.e2ee is None:
            raise TeeError("unsupported_request", f"{provider.id} has no e2ee adapter")
        if self.wire == "tls-pinned-gateway":
            self._require_https()
        if attest != "per-call" and (isinstance(attest, bool) or not isinstance(attest, (int, float)) or math.isnan(attest) or attest < 0):
            raise TeeError("unsupported_request", f'attest must be "per-call" or a TTL in seconds >= 0, not {attest!r}')
        if signatures not in _SIGNATURES:
            raise TeeError("unsupported_request", f"signatures must be one of {', '.join(_SIGNATURES)}, not {signatures!r}")
        if require is not None and require not in _REQUIRES:
            raise TeeError("unsupported_request", f"require must be one of {', '.join(_REQUIRES)}, not {require!r}")
        if on_unverified not in _ON_UNVERIFIED:
            raise TeeError("unsupported_request", f"on_unverified must be one of {', '.join(_ON_UNVERIFIED)}, not {on_unverified!r}")
        waits = tuple(signature_waits)
        if any(isinstance(w, bool) or not isinstance(w, (int, float)) or not w >= 0 for w in waits):
            raise TeeError("unsupported_request", "signature_waits are seconds >= 0")
        if isinstance(read_deadline, bool) or not isinstance(read_deadline, (int, float)) or not read_deadline > 0:
            raise TeeError("unsupported_request", "read_deadline is seconds > 0")
        self.attest_mode: Literal["per-call"] | float = attest
        self.signatures: SignatureMode = signatures
        self.require: Literal["exact", "signer"] = require or "exact"
        self.on_unverified: Literal["stop", "warn"] = on_unverified
        self._http = http
        self._pinned_factory = pinned_client_factory or pinned_client
        self._pinned: dict[str, httpx.AsyncClient] = {}
        self._waits = waits
        self._read_deadline = float(read_deadline)
        self._pending: set[asyncio.Task[Any]] = set()
        self._stopped: str | None = None
        self.stats = Stats()
        #: Diagnostic: the proof for the most recent reply whose check finished (concurrent calls overwrite it).
        self.last: ReplyProof | None = None
        #: Diagnostic: the attestation the most recent request was sent under.
        self.attestation: Attestation | None = None

    @property
    def http(self) -> httpx.AsyncClient:
        return self._http if self._http is not None else self.attestor.http

    def _require_https(self) -> None:
        if urlsplit(self.provider.base_url).scheme.lower() != "https":
            raise TeeError("unsupported_request", f"tls-pinned-gateway needs an https provider URL, not {self.provider.base_url}")

    # ---- attestation and judging ----

    def _admit(self) -> None:
        if self._stopped is not None:
            raise TeeError("transport_stopped", f"stopped: {self._stopped}")

    async def _ensure(self, model: str) -> Attestation:
        self._admit()
        pin_tls = self.wire == "tls-pinned-gateway"
        if self.attest_mode == "per-call":
            attestation = await self.attestor.attest(self.provider, model, observe_tls=pin_tls)
        else:
            attestation = await self.attestor.attest_cached(self.provider, model, float(self.attest_mode), observe_tls=pin_tls)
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
            return self._record(
                model, ReplyProof(None, "none", request_hash, response_hash, "the reply carried no single non-empty id to check its signature by")
            )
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

    def _track(self, model: str, attestation: Attestation, request_hash: str) -> _Check:
        """Register a background check at dispatch. Resolve it with ``None`` (nothing to check),
        a ``ReplyProof`` (already decided) or ``(reply_id, response_hash)`` (to be judged)."""
        loop = asyncio.get_running_loop()
        check = _Check(loop.create_future(), loop.time() + self._read_deadline)

        async def run() -> None:
            try:
                outcome = await asyncio.wait_for(asyncio.shield(check.slot), check.remaining())
            except asyncio.TimeoutError:
                for expire in check.on_expire:
                    expire()
                outcome = ReplyProof(None, "none", request_hash, "", f"incomplete: the reply was not read within {self._read_deadline:g} s")
            if outcome is None:
                return
            if isinstance(outcome, ReplyProof):
                p = self._record(model, ReplyProof(outcome.response_id, outcome.binding, request_hash, outcome.response_hash, outcome.detail))
            else:
                p = await self._judge(model, attestation, outcome[0], request_hash, outcome[1])
            if _RANK[p.binding] < _RANK[self.require]:
                self.attestor.invalidate(self.provider)
                if self.on_unverified == "stop":
                    self._stopped = p.detail

        task = asyncio.ensure_future(run())
        self._pending.add(task)
        task.add_done_callback(self._pending.discard)
        return check

    async def settle(self) -> Stats:
        """Wait for every background check, including ones registered while waiting; returns the totals."""
        while self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)
        return Stats(self.stats.exact, self.stats.signer, self.stats.none)

    # ---- the request ----

    def _check_url(self, url: str) -> None:
        target, base = urlsplit(url), urlsplit(self.provider.base_url)
        expected = base.path.rstrip("/") + "/chat/completions"
        same_origin = (
            target.scheme.lower() == base.scheme.lower()
            and (target.hostname or "") == (base.hostname or "")
            and _port(target) == _port(base)
            and target.username is None
            and target.password is None
        )
        if not same_origin:
            raise TeeError("unsupported_request", f"{target.scheme}://{target.netloc}{target.path} is not on the attested provider's origin ({self.provider.base_url})")
        if target.path != expected or target.query or target.fragment:
            raise TeeError("unsupported_request", f"only POST {expected} is carried, not {target.path}{'?' + target.query if target.query else ''}")

    async def send(
        self,
        url: str,
        body: bytes | str,
        headers: Mapping[str, str] | None = None,
        *,
        method: str = "POST",
        extensions: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        """Carry one chat-completions request (JSON body): ``POST {base path}/chat/completions``."""
        if method.upper() != "POST":
            raise TeeError("unsupported_request", f"only POST is carried, not {method}")
        self._check_url(url)
        try:
            payload = json.loads(body)
        except ValueError:
            raise TeeError("unsupported_request", "the request body must be JSON text") from None
        if not isinstance(payload, dict) or not isinstance(payload.get("model"), str):
            raise TeeError("unsupported_request", "the request names no model")
        model: str = payload["model"]
        wanted_stream = payload.get("stream") is True
        if self.wire == "e2ee":
            assert self.provider.e2ee is not None
            self.provider.e2ee.codec.validate(payload)  # refused shapes send nothing, not even an attestation
        else:
            self._require_https()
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
        timeout = (extensions or {}).get("timeout")
        request = client.build_request("POST", url, content=sent, headers=out_headers, extensions={"timeout": timeout} if timeout else None)
        # The latch is checked again immediately before dispatch.
        self._admit()
        check = self._track(model, attestation, request_hash) if self.signatures == "background" else None
        try:
            upstream = await client.send(request, stream=True, follow_redirects=False)
        except _TRANSPORT_ERRORS as error:
            if check is not None:
                check.resolve(None)
            raise _network(error) from error
        except BaseException:
            if check is not None:
                check.resolve(None)
            raise
        try:
            return await self._receive(model, attestation, request, upstream, request_hash, session, codec, wanted_stream, check)
        except BaseException as error:
            if check is not None:
                check.resolve(ReplyProof(None, "none", request_hash, "", f"the reply was refused: {error}") if isinstance(error, TeeError) else None)
            raise

    async def _receive(
        self,
        model: str,
        attestation: Attestation,
        request: httpx.Request,
        upstream: httpx.Response,
        request_hash: str,
        session: Any,
        codec: Any,
        wanted_stream: bool,
        check: _Check | None,
    ) -> httpx.Response:
        if not 200 <= upstream.status_code < 300:
            content = await _read_raw(upstream)
            if check is not None:
                check.resolve(None)  # an HTTP error is the caller's to see; there is no reply to check
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream, raw=True), content=content, request=request)

        compressed = _compressed(upstream)
        if session is not None and codec is not None:
            # A sealed reply is read whole: it is opened, checked and only then handed over.
            raw = await _read_raw(upstream)
            response_hash = sha256_hex(raw)
            data = raw
            if compressed:
                try:
                    data = httpx.Response(200, headers={"content-encoding": upstream.headers["content-encoding"]}, content=raw).content
                except httpx.DecodingError:
                    raise _unsealed("its content encoding could not be decoded.") from None
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                raise _unsealed("it is not UTF-8 text.") from None
            open_event = codec.opener(session)
            reader = ReplyReader()
            events: list[ReplyEvent] = reader.feed(text, final=True)
            opened = "".join(canonical(e if e.done else ReplyEvent(False, open_event(e.value))) for e in events)
            reply_id = reader.id

            def out() -> httpx.Response:
                if wanted_stream:
                    return httpx.Response(
                        upstream.status_code, headers=_response_headers(upstream, "text/event-stream", raw=False), content=opened.encode(), request=request
                    )
                return httpx.Response(
                    upstream.status_code,
                    headers=_response_headers(upstream, "application/json", raw=False),
                    content=dumps(aggregate_sse(opened)).encode(),
                    request=request,
                )

            if self.signatures == "off":
                return out()
            decided = ReplyProof(reply_id, "none", request_hash, response_hash, "compressed reply: its bytes cannot be hashed as signed") if compressed else None
            if check is not None:
                check.resolve(decided or (reply_id, response_hash))
                return out()
            p = self._record(model, decided) if decided else await self._judge(model, attestation, reply_id, request_hash, response_hash)
            if _RANK[p.binding] < _RANK[self.require]:
                raise self._refuse(p)
            return out()

        is_json = "json" in upstream.headers.get("content-type", "")

        def outcome(raw: bytes) -> Any:
            response_hash = sha256_hex(raw)
            if compressed:
                return ReplyProof(None, "none", request_hash, response_hash, "compressed reply: its bytes cannot be hashed as signed")
            try:
                text = raw.decode("utf-8")
                reply_id = top_id(json.loads(text)) if is_json else _sse_id(text)
            except (ValueError, TeeError):
                reply_id = None
            return (reply_id, response_hash)

        if self.signatures == "off":
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream, raw=True), stream=_PassStream(upstream), request=request)
        if self.signatures == "await":
            raw = await _read_raw(upstream)
            o = outcome(raw)
            p = self._record(model, o) if isinstance(o, ReplyProof) else await self._judge(model, attestation, o[0], request_hash, o[1])
            if _RANK[p.binding] < _RANK[self.require]:
                raise self._refuse(p)
            return httpx.Response(upstream.status_code, headers=_response_headers(upstream, raw=True), content=raw, request=request)
        assert check is not None
        return httpx.Response(
            upstream.status_code, headers=_response_headers(upstream, raw=True), stream=_CheckedStream(upstream, check, outcome), request=request
        )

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
        """Stream chat-completion chunks (already opened and, in ``await`` mode, already checked).
        E2EE replies are buffered: the first chunk arrives once the whole reply was opened."""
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

    def __repr__(self) -> str:
        return f"AttestedClient(provider={self.provider!r}, wire={self.wire!r}, signatures={self.signatures!r}, require={self.require!r})"


def _sse_id(text: str) -> str | None:
    reader = ReplyReader()
    reader.feed(text, final=True)
    return reader.id


class AttestedTransport(httpx.AsyncBaseTransport):
    """An httpx transport that carries chat completions through an ``AttestedClient``.

    Anything else (another method, path or host) is refused with ``unsupported_request``.
    """

    def __init__(self, client: AttestedClient) -> None:
        self.client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        return await self.client.send(str(request.url), body, dict(request.headers), method=request.method, extensions=request.extensions)

    async def aclose(self) -> None:
        await self.client.aclose()
