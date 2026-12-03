"""Field encryption codecs for dstack inference enclaves (spec/SPEC.md §8).

Both use the same envelope (``crypto``); they differ in which fields are sealed and whether
each field is bound to its place by associated data.

    dstack-v1   Venice. Message ``content`` only, no associated data. Tool definitions and
                calls would travel readable, and this implementation has no tools-in-text
                shim, so requests carrying tools are refused, as are tool calls in a reply.
    nearai-v3   NEAR AI Cloud (x-encryption-version: 3). Every text field, tool definitions
                and tool calls included, each bound to the client key and its field path by
                AES-GCM associated data.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any, Callable, Literal, Protocol

from .crypto import E2eeSession, e2ee_decrypt, e2ee_encrypt, looks_encrypted, new_e2ee_session
from .errors import TeeError
from .sse import asks_for_tool

__all__ = ["DSTACK_V1", "NEARAI_V3", "E2eeCodec", "SealedRequest", "nearai_v3_request_aad"]

Json = dict[str, Any]
Opener = Callable[[Any], Any]


@dataclass(frozen=True)
class SealedRequest:
    body: Json
    session: E2eeSession
    #: The client key as this codec's headers spell it.
    client_public_key: str


class E2eeCodec(Protocol):
    @property
    def id(self) -> Literal["dstack-v1", "nearai-v3"]: ...

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest: ...

    def opener(self, session: E2eeSession) -> Opener:
        """A reply opener for one request: takes each SSE event's JSON, returns it opened.
        Raises ``reply_unsealed`` on anything unsealed, ``e2ee_failed`` on a bad seal."""
        ...


def _unsealed(what: str) -> TeeError:
    return TeeError("reply_unsealed", f"The reply carried {what}, so it was refused.")


def _open(value: Any, session: E2eeSession, aad: bytes | None = None) -> str:
    if value == "":
        return ""
    if not looks_encrypted(value):
        raise _unsealed("text that was not sealed to this request")
    try:
        return e2ee_decrypt(value, session, aad)
    except ValueError as error:
        raise TeeError("e2ee_failed", "A reply field did not decrypt under this request's key.") from error


def _choices(value: Any) -> list[Json]:
    choices = value.get("choices") if isinstance(value, dict) else None
    return [c for c in choices if isinstance(c, dict)] if isinstance(choices, list) else []


# ---------- dstack-v1 (Venice) ----------

_V1_WORDS = ("content", "reasoning_content", "reasoning", "refusal")


class _DstackV1:
    id: Literal["dstack-v1"] = "dstack-v1"

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest:
        body = copy.deepcopy(payload)
        if body.get("tools") or body.get("functions") or isinstance(body.get("tool_choice"), dict) or isinstance(body.get("function_call"), dict):
            raise TeeError(
                "unsupported_request",
                "dstack-v1 cannot seal tool definitions, and this implementation has no tools-in-text shim; "
                "send tools over a codec that seals them (nearai-v3) or leave them out",
            )
        messages = body.get("messages") or []
        for message in messages:
            if not isinstance(message, dict):
                raise TeeError("unsupported_request", "a message is not an object")
            if message.get("tool_calls") or message.get("function_call"):
                raise TeeError("unsupported_request", "dstack-v1 cannot seal tool calls in messages")
            for dropped in ("reasoning_content", "reasoning", "reasoning_details"):
                message.pop(dropped, None)
            content = message.get("content")
            if content is None:
                continue
            if isinstance(content, str):
                text = content
            elif isinstance(content, list):
                pieces = []
                for part in content:
                    kind = part.get("type") if isinstance(part, dict) else None
                    if kind and kind != "text":
                        raise TeeError("unsupported_request", f"a {kind} message part cannot be sealed on this wire")
                    text_part = part.get("text") if isinstance(part, dict) else None
                    pieces.append(text_part if isinstance(text_part, str) else "")
                text = "\n".join(pieces)
            else:
                raise TeeError("unsupported_request", "a message content is neither text nor parts")
            message["content"] = e2ee_encrypt(text, model_public_key)
        body["stream"] = True
        session = new_e2ee_session()
        return SealedRequest(body, session, session.public_key_hex)

    def opener(self, session: E2eeSession) -> Opener:
        def open_event(value: Any) -> Any:
            # Only the model's sealed text is the model's; a tool call the relay wrote is not.
            if asks_for_tool(value):
                raise _unsealed("a tool call outside the sealed text")
            for choice in _choices(value):
                for holder in (choice.get("delta"), choice.get("message")):
                    if not isinstance(holder, dict):
                        continue
                    for word in _V1_WORDS:
                        if holder.get(word) is not None:
                            holder[word] = _open(holder[word], session)
            return value

        return open_event


# ---------- nearai-v3 (NEAR AI Cloud) ----------

_V3_REQUEST_AAD = b"nearai-e2ee-request-v3"


def nearai_v3_request_aad(client_public_key_hex: str, label: str) -> bytes:
    """``utf8("nearai-e2ee-request-v3") || 0x01 || client(04||x||y) || 0x00 || utf8(label)``."""
    client = client_public_key_hex if len(client_public_key_hex) == 130 else "04" + client_public_key_hex
    return _V3_REQUEST_AAD + b"\x01" + bytes.fromhex(client) + b"\x00" + label.encode()


class _NearaiV3:
    id: Literal["nearai-v3"] = "nearai-v3"

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest:
        session = new_e2ee_session()

        def seal(text: str, label: str) -> str:
            # The request AAD binds every field to the key the reply will be sealed to.
            return e2ee_encrypt(text, model_public_key, nearai_v3_request_aad(session.public_key_hex, label))

        def seal_field(o: Any, field: str, label: str) -> None:
            if isinstance(o, dict) and isinstance(o.get(field), str):
                o[field] = seal(o[field], label)

        def seal_call(fn: Any, path: str, args: bool) -> None:
            seal_field(fn, "name", f"{path}.name")
            if args:
                seal_field(fn, "arguments", f"{path}.arguments")

        body = copy.deepcopy(payload)
        for m in body.get("messages") or []:
            if not isinstance(m, dict):
                continue
            if isinstance(m.get("content"), str):
                m["content"] = seal(m["content"], "messages[].content")
            elif isinstance(m.get("content"), list):
                m["content"] = seal(json.dumps(m["content"], separators=(",", ":"), ensure_ascii=False), "messages[].content")
            for f in ("reasoning_content", "reasoning", "name", "refusal"):
                seal_field(m, f, f"messages[].{f}")
            m.pop("reasoning_details", None)
            if isinstance(m.get("audio"), dict):
                seal_field(m["audio"], "data", "messages[].audio.data")
            for call in m.get("tool_calls") or []:
                if isinstance(call, dict) and isinstance(call.get("function"), dict):
                    seal_call(call["function"], "messages[].tool_calls[].function", True)
            if isinstance(m.get("function_call"), dict):
                seal_call(m["function_call"], "messages[].function_call", True)
        for tool in body.get("tools") or []:
            fn = tool.get("function") if isinstance(tool, dict) else None
            if not isinstance(fn, dict):
                continue
            seal_field(fn, "name", "tools[].function.name")
            seal_field(fn, "description", "tools[].function.description")
            if "parameters" in fn and fn["parameters"] is not None:
                fn["parameters"] = seal(json.dumps(fn["parameters"], separators=(",", ":"), ensure_ascii=False), "tools[].function.parameters")
        choice = body.get("tool_choice")
        if isinstance(choice, dict) and isinstance(choice.get("function"), dict):
            seal_field(choice["function"], "name", "tool_choice.function.name")
        if isinstance(body.get("function_call"), dict):
            seal_call(body["function_call"], "function_call", False)
        body["stream"] = True
        return SealedRequest(body, session, session.public_key_hex[2:])

    def opener(self, session: E2eeSession) -> Opener:
        def open_fields(o: Any, fields: tuple[str, ...]) -> None:
            if not isinstance(o, dict):
                return
            for f in fields:
                if o.get(f) is not None:
                    o[f] = _open(o[f], session)

        def open_message(m: Json) -> None:
            if isinstance(m.get("content"), list):
                for part in m["content"]:
                    open_fields(part, ("text",))
            else:
                open_fields(m, ("content",))
            open_fields(m, ("reasoning_content", "reasoning", "refusal"))
            open_fields(m.get("audio"), ("data",))
            for call in m.get("tool_calls") or []:
                if isinstance(call, dict):
                    open_fields(call.get("function"), ("name", "arguments"))
            open_fields(m.get("function_call"), ("name", "arguments"))
            open_fields(m.get("nearai_tool_result"), ("output",))

        def open_event(value: Any) -> Any:
            for choice in _choices(value):
                for holder in (choice.get("message"), choice.get("delta")):
                    if isinstance(holder, dict):
                        open_message(holder)
            return value

        return open_event


DSTACK_V1: E2eeCodec = _DstackV1()
NEARAI_V3: E2eeCodec = _NearaiV3()
