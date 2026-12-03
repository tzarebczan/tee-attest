"""Field encryption codecs for dstack inference enclaves (spec/SPEC.md §8).

Both use the same envelope (``crypto``); they differ in which fields are sealed and whether
each field is bound to its place by associated data.

    dstack-v1   Venice. Message ``content`` only, no associated data. Tool definitions and
                calls would travel readable, and this implementation has no tools-in-text
                shim, so requests carrying tools are refused, as are tool calls in a reply.
                The reply key travels in a header the enclave does not authenticate (spec §13).
    nearai-v3   NEAR AI Cloud (x-encryption-version: 3). The fields listed in spec §8.3, tool
                definitions and tool calls included, each bound to the client key and its
                field path by AES-GCM associated data. Model and sampling fields stay visible.

Each codec carries only the request shape its spec section lists; anything else is refused
with ``unsupported_request`` before anything is sent, so no field travels readable by accident.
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

    def validate(self, payload: Any) -> None:
        """Refuse (``unsupported_request``, naming the field) any request shape this codec
        cannot carry sealed. Called before anything is sent."""
        ...

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest: ...

    def opener(self, session: E2eeSession) -> Opener:
        """A reply opener for one request: takes each SSE event's JSON, returns it opened.
        Raises ``reply_unsealed`` on anything unsealed or wrong-shaped, ``e2ee_failed`` on a bad seal."""
        ...


def _unsealed(what: str) -> TeeError:
    return TeeError("reply_unsealed", f"The reply carried {what}, so it was refused.")


def _refuse(path: str, why: str) -> TeeError:
    return TeeError("unsupported_request", f"{path}: {why}; the request was refused before anything was sent")


def _open(value: Any, session: E2eeSession, aad: bytes | None = None) -> str:
    if value == "":
        return ""
    if not looks_encrypted(value):
        raise _unsealed("text that was not sealed to this request")
    try:
        return e2ee_decrypt(value, session, aad)
    except ValueError as error:
        raise TeeError("e2ee_failed", "A reply field did not decrypt under this request's key.") from error


def _holders(value: Any) -> list[Json]:
    """Every ``choices[].delta`` and ``choices[].message`` of one event, shape-checked."""
    if not isinstance(value, dict):
        raise _unsealed("an event that is not a JSON object")
    choices = value.get("choices")
    if choices is None:
        return []
    if not isinstance(choices, list):
        raise _unsealed("choices that are not an array")
    holders: list[Json] = []
    for choice in choices:
        if not isinstance(choice, dict):
            raise _unsealed("a choice that is not an object")
        for key in ("delta", "message"):
            holder = choice.get(key)
            if holder is None:
                continue
            if not isinstance(holder, dict):
                raise _unsealed(f"a choice {key} that is not an object")
            holders.append(holder)
    return holders


# ---------- request shapes (spec §8.2, §8.3) ----------

_COMMON_TOP = frozenset(
    {
        "model",
        "messages",
        "stream",
        "stream_options",
        "temperature",
        "top_p",
        "max_tokens",
        "max_completion_tokens",
        "n",
        "stop",
        "seed",
        "presence_penalty",
        "frequency_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "user",
        "reasoning_effort",
        "response_format",
    }
)
_V3_TOP = _COMMON_TOP | {"tools", "tool_choice", "parallel_tool_calls", "function_call"}
_V1_ROLES = frozenset({"system", "developer", "user", "assistant"})
_V1_MESSAGE_KEYS = frozenset({"role", "content", "reasoning_content", "reasoning", "reasoning_details"})
_V3_ROLES = _V1_ROLES | {"tool", "function"}
_V3_MESSAGE_KEYS = frozenset(
    {"role", "content", "name", "refusal", "reasoning_content", "reasoning", "audio", "tool_calls", "tool_call_id", "function_call"}
)


def _only(value: Json, allowed: frozenset[str] | set[str], path: str) -> None:
    for key in value:
        if key not in allowed:
            raise _refuse(f"{path}.{key}" if path else key, "not a field this wire carries")


def _string_or_none(value: Json, key: str, path: str) -> None:
    if value.get(key) is not None and not isinstance(value[key], str):
        raise _refuse(f"{path}.{key}", "must be a string")


def _check_common(payload: Any, top: frozenset[str], roles: frozenset[str], message_keys: frozenset[str]) -> list[Json]:
    if not isinstance(payload, dict):
        raise _refuse("body", "the request is not a JSON object")
    _only(payload, top, "")
    if not isinstance(payload.get("model"), str) or not payload["model"]:
        raise _refuse("model", "must be a non-empty string")
    format_ = payload.get("response_format")
    if format_ is not None and not (isinstance(format_, dict) and set(format_) == {"type"} and format_["type"] in ("text", "json_object")):
        raise _refuse("response_format", 'only {"type": "text"} or {"type": "json_object"} (a json_schema would travel readable)')
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        raise _refuse("messages", "must be a non-empty array")
    for i, message in enumerate(messages):
        path = f"messages[{i}]"
        if not isinstance(message, dict):
            raise _refuse(path, "is not an object")
        _only(message, message_keys, path)
        if message.get("role") not in roles:
            raise _refuse(f"{path}.role", f"must be one of {', '.join(sorted(roles))}")
    return messages


def _v1_text(content: Any, path: str) -> str | None:
    if content is None or isinstance(content, str):
        return content
    if not isinstance(content, list):
        raise _refuse(path, "is neither text nor an array of text parts")
    pieces: list[str] = []
    for j, part in enumerate(content):
        if not isinstance(part, dict) or part.get("type", "text") != "text" or not isinstance(part.get("text"), str):
            raise _refuse(f"{path}[{j}]", "only text parts can be sealed on this wire")
        _only(part, {"type", "text"}, f"{path}[{j}]")
        pieces.append(part["text"])
    return "\n".join(pieces)


def _check_v3(payload: Any) -> None:
    messages = _check_common(payload, _V3_TOP, _V3_ROLES, _V3_MESSAGE_KEYS)
    for i, m in enumerate(messages):
        path = f"messages[{i}]"
        content = m.get("content")
        if content is not None and not isinstance(content, (str, list)):
            raise _refuse(f"{path}.content", "must be a string, an array or null")
        for key in ("name", "refusal", "reasoning_content", "reasoning", "tool_call_id"):
            _string_or_none(m, key, path)
        audio = m.get("audio")
        if audio is not None:
            if not isinstance(audio, dict):
                raise _refuse(f"{path}.audio", "must be an object")
            _only(audio, {"id", "data"}, f"{path}.audio")
            _string_or_none(audio, "id", f"{path}.audio")
            _string_or_none(audio, "data", f"{path}.audio")
        calls = m.get("tool_calls")
        if calls is not None:
            if not isinstance(calls, list):
                raise _refuse(f"{path}.tool_calls", "must be an array")
            for j, call in enumerate(calls):
                cpath = f"{path}.tool_calls[{j}]"
                if not isinstance(call, dict) or call.get("type", "function") != "function" or not isinstance(call.get("function"), dict):
                    raise _refuse(cpath, 'must be {id, type: "function", function: {name, arguments}}')
                _only(call, {"id", "type", "function", "index"}, cpath)
                _string_or_none(call, "id", cpath)
                _check_call(call["function"], f"{cpath}.function", arguments=True)
        if m.get("function_call") is not None:
            if not isinstance(m["function_call"], dict):
                raise _refuse(f"{path}.function_call", "must be an object")
            _check_call(m["function_call"], f"{path}.function_call", arguments=True)
    tools = payload.get("tools")
    if tools is not None:
        if not isinstance(tools, list):
            raise _refuse("tools", "must be an array")
        for j, tool in enumerate(tools):
            tpath = f"tools[{j}]"
            if not isinstance(tool, dict) or tool.get("type") != "function" or not isinstance(tool.get("function"), dict):
                raise _refuse(tpath, 'must be {type: "function", function: {...}}')
            _only(tool, {"type", "function"}, tpath)
            fn = tool["function"]
            _only(fn, {"name", "description", "parameters", "strict"}, f"{tpath}.function")
            if not isinstance(fn.get("name"), str):
                raise _refuse(f"{tpath}.function.name", "must be a string")
            _string_or_none(fn, "description", f"{tpath}.function")
            if fn.get("strict") is not None and not isinstance(fn["strict"], bool):
                raise _refuse(f"{tpath}.function.strict", "must be a boolean")
    choice = payload.get("tool_choice")
    if choice is not None and choice not in ("auto", "none", "required"):
        if not (
            isinstance(choice, dict)
            and set(choice) == {"type", "function"}
            and choice["type"] == "function"
            and isinstance(choice["function"], dict)
            and set(choice["function"]) == {"name"}
            and isinstance(choice["function"]["name"], str)
        ):
            raise _refuse("tool_choice", '"auto", "none", "required" or {type: "function", function: {name}}')
    if payload.get("parallel_tool_calls") is not None and not isinstance(payload["parallel_tool_calls"], bool):
        raise _refuse("parallel_tool_calls", "must be a boolean")
    selector = payload.get("function_call")
    if selector is not None and selector not in ("auto", "none"):
        if not (isinstance(selector, dict) and set(selector) == {"name"} and isinstance(selector["name"], str)):
            raise _refuse("function_call", '"auto", "none" or {name}')


def _check_call(fn: Json, path: str, *, arguments: bool) -> None:
    _only(fn, {"name", "arguments"} if arguments else {"name"}, path)
    _string_or_none(fn, "name", path)
    if arguments:
        _string_or_none(fn, "arguments", path)


# ---------- dstack-v1 (Venice) ----------

_V1_WORDS = ("content", "reasoning_content", "reasoning", "refusal")


class _DstackV1:
    id: Literal["dstack-v1"] = "dstack-v1"

    def validate(self, payload: Any) -> None:
        if isinstance(payload, dict):
            for key in ("tools", "tool_choice", "parallel_tool_calls", "functions", "function_call"):
                if key in payload:
                    raise _refuse(
                        key,
                        "dstack-v1 cannot seal tool definitions or selectors, and this implementation has no tools-in-text shim; "
                        "send tools over a codec that seals them (nearai-v3) or leave them out",
                    )
        messages = _check_common(payload, _COMMON_TOP, _V1_ROLES, _V1_MESSAGE_KEYS)
        for i, message in enumerate(messages):
            _v1_text(message.get("content"), f"messages[{i}].content")

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest:
        self.validate(payload)
        body = copy.deepcopy(payload)
        for i, message in enumerate(body["messages"]):
            for dropped in ("reasoning_content", "reasoning", "reasoning_details"):
                message.pop(dropped, None)
            text = _v1_text(message.get("content"), f"messages[{i}].content")
            if text is not None:
                message["content"] = e2ee_encrypt(text, model_public_key)
        body["stream"] = True
        session = new_e2ee_session()
        return SealedRequest(body, session, session.public_key_hex)

    def opener(self, session: E2eeSession) -> Opener:
        def open_event(value: Any) -> Any:
            # Only the model's sealed text is the model's; a tool call the relay wrote is not.
            if asks_for_tool(value):
                raise _unsealed("a tool call outside the sealed text")
            for holder in _holders(value):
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


def _json_text(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class _NearaiV3:
    id: Literal["nearai-v3"] = "nearai-v3"

    def validate(self, payload: Any) -> None:
        if isinstance(payload, dict) and "functions" in payload:
            raise _refuse("functions", "legacy top-level functions are not sealed by nearai-v3; use tools")
        _check_v3(payload)

    def seal(self, payload: Json, model_public_key: str) -> SealedRequest:
        self.validate(payload)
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
        for m in body["messages"]:
            if isinstance(m.get("content"), str):
                m["content"] = seal(m["content"], "messages[].content")
            elif isinstance(m.get("content"), list):
                m["content"] = seal(_json_text(m["content"]), "messages[].content")
            for f in ("reasoning_content", "reasoning", "name", "refusal"):
                seal_field(m, f, f"messages[].{f}")
            if isinstance(m.get("audio"), dict):
                seal_field(m["audio"], "data", "messages[].audio.data")
            for call in m.get("tool_calls") or []:
                seal_call(call["function"], "messages[].tool_calls[].function", True)
            if isinstance(m.get("function_call"), dict):
                seal_call(m["function_call"], "messages[].function_call", True)
        for tool in body.get("tools") or []:
            fn = tool["function"]
            seal_field(fn, "name", "tools[].function.name")
            seal_field(fn, "description", "tools[].function.description")
            # A present parameters field, null included, is sealed as its JSON text.
            if "parameters" in fn:
                fn["parameters"] = seal(_json_text(fn["parameters"]), "tools[].function.parameters")
        choice = body.get("tool_choice")
        if isinstance(choice, dict):
            seal_field(choice["function"], "name", "tool_choice.function.name")
        if isinstance(body.get("function_call"), dict):
            seal_call(body["function_call"], "function_call", False)
        body["stream"] = True
        return SealedRequest(body, session, session.public_key_hex[2:])

    def opener(self, session: E2eeSession) -> Opener:
        def open_fields(o: Json, fields: tuple[str, ...]) -> None:
            for f in fields:
                if o.get(f) is not None:
                    o[f] = _open(o[f], session)

        def container(m: Json, key: str) -> Json | None:
            value = m.get(key)
            if value is not None and not isinstance(value, dict):
                raise _unsealed(f"a {key} that is not an object")
            return value

        def open_message(m: Json) -> None:
            content = m.get("content")
            if isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                        raise _unsealed("a content part without a text string")
                    open_fields(part, ("text",))
            elif content is None or isinstance(content, str):
                open_fields(m, ("content",))
            else:
                raise _unsealed("content that is neither text, parts nor null")
            open_fields(m, ("reasoning_content", "reasoning", "refusal"))
            audio = container(m, "audio")
            if audio is not None:
                open_fields(audio, ("data",))
            calls = m.get("tool_calls")
            if calls is not None:
                if not isinstance(calls, list):
                    raise _unsealed("tool_calls that are not an array")
                for call in calls:
                    if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                        raise _unsealed("a tool call without a function object")
                    open_fields(call["function"], ("name", "arguments"))
            function_call = container(m, "function_call")
            if function_call is not None:
                open_fields(function_call, ("name", "arguments"))
            result = container(m, "nearai_tool_result")
            if result is not None:
                open_fields(result, ("output",))

        def open_event(value: Any) -> Any:
            for holder in _holders(value):
                open_message(holder)
            return value

        return open_event


DSTACK_V1: E2eeCodec = _DstackV1()
NEARAI_V3: E2eeCodec = _NearaiV3()
