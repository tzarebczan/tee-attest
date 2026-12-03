"""Request allowlists, reply container shapes and SSE aggregation (spec §8.2, §8.3, §10)."""

import json

import pytest

from fake import DSTACK_V1, NEARAI_V3, FakeEnclave, FakeServer, stub_verifiers
from tee_attest import AttestedClient, Attestor, TeeError, aggregate_sse, e2ee_decrypt, e2ee_encrypt, new_e2ee_session
from tee_attest.e2ee import nearai_v3_request_aad


def chat(**extra):
    return {"model": "m", "messages": [{"role": "user", "content": "the secret is 42"}], **extra}


def with_message(message, **extra):
    return {"model": "m", "messages": [{"role": "user", "content": "hi"}, message], **extra}


def setup(codec):
    server = FakeServer(FakeEnclave(), codec=codec)
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http)
    return server, AttestedClient(attestor, server.provider, http=server.http, signature_waits=(0.001,))


TOOL = {"type": "function", "function": {"name": "read", "parameters": {}}}

V1_REFUSED = [
    (chat(tools=[TOOL]), "tools"),
    (chat(tool_choice="auto"), "tool_choice"),
    (chat(parallel_tool_calls=True), "parallel_tool_calls"),
    (chat(functions=[{"name": "f"}]), "functions"),
    (chat(function_call="auto"), "function_call"),
    (chat(response_format={"type": "json_schema", "json_schema": {"schema": {"description": "private"}}}), "response_format"),
    (chat(metadata={"x": "private"}), "metadata"),
    (with_message({"role": "assistant", "content": None, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]}), "tool_calls"),
    (with_message({"role": "assistant", "content": "x", "function_call": {"name": "x", "arguments": "{}"}}), "function_call"),
    (with_message({"role": "user", "content": "x", "name": "alice"}), "name"),
    (with_message({"role": "assistant", "content": "x", "refusal": "private"}), "refusal"),
    (with_message({"role": "assistant", "content": None, "audio": {"data": "private"}}), "audio"),
    (with_message({"role": "tool", "content": "x"}), "role"),
    (with_message({"role": "user", "content": [{"type": "image_url", "image_url": {"url": "x"}}]}), "content"),
    (with_message({"role": "user", "content": 42}), "content"),
    ({"model": "m", "messages": []}, "messages"),
]

V3_REFUSED = [
    (chat(functions=[{"name": "f", "description": "private"}]), "functions"),
    (chat(response_format={"type": "json_schema", "json_schema": {"schema": {"description": "private"}}}), "response_format"),
    (chat(metadata={"x": "private"}), "metadata"),
    (chat(tools=[{"type": "function", "function": {"name": "f", "examples": ["private"]}}]), "examples"),
    (chat(tools=[{"function": {"name": "f"}}]), "tools[0]"),
    (chat(tools=[{"type": "function", "function": {"name": 7}}]), "name"),
    (chat(tool_choice={"type": "function", "function": {"name": "f", "extra": "x"}}), "tool_choice"),
    (chat(tool_choice="sometimes"), "tool_choice"),
    (chat(function_call={"name": "f", "arguments": "private"}), "function_call"),
    (with_message({"role": "user", "content": "x", "name": 7}), "name"),
    (with_message({"role": "user", "content": 42}), "content"),
    (with_message({"role": "user", "content": "x", "reasoning_details": [{"text": "private"}]}), "reasoning_details"),
    (with_message({"role": "assistant", "content": None, "audio": {"data": "x", "transcript": "private"}}), "transcript"),
    (with_message({"role": "assistant", "content": None, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "x", "arguments": {"a": 1}}}]}), "arguments"),
    (with_message({"role": "critic", "content": "x"}), "role"),
]


@pytest.mark.parametrize(("body", "field"), V1_REFUSED, ids=[f for _, f in V1_REFUSED])
async def test_dstack_v1_refuses_shapes_it_cannot_seal_before_sending(body, field):
    server, c = setup(DSTACK_V1)
    with pytest.raises(TeeError) as info:
        await c.post_chat(body)
    assert info.value.code == "unsupported_request" and field in str(info.value)
    assert server.calls.chat == 0 and server.calls.evidence == 0


@pytest.mark.parametrize(("body", "field"), V3_REFUSED, ids=[f for _, f in V3_REFUSED])
async def test_nearai_v3_refuses_shapes_it_cannot_seal_before_sending(body, field):
    server, c = setup(NEARAI_V3)
    with pytest.raises(TeeError) as info:
        await c.post_chat(body)
    assert info.value.code == "unsupported_request" and field in str(info.value)
    assert server.calls.chat == 0 and server.calls.evidence == 0


async def test_allowed_shapes_are_carried():
    server, c = setup(NEARAI_V3)
    body = chat(
        temperature=0.2,
        max_tokens=10,
        response_format={"type": "json_object"},
        tools=[{"type": "function", "function": {"name": "f", "description": "d", "parameters": None, "strict": True}}],
        tool_choice="required",
        parallel_tool_calls=False,
        stream_options={"include_usage": True},
    )
    body["messages"].insert(0, {"role": "developer", "content": [{"type": "text", "text": "be brief"}], "name": "ops"})
    await c.chat_completions(body)
    sent = json.loads(server.calls.last_body)
    params = sent["tools"][0]["function"]["parameters"]
    # A present parameters: null is sealed as the JSON text "null".
    sealed_name = sent["messages"][0]["name"]  # sealed too
    assert isinstance(params, str) and len(params) >= 186 and isinstance(sealed_name, str) and sealed_name != "ops"
    secret = server.enclave.secret.private_numbers().private_value.to_bytes(32, "big")
    assert e2ee_decrypt(params, secret, nearai_v3_request_aad(server.last_client_key, "tools[].function.parameters")) == "null"
    server2, c2 = setup(DSTACK_V1)
    v1 = chat(temperature=0.2, response_format={"type": "text"}, user="u1")
    v1["messages"].insert(0, {"role": "assistant", "content": "earlier", "reasoning_content": "dropped"})
    await c2.chat_completions(v1)
    assert "reasoning_content" not in server2.calls.last_body and "earlier" not in server2.calls.last_body


# ---- replies ----


def sealed_to(session, text):
    return e2ee_encrypt(text, session.public_key_hex)


@pytest.mark.parametrize(
    "delta",
    [
        {"audio": "plain audio"},
        {"function_call": "plain"},
        {"nearai_tool_result": ["plain"]},
        {"tool_calls": "plain"},
        {"tool_calls": [{"function": "plain"}]},
        {"tool_calls": ["plain"]},
        {"content": ["plain"]},
        {"content": [{"type": "text"}]},
        {"content": 42},
        {"content": {"text": "plain"}},
    ],
)
def test_nearai_v3_refuses_wrong_shaped_reply_containers(delta):
    opener = NEARAI_V3.opener(new_e2ee_session())
    with pytest.raises(TeeError) as info:
        opener({"id": "x", "choices": [{"index": 0, "delta": delta}]})
    assert info.value.code == "reply_unsealed"


@pytest.mark.parametrize("codec", [NEARAI_V3, DSTACK_V1], ids=lambda c: c.id)
@pytest.mark.parametrize("event", [["plain"], "plain", {"choices": "plain"}, {"choices": ["plain"]}, {"choices": [{"delta": "plain"}]}])
def test_both_codecs_refuse_wrong_shaped_events(codec, event):
    with pytest.raises(TeeError) as info:
        codec.opener(new_e2ee_session())(event)
    assert info.value.code == "reply_unsealed"


def test_nearai_v3_opens_every_listed_reply_field():
    session = new_e2ee_session()
    seal = lambda t: sealed_to(session, t)  # noqa: E731
    event = {
        "id": "x",
        "choices": [
            {
                "index": 0,
                "message": {
                    "content": [{"type": "text", "text": seal("a")}],
                    "reasoning": seal("r"),
                    "refusal": seal("no"),
                    "audio": {"id": "au", "data": seal("bytes")},
                    "tool_calls": [{"index": 0, "id": "t", "function": {"name": seal("f"), "arguments": seal("{}")}}],
                    "function_call": {"name": seal("g"), "arguments": seal("[]")},
                    "nearai_tool_result": {"output": seal("out")},
                },
            }
        ],
    }
    m = NEARAI_V3.opener(session)(event)["choices"][0]["message"]
    assert m["content"][0]["text"] == "a" and m["reasoning"] == "r" and m["refusal"] == "no" and m["audio"]["data"] == "bytes"
    assert m["tool_calls"][0]["function"] == {"name": "f", "arguments": "{}"} and m["function_call"] == {"name": "g", "arguments": "[]"}
    assert m["nearai_tool_result"]["output"] == "out"


async def test_reply_that_is_not_utf8_is_unsealed():
    server = FakeServer(FakeEnclave(), raw_reply=b'data: {"id":"a","choices":[{"index":0,"delta":{"content":"\xff"}}]}\n\n')
    attestor = Attestor(verifiers=stub_verifiers(), http=server.http)
    c = AttestedClient(attestor, server.provider, http=server.http, signatures="off")
    with pytest.raises(TeeError) as info:
        await c.chat_completions(chat())
    assert info.value.code == "reply_unsealed"


# ---- aggregation ----


def sse(*events):
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


def test_aggregate_keeps_message_events_and_content_parts():
    out = aggregate_sse(sse({"id": "a", "choices": [{"index": 0, "message": {"role": "assistant", "content": [{"type": "text", "text": "Hel"}, {"type": "text", "text": "lo"}]}, "finish_reason": "stop"}]}))
    assert out["choices"][0]["message"]["content"] == "Hello" and out["choices"][0]["finish_reason"] == "stop"


def test_aggregate_folds_every_opened_field():
    out = aggregate_sse(
        sse(
            {"id": "a", "choices": [{"index": 0, "delta": {"reasoning": "th", "refusal": "I ", "audio": {"id": "a1", "data": "AA"}, "function_call": {"name": "f", "arguments": "{"}}}]},
            {"id": "a", "choices": [{"index": 0, "delta": {"reasoning": "ink", "refusal": "can't", "audio": {"id": "a2", "data": "BB"}, "function_call": {"arguments": "}"}}}]},
            {"id": "a", "choices": [{"index": 0, "delta": {"nearai_tool_result": {"output": "1"}}, "finish_reason": None}]},
            {"id": "a", "choices": [{"index": 0, "delta": {"nearai_tool_result": {"output": "2"}}, "finish_reason": "stop"}]},
            {"id": "a", "choices": [{"index": 0, "delta": {}, "finish_reason": None}]},
            {"id": "a", "choices": [{"index": 1.0, "delta": {"tool_calls": [{"index": 0, "id": "c", "function": {"name": "re", "arguments": "{"}}]}}]},
            {"id": "a", "choices": [{"index": 1, "delta": {"tool_calls": [{"index": 0.0, "id": "1", "function": {"name": "ad", "arguments": "}"}}]}}]},
        )
    )
    first, second = (c["message"] for c in out["choices"])
    assert first["reasoning"] == "think" and first["refusal"] == "I can't"
    assert first["audio"] == {"id": "a2", "data": "AABB"} and first["function_call"] == {"name": "f", "arguments": "{}"}
    assert first["nearai_tool_result"] == {"output": "2"} and out["choices"][0]["finish_reason"] == "stop"
    assert second["tool_calls"] == [{"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]


@pytest.mark.parametrize("index", [-1, 1.5, "0", True])
def test_aggregate_refuses_bad_indices(index):
    with pytest.raises(TeeError) as info:
        aggregate_sse(sse({"id": "a", "choices": [{"index": index, "delta": {"content": "x"}}]}))
    assert info.value.code == "reply_unsealed"
    with pytest.raises(TeeError):
        aggregate_sse(sse({"id": "a", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": index}]}}]}))
