import pytest

from tee_attest import TeeError
from tee_attest.sse import ReplyReader, asks_for_tool, read_reply


def test_reads_events_across_chunk_boundaries_and_crlf():
    reader = ReplyReader()
    text = 'data: {"id":"x","n":1}\r\n\r\n: comment\r\ndata: {"id":"x",\r\ndata: "n":2}\r\n\r\ndata: [DONE]\r\n\r\n'
    events = []
    for i in range(0, len(text), 3):
        events += reader.feed(text[i : i + 3])
    events += reader.feed("", final=True)
    assert [e.value for e in events if not e.done] == [{"id": "x", "n": 1}, {"id": "x", "n": 2}]
    assert events[-1].done and reader.id == "x"


def test_refuses_mixed_ids_non_json_and_data_after_done():
    for text in ('data: {"id":"a"}\n\ndata: {"id":"b"}\n\n', "data: nope\n\n", "data: [DONE]\n\ndata: {}\n\n"):
        with pytest.raises(TeeError) as info:
            read_reply(text)
        assert info.value.code == "reply_unsealed"


def test_asks_for_tool():
    assert asks_for_tool({"choices": [{"delta": {"tool_calls": [{}]}}]})
    assert not asks_for_tool({"choices": [{"delta": {"tool_calls": []}}]})
    assert not asks_for_tool({"choices": [{"delta": {"tool_calls": None, "content": "x"}}]})
    deep: dict = {}
    cur = deep
    for _ in range(40):
        cur["a"] = {}
        cur = cur["a"]
    assert asks_for_tool(deep)
