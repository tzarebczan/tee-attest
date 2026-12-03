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


def test_refuses_non_json_and_data_after_done():
    for text in ("data: nope\n\n", "data: [DONE]\n\ndata: {}\n\n"):
        with pytest.raises(TeeError) as info:
            read_reply(text)
        assert info.value.code == "reply_unsealed"


@pytest.mark.parametrize(
    "text",
    [
        'data: {"id":"a"}\n\ndata: {"id":"b"}\n\n',  # different ids
        'data: {"id":"a"}\n\ndata: {"id":""}\n\n',  # an empty one counts as different
        'data: {"id":""}\n\ndata: {"id":"a"}\n\n',
        'data: {"id":""}\n\n',  # empty
        'data: {"id":"a"}\n\ndata: {"id":7}\n\n',  # not a string
    ],
)
def test_empty_or_mixed_ids_leave_no_reply_id(text):
    assert read_reply(text)[1] is None


def test_events_without_an_id_do_not_count():
    assert read_reply('data: {"id":"a"}\n\ndata: {"usage":{}}\n\ndata: {"id":"a"}\n\n')[1] == "a"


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
