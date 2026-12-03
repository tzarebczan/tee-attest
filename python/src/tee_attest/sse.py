"""Reading an OpenAI-style SSE reply exactly once, with one parser, and writing every event
out again in one plain form, so what a caller is handed is what was checked."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .errors import TeeError

__all__ = ["ReplyEvent", "ReplyReader", "asks_for_tool", "canonical", "dumps", "read_reply", "top_id"]

_LINE = re.compile(r"\r\n|\r|\n")


def _malformed(why: str) -> TeeError:
    return TeeError("reply_unsealed", f"The reply was refused: {why}")


def dumps(value: Any) -> str:
    """Compact JSON, as JavaScript's ``JSON.stringify`` writes it."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class ReplyEvent:
    done: bool
    value: Any = None


def top_id(value: Any) -> str | None:
    """The reply id of a JSON reply: a non-empty string, else None."""
    reply_id = value.get("id") if isinstance(value, dict) else None
    return reply_id if isinstance(reply_id, str) and reply_id else None


class ReplyReader:
    """Reads a reply stream into events as text arrives. Refuses data that is not JSON and
    anything after the end.

    ``id`` is the reply id every event names, or None when there is none, when one is empty
    or not a string, or when events name different replies (``mixed``): such a reply cannot be
    tied to one signature, so its binding is ``none`` (spec §9). Events with no ``id`` at all
    (e.g. a usage-only chunk) are not counted.
    """

    def __init__(self) -> None:
        self._buffer = ""
        self._data: list[str] | None = None
        self._events: list[ReplyEvent] = []
        self._ended = False
        self._id: str | None = None
        self.mixed = False

    @property
    def id(self) -> str | None:
        return None if self.mixed or not self._id else self._id

    def _take(self, data: str) -> None:
        if self._ended:
            raise _malformed("it went on after its end.")
        if data == "[DONE]":
            self._ended = True
            self._events.append(ReplyEvent(True))
            return
        try:
            value = json.loads(data)
        except ValueError:
            raise _malformed("a part of it is not JSON.") from None
        if isinstance(value, dict) and value.get("id") is not None:
            reply_id = value["id"]
            if not isinstance(reply_id, str) or not reply_id or (self._id is not None and reply_id != self._id):
                self.mixed = True
            elif self._id is None:
                self._id = reply_id
        self._events.append(ReplyEvent(False, value))

    def _line(self, line: str) -> None:
        if line == "":
            if self._data is not None:
                data, self._data = "\n".join(self._data), None
                self._take(data)
            return
        if line.startswith(":"):
            return
        name, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if name == "data":
            (self._data if self._data is not None else self._set_data()).append(value)

    def _set_data(self) -> list[str]:
        self._data = []
        return self._data

    def feed(self, text: str, final: bool = False) -> list[ReplyEvent]:
        self._buffer += text
        # A trailing CR may be half of a CRLF split across chunks: hold it back.
        hold = "\r" if not final and self._buffer.endswith("\r") else ""
        parts = _LINE.split(self._buffer[: len(self._buffer) - len(hold)])
        # The last part has no terminator yet.
        self._buffer = parts.pop() + hold
        for line in parts:
            self._line(line)
        if final:
            if self._buffer:
                self._line(self._buffer)
                self._buffer = ""
            self._line("")
        events, self._events = self._events, []
        return events


def read_reply(text: str) -> tuple[list[ReplyEvent], str | None]:
    reader = ReplyReader()
    events = reader.feed(text, final=True)
    return events, reader.id


def canonical(event: ReplyEvent) -> str:
    return "data: [DONE]\n\n" if event.done else f"data: {dumps(event.value)}\n\n"


def asks_for_tool(value: Any, depth: int = 0) -> bool:
    """Whether a value asks for a tool anywhere in it. Too deep to look through is taken to ask."""
    if not isinstance(value, (dict, list)):
        return False
    if depth > 32:
        return True
    if isinstance(value, list):
        return any(asks_for_tool(item, depth + 1) for item in value)
    for key, inner in value.items():
        if key in ("tool_calls", "function_call") and inner is not None and inner != []:
            return True
        if asks_for_tool(inner, depth + 1):
            return True
    return False
