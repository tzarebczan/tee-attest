"""dstack measured-boot helpers: the runtime event log and the app compose hash."""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any

from ._hex import from_hex, strip0x

__all__ = ["DstackEvent", "compose_hash_of", "decode_event_log", "event_value", "replay_rtmr3"]


@dataclass(frozen=True)
class DstackEvent:
    imr: int
    event_type: int
    digest: str
    event: str
    event_payload: str


def _as_int(value: Any, low: int, high: int) -> int | None:
    """A JSON number with no fractional part in [low, high), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        if not value.is_integer():
            return None
        value = int(value)
    if not isinstance(value, int) or not low <= value < high:
        return None
    return value


def _is_hex(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        from_hex(value)
    except ValueError:
        return False
    return True


def decode_event_log(value: Any) -> list[DstackEvent]:
    """Parse a dstack event log (a list, or JSON text of one). Raises ValueError when malformed.

    ``imr`` is an integer 0..3, ``event_type`` an integer 0..2^32-1 (JSON numbers with no
    fractional part), ``digest`` and ``event_payload`` hex (an optional ``0x`` is ignored).
    """
    items = json.loads(value) if isinstance(value, str) else value
    if not isinstance(items, list):
        raise ValueError("the event log is not a list")
    events: list[DstackEvent] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("an event in the log is not an object")
        imr = _as_int(item.get("imr"), 0, 4)
        event_type = _as_int(item.get("event_type"), 0, 2**32)
        digest, name, payload = item.get("digest"), item.get("event"), item.get("event_payload")
        if imr is None or event_type is None or not _is_hex(digest) or not isinstance(name, str) or not _is_hex(payload):
            raise ValueError("an event in the log is malformed")
        events.append(DstackEvent(imr, event_type, strip0x(str(digest)), name, strip0x(str(payload))))
    _unambiguous(events)
    return events


# The names whose RTMR3 payloads are read as measured values.
_MEASURED_EVENTS = ("compose-hash", "os-image-hash", "app-id")


def _unambiguous(events: list[DstackEvent]) -> None:
    """Refuse a log whose RTMR3 events can be read in two ways (SPEC §5.8).

    An event is hashed as type ":" name ":" payload, so a name with a colon in it has the digest
    of another name with another payload: such a log could be relabelled without changing RTMR3.
    A second event for a value the verifier reads is refused too.
    """
    runtime = [event for event in events if event.imr == 3]
    for event in runtime:
        if ":" in event.event:
            raise ValueError(f"the RTMR3 event name {event.event!r} contains a colon, so the log can be read in two ways")
    for name in _MEASURED_EVENTS:
        if sum(1 for event in runtime if event.event == name) > 1:
            raise ValueError(f'the log has more than one RTMR3 event named "{name}"')


def replay_rtmr3(events: list[DstackEvent]) -> str:
    """Replay RTMR3: sha384(le32(type) ":" name ":" payload) per event, every digest recomputed.

    A logged digest that disagrees with the recomputed one raises ValueError; it is never trusted.
    """
    _unambiguous(events)
    rtmr = bytes(48)
    for event in events:
        if event.imr != 3:
            continue
        computed = hashlib.sha384(
            struct.pack("<I", event.event_type) + b":" + event.event.encode() + b":" + from_hex(event.event_payload)
        ).digest()
        if event.digest and event.digest != computed.hex():
            raise ValueError(f'event log digest mismatch for RTMR3 event "{event.event}"')
        rtmr = hashlib.sha384(rtmr + computed).digest()
    return rtmr.hex()


def event_value(events: list[DstackEvent], name: str) -> str | None:
    """The payload of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id"."""
    for event in events:
        if event.imr == 3 and event.event == name:
            return event.event_payload
    return None


def compose_hash_of(app_compose: str) -> str:
    return hashlib.sha256(app_compose.encode()).hexdigest()
