"""dstack measured-boot helpers: the runtime event log and the app compose hash."""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any

from ._hex import from_hex

__all__ = ["DstackEvent", "compose_hash_of", "decode_event_log", "event_value", "replay_rtmr3"]


@dataclass(frozen=True)
class DstackEvent:
    imr: int
    event_type: int
    digest: str
    event: str
    event_payload: str


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def decode_event_log(value: Any) -> list[DstackEvent]:
    """Parse a dstack event log (a list, or JSON text of one). Raises ValueError when malformed."""
    items = json.loads(value) if isinstance(value, str) else value
    if not isinstance(items, list):
        raise ValueError("the event log is not a list")
    events: list[DstackEvent] = []
    for item in items:
        if not (
            isinstance(item, dict)
            and _is_int(item.get("imr"))
            and _is_int(item.get("event_type"))
            and isinstance(item.get("digest"), str)
            and isinstance(item.get("event"), str)
            and isinstance(item.get("event_payload"), str)
        ):
            raise ValueError("an event in the log is malformed")
        events.append(DstackEvent(item["imr"], item["event_type"], item["digest"], item["event"], item["event_payload"]))
    return events


def replay_rtmr3(events: list[DstackEvent]) -> str:
    """Replay RTMR3: sha384(le32(type) ":" name ":" payload) per event, every digest recomputed.

    A logged digest that disagrees with the recomputed one raises ValueError; it is never trusted.
    """
    rtmr = bytes(48)
    for event in events:
        if event.imr != 3:
            continue
        computed = hashlib.sha384(
            struct.pack("<I", event.event_type & 0xFFFFFFFF) + b":" + event.event.encode() + b":" + from_hex(event.event_payload)
        ).digest()
        if event.digest and event.digest.lower() != computed.hex():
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
