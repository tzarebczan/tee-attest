"""Which measured software is acceptable (spec/SPEC.md §6). Three sources, combinable:

    allow     published values you reviewed (e.g. release notes or a transparency log)
    pins      trust on first use: what the first passing check saw, then firm
    decide    your own decision (e.g. look the compose hash up in a registry)

A deployment that matches none is rejected with ``measurements_changed`` until a person accepts it.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import tempfile
import weakref
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal, Mapping, Protocol, Sequence

from .enclave import Measurements, Role
from .errors import TeeError

__all__ = [
    "AllowRule",
    "DecideInput",
    "FilePins",
    "Judgement",
    "MeasurementPolicy",
    "MeasurementVerdict",
    "MemoryPins",
    "Pin",
    "PinStore",
    "judge_measurements",
    "pin_key",
    "pin_lock",
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Pin:
    mr_td: str
    compose_hash: str
    os_image_hash: str
    pinned_at: str

    def to_json(self) -> dict[str, str]:
        return {"mr_td": self.mr_td, "compose_hash": self.compose_hash, "os_image_hash": self.os_image_hash, "pinned_at": self.pinned_at}

    @classmethod
    def from_json(cls, value: Any) -> Pin:
        if not isinstance(value, dict):
            raise ValueError("a pin is not an object")

        # snake_case per the spec; camelCase is what the TypeScript file store writes.
        def get(snake: str, camel: str) -> str:
            v = value.get(snake, value.get(camel))
            if not isinstance(v, str):
                raise ValueError(f"a pin has no {snake}")
            return v

        return cls(get("mr_td", "mrTd"), get("compose_hash", "composeHash"), get("os_image_hash", "osImageHash"), get("pinned_at", "pinnedAt"))

    def matches(self, m: Measurements) -> bool:
        return self.mr_td == m.mr_td and self.compose_hash == m.compose_hash and self.os_image_hash == m.os_image_hash


class PinStore(Protocol):
    """Where pins live. Methods may be plain or ``async``."""

    def get(self, key: str) -> Sequence[Pin] | None | Awaitable[Sequence[Pin] | None]: ...

    def set(self, key: str, pins: Sequence[Pin]) -> None | Awaitable[None]: ...


class MemoryPins:
    """Pins in memory: they only protect one process's lifetime."""

    def __init__(self, initial: dict[str, Sequence[Pin]] | None = None) -> None:
        self._pins: dict[str, list[Pin]] = {k: list(v) for k, v in (initial or {}).items()}

    def get(self, key: str) -> list[Pin] | None:
        pins = self._pins.get(key)
        return list(pins) if pins is not None else None

    def set(self, key: str, pins: Sequence[Pin]) -> None:
        self._pins[key] = list(pins)


class FilePins:
    """Pins in a JSON file ``{key: [pin, ...]}``. A corrupt file is an error, never "no pins". Writes are atomic."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, list[Pin]]:
        if not self.path.exists():
            return {}
        try:
            value = json.loads(self.path.read_text("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("not an object")
            return {k: [Pin.from_json(p) for p in v] for k, v in value.items()}
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError(f"pin file {self.path} is malformed ({error}); fix or remove it deliberately") from error

    def get(self, key: str) -> list[Pin] | None:
        return self._load().get(key)

    def set(self, key: str, pins: Sequence[Pin]) -> None:
        everything = self._load()
        everything[key] = list(pins)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps({k: [p.to_json() for p in v] for k, v in everything.items()}, indent=2) + "\n"
        fd, tmp = tempfile.mkstemp(prefix=self.path.name, suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


@dataclass(frozen=True)
class AllowRule:
    """Fields left as None match anything; a field never matches an empty (unmeasured) value.
    A rule with no fields is refused (``unsupported_request``)."""

    mr_td: str | None = None
    compose_hash: str | None = None
    os_image_hash: str | None = None

    def __post_init__(self) -> None:
        values = (self.mr_td, self.compose_hash, self.os_image_hash)
        if all(v is None for v in values):
            raise TeeError("unsupported_request", "an allow rule needs at least one of mr_td, compose_hash, os_image_hash")
        if any(v is not None and not isinstance(v, str) for v in values):
            raise TeeError("unsupported_request", "allow rule fields are hex strings")

    def matches(self, m: Measurements) -> bool:
        def field_ok(rule: str | None, measured: str) -> bool:
            return rule is None or (measured != "" and rule.lower().removeprefix("0x") == measured)

        return field_ok(self.mr_td, m.mr_td) and field_ok(self.compose_hash, m.compose_hash) and field_ok(self.os_image_hash, m.os_image_hash)


@dataclass(frozen=True)
class DecideInput:
    provider: str
    model: str
    role: Role
    measurements: Measurements
    first_use: bool


Decide = Callable[[DecideInput], "bool | Awaitable[bool]"]


@dataclass(frozen=True)
class MeasurementPolicy:
    #: Accept only these.
    allow: Sequence[AllowRule] | None = None
    #: Trust on first use. None: in-memory pins. "off": no pins.
    pins: PinStore | Literal["off"] | None = None
    #: Pin new measurements instead of rejecting them. Set once, after reviewing a change.
    accept_new: bool = False
    #: Final say: return False (or raise) to reject. Called only for enclaves the earlier
    #: rules accepted; it can veto, never rescue.
    decide: Decide | None = None

    def __post_init__(self) -> None:
        if self.allow is not None:
            rules = tuple(self.allow)
            if not all(isinstance(rule, AllowRule) for rule in rules):
                raise TeeError("unsupported_request", "allow is a sequence of AllowRule")
            object.__setattr__(self, "allow", rules)


@dataclass(frozen=True)
class MeasurementVerdict:
    ok: bool
    detail: str


def pin_key(provider: str, role: Role, model: str) -> str:
    return f"{provider}:{role}:{model}"


async def _maybe(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


@dataclass(frozen=True)
class Judgement:
    """The verdicts for one attestation's passing enclaves, and the pin writes they imply.
    Nothing is written until ``commit`` (the attestor commits only an accepted attestation)."""

    verdicts: tuple[MeasurementVerdict, ...]
    writes: Mapping[str, tuple[Pin, ...]]

    async def commit(self, store: PinStore | None) -> None:
        if store is None:
            return
        for key, pins in self.writes.items():
            await _maybe(store.set(key, list(pins)))


@dataclass
class _LoopLocks:
    by_path: dict[str, asyncio.Lock] = field(default_factory=dict)
    by_store: weakref.WeakKeyDictionary[Any, asyncio.Lock] = field(default_factory=weakref.WeakKeyDictionary)
    by_id: dict[int, tuple[Any, asyncio.Lock]] = field(default_factory=dict)


_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _LoopLocks] = weakref.WeakKeyDictionary()


def pin_lock(store: PinStore) -> asyncio.Lock:
    """The lock that serialises read, judge and write on one pin store in this process (per
    event loop). File stores share one lock per resolved path."""
    locks = _LOCKS.setdefault(asyncio.get_running_loop(), _LoopLocks())
    if isinstance(store, FilePins):
        return locks.by_path.setdefault(str(store.path.resolve()), asyncio.Lock())
    try:
        return locks.by_store.setdefault(store, asyncio.Lock())
    except TypeError:  # not weak-referenceable or not hashable: hold it by identity
        held = locks.by_id.get(id(store))
        if held is None or held[0] is not store:
            held = locks.by_id[id(store)] = (store, asyncio.Lock())
        return held[1]


async def judge_measurements(
    policy: MeasurementPolicy,
    store: PinStore | None,
    provider: str,
    model: str,
    enclaves: Sequence[tuple[Role, Measurements]],
    now: Callable[[], str] = _now,
) -> Judgement:
    """Judge every passing enclave of one attestation. Enclaves of one model need not run
    the same build, so the first check pins every build it sees. "First use" is decided per
    pin key. Nothing is written here: call ``Judgement.commit`` once the whole attestation
    is accepted (hold ``pin_lock(store)`` across both to serialise them)."""
    loaded: dict[str, list[Pin]] = {}
    first_use: set[str] = set()
    changed: set[str] = set()
    verdicts: list[MeasurementVerdict] = []
    for role, m in enclaves:
        key = pin_key(provider, role, model)
        if policy.allow is not None and not any(rule.matches(m) for rule in policy.allow):
            verdicts.append(MeasurementVerdict(False, f"measurements (compose {m.compose_hash[:16] or 'unmeasured'}…) are not on the allowlist"))
            continue
        detail = "on the allowlist" if policy.allow is not None else "accepted"
        ok = True
        if store is not None:
            if key not in loaded:
                existing = await _maybe(store.get(key))
                loaded[key] = list(existing) if existing is not None else []
                if not existing:
                    first_use.add(key)
            pins = loaded[key]
            if any(pin.matches(m) for pin in pins):
                detail = "matches pinned measurements"
            elif key in first_use or policy.accept_new:
                pins.append(Pin(m.mr_td, m.compose_hash, m.os_image_hash, now()))
                changed.add(key)
                detail = "first use: measurements pinned" if key in first_use else "new measurements accepted and pinned"
            else:
                ok = False
                detail = f"the deployment changed since it was pinned (compose {m.compose_hash[:16] or 'unmeasured'}…); review it, then accept"
        if ok and policy.decide is not None:
            try:
                ok = bool(await _maybe(policy.decide(DecideInput(provider, model, role, m, key in first_use))))
                if not ok:
                    detail = "refused by the measurement callback"
            except Exception as error:
                ok = False
                detail = f"refused by the measurement callback: {error}"
        verdicts.append(MeasurementVerdict(ok, detail))
    writes = {key: tuple(loaded[key]) for key in changed}
    return Judgement(tuple(verdicts), writes)
