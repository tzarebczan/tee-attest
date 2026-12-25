"""The universal verifier (spec/UNIVERSAL.md): Intel TDX, AMD SEV-SNP and AWS Nitro evidence
from any provider, judged by the tee-attest engine.

The engine is one WebAssembly module, the same one every other surface runs, hosted here with
``wasmtime``. The module has no imports: it cannot open a connection, read a clock or touch a
file. The time comes from this binding (``host["now"]``, by default this machine's clock) and
never from a request.

Before you use it:

- ``wasmtime`` is an optional dependency: install ``tee-attest[universal]``. Importing
  ``tee_attest`` does not import it.
- The module file is **not shipped inside the Python package yet**. Give its path (or its
  bytes) to ``UniversalEngine``, or set ``TEE_ATTEST_WASM``. In a checkout of the repository
  ``wasm/pkg/tee_attest.wasm`` is found without either.
- The module is the verifier. Load it only from a place you trust as much as this package.

A verdict is the engine's answer and nothing else. When the engine cannot answer (the module
cannot be loaded, it traps, its answer is not JSON) the call raises ``UniversalEngineError``.
Nothing here ever makes a verdict of its own.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, NoReturn

WASM_ENV = "TEE_ATTEST_WASM"

_U32 = 0xFFFF_FFFF
_WORKLOAD_DIGEST = re.compile(r"[0-9a-f]{64}")
_INTERFACE: dict[str, tuple[list[str], list[str]] | None] = {
    "memory": None,
    "tee_attest_alloc": (["i32"], ["i32"]),
    "tee_attest_free": (["i32", "i32"], []),
    "tee_attest_call": (["i32", "i32", "i32", "i32"], ["i64"]),
}


class UniversalEngineError(Exception):
    """The engine could not answer. Never a verdict: treat it as "not verified"."""


def _wasmtime() -> Any:
    try:
        import wasmtime
    except ImportError as cause:
        raise UniversalEngineError('the universal engine needs the wasmtime package: install "tee-attest[universal]"') from cause
    return wasmtime


def _checkout_module() -> Path | None:
    """``wasm/pkg/tee_attest.wasm`` of the checkout this file is in, or None for an installed copy."""
    src = Path(__file__).resolve().parent.parent
    # Only <checkout>/python/src/tee_attest/ counts: the same walk from site-packages would
    # land in a directory that has nothing to do with this package.
    if src.name != "src" or src.parent.name != "python":
        return None
    return src.parent.parent / "wasm" / "pkg" / "tee_attest.wasm"


def _read_module(path: str | os.PathLike[str] | None) -> bytes:
    if path is not None:
        chosen, named_by = Path(path), "the path given"
    elif os.environ.get(WASM_ENV):
        chosen, named_by = Path(os.environ[WASM_ENV]), f"the environment variable {WASM_ENV}"
    else:
        checkout = _checkout_module()
        if checkout is None:
            raise UniversalEngineError(f"the engine module is not shipped inside this package yet: give UniversalEngine the path of tee_attest.wasm or set {WASM_ENV}")
        chosen, named_by = checkout, "this checkout"
    try:
        return chosen.read_bytes()
    except OSError as cause:
        raise UniversalEngineError(f"the engine module could not be read from {chosen} ({named_by}): {cause.strerror or cause}") from cause


def _refuse_unless_engine(wasmtime: Any, module: Any) -> None:
    """Refuse anything that is not the engine: a module that wants imports could reach outside."""
    imports = module.imports
    if imports:
        raise UniversalEngineError(f"the module asks for {len(imports)} import(s); the engine has none")
    exports = module.exports
    names = sorted(export.name for export in exports)
    if names != sorted(_INTERFACE):
        raise UniversalEngineError(f"the module does not export the engine interface (found {', '.join(names) or 'nothing'})")
    for export in exports:
        signature = _INTERFACE[export.name]
        if signature is None:
            fits = isinstance(export.type, wasmtime.MemoryType)
        else:
            fits = isinstance(export.type, wasmtime.FuncType) and ([str(t) for t in export.type.params], [str(t) for t in export.type.results]) == signature
        if not fits:
            raise UniversalEngineError(f"the module's export {export.name} is not the engine's")


def _host_at(host: dict[str, Any] | None) -> dict[str, Any]:
    """The host's part of a call. The engine has no clock: the time comes from here."""
    at = dict(host or {})
    if at.get("now") is None:
        at["now"] = int(time.time())
    return at


def _not_json(constant: str) -> NoReturn:
    raise ValueError(f"{constant} is not JSON")


def _refused(answer: dict[str, Any]) -> str | None:
    """The message of an error answer, None for any other answer."""
    error = answer.get("error")
    if error is None:
        return None
    return str(error.get("message")) if isinstance(error, dict) else str(error)


class UniversalEngine:
    """The engine, compiled once, with one instance that is replaced after any failure.

    ``wasm`` is the path of ``tee_attest.wasm`` or the module's bytes. Left out, the path comes
    from ``TEE_ATTEST_WASM``, then from the checkout this file is in. The module file is not
    shipped inside the Python package yet.

    A module that has imports, or exports anything but the engine's memory and three functions,
    is refused when it is loaded.

    Calls on one engine run one at a time (a lock). For verification in parallel give each
    thread its own engine.
    """

    def __init__(self, wasm: str | os.PathLike[str] | bytes | None = None) -> None:
        wasmtime = _wasmtime()
        data = bytes(wasm) if isinstance(wasm, (bytes, bytearray)) else _read_module(wasm)
        try:
            runtime = wasmtime.Engine()
            module = wasmtime.Module(runtime, data)
        except Exception as cause:
            raise UniversalEngineError(f"the engine module could not be loaded: {cause}") from cause
        _refuse_unless_engine(wasmtime, module)
        self._wasmtime = wasmtime
        self._runtime = runtime
        self._module = module
        self._live: tuple[Any, Any, Any, Any, Any] | None = None
        self._lock = threading.Lock()

    def _start(self) -> tuple[Any, Any, Any, Any, Any]:
        # A store per instance: wasmtime frees an instance only with its store.
        store = self._wasmtime.Store(self._runtime)
        exports = self._wasmtime.Instance(store, self._module, []).exports(store)
        return store, exports["memory"], exports["tee_attest_alloc"], exports["tee_attest_free"], exports["tee_attest_call"]

    def call_bytes(self, op: str, input: bytes) -> str:
        """One call with the input as UTF-8 bytes, answered as text.

        Raises ``UniversalEngineError`` if the engine fails; the instance is then dropped and the
        next call starts a clean one.
        """
        op_bytes = op.encode("utf-8")
        with self._lock:
            try:
                if self._live is None:
                    self._live = self._start()
                store, memory, alloc, free, call = self._live
                # wasmtime hands i32 and i64 back signed.
                op_at = alloc(store, len(op_bytes)) & _U32
                input_at = alloc(store, len(input)) & _U32
                if op_at == 0 or input_at == 0:
                    raise UniversalEngineError(f"the engine failed during {op}: out of memory")
                memory.write(store, op_bytes, op_at)
                memory.write(store, input, input_at)
                packed = call(store, op_at, len(op_bytes), input_at, len(input))
                free(store, op_at, len(op_bytes))
                free(store, input_at, len(input))
                at, length = (packed >> 32) & _U32, packed & _U32
                if at == 0:
                    raise UniversalEngineError(f"the engine failed during {op}: it returned no answer")
                # Memory.read cuts a range that runs past the end short instead of failing.
                if at + length > memory.data_len(store):
                    raise UniversalEngineError(f"the engine failed during {op}: its answer lies outside its memory")
                answer = bytes(memory.read(store, at, at + length))
                free(store, at, length)
                return answer.decode("utf-8")
            except BaseException as cause:
                # A trap leaves the instance in an unknown state: drop it.
                self._live = None
                if isinstance(cause, UniversalEngineError) or not isinstance(cause, Exception):
                    raise
                raise UniversalEngineError(f"the engine failed during {op}: {cause}") from cause

    def call(self, op: str, input: object = None) -> Any:
        """One call with a JSON value in and a JSON value out.

        ``op`` is ``verify``, ``inspect``, ``providers``, ``tls13_exporter``, ``workload_digest`` or ``version``. An
        input that ``json`` cannot encode raises its ``TypeError`` or ``ValueError`` before the
        engine is called.
        """
        encoded = json.dumps({} if input is None else input, allow_nan=False, separators=(",", ":"))
        text = self.call_bytes(op, encoded.encode("utf-8"))
        try:
            return json.loads(text, parse_constant=_not_json)
        except (ValueError, RecursionError) as cause:
            raise UniversalEngineError(f"the engine's answer to {op} is not JSON") from cause

    def _call_object(self, op: str, input: object) -> dict[str, Any]:
        answer = self.call(op, input)
        if not isinstance(answer, dict):
            raise UniversalEngineError(f"the engine's answer to {op} is not a JSON object")
        return answer

    def verify(self, request: dict[str, Any], host: dict[str, Any] | None = None) -> dict[str, Any]:
        """Verify evidence and return the verdict (UNIVERSAL §3). Act on ``verdict["ok"]``.

        ``host["now"]`` (Unix seconds) defaults to this machine's time; ``host`` may also carry
        ``anchors`` and ``providers`` (UNIVERSAL §2.2). Bad evidence and a bad request do not
        raise: they are verdicts with ``ok`` false.
        """
        verdict = self._call_object("verify", {"request": request, "host": _host_at(host)})
        ok, result = verdict.get("ok"), verdict.get("result")
        # `if verdict["ok"]` must mean what the engine said: "false" as text would read as true.
        if not isinstance(ok, bool) or not isinstance(result, str) or ok != (result == "ok"):
            raise UniversalEngineError("the engine's answer to verify is not a verdict")
        return verdict

    def inspect(self, request: dict[str, Any], host: dict[str, Any] | None = None) -> dict[str, Any]:
        """Read evidence without verifying it, and list the collateral a verification needs.

        The answer says ``"verified": False``. Evidence that cannot be read comes back as
        ``{"error": {"code": ..., "message": ...}}``.
        """
        return self._call_object("inspect", {"request": request, "host": _host_at(host)})

    def providers(self, host: dict[str, Any] | None = None) -> list[Any]:
        """The providers this engine knows, with the host's own after them."""
        answer = self._call_object("providers", {} if host is None else {"host": _host_at(host)})
        refused = _refused(answer)
        if refused is not None:
            raise UniversalEngineError(refused)
        listed = answer.get("providers")
        if not isinstance(listed, list):
            raise UniversalEngineError("the engine's answer to providers has no list")
        return listed

    def tls13_exporter(self, *, hash: str, exporter_master_secret: str, label: str = "EXPORTER-Channel-Binding", context: str = "", length: int = 32) -> str:
        """RFC 8446 §7.5 exporter from a connection's exporter master secret (secret, context and result hex)."""
        answer = self._call_object("tls13_exporter", {"hash": hash, "exporter_master_secret": exporter_master_secret, "label": label, "context": context, "length": length})
        refused = _refused(answer)
        if refused is not None:
            raise UniversalEngineError(refused)
        value = answer.get("value")
        if not isinstance(value, str):
            raise UniversalEngineError("the engine's answer to tls13_exporter has no value")
        return value

    def compute_workload_digest(self, manifest: dict[str, Any]) -> str:
        """The digest of a ``workload/v1`` manifest: what a guest binds into its evidence and a caller pins."""
        answer = self._call_object("workload_digest", {"manifest": manifest})
        refused = _refused(answer)
        if refused is not None:
            raise UniversalEngineError(refused)
        value = answer.get("value")
        if not isinstance(value, str) or _WORKLOAD_DIGEST.fullmatch(value) is None:
            raise UniversalEngineError("the engine's answer to workload_digest is not a digest of 64 lowercase hex characters")
        return value

    def version(self) -> dict[str, Any]:
        """The engine's name and version, the hardware it verifies and the roots it pins."""
        return self._call_object("version", {})
