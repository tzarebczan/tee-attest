"""The universal engine hosted with wasmtime: the shared vectors (spec/vectors/universal), the
module's interface, and what happens when the engine cannot answer."""

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
import wasmtime

from tee_attest.universal import WASM_ENV, UniversalEngine, UniversalEngineError

ROOT = Path(__file__).resolve().parents[2]
WASM = ROOT / "wasm" / "pkg" / "tee_attest.wasm"
VECTORS = ROOT / "spec" / "vectors" / "universal"

# Each file and the least number of vectors it must hold, so an emptied file cannot pass.
VECTOR_FILES = {"snp.json": 74, "nitro.json": 58, "tdx.json": 31, "bindings.json": 39, "providers.json": 42, "workload.json": 132}
ERROR_RESULTS = ("evidence_malformed", "unsupported_request", "verifier_unavailable")

# A key that is not there. JSON null is a value and must not be taken for it.
MISSING = object()


def load_vectors(file):
    vectors = json.loads((VECTORS / file).read_text(encoding="utf-8")).get("vectors")
    if not isinstance(vectors, list) or len(vectors) < VECTOR_FILES[file]:
        raise AssertionError(f"{file} has {len(vectors) if isinstance(vectors, list) else None} vectors, expected at least {VECTOR_FILES[file]}")
    return vectors


def vector_named(file, name):
    return copy.deepcopy(next(v for v in load_vectors(file) if v["name"] == name))


def op_of(vector):
    return vector.get("op", "verify")


def input_of(vector):
    if "input" in vector:
        return vector["input"]
    return {key: vector[key] for key in ("request", "host") if key in vector}


def at(value, *path):
    for key in path:
        if not isinstance(value, dict) or key not in value:
            return MISSING
        value = value[key]
    return value


def shown(value):
    return "nothing" if value is MISSING else json.dumps(value, sort_keys=True)


def outcome(check):
    return "pass" if check["ok"] else "optional" if check.get("optional") else "fail"


def disagreements(vector, answer):
    """What `answer` got wrong for this vector, as text. Empty when it is what the vector demands.

    A port of wasm/test/vector-check.js. Values are compared as JSON values: the order of an
    object's keys does not count, true is not 1, and null is not a missing key.
    """
    expect = vector["expect"]
    wrong = []

    def differ(what, got, want):
        if shown(got) != shown(want):
            wrong.append(f"{what}: want {shown(want)}, got {shown(got)}")

    op = op_of(vector)
    if op == "verify":
        differ("result", at(answer, "result"), expect["result"])
        differ("ok", at(answer, "ok"), expect["result"] == "ok")
        if expect.get("checks") is not None:
            checks = at(answer, "checks")
            differ("checks", [[c["name"], outcome(c)] for c in ([] if checks is MISSING else checks)], expect["checks"])
        for key in ("hardware", "binding", "trust_anchors", "workload_digest"):
            if key in expect:
                differ(key, at(answer, key), expect[key])
        if at(answer, "ok") is not True:
            differ("workload_digest of a verdict that is not ok", at(answer, "workload_digest"), MISSING)
        for key, value in (expect.get("facts") or {}).items():
            differ(f"facts.{key}", at(answer, "facts", key), value)
        for key, value in (expect.get("measurements") or {}).items():
            differ(f"measurements.{key}", at(answer, "measurements", key), value)
        if expect.get("needs") is not None:
            differ("needs", at(answer, "error", "needs"), expect["needs"])
        if expect["result"] in ERROR_RESULTS:
            differ("error.code", at(answer, "error", "code"), expect["result"])
            differ("checks of an error", at(answer, "checks"), [])
        else:
            differ("error", at(answer, "error"), MISSING)
    elif op == "inspect" and expect["result"] == "ok":
        differ("verified", at(answer, "verified"), False)
        for key in ("hardware", "binding"):
            if key in expect:
                differ(key, at(answer, key), expect[key])
        for key, value in (expect.get("facts") or {}).items():
            differ(f"summary.{key}", at(answer, "summary", key), value)
        if expect.get("needs") is not None:
            differ("needs", at(answer, "needs"), expect["needs"])
    elif expect["result"] == "ok":
        differ("value", answer, expect.get("value", MISSING))
    else:
        differ("error.code", at(answer, "error", "code"), expect["result"])
    return wrong


def trapping_module():
    """The bytes of `trappingModule` in wasm/test/vector-check.js: the engine's interface, and a call that always traps."""

    def name(text):
        return [len(text), *text.encode()]

    def section(kind, body):
        return [kind, len(body), *body]

    types = section(1, [3, 0x60, 1, 0x7F, 1, 0x7F, 0x60, 2, 0x7F, 0x7F, 0, 0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7E])
    functions = section(3, [3, 0, 1, 2])
    memory = section(5, [1, 0, 1])
    exports = section(7, [4, *name("memory"), 2, 0, *name("tee_attest_alloc"), 0, 0, *name("tee_attest_free"), 0, 1, *name("tee_attest_call"), 0, 2])
    code = section(10, [3, 5, 0, 0x41, 0x80, 0x08, 0x0B, 2, 0, 0x0B, 3, 0, 0x00, 0x0B])
    return bytes([0, 97, 115, 109, 1, 0, 0, 0, *types, *functions, *memory, *exports, *code])


ANSWER_AT = 2048


def engine_shaped(call, *, before="", data=b"", alloc="i32.const 1024"):
    """A module with the engine's four exports and a `tee_attest_call` body of the test's choosing."""
    text = "".join(f"\\{byte:02x}" for byte in data)
    return wasmtime.wat2wasm(f"""(module {before}
      (memory (export "memory") 1)
      (data (i32.const {ANSWER_AT}) "{text}")
      (func (export "tee_attest_alloc") (param i32) (result i32) {alloc})
      (func (export "tee_attest_free") (param i32 i32))
      (func (export "tee_attest_call") (param i32 i32 i32 i32) (result i64) {call}))""")


def answering(data):
    """An engine-shaped module whose every answer is `data`."""
    return engine_shaped(f"i64.const {(ANSWER_AT << 32) | len(data)}", data=data)


REQUEST = {"provider": "tank", "evidence": {}}


@pytest.fixture(scope="module")
def engine():
    return UniversalEngine(WASM)


@pytest.mark.parametrize("file", VECTOR_FILES)
def test_every_vector_gets_the_verdict_the_spec_demands(engine, file):
    failures = []
    for vector in load_vectors(file):
        wrong = disagreements(vector, engine.call(op_of(vector), input_of(vector)))
        if wrong:
            failures.append(f"{vector['name']}: " + "; ".join(wrong))
    assert failures == []


def test_verify_gives_every_verify_vector_the_same_verdict_as_the_raw_call(engine):
    rejected = 0
    for file in VECTOR_FILES:
        for vector in load_vectors(file):
            if op_of(vector) != "verify":
                continue
            verdict = engine.verify(vector["request"], vector["host"])
            assert disagreements(vector, verdict) == [], vector["name"]
            if vector["expect"]["result"] != "ok":
                assert verdict["ok"] is False, vector["name"]
                rejected += 1
    assert rejected >= 120, f"only {rejected} failing vectors"


def test_the_harness_reports_a_wrong_expectation(engine):
    vector = vector_named("snp.json", "real-milan-vcek")
    answer = engine.call("verify", input_of(vector))
    assert disagreements(vector, answer) == []
    vector["expect"]["result"] = "attestation_rejected"
    assert any(w.startswith("result:") for w in disagreements(vector, answer))
    tampered = vector_named("nitro.json", "real-nitro-tampered-payload")
    tampered["expect"]["checks"] = [["quote", "pass"]]
    assert any(w.startswith("checks:") for w in disagreements(tampered, engine.call("verify", input_of(tampered))))


def test_the_harness_reports_a_workload_digest_in_a_verdict_that_is_not_ok(engine):
    vector = vector_named("workload.json", "browser-tee-tampered-layer")
    answer = engine.call("verify", input_of(vector))
    assert disagreements(vector, answer) == []
    for exposed in ("ab" * 32, "", None):
        assert any(w.startswith("workload_digest of a verdict that is not ok:") for w in disagreements(vector, {**answer, "workload_digest": exposed}))


def test_the_harness_tells_json_values_apart(engine):
    vector = vector_named("snp.json", "real-milan-vcek")
    answer = engine.call("verify", input_of(vector))
    assert any(w.startswith("ok:") for w in disagreements(vector, {**answer, "ok": 1}))
    assert any(w.startswith("error:") for w in disagreements(vector, {**answer, "error": None}))
    assert any(w.startswith("checks:") for w in disagreements(vector, {**answer, "checks": answer["checks"][1:]}))
    assert any(w.startswith("facts.vmpl:") for w in disagreements(vector, {**answer, "facts": {**answer["facts"], "vmpl": "0"}}))
    nested = {**answer["facts"], "reported_tcb": {**answer["facts"]["reported_tcb"], "snp": 0}}
    assert any(w.startswith("facts.reported_tcb:") for w in disagreements(vector, {**answer, "facts": nested}))
    null_fact = vector_named("nitro.json", "real-nitro-nonce")
    assert null_fact["expect"]["facts"]["public_key"] is None
    nitro = engine.call("verify", input_of(null_fact))
    without = {key: value for key, value in nitro["facts"].items() if key != "public_key"}
    assert any(w.startswith("facts.public_key:") for w in disagreements(null_fact, {**nitro, "facts": without}))


def test_the_module_imports_nothing_and_exports_only_the_interface():
    module = wasmtime.Module(wasmtime.Engine(), WASM.read_bytes())
    assert module.imports == []
    exports = sorted(f"{type(export.type).__name__} {export.name}" for export in module.exports)
    assert exports == ["FuncType tee_attest_alloc", "FuncType tee_attest_call", "FuncType tee_attest_free", "MemoryType memory"]


def test_a_module_that_wants_imports_is_refused():
    # (module (import "env" "now" (func))), as in wasm/test/abi.test.js
    wants_clock = bytes([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 11, 1, 3, 101, 110, 118, 3, 110, 111, 119, 0, 0])
    with pytest.raises(UniversalEngineError, match="import"):
        UniversalEngine(wants_clock)
    # The interface is all there: the import alone is the reason.
    for wanted in ('(import "env" "now" (func $now (result i64)))', '(import "env" "seed" (global i32))', '(import "env" "table" (table 1 funcref))'):
        with pytest.raises(UniversalEngineError, match=r"asks for 1 import\(s\)"):
            UniversalEngine(engine_shaped("i64.const 0", before=wanted))


def test_a_module_with_other_exports_is_refused():
    # (module (memory (export "memory") 1)), as in wasm/test/abi.test.js
    memory_only = bytes([0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0])
    with pytest.raises(UniversalEngineError, match="does not export the engine interface"):
        UniversalEngine(memory_only)
    one_more = engine_shaped("i64.const 0", before='(global (export "extra") i32 (i32.const 0))')
    with pytest.raises(UniversalEngineError, match="does not export the engine interface"):
        UniversalEngine(one_more)
    other_signature = wasmtime.wat2wasm("""(module (memory (export "memory") 1)
      (func (export "tee_attest_alloc") (param i32) (result i32) i32.const 1024)
      (func (export "tee_attest_free") (param i32 i32))
      (func (export "tee_attest_call") (param i32 i32 i32 i32) (result i32) i32.const 0))""")
    with pytest.raises(UniversalEngineError, match="tee_attest_call is not the engine's"):
        UniversalEngine(other_signature)


def test_bytes_that_are_not_a_module_are_refused():
    with pytest.raises(UniversalEngineError, match="could not be loaded"):
        UniversalEngine(b"\x00asm\x01\x00\x00\x00\xff")
    with pytest.raises(UniversalEngineError, match="could not be loaded"):
        UniversalEngine(b"")


def test_a_fake_module_can_answer():
    # A fake has to be able to pass, or the tests that want it to fail prove nothing.
    good = b'{"ok":true,"result":"ok","checks":[]}'
    assert UniversalEngine(answering(good)).verify(REQUEST) == {"ok": True, "result": "ok", "checks": []}


def test_a_trap_is_an_error_never_a_verdict():
    trapping = UniversalEngine(trapping_module())
    with pytest.raises(UniversalEngineError, match="unreachable") as failure:
        trapping.verify(REQUEST)
    assert isinstance(failure.value.__cause__, wasmtime.Trap)
    # And again: the dropped instance is replaced, the answer is still an error.
    for call in (lambda: trapping.verify(REQUEST), lambda: trapping.inspect(REQUEST), trapping.providers, trapping.version, lambda: trapping.call("verify", {})):
        with pytest.raises(UniversalEngineError):
            call()


def test_an_instance_that_trapped_is_never_asked_again():
    # Each instance traps on its first call and would call the evidence good on its second.
    verdict = b'{"ok":true,"result":"ok"}'
    once = engine_shaped(
        f"global.get $calls if i64.const {(ANSWER_AT << 32) | len(verdict)} return end i32.const 1 global.set $calls unreachable",
        before="(global $calls (mut i32) (i32.const 0))",
        data=verdict,
    )
    # The module is what this test takes it for: asked twice, one instance traps and then passes.
    store = wasmtime.Store()
    call = wasmtime.Instance(store, wasmtime.Module(store.engine, once), []).exports(store)["tee_attest_call"]
    with pytest.raises(wasmtime.Trap):
        call(store, 0, 0, 0, 0)
    assert call(store, 0, 0, 0, 0) >> 32 == ANSWER_AT

    poisoned = UniversalEngine(once)
    for _ in range(3):
        with pytest.raises(UniversalEngineError, match="unreachable"):
            poisoned.verify(REQUEST)


@pytest.mark.parametrize("answer", [b"", b"not json", b"\xff\xfe", b'{"ok":false', b"NaN", b'{"ok":false,"result":"attestation_rejected"} x', b'{"ok":false,"result":"\xff"}'])
def test_an_answer_that_is_not_json_is_an_error(answer):
    broken = UniversalEngine(answering(answer))
    for call in (lambda: broken.call("verify", {}), lambda: broken.verify(REQUEST), lambda: broken.inspect(REQUEST), broken.providers, broken.version):
        with pytest.raises(UniversalEngineError):
            call()


@pytest.mark.parametrize(
    "answer",
    [
        b"[]",
        b"true",
        b"{}",
        b'{"ok":true}',
        b'{"ok":"true","result":"ok"}',
        b'{"ok":"false","result":"attestation_rejected"}',
        b'{"ok":1,"result":"ok"}',
        b'{"ok":true,"result":"attestation_rejected"}',
        b'{"ok":false,"result":"ok"}',
    ],
)
def test_an_answer_that_is_not_a_verdict_is_an_error(answer):
    with pytest.raises(UniversalEngineError, match="not a verdict|not a JSON object"):
        UniversalEngine(answering(answer)).verify(REQUEST)


def test_a_workload_digest_that_is_not_a_digest_is_an_error():
    good = "0a" * 32

    def compute(answer):
        return UniversalEngine(answering(json.dumps(answer).encode())).compute_workload_digest({})

    assert compute({"value": good}) == good
    for value in ("", None, 7, [good], good[1:], good + "0", good.upper(), "0x" + good, good + "\n", "zz" * 32):
        with pytest.raises(UniversalEngineError, match="workload_digest is not a digest"):
            compute({"value": value})
    with pytest.raises(UniversalEngineError, match="workload_digest is not a digest"):
        compute({})


def test_an_answer_the_host_cannot_read_is_an_error():
    nowhere = UniversalEngine(engine_shaped("i64.const 5"))
    with pytest.raises(UniversalEngineError, match="no answer"):
        nowhere.verify(REQUEST)
    past_the_end = UniversalEngine(engine_shaped(f"i64.const {(65530 << 32) | 100}"))
    with pytest.raises(UniversalEngineError, match="outside its memory"):
        past_the_end.verify(REQUEST)
    no_memory = UniversalEngine(engine_shaped("i64.const 0", alloc="i32.const 0"))
    with pytest.raises(UniversalEngineError, match="out of memory"):
        no_memory.verify(REQUEST)


def test_the_engine_still_answers_after_a_fake_module_failed(engine):
    assert engine.version()["engine"]["name"] == "tee-attest-core"
    assert engine.version()["hardware"] == ["tdx", "sev-snp", "nitro"]


def test_input_that_is_not_json_is_an_error_answer_not_a_crash(engine):
    for raw in (b"\xff\xfe", b"", b"{", b"null"):
        answer = json.loads(engine.call_bytes("verify", raw))
        assert answer["ok"] is False
        assert answer["error"]["code"] == "unsupported_request"
    assert json.loads(engine.call_bytes("no-such-operation", b""))["error"]["code"] == "unsupported_request"


def test_a_request_json_cannot_write_raises_before_the_engine_is_called(engine):
    # json refuses these instead of dropping them, so the engine never sees a request that
    # lost an expectation or a limit on the way.
    for lost, error in ((float("nan"), ValueError), (float("inf"), ValueError), (b"bytes", TypeError), (object(), TypeError)):
        with pytest.raises(error):
            engine.verify({**REQUEST, "policy": {"max_age_seconds": lost}})


def test_the_time_comes_from_the_host_argument_and_a_request_cannot_set_it(engine):
    vector = vector_named("nitro.json", "real-nitro-nonce")
    assert engine.verify(vector["request"], vector["host"])["ok"] is True
    refused = engine.verify({**vector["request"], "now": vector["host"]["now"]}, vector["host"])
    assert (refused["ok"], refused["result"]) == (False, "unsupported_request")
    assert engine.call("verify", {"request": vector["request"]})["error"]["code"] == "unsupported_request"


def test_a_genuine_document_judged_at_this_machines_time_is_not_ok(engine):
    vector = vector_named("nitro.json", "real-nitro-nonce")
    # No host: the time is now, and the document's certificates expired years ago.
    today = engine.verify(vector["request"])
    assert today["ok"] is False
    assert [(check["name"], check["ok"]) for check in today["checks"]] == [("quote", False)]
    assert engine.verify(vector["request"], {})["ok"] is False
    assert engine.verify(vector["request"], {"now": None})["ok"] is False


def test_host_now_defaults_to_the_clock_in_whole_seconds(engine, monkeypatch):
    vector = vector_named("nitro.json", "real-nitro-nonce")
    monkeypatch.setattr("tee_attest.universal.time.time", lambda: vector["host"]["now"] + 0.75)
    assert engine.verify(vector["request"])["ok"] is True
    # The rest of a host is kept when only the time is defaulted.
    custom = vector_named("snp.json", "synthetic-milan-vcek")
    monkeypatch.setattr("tee_attest.universal.time.time", lambda: float(custom["host"]["now"]))
    verdict = engine.verify(custom["request"], {"anchors": custom["host"]["anchors"]})
    assert disagreements(custom, verdict) == []
    assert verdict["trust_anchors"] == "custom"
    assert "now" not in custom["host"]["anchors"] and set(custom["host"]) == {"now", "anchors"}


def test_inspect_reads_without_verifying(engine):
    vector = vector_named("snp.json", "real-milan-inspect")
    report = engine.inspect(vector["request"], vector["host"])
    assert report["verified"] is False
    assert disagreements(vector, report) == []
    assert engine.inspect({"provider": "nobody", "evidence": {}})["error"]["code"] == "unsupported_request"


def test_providers_lists_the_registry_and_refuses_a_bad_host(engine):
    listed = vector_named("providers.json", "list")
    assert engine.providers() == listed["expect"]["value"]["providers"]
    registered = vector_named("providers.json", "registered-provider-listed")
    assert engine.providers(registered["input"]["host"]) == registered["expect"]["value"]["providers"]
    # A host cannot take a built-in id: the engine's own reason is the error.
    registered["input"]["host"]["providers"][0]["id"] = "near"
    with pytest.raises(UniversalEngineError, match="near"):
        engine.providers(registered["input"]["host"])


def test_the_exporter_helper_matches_openssls_values(engine):
    vector = vector_named("bindings.json", "exporter-tls-aes-256-gcm-sha384-channel-binding")
    assert engine.tls13_exporter(hash="sha384", exporter_master_secret=vector["input"]["exporter_master_secret"]) == vector["expect"]["value"]["value"]
    with pytest.raises(UniversalEngineError, match="sha256 or sha384"):
        engine.tls13_exporter(hash="md5", exporter_master_secret=vector["input"]["exporter_master_secret"])


def test_the_workload_digest_helper_matches_the_vectors(engine):
    vector = vector_named("workload.json", "digest-fixed-value")
    assert engine.compute_workload_digest(vector["input"]["manifest"]) == vector["expect"]["value"]["value"]
    with pytest.raises(UniversalEngineError, match="layers"):
        engine.compute_workload_digest({**vector["input"]["manifest"], "layers": []})


def test_the_module_is_found_by_argument_then_environment_then_checkout(monkeypatch, tmp_path):
    missing = tmp_path / "missing.wasm"
    monkeypatch.setenv(WASM_ENV, str(missing))
    assert UniversalEngine(WASM).version()["engine"]["name"] == "tee-attest-core"
    assert UniversalEngine(str(WASM)).version()["engine"]["name"] == "tee-attest-core"
    with pytest.raises(UniversalEngineError, match=f"missing.wasm .*{WASM_ENV}"):
        UniversalEngine()
    with pytest.raises(UniversalEngineError, match="the path given"):
        UniversalEngine(missing)
    copied = tmp_path / "copy.wasm"
    copied.write_bytes(WASM.read_bytes())
    monkeypatch.setenv(WASM_ENV, str(copied))
    assert UniversalEngine().version()["engine"]["name"] == "tee-attest-core"
    # The environment is asked before the checkout.
    copied.write_bytes(trapping_module())
    with pytest.raises(UniversalEngineError, match="unreachable"):
        UniversalEngine().version()
    monkeypatch.delenv(WASM_ENV)
    assert UniversalEngine().version()["engine"]["name"] == "tee-attest-core"


def test_an_installed_copy_says_the_module_is_not_shipped(monkeypatch, tmp_path):
    monkeypatch.delenv(WASM_ENV, raising=False)
    installed = tmp_path / "site-packages" / "tee_attest" / "universal.py"
    monkeypatch.setattr("tee_attest.universal.__file__", str(installed))
    with pytest.raises(UniversalEngineError, match="not shipped inside this package yet"):
        UniversalEngine()


def test_without_wasmtime_the_error_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "wasmtime", None)
    with pytest.raises(UniversalEngineError, match=r"tee-attest\[universal\]"):
        UniversalEngine(WASM)


def test_importing_the_package_does_not_import_wasmtime():
    script = "import sys, tee_attest, tee_attest.universal; sys.exit(1 if 'wasmtime' in sys.modules else 0)"
    assert subprocess.run([sys.executable, "-c", script], check=False, timeout=120).returncode == 0
