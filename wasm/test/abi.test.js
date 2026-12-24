import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Engine, EngineError } from "../js/index.js";
import { loadVectors, trappingModule } from "./vector-check.js";

const bytes = readFileSync(new URL("../pkg/tee_attest.wasm", import.meta.url));
const build = JSON.parse(readFileSync(new URL("../pkg/BUILD.json", import.meta.url), "utf8"));
const module = new WebAssembly.Module(bytes);

test("the module imports nothing: no network, clock, randomness or files can reach it", () => {
  assert.deepEqual(WebAssembly.Module.imports(module), []);
});

test("the module exports the three functions and its memory, nothing else", () => {
  assert.deepEqual(WebAssembly.Module.exports(module).map((e) => `${e.kind} ${e.name}`).sort(), ["function tee_attest_alloc", "function tee_attest_call", "function tee_attest_free", "memory memory"]);
});

test("pkg/tee_attest.wasm is the build that BUILD.json records", () => {
  assert.equal(createHash("sha256").update(bytes).digest("hex"), build.sha256);
  assert.equal(bytes.length, build.bytes);
  assert.equal(build.imports, 0);
});

test("the engine names itself and the roots it pins", async () => {
  const engine = await Engine.load();
  const version = engine.version();
  assert.equal(version.engine.name, "tee-attest-core");
  assert.deepEqual(version.hardware, ["tdx", "sev-snp", "nitro"]);
  assert.deepEqual(version.roots.nitro_root_der_sha256, ["641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"]);
  assert.deepEqual(version.roots.amd_ark_spki_sha256.map((r) => r.product), ["Milan", "Genoa", "Turin"]);
});

test("a module that wants imports is refused before it is instantiated", () => {
  // (module (import "env" "now" (func)))
  const wantsClock = new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 11, 1, 3, 101, 110, 118, 3, 110, 111, 119, 0, 0]));
  assert.throws(() => Engine.fromModule(wantsClock), EngineError);
});

test("a module with other exports is refused", () => {
  // (module (memory (export "memory") 1))
  const memoryOnly = new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0]));
  assert.throws(() => Engine.fromModule(memoryOnly), EngineError);
});

test("a trap is an EngineError, never a verdict", () => {
  const engine = Engine.fromModule(trappingModule());
  assert.throws(() => engine.verify({ provider: "tank", evidence: {} }), (error) => error instanceof EngineError && /unreachable/.test(String(error.cause?.message)));
  // And again: the dropped instance is replaced, the answer is still an error.
  assert.throws(() => engine.verify({ provider: "tank", evidence: {} }), EngineError);
});

test("input that is not UTF-8 or not JSON is an error answer, not a crash", async () => {
  const engine = await Engine.load();
  for (const input of [new Uint8Array([0xff, 0xfe]), new Uint8Array(0), new TextEncoder().encode("{"), new TextEncoder().encode("null")]) {
    const answer = JSON.parse(engine.callBytes("verify", input));
    assert.equal(answer.ok, false);
    assert.equal(answer.error.code, "unsupported_request");
  }
  assert.equal(JSON.parse(engine.callBytes("no-such-operation", new Uint8Array(0))).error.code, "unsupported_request");
});

test("the host's time defaults to this machine's clock and a request cannot set it", async () => {
  const engine = await Engine.load();
  const refused = engine.call("verify", { request: { provider: "tank", evidence: {}, now: 1 }, host: { now: 1 } });
  assert.equal(refused.error.code, "unsupported_request");
  const noHost = engine.call("verify", { request: { provider: "tank", evidence: {} } });
  assert.equal(noHost.error.code, "unsupported_request");
});

test("a megabyte of input and thousands of calls leave the engine working", async () => {
  const engine = await Engine.load();
  const big = engine.verify({ provider: "aws-nitro", evidence: { document: "00".repeat(600_000) }, expect: { nonce: "11".repeat(32) } });
  assert.equal(big.ok, false);
  for (let i = 0; i < 3000; i++) assert.equal(engine.verify({ provider: "nobody", evidence: {} }).result, "unsupported_request");
  assert.equal(engine.version().engine.name, "tee-attest-core");
});

test("a request JSON would silently weaken is refused, never sent on", async () => {
  const engine = await Engine.load();
  const vector = loadVectors("nitro.json").find((v) => v.name === "real-nitro-nonce");
  assert.equal(engine.verify(vector.request, vector.host).ok, true);
  // JSON leaves an undefined out and writes NaN as null: the check the caller wrote would be gone.
  const weakened = {
    "expect.nonce undefined": { ...vector.request, expect: { ...vector.request.expect, nonce: undefined } },
    "policy.max_age_seconds NaN": { ...vector.request, policy: { ...vector.request.policy, max_age_seconds: Number.NaN } },
    "policy.max_age_seconds Infinity": { ...vector.request, policy: { ...vector.request.policy, max_age_seconds: Infinity } },
    "a bigint": { ...vector.request, policy: { ...vector.request.policy, max_age_seconds: 300n } },
    "undefined inside a list": { ...vector.request, policy: { measurements: { allow: [undefined] } } },
  };
  for (const [what, request] of Object.entries(weakened)) {
    const verdict = engine.verify(request, vector.host);
    assert.equal(verdict.ok, false, what);
    assert.equal(verdict.result, "unsupported_request", what);
    assert.equal(verdict.error.code, "unsupported_request", what);
    assert.deepEqual(verdict.checks, [], what);
    assert.equal(engine.inspect(request, vector.host).error.code, "unsupported_request", what);
  }
  // The engine itself refuses a null where a value belongs, for callers that do not come through this wrapper.
  const raw = engine.call("verify", { request: { ...vector.request, expect: { ...vector.request.expect, nonce: null } }, host: vector.host });
  assert.equal(raw.result, "unsupported_request");
});
