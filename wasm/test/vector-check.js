// The shared universal vectors (spec/vectors/universal) and how an answer is held against one.
// Used by this package's tests and by the other packages that run the same vectors.

import { readFileSync } from "node:fs";

const dir = new URL("../../spec/vectors/universal/", import.meta.url);

/** Each file and the least number of vectors it must hold, so an emptied file cannot pass. */
export const VECTOR_FILES = { "snp.json": 76, "nitro.json": 58, "tdx.json": 31, "bindings.json": 39, "providers.json": 44, "workload.json": 106 };

export function loadVectors(file) {
  const { vectors } = JSON.parse(readFileSync(new URL(file, dir), "utf8"));
  if (!Array.isArray(vectors) || vectors.length < VECTOR_FILES[file]) throw new Error(`${file} has ${vectors?.length} vectors, expected at least ${VECTOR_FILES[file]}`);
  return vectors;
}

export const allVectors = () => Object.keys(VECTOR_FILES).flatMap((file) => loadVectors(file).map((vector) => ({ file, ...vector })));
export const opOf = (vector) => vector.op ?? "verify";
export const inputOf = (vector) => vector.input ?? { request: vector.request, host: vector.host };

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const outcome = (check) => (check.ok ? "pass" : check.optional ? "optional" : "fail");

/** What `answer` got wrong for this vector, as text. Empty when it is what the vector demands. */
export function disagreements(vector, answer) {
  const expect = vector.expect;
  const wrong = [];
  const differ = (what, got, want) => {
    if (!same(got, want)) wrong.push(`${what}: want ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
  };
  const op = opOf(vector);
  if (op === "verify") {
    differ("result", answer.result, expect.result);
    differ("ok", answer.ok, expect.result === "ok");
    if (expect.checks) differ("checks", (answer.checks ?? []).map((c) => [c.name, outcome(c)]), expect.checks);
    for (const key of ["hardware", "binding", "trust_anchors", "workload_digest"]) if (expect[key] !== undefined) differ(key, answer[key], expect[key]);
    if (answer.ok !== true) differ("workload_digest of a verdict that is not ok", answer.workload_digest, undefined);
    for (const [key, value] of Object.entries(expect.facts ?? {})) differ(`facts.${key}`, answer.facts?.[key], value);
    for (const [key, value] of Object.entries(expect.measurements ?? {})) differ(`measurements.${key}`, answer.measurements?.[key], value);
    if (expect.needs) differ("needs", answer.error?.needs, expect.needs);
    if (["evidence_malformed", "unsupported_request", "verifier_unavailable"].includes(expect.result)) {
      differ("error.code", answer.error?.code, expect.result);
      differ("checks of an error", answer.checks, []);
    } else differ("error", answer.error, undefined);
  } else if (op === "inspect" && expect.result === "ok") {
    differ("verified", answer.verified, false);
    for (const key of ["hardware", "binding"]) if (expect[key] !== undefined) differ(key, answer[key], expect[key]);
    for (const [key, value] of Object.entries(expect.facts ?? {})) differ(`summary.${key}`, answer.summary?.[key], value);
    if (expect.needs) differ("needs", answer.needs, expect.needs);
  } else if (expect.result === "ok") differ("value", answer, expect.value);
  else differ("error.code", answer.error?.code, expect.result);
  return wrong;
}

/**
 * A module with the engine's interface whose call always traps:
 * (module (memory (export "memory") 1)
 *   (func (export "tee_attest_alloc") (param i32) (result i32) i32.const 1024)
 *   (func (export "tee_attest_free") (param i32 i32))
 *   (func (export "tee_attest_call") (param i32 i32 i32 i32) (result i64) unreachable))
 */
export const trappingModule = () => {
  const name = (text) => [text.length, ...Buffer.from(text)];
  const section = (id, body) => [id, body.length, ...body];
  const types = section(1, [3, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7e]);
  const functions = section(3, [3, 0, 1, 2]);
  const memory = section(5, [1, 0, 1]);
  const exports = section(7, [4, ...name("memory"), 2, 0, ...name("tee_attest_alloc"), 0, 0, ...name("tee_attest_free"), 0, 1, ...name("tee_attest_call"), 0, 2]);
  const code = section(10, [3, 5, 0, 0x41, 0x80, 0x08, 0x0b, 2, 0, 0x0b, 3, 0, 0x00, 0x0b]);
  return new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, ...types, ...functions, ...memory, ...exports, ...code]));
};

