import { createRequire } from "node:module";
import { expect, it } from "vitest";
import { Engine } from "../../wasm/js/index.js";
import { EngineError, call, computeWorkloadDigest, inspect, verify, type Host, type Request } from "../src/universal/index.ts";

type Vector = { name: string; op?: string; request: Request; host: Host; input?: unknown; expect: { needs?: unknown[] } };
const { allVectors, disagreements } = createRequire(import.meta.url)("../../wasm/test/vector-check.js") as {
  allVectors(): Vector[];
  disagreements(vector: Vector, answer: unknown): string[];
};
const vectors = allVectors();
const wasm = await Engine.load();

// Only the implementation identity and human diagnostics may differ. In particular,
// compare the entire facts, measurements and needs objects, including extra fields.
function machineFields(answer: unknown) {
  const { engine, checks, error, ...fields } = answer as Record<string, unknown> & {
    checks?: Record<string, unknown>[];
    error?: Record<string, unknown>;
  };
  if (checks) fields.checks = checks.map(({ detail, ...check }) => check);
  if (error) {
    const { message, ...info } = error;
    fields.error = info;
  }
  return fields;
}

for (const vector of vectors) {
  it(vector.name, async () => {
    const op = vector.op ?? "verify";
    const input = vector.input ?? { request: vector.request, host: vector.host };
    const answer = await call(op, input);
    expect(disagreements(vector, answer)).toEqual([]);
    if (op === "verify" && (answer as { ok: boolean }).ok === false) expect(answer).not.toHaveProperty("workload_digest");
    expect(machineFields(answer)).toStrictEqual(machineFields(wasm.call(op, input)));
    if (vector.name.endsWith("-partial-chain")) {
      for (const inspection of [await call("inspect", input), wasm.call("inspect", input)]) {
        expect(inspection).toMatchObject({ verified: false, needs: vector.expect.needs });
      }
    }
  });
}

it("computeWorkloadDigest gives the digest of the shared vectors in both engines", () => {
  const { input, expect: wanted } = vectors.find((v) => v.name === "digest-fixed-value")! as unknown as { input: { manifest: Parameters<typeof computeWorkloadDigest>[0] }; expect: { value: { value: string } } };
  expect(computeWorkloadDigest(input.manifest)).toBe(wanted.value.value);
  expect(wasm.computeWorkloadDigest(input.manifest)).toBe(wanted.value.value);
  const lossy = { ...input.manifest, layers: [{ ...input.manifest.layers[0]!, bytes: Number.NaN }] };
  expect(() => computeWorkloadDigest(lossy)).toThrow(EngineError);
  expect(() => wasm.computeWorkloadDigest(lossy)).toThrow(/not a finite number/);
});

it("refuses holes in request arrays before serialization", async () => {
  const request = { provider: "custom", evidence: {}, policy: { optional_checks: new Array(2) } };
  expect(await verify(request)).toMatchObject({ result: "unsupported_request" });
  expect(await inspect(request)).toMatchObject({ error: { code: "unsupported_request" } });
});

for (const [name, kind, field, offsets] of [
  ["real-milan-vcek", "snp", "report", [80, 144, 672]],
  ["real-tdx-quote", "tdx", "quote", [184, 520, 640]],
  ["real-nitro-nonce", "", "document", [-1, -32, -64]],
] as const) {
  for (const offset of offsets) {
    it(`${name} rejects a flipped byte at ${offset}`, async () => {
      const { request, host } = structuredClone(vectors.find((v) => v.name === name)!);
      const body = (kind ? (request.evidence as Record<string, unknown>)[kind] : request.evidence) as Record<string, string>;
      const encoded = body[field]!;
      const base64 = encoded.startsWith("base64:");
      const bytes = base64 ? Buffer.from(encoded.slice(7), "base64") : Buffer.from(encoded, "hex");
      const at = offset < 0 ? bytes.length + offset : offset;
      bytes[at] = bytes[at]! ^ 1;
      body[field] = base64 ? `base64:${bytes.toString("base64")}` : bytes.toString("hex");
      const answer = await verify(request, host);
      expect(answer.ok).toBe(false);
      expect(machineFields(answer)).toStrictEqual(machineFields(wasm.call("verify", { request, host })));
    });
  }
}
