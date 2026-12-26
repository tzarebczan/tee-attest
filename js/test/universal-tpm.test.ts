import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { build } from "esbuild";
import { expect, it } from "vitest";
import { Engine, type CanonicalEvidence as WasmEvidence } from "../../wasm/js/index.js";
import { call, inspect, verify, type CanonicalEvidence, type Host, type Request } from "../src/universal/index.ts";

type Fixture = { name: string; request: Request & { evidence: CanonicalEvidence }; host: Host };
const { vectors }: { vectors: Fixture[] } = JSON.parse(readFileSync(new URL("../../spec/vectors/universal/workload.json", import.meta.url), "utf8"));
const fixture = (name = "browser-tee-snp-tpm") => structuredClone(vectors.find((v) => v.name === name)!);
const wasm = await Engine.load();
const wrong = "ff".repeat(32);

it("verifies a browser-tee workload and measured boot together, including through a registered provider", async () => {
  const { request, host } = fixture();
  const evidence: WasmEvidence = { ...request.evidence, tpm: request.evidence.tpm! };
  const answer = await verify(request, host);
  expect(answer).toStrictEqual(wasm.verify({ ...request, evidence }, host));
  expect(answer).toMatchObject({ ok: true, trust_anchors: "custom", workload_digest: request.expect!.workload_digest,
    facts: { tpm: { verified: true, event_log_verified: true, pcrs: request.policy!.tpm!.pcrs } } });
  expect(answer.checks.at(-1)).toMatchObject({ name: "tpm", ok: true, optional: false });
  request.provider = "test-cloud";
  host.providers = [{ id: request.provider, hardware: ["sev-snp"], binding: "workload/v1" }];
  expect(await verify(request, host)).toStrictEqual({ ...answer, provider: request.provider });
  expect(await inspect(request, host)).toStrictEqual(wasm.inspect(request, host));
  expect(await inspect(request, host)).toMatchObject({ verified: false });
  expect(await verify(request, { ...host, now: 1 })).toMatchObject({ ok: false, checks: [{ name: "quote", ok: false }] });
  expect(await verify(request, { ...host, anchors: {} })).toMatchObject({ ok: false, trust_anchors: "production" });
});

it("delegates positional TPM fields in both canonical evidence and policy to the WASM engine", async () => {
  const { request, host } = fixture();
  const { provider, evidence, expect: wanted, policy } = request;
  const positionalEvidence = [null, evidence.snp, null, null, null, evidence.workload_digest, evidence.tpm];
  const positionalPolicy = [["UpToDate"], [], policy!.measurements, true, 60, {}, {}, policy!.tpm];
  const { tpm: _tpm, ...noPolicy } = policy!;
  const { tpm: _quote, ...noEvidence } = evidence;
  for (const input of [
    { request: [provider, positionalEvidence, wanted, noPolicy], host },
    { request: [provider, noEvidence, wanted, positionalPolicy], host },
    { request: [provider, positionalEvidence, wanted, positionalPolicy], host },
  ]) {
    for (const op of ["verify", "inspect"]) expect(await call(op, input)).toStrictEqual(wasm.call(op, input));
  }
  // A positional policy must supply max_age_seconds to reach tpm. That field is Nitro-only.
  expect(await call("verify", { request: [provider, positionalEvidence, wanted, policy], host })).toMatchObject({ ok: true });
  expect(await call("verify", { request: [provider, noEvidence, wanted, positionalPolicy], host })).toMatchObject({
    result: "unsupported_request", error: { message: expect.stringContaining("max_age_seconds") },
  });
});

it("protects the entire request, not just the TPM fields", async () => {
  const { request, host } = fixture();
  const { certs, ...snp } = request.evidence.snp!;
  request.evidence.snp = snp;
  const unavailable = await verify(request, host);
  expect(unavailable).toStrictEqual(wasm.verify(request, host));
  expect(unavailable.result).toBe("verifier_unavailable");
  expect(unavailable.error!.needs!.length).toBeGreaterThan(0);
  request.collateral = { snp_certs: Array.isArray(certs) ? certs : [certs!] };
  expect((await verify(request, host)).ok).toBe(true);
  request.expect!.nonce = wrong;
  const rejected = await verify(request, host);
  expect(rejected).toStrictEqual(wasm.verify(request, host));
  expect(rejected.ok).toBe(false);
  expect(rejected).not.toHaveProperty("workload_digest");
  expect(rejected.checks).toContainEqual(expect.objectContaining({ name: "nonce", ok: false }));
});

it("never treats a trust selector as proof of a quote, or accepts evidence without checking it", async () => {
  const { request, host } = fixture();
  const quote = request.evidence.tpm!;
  delete request.evidence.tpm;
  for (const selector of [{ ak_spki_sha256: wrong }, { root_ca_pem: "no certificate" }]) {
    request.policy!.tpm = selector;
    const answer = await verify(request, host);
    expect(answer).toStrictEqual(wasm.verify(request, host));
    expect(answer.ok).toBe(false);
    expect(answer.facts).not.toHaveProperty("tpm");
    expect(answer.checks.at(-1)).toMatchObject({ name: "tpm", ok: false });
  }
  for (const policy of [{ required: true }, { require_event_log: true }, { expected_pcr4_boot_digest: wrong }, { pcrs: { "4": wrong } }]) {
    request.policy!.tpm = policy;
    expect((await verify(request, host)).checks.at(-1)).toMatchObject({ name: "tpm", ok: false, optional: false });
  }
  delete request.policy!.tpm;
  request.evidence.tpm = quote; // synthetic AK must not be accepted under the default GCP root
  const answer = await verify(request, host);
  expect(answer).toStrictEqual(wasm.verify(request, host));
  expect(answer.checks.at(-1)).toMatchObject({ name: "tpm", ok: false, optional: false });
});

for (const mutation of ["no final PCR4", "only PCR0", "conflicting anchors", "AK", "PCR", "UKI digest", "event log", "signature", "report binding"]) {
  it(`rejects a different ${mutation} without publishing verified TPM facts or a workload digest`, async () => {
    const { request, host } = fixture();
    const tpm = request.evidence.tpm!;
    const policy = request.policy!.tpm!;
    switch (mutation) {
      case "no final PCR4": delete policy.pcrs; break;
      case "only PCR0": policy.pcrs = { "0": wrong }; break;
      case "conflicting anchors": policy.root_ca_pem = "invalid"; break;
      case "AK": policy.ak_spki_sha256 = wrong; break;
      case "PCR": policy.pcrs!["4"] = wrong; break;
      case "UKI digest": policy.expected_pcr4_boot_digest = wrong; break;
      case "event log": delete tpm.event_log; break;
      case "signature": {
        const bytes = Buffer.from(tpm.signature, "base64");
        bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
        tpm.signature = bytes.toString("base64");
        break;
      }
      case "report binding": {
        const bytes = Buffer.from(tpm.message, "base64");
        bytes[10] = bytes[10]! ^ 1;
        tpm.message = bytes.toString("base64");
      }
    }
    const answer = await verify(request, host);
    expect(answer).toStrictEqual(wasm.verify(request, host));
    expect(answer.result).toBe("attestation_rejected");
    expect(answer.checks.at(-1)).toMatchObject({ name: "tpm", ok: false, optional: false });
    expect(answer.facts).not.toHaveProperty("tpm");
    expect(answer).not.toHaveProperty("workload_digest");
  });
}

it("rejects lossy, unknown and optional TPM fields before they could weaken a policy", async () => {
  const { request, host } = fixture();
  for (const tpm of [null, { required: null }, { pcrs: null }, { pcrs: { "4": null } }, { require_event_log: null }, { required: undefined }, { requred: true }, { ak_spki_sha256: null }, { root_ca_pem: null }, { expected_pcr4_boot_digest: null }]) {
    const input = { request: { ...request, policy: { ...request.policy, tpm } }, host };
    expect(await call("verify", input)).toMatchObject({ ok: false, result: "unsupported_request" });
    expect(await call("inspect", input)).toMatchObject({ error: { code: "unsupported_request" } });
  }
  expect(await call("verify", { request: { ...request, policy: { ...request.policy, optional_checks: ["tpm"] } }, host })).toMatchObject({ result: "unsupported_request" });
});

it("permits a signed zero RTMR2 only with explicit UKI opt-in and complete boot pins", async () => {
  const { request, host } = fixture("browser-tee-tdx-uki");
  expect(await verify(request, host)).toMatchObject({ ok: true, engine: { name: "tee-attest-js" } });
  const policy = request.policy!;
  const rule = (policy.measurements as { allow: Record<string, string>[] }).allow[0]!;
  for (const name of ["mr_td", "rtmr0", "rtmr1", "rtmr2"]) {
    const pin = { ...rule };
    if (name === "rtmr2") delete pin[name];
    else pin[name] = "00".repeat(48);
    policy.measurements = { allow: [pin] };
    expect((await verify(request, host)).result).toBe("unsupported_request");
  }
  policy.measurements = { allow: [{ ...rule, rtmr2: "00" }] };
  expect((await verify(request, host)).result).toBe("unsupported_request");
  expect(wasm.verify(request, host).result).toBe("unsupported_request");
  policy.measurements = { allow: [rule] };
  delete policy.tdx;
  expect((await verify(request, host)).result).toBe("unsupported_request");
});

it("the browser bundle works offline and cannot fall back to native JS when WebAssembly is blocked", async () => {
  const { outputFiles } = await build({ entryPoints: [new URL("../dist/universal/index.js", import.meta.url).pathname],
    bundle: true, write: false, platform: "browser", format: "iife", globalName: "api", target: "es2022" });
  const bundle = (wasm: boolean) => runInNewContext(`${outputFiles[0]!.text}\napi`, { TextEncoder, TextDecoder, crypto },
    { timeout: 3000, contextCodeGeneration: { wasm, strings: false } }) as { verify: typeof verify; inspect: typeof inspect };
  const { request, host } = fixture();
  expect(await bundle(true).verify(request, host)).toEqual(wasm.verify(request, host));
  const blocked = bundle(false);
  expect(await blocked.verify(request, host)).toMatchObject({ ok: false, result: "verifier_unavailable", checks: [], facts: {} });
  expect(await blocked.inspect(request, host)).toMatchObject({ error: { code: "verifier_unavailable" } });
  const snp = fixture("browser-tee-snp");
  expect((await blocked.verify(snp.request, snp.host)).ok).toBe(true);
});
