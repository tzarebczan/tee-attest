// Live end-to-end run against the real providers, Intel PCS and NVIDIA NRAS.
//   node --env-file=.env e2e/live.ts        (NEAR_API_KEY, VENICE_API_KEY)
// Every step prints PASS / FAIL / SKIP; exits 1 on any FAIL. Writes out/live-report.json.

import { mkdirSync, writeFileSync } from "node:fs";
import { Attestor, createAttestedFetch, defaultVerifiers, formatAttestation, near, type Receipt, venice } from "../src/index.ts";
import { pinnedFetchFactory, tlsSpki } from "../src/node.ts";

const NEAR_MODEL = process.env.NEAR_MODEL ?? "Qwen/Qwen3.8-27B";
const VENICE_MODEL = process.env.VENICE_MODEL ?? "e2ee-qwen3-8-27b";
const results: Array<{ step: string; status: "PASS" | "FAIL" | "SKIP"; detail: string; ms: number }> = [];
const receipts: Receipt[] = [];

async function step(name: string, run: () => Promise<string>) {
  const t = Date.now();
  try {
    const detail = await run();
    const skip = detail.startsWith("SKIP");
    results.push({ step: name, status: skip ? "SKIP" : "PASS", detail, ms: Date.now() - t });
  } catch (error) {
    results.push({ step: name, status: "FAIL", detail: String((error as Error).message ?? error).slice(0, 500), ms: Date.now() - t });
  }
  const r = results.at(-1)!;
  console.log(`${r.status.padEnd(4)} ${name} (${r.ms} ms)\n     ${r.detail}`);
}

const attestor = new Attestor({ verifiers: defaultVerifiers({ tlsSpki }), onReceipt: (r) => receipts.push(r) });
const nearP = near({ apiKey: process.env.NEAR_API_KEY });
const veniceP = venice({ apiKey: process.env.VENICE_API_KEY });
const pinnedFetch = await pinnedFetchFactory();
const ask = (model: string, content: string, extra: Record<string, unknown> = {}) => ({
  method: "POST",
  body: JSON.stringify({ model, messages: [{ role: "user", content }], max_tokens: 800, ...extra }),
});
const needs = (ok: boolean, what: string) => {
  if (!ok) throw new Error(what);
};

await step("near: attest gateway + model enclaves (Intel DCAP from Intel, NRAS JWT vs NVIDIA JWKS, TLS key observed)", async () => {
  const a = await attestor.attest(nearP, NEAR_MODEL);
  needs(a.gateway?.ok === true && a.gateway.tlsSpkiSha256 !== undefined, "gateway TLS binding not verified");
  return `${a.trusted.length} enclaves trusted; checks: ${a.models[0]!.checks.map((c) => c.name).join(",")}`;
});

await step("near e2ee (nearai-v3): sealed chat, reply bound by enclave signature over exact bytes", async () => {
  const f = createAttestedFetch({ attestor, provider: nearP });
  const r = await f(`${nearP.baseUrl}/chat/completions`, ask(NEAR_MODEL, "Reply with exactly the word: pong"));
  const body = await r.json();
  needs(r.ok, `HTTP ${r.status}`);
  needs(f.last?.binding === "exact", `binding ${f.last?.binding}: ${f.last?.detail}`);
  return `reply ${JSON.stringify(body.choices[0].message.content).slice(0, 60)}; ${f.last?.detail}`;
});

await step("near e2ee: tool definitions sealed, model's tool call returned and signature-checked", async () => {
  const f = createAttestedFetch({ attestor, provider: nearP });
  const tools = [{ type: "function", function: { name: "get_weather", description: "Weather for a city", parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] } } }];
  const r = await f(`${nearP.baseUrl}/chat/completions`, ask(NEAR_MODEL, "What's the weather in Paris? Use the tool.", { tools, tool_choice: "auto" }));
  const body = await r.json();
  const call = body.choices[0].message.tool_calls?.[0];
  needs(call?.function?.name === "get_weather", `no tool call: ${JSON.stringify(body.choices[0].message).slice(0, 200)}`);
  needs(f.last?.binding === "exact", `binding ${f.last?.binding}`);
  return `tool call ${call.function.name}(${call.function.arguments}); exact`;
});

await step("near e2ee streaming, attest: per-call (fresh nonce for this request)", async () => {
  const before = receipts.filter((r) => r.kind === "attestation").length;
  const f = createAttestedFetch({ attestor, provider: nearP, attest: "per-call" });
  const r = await f(`${nearP.baseUrl}/chat/completions`, ask(NEAR_MODEL, "Count to three.", { stream: true }));
  const text = await r.text();
  needs(text.includes("data: [DONE]"), "not an SSE stream");
  needs(receipts.filter((r) => r.kind === "attestation").length === before + 1, "did not attest for this call");
  needs(f.last?.binding === "exact", `binding ${f.last?.binding}`);
  return `streamed ${text.length} bytes; fresh attestation + exact signature`;
});

await step("near tls-pinned-gateway: TLS pinned to the attested gateway key, background signature check", async () => {
  const f = createAttestedFetch({ attestor, provider: nearP, wire: "tls-pinned-gateway", pinnedFetch, signatures: "background" });
  const r = await f(`${nearP.baseUrl}/chat/completions`, ask(NEAR_MODEL, "Say hi.", { stream: false }));
  needs(r.ok, `HTTP ${r.status}`);
  await r.text();
  const stats = await f.settle();
  needs(stats.exact === 1, `stats ${JSON.stringify(stats)} ${f.last?.detail}`);
  return `stats ${JSON.stringify(stats)}`;
});

await step("near tls-pinned-gateway: a wrong pin refuses to connect", async () => {
  const f = createAttestedFetch({ attestor, provider: nearP, wire: "tls-pinned-gateway", pinnedFetch: () => pinnedFetch("00".repeat(32)) });
  try {
    await f(`${nearP.baseUrl}/chat/completions`, ask(NEAR_MODEL, "Say hi."));
  } catch (error) {
    const e = error as { code?: string; retryable?: boolean; message?: string };
    needs(e.code === "network_error" && e.retryable === false && String(e.message).includes("TLS_PIN_MISMATCH"), `wrong error: ${e.code} retryable=${e.retryable} ${e.message}`);
    return `refused: network_error, not retryable, TLS_PIN_MISMATCH`;
  }
  throw new Error("connected despite a wrong pin");
});

await step("venice: attest model enclave", async () => {
  const a = await attestor.attest(veniceP, VENICE_MODEL);
  return `${a.trusted.length} enclave trusted, signer ${a.trusted[0]!.signingAddress}`;
});

await step("venice e2ee (dstack-v1): sealed text chat, signature must bind exact bytes", async () => {
  const f = createAttestedFetch({ attestor, provider: veniceP, require: "exact" });
  try {
    const r = await f(`${veniceP.baseUrl}/chat/completions`, ask(VENICE_MODEL, "Reply with exactly the word: pong"));
    if (r.status === 402) return `SKIP: Venice account has no credit (HTTP 402); attestation above still ran`;
    needs(r.ok, `HTTP ${r.status}: ${(await r.text()).slice(0, 200)}`);
    const body = await r.json();
    return `reply ${JSON.stringify(body.choices[0].message.content).slice(0, 40)}; binding ${f.last?.binding}: ${f.last?.detail}`;
  } catch (error) {
    throw error;
  }
});

const nearAttestation = receipts.find((r) => r.kind === "attestation" && r.provider === "near");
mkdirSync(new URL("../out/", import.meta.url), { recursive: true });
writeFileSync(new URL("../out/live-report.json", import.meta.url), JSON.stringify({ at: new Date().toISOString(), results, receipts }, null, 2));
if (nearAttestation?.kind === "attestation") console.log(`\n${nearAttestation.report}`);
void formatAttestation;
const failed = results.filter((r) => r.status === "FAIL").length;
console.log(`\n${results.filter((r) => r.status === "PASS").length} passed, ${failed} failed, ${results.filter((r) => r.status === "SKIP").length} skipped`);
process.exit(failed ? 1 : 0);
