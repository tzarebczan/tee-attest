// Opt-in: the real command, with nothing replaced, against the vendors' real services.
//
//   TEE_ATTEST_LIVE=1 node --test test/live.test.js
//   TEE_ATTEST_LIVE=1 NEAR_API_KEY=… VENICE_API_KEY=… node --test test/live.test.js
//
// Skipped otherwise: the other tests must pass with no network. The provider checks also
// need that provider's key in the environment; a key is passed on to the command and never
// printed.

import assert from "node:assert/strict";
import { test } from "node:test";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { BIN, milanBare, newClient, NOT_VERIFIED, tdxBare, textOf, VERIFIED } from "./helpers.js";

const live = process.env.TEE_ATTEST_LIVE === "1";
const skip = live ? false : "set TEE_ATTEST_LIVE=1 to ask AMD, Intel and the providers";
const needs = (variable) => (!live ? skip : process.env[variable] ? false : `set ${variable} to check this provider`);

async function connect(env = {}) {
  const client = newClient();
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [BIN], env: { PATH: process.env.PATH, ...env }, stderr: "ignore" }));
  await client.listTools();
  return client;
}

const timed = async (work) => {
  const start = performance.now();
  const value = await work();
  return { value, ms: Math.round(performance.now() - start) };
};

test("live: the command verifies the genuine Milan report with certificates from AMD's KDS", { skip }, async (t) => {
  const client = await connect();
  try {
    const first = await timed(() => client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } }));
    t.diagnostic(`first call: ${first.value.structuredContent.verdict.result}, collateral ${first.value.structuredContent.collateral}, ${first.ms} ms`);
    assert.equal(first.value.structuredContent.safe_to_send_secrets, true, textOf(first.value));
    assert.equal(first.value.structuredContent.collateral, "fetched");
    assert.ok(textOf(first.value).startsWith(`${VERIFIED}.`));
    const second = await timed(() => client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } }));
    t.diagnostic(`second call: ${second.value.structuredContent.verdict.result}, collateral ${second.value.structuredContent.collateral}, ${second.ms} ms`);
    assert.equal(second.value.structuredContent.collateral, "cache");
  } finally {
    await client.close();
  }
});

test("live: the command judges the genuine TDX quote against today's collateral from Intel's PCS", { skip }, async (t) => {
  const client = await connect();
  try {
    const { evidence, expect } = tdxBare();
    // Today's TCB status of a platform recorded earlier is Intel's to say: any status is let through, and reported.
    const policy = { measurements: "any", optional_checks: ["tcb"] };
    const result = await timed(() => client.callTool({ name: "verify_quote", arguments: { hardware: "tdx", quote: evidence.tdx.quote, expect, policy } }));
    const out = result.value.structuredContent;
    const tcb = out.verdict.checks.find((check) => check.name === "tcb");
    t.diagnostic(`${out.verdict.result}, collateral ${out.collateral}, ${result.ms} ms; tcb check: ${tcb?.ok ? "pass" : "failed, optional"} (${tcb?.detail})`);
    assert.equal(out.verdict.result, "ok", textOf(result.value));
    assert.equal(out.collateral, "fetched");
    assert.equal(out.safe_to_send_secrets, true);
  } finally {
    await client.close();
  }
});

for (const [provider, variable, model] of [
  ["near", "NEAR_API_KEY", process.env.NEAR_MODEL ?? "Qwen/Qwen3.8-27B"],
  ["venice", "VENICE_API_KEY", process.env.VENICE_MODEL ?? "e2ee-qwen3-8-27b"],
]) {
  test(`live: verify_provider checks ${provider} with a fresh nonce`, { skip: needs(variable) }, async (t) => {
    const client = await connect({ [variable]: process.env[variable] });
    try {
      const result = await timed(() => client.callTool({ name: "verify_provider", arguments: { provider, model } }, undefined, { timeout: 120_000 }));
      const out = result.value.structuredContent;
      t.diagnostic(`${provider} ${model}: ${out.result}, ${out.enclaves.length} enclaves, ${result.ms} ms`);
      assert.equal(JSON.stringify(result.value).includes(process.env[variable]), false, "the key is in no answer");
      assert.equal(out.result, "ok", textOf(result.value));
      assert.equal(out.safe_to_send_secrets, true);
      assert.ok(out.enclaves.some((enclave) => enclave.role === "model" && enclave.ok));

      const unknown = await client.callTool({ name: "verify_provider", arguments: { provider, model: "tee-attest/no-such-model" } }, undefined, { timeout: 120_000 });
      assert.equal(unknown.structuredContent.safe_to_send_secrets, false);
      assert.ok(textOf(unknown).startsWith(NOT_VERIFIED));
    } finally {
      await client.close();
    }
  });
}
