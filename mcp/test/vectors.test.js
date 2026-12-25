// Every shared vector through verify_enclave: the tool's verdict is the engine's, and the
// advice around it can never be read as a pass that the verdict is not.

import assert from "node:assert/strict";
import { test } from "node:test";
import { AjvJsonSchemaValidator } from "@modelcontextprotocol/sdk/validation/ajv";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { allVectors, disagreements, opOf } from "../../wasm/test/vector-check.js";
import { createMcpServer } from "../src/index.js";
import { longStrings, NOT_VERIFIED, vector as named, VERIFIED } from "./helpers.js";

const ERRORS = ["evidence_malformed", "unsupported_request", "verifier_unavailable"];

test("every verify vector gives the engine's verdict and advice that matches it", async (t) => {
  const engine = await Engine.load();
  const vectors = allVectors().filter((vector) => opOf(vector) === "verify");
  assert.ok(vectors.length >= 199, `only ${vectors.length} verify vectors`);
  const servers = new Map();
  /** One server per host configuration, as an operator would run one. No collateral source: a vector's verdict is the engine's alone. */
  const serverFor = (host = {}) => {
    const { now, ...fixed } = host;
    const key = JSON.stringify(host);
    if (!servers.has(key)) servers.set(key, createMcpServer({ engine, host: fixed, ...(now === undefined ? {} : { now: () => now }) }));
    return servers.get(key);
  };
  const ajv = new AjvJsonSchemaValidator();
  const tool = serverFor().tools.find((entry) => entry.name === "verify_enclave");
  const fitsOutput = ajv.getValidator(tool.outputSchema);

  const wrong = [];
  let safe = 0;
  let verifiedOnly = 0;
  for (const vector of vectors) {
    const result = await serverFor(vector.host).callTool("verify_enclave", { request: vector.request });
    const out = result.structuredContent;
    const text = result.content[0].text;
    const note = (message) => wrong.push(`${vector.file} ${vector.name}: ${message}`);

    for (const difference of disagreements(vector, out.verdict)) note(difference);
    const shape = fitsOutput(out);
    if (!shape.valid) note(`the structured result does not fit the output schema: ${shape.errorMessage}`);

    const ok = vector.expect.result === "ok";
    const production = out.verdict.trust_anchors === "production";
    if (out.verified !== ok) note(`verified is ${out.verified}`);
    if (out.safe_to_send_secrets !== (ok && production)) note(`safe_to_send_secrets is ${out.safe_to_send_secrets} for ${vector.expect.result} under ${out.verdict.trust_anchors} anchors`);
    if (result.isError !== ERRORS.includes(vector.expect.result)) note(`isError is ${result.isError} for ${vector.expect.result}`);
    if (text.startsWith(`${VERIFIED}.`) !== out.safe_to_send_secrets) note("the text's first word does not match safe_to_send_secrets");
    if (!out.safe_to_send_secrets && !text.startsWith(NOT_VERIFIED)) note("a result that is not safe does not start with the warning");
    if (out.summary !== text.split("\n")[0]) note("the summary is not the first line of the text");
    if (!text.endsWith(`safe_to_send_secrets: ${out.safe_to_send_secrets}`)) note("the text does not end with the field to act on");
    if (result.content.length !== 1 || result.content[0].type !== "text") note("more than one text block");
    for (const bytes of longStrings(vector.request.evidence)) if (text.includes(bytes)) note("the text repeats evidence bytes");
    for (const bytes of longStrings(vector.request.collateral)) if (text.includes(bytes)) note("the text repeats collateral bytes");
    if (ERRORS.includes(vector.expect.result) && typeof out.next_step !== "string") note("an error result does not say what to do next");

    if (out.safe_to_send_secrets) safe += 1;
    else if (out.verified) verifiedOnly += 1;
  }
  assert.deepEqual(wrong, []);
  assert.ok(safe >= 10, `only ${safe} vectors are safe`);
  assert.ok(verifiedOnly >= 10, `only ${verifiedOnly} vectors verify under custom anchors`);
  t.diagnostic(`${vectors.length} verify vectors under ${servers.size} host configurations: ${safe} safe to send secrets, ${verifiedOnly} verified under custom anchors and not safe, ${vectors.length - safe - verifiedOnly} not verified`);
});

test("the vectors' registered providers show in list_providers, and only from the server's own configuration", async () => {
  const engine = await Engine.load();
  const registered = allVectors().find((vector) => vector.name === "registered-provider");
  const { now, ...host } = registered.host;
  const configured = createMcpServer({ engine, host, now: () => now });
  const listed = await configured.callTool("list_providers", {});
  const acme = listed.structuredContent.providers.find((provider) => provider.id === registered.request.provider);
  assert.equal(acme.builtin, false);
  assert.equal(acme.live_check, false);
  assert.equal(listed.structuredContent.custom_trust_anchors, true);
  assert.match(listed.content[0].text, /never safe_to_send_secrets/);

  const plain = createMcpServer({ engine, now: () => now });
  const refused = await plain.callTool("verify_enclave", { request: registered.request });
  assert.equal(refused.structuredContent.verdict.result, "unsupported_request");
  assert.equal(refused.isError, true);
});

test("verify_attestation: the workload at the top level gives the verdict of the universal request", async () => {
  const engine = await Engine.load();
  const at = ({ now, ...host }) => createMcpServer({ engine, host, now: () => now });
  for (const [name, provider] of [["browser-tee-snp", "browser-tee"], ["browser-tee-tdx", "browser-tee"], ["gcp-cvm-workload", "gcp-cvm"], ["tank-workload", "tank"], ["sandbox-workload", "sandbox"], ["phala-dstack-workload", "phala-dstack"], ["aws-nitro-workload", "aws-nitro"], ["browser-tee-tampered-layer", "browser-tee"], ["browser-tee-observed-digest-missing", "browser-tee"]]) {
    const { request, host, expect } = named("workload.json", name);
    const { workload_digest, ...session } = request.expect;
    const { workload_manifest, ...policy } = request.policy;
    // No binding is given: with a workload pinned, workload/v1 is the default for every provider.
    const args = { provider, evidence: request.evidence, expect: session, policy, expected_workload_digest: workload_digest, ...(workload_manifest ? { workload_manifest } : {}), ...(request.collateral ? { collateral: request.collateral } : {}) };
    const { structuredContent: out } = await at(host).callTool("verify_attestation", args);
    assert.deepEqual(out.verdict, engine.verify(request, host), name);
    assert.equal(out.verdict.result, expect.result, name);
    // These vectors have roots of their own: never safe, whatever the workload says.
    assert.equal(out.safe_to_send_secrets, false, name);
  }
});

test("verify_attestation refuses a workload given twice, a malformed manifest, and any software", async () => {
  const engine = await Engine.load();
  const { request, host } = named("workload.json", "browser-tee-snp");
  const { now, ...fixed } = host;
  const mcp = createMcpServer({ engine, host: fixed, now: () => now });
  const { workload_manifest, ...policy } = request.policy;
  const { provider, evidence, expect } = request;
  for (const args of [
    { provider, evidence, expect, policy, expected_workload_digest: "00".repeat(32) },
    { provider, evidence, expect, policy: request.policy, workload_manifest },
    { provider, evidence, expect, policy, workload_manifest: { ...workload_manifest, layers: [] } },
    { provider, evidence, expect, policy, workload_manifest: { ...workload_manifest, layers: [{ name: "x", sha256: "00".repeat(32), bytes: -1 }] } },
    { provider, evidence, expect, policy: { measurements: "any" } },
  ]) {
    const result = await mcp.callTool("verify_attestation", args);
    assert.equal(result.structuredContent.verdict.result, "unsupported_request");
    assert.equal(result.structuredContent.safe_to_send_secrets, false);
  }
});
