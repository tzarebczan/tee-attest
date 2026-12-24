// Spec v2 behaviours (SPEC §14), one test each where it can be had offline.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { Attestor, type Receipt } from "../src/attestor.ts";
import { e2eeEncrypt, recoverEip191Signer, signEip191 } from "../src/crypto.ts";
import { checkDstackV1Request, checkNearaiV3Request } from "../src/e2ee.ts";
import { verifyEnclave } from "../src/enclave.ts";
import { isTeeError, TeeError, teeErrorOf } from "../src/errors.ts";
import { concat, fromHex, strip0x, toHex, utf8 } from "../src/hex.ts";
import { judgeMeasurements, memoryPins, type Pin } from "../src/pins.ts";
import { near } from "../src/providers/near.ts";
import { aggregateSse, createAttestedFetch } from "../src/transport.ts";
import { NRAS_ISSUER, NVIDIA_NRAS_INTERMEDIATES, nrasVerifier } from "../src/verifiers.ts";
import { checkX5cPinned } from "../src/x509.ts";
import nvidiaJwks from "./nvidia-jwks-2026-12-03.json" with { type: "json" };
import { dstackV1, fakeEnclave, fakeProvider, nearaiV3, stubVerifiers } from "./fake.ts";

const nonce = "ab".repeat(32);
// Two keys from NVIDIA's live JWKS on 2026-12-03, each with a time inside its certificate's validity.
type NvJwk = { x: string; y: string; x5c: string[]; at: string };
const [nvidiaJwk, nvidiaRsaJwk] = nvidiaJwks as unknown as [NvJwk, NvJwk];
const chat = (extra: Record<string, unknown> = {}, messages: unknown[] = [{ role: "user", content: "the secret is 42" }]) => ({
  method: "POST",
  body: JSON.stringify({ model: "m", messages, ...extra }),
});
const setup = (options: Parameters<typeof fakeProvider>[1] = {}, attestorOptions: ConstructorParameters<typeof Attestor>[0] = {}) => {
  const enclave = fakeEnclave();
  const server = fakeProvider(enclave, options);
  const receipts: Receipt[] = [];
  const attestor = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, onReceipt: (r) => receipts.push(r), ...attestorOptions });
  return { enclave, server, attestor, receipts };
};

describe("trust anchors and options", () => {
  it("refuses a policy that makes a trust anchor optional", () => {
    for (const name of ["quote", "no-debug", "nonce", "signer-binding", "key-binding", "tls-observed", "measurements"] as const)
      expect(() => new Attestor({ verifiers: stubVerifiers(), policy: { optionalChecks: [name] } })).toThrow(expect.objectContaining({ code: "unsupported_request" }));
    expect(() => new Attestor({ verifiers: stubVerifiers(), policy: { optionalChecks: ["tcb", "rtmr3", "compose", "gpu"] } })).not.toThrow();
  });

  it("refuses an allow rule with no fields", () => {
    expect(() => new Attestor({ verifiers: stubVerifiers(), measurements: { allow: [{}] } })).toThrow(expect.objectContaining({ code: "unsupported_request" }));
  });

  it("validates transport options when built, defaults require to exact", () => {
    const { server, attestor } = setup();
    for (const bad of [{ require: "Exact" }, { require: "none" }, { signatures: "never" }, { onUnverified: "ignore" }, { attest: { ttlMs: -1 } }])
      expect(() => createAttestedFetch({ attestor, provider: server.provider, ...(bad as object) })).toThrow(expect.objectContaining({ code: "unsupported_request" }));
  });

  it("refuses tls-pinned-gateway on an http base URL", () => {
    const { attestor } = setup();
    const provider = near({ baseUrl: "http://cloud-api.near.ai/v1" });
    expect(() => createAttestedFetch({ attestor, provider, wire: "tls-pinned-gateway", pinnedFetch: () => fetch })).toThrow(expect.objectContaining({ code: "unsupported_request" }));
    expect(provider.gatewayTlsHost).toBeUndefined();
  });
});

describe("dispatch", () => {
  it("carries only POST to the exact chat path, sending nothing otherwise", async () => {
    const { server, attestor } = setup();
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    await expect(f("https://fake.example/v10/chat/completions", chat())).rejects.toMatchObject({ code: "unsupported_request" });
    await expect(f("https://fake.example/v1/x/chat/completions", chat())).rejects.toMatchObject({ code: "unsupported_request" });
    await expect(f("https://fake.example/v1/chat/completions", { ...chat(), method: "PUT" })).rejects.toMatchObject({ code: "unsupported_request" });
    expect(server.calls.chat + server.calls.evidence).toBe(0);
  });

  it("never follows redirects on inference", async () => {
    const { server, attestor } = setup();
    let redirect: RequestRedirect | undefined;
    const spy: typeof fetch = (input, init) => {
      if (String(input).endsWith("/chat/completions")) redirect = init?.redirect;
      return server.fetch(input, init);
    };
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: spy, signatureWaits: [1] });
    await f(`${server.provider.baseUrl}/chat/completions`, chat());
    expect(redirect).toBe("error");
  });

  it("maps transport failures to network_error; a pin mismatch is not retryable", async () => {
    const { server, attestor } = setup();
    const failing = (message: string): typeof fetch => (input, init) => (String(input).endsWith("/chat/completions") ? Promise.reject(new TypeError("fetch failed", { cause: new Error(message) })) : server.fetch(input, init));
    const down = createAttestedFetch({ attestor, provider: server.provider, fetch: failing("ECONNRESET") });
    await expect(down(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "network_error", retryable: true });
    const pinned = createAttestedFetch({ attestor, provider: server.provider, fetch: failing("TLS_PIN_MISMATCH: no") });
    await expect(pinned(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "network_error", retryable: false });
  });

  it("gives a compressed reply binding none", async () => {
    const { server, attestor } = setup();
    const gz: typeof fetch = async (input, init) => {
      const r = await server.fetch(input, init);
      if (!String(input).endsWith("/chat/completions")) return r;
      return new Response(await r.text(), { headers: { "content-type": "text/event-stream", "content-encoding": "gzip" } });
    };
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: gz, signatureWaits: [1] });
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "signature_unavailable" });
  });
});

describe("request allowlists send nothing they refuse", () => {
  it("nearai-v3 refuses json_schema, legacy functions and unknown fields", async () => {
    const { server, attestor } = setup({ codec: nearaiV3 });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    for (const extra of [
      { response_format: { type: "json_schema", json_schema: { name: "x", schema: { description: "internal instructions" } } } },
      { functions: [{ name: "read", description: "secret" }] },
      { metadata: { note: "secret" } },
    ])
      await expect(f(`${server.provider.baseUrl}/chat/completions`, chat(extra))).rejects.toMatchObject({ code: "unsupported_request" });
    expect(server.calls.chat).toBe(0);
    expect(() => checkNearaiV3Request({ model: "m", messages: [{ role: "user", content: "x", audio: { data: "a", transcript: "secret" } }] })).toThrow(/audio.transcript/);
    expect(() => checkNearaiV3Request({ model: "m", messages: [{ role: "user", content: "x" }], response_format: { type: "json_object" } })).not.toThrow();
  });

  it("dstack-v1 refuses fields it cannot seal and tool controls the shim cannot honour", async () => {
    expect(() => checkDstackV1Request({ model: "m", messages: [{ role: "user", content: "x", name: "alice" }] }, true)).toThrow(/name/);
    expect(() => checkDstackV1Request({ model: "m", messages: [{ role: "user", content: "x" }], tool_choice: "required", tools: [] }, true)).toThrow(/tool_choice/);
    expect(() => checkDstackV1Request({ model: "m", messages: [{ role: "user", content: "x" }], parallel_tool_calls: false }, true)).toThrow(/parallel_tool_calls/);
    expect(() => checkDstackV1Request({ model: "m", messages: [{ role: "user", content: "x" }], function_call: { name: "a" } }, true)).toThrow(/function_call/);
  });

  it('dstack-v1 with tool_choice "none" sends no tool text', () => {
    const tools = [{ type: "function", function: { name: "read", description: "READS FILES" } }];
    const sealed = dstackV1.seal({ model: "m", messages: [{ role: "user", content: "x" }], tools, tool_choice: "none" }, fakeEnclave().publicKey);
    expect(sealed.body.messages).toHaveLength(1);
    expect(JSON.stringify(sealed.body)).not.toContain("tool_choice");
  });
});

describe("reply shapes", () => {
  it("refuses wrong-shaped containers instead of passing them through", () => {
    const session = nearaiV3.seal({ model: "m", messages: [{ role: "user", content: "x" }] }, fakeEnclave().publicKey).session;
    const open = nearaiV3.opener(session);
    for (const delta of [{ content: 5 }, { audio: "plain" }, { tool_calls: "plain" }, { tool_calls: [{ function: "plain" }] }, { function_call: "plain" }, { content: [{ text: 1 }] }])
      expect(() => open({ choices: [{ index: 0, delta }] }, false)).toThrow(expect.objectContaining({ code: "reply_unsealed" }));
    expect(() => open({ choices: [{ index: 1.5, delta: {} }] }, false)).toThrow(expect.objectContaining({ code: "reply_unsealed" }));
  });

  it("aggregates message events and keeps every opened field", () => {
    const sse = [
      { id: "r", choices: [{ index: 0, message: { role: "assistant", content: [{ type: "text", text: "a" }, { type: "text", text: "b" }], refusal: "no" } }] },
      { id: "r", choices: [{ index: 1, delta: { reasoning: "think", function_call: { name: "f", arguments: "{}" } }, finish_reason: "stop" }] },
    ]
      .map((e) => `data: ${JSON.stringify(e)}\n\n`)
      .join("");
    const out = aggregateSse(`${sse}data: [DONE]\n\n`) as { choices: Array<{ message: Record<string, unknown> }> };
    expect(out.choices[0]?.message).toMatchObject({ content: "ab", refusal: "no" });
    expect(out.choices[1]?.message).toMatchObject({ reasoning: "think", function_call: { name: "f", arguments: "{}" } });
    expect(() => aggregateSse(`data: ${JSON.stringify({ id: "r", choices: [{ index: 0.5, delta: {} }] })}\n\n`)).toThrow(expect.objectContaining({ code: "reply_unsealed" }));
  });
});

describe("dstack-v1 tool shim at the end of a stream", () => {
  it("hands over text still buffered when the stream ends without a finish reason", async () => {
    const enclave = fakeEnclave();
    const sealed = dstackV1.seal({ model: "m", messages: [{ role: "user", content: "x" }] }, enclave.publicKey);
    const open = dstackV1.opener(sealed.session);
    const reply = e2eeEncrypt("partial ```act", sealed.session.publicKeyHex);
    const first = open({ id: "r", choices: [{ index: 0, delta: { content: reply } }] }, false) as { choices: Array<{ delta: { content: string } }> };
    const tail = open(null, true) as { choices: Array<{ delta: { content?: string } }> } | null;
    expect(`${first.choices[0]?.delta.content}${tail?.choices[0]?.delta.content ?? ""}`).toBe("partial ```act");
  });
});

describe("measurements", () => {
  it("uses measured values only: an OS-image allowlist cannot be met by a claim", async () => {
    const enclave = fakeEnclave();
    const report = enclave.report(nonce);
    // Break the replay (rtmr3 optional): the claim in info.os_image_hash must not stand in.
    (report.event_log as Array<{ event_payload: string; digest: string }>)[2]!.event_payload = "cc".repeat(32);
    (report.event_log as Array<{ digest: string }>)[2]!.digest = "";
    const e = await verifyEnclave(report, { role: "model", nonce }, stubVerifiers(), { allowedTcbStatuses: ["UpToDate"], requireGpu: true, optionalChecks: ["rtmr3"] });
    expect(e.measurements.osImageHash).toBe("");
    expect(e.measurements.composeHash).toBe("");
    const [verdict] = (await judgeMeasurements({ allow: [{ osImageHash: "bb".repeat(32) }] }, undefined, "p", "m", [e])).verdicts;
    expect(verdict?.ok).toBe(false);
  });

  it("decides first use per key", async () => {
    const store = memoryPins({ "p:gateway:m": [{ mrTd: "g", composeHash: "g", osImageHash: "g", pinnedAt: "t" }] });
    const seen: boolean[] = [];
    const m = { mrTd: "a", composeHash: "b", osImageHash: "c", appId: "" };
    await judgeMeasurements({ decide: ({ firstUse }) => (seen.push(firstUse), true) }, store, "p", "m", [
      { role: "gateway", measurements: { mrTd: "g", composeHash: "g", osImageHash: "g", appId: "" } },
      { role: "model", measurements: m },
    ]);
    expect(seen).toEqual([false, true]);
  });

  it("cancellation during measurement approval prevents a late pin commit", async () => {
    const pins = memoryPins();
    const controller = new AbortController();
    const { server, attestor, receipts } = setup({}, { measurements: { pins, decide: () => {
      controller.abort();
      return true;
    } } });
    await expect(attestor.attest(server.provider, "m", { signal: controller.signal })).rejects.toMatchObject({ code: "network_error" });
    expect(await pins.get("fake:model:m")).toBeUndefined();
    expect(receipts).toMatchObject([{ kind: "attestation", ok: false }]);
  });

  it("writes no pins for a rejected attestation", async () => {
    const pins = memoryPins();
    const { server, attestor } = setup({}, { measurements: { pins, decide: () => false } });
    await expect(attestor.attest(server.provider, "m")).rejects.toMatchObject({ code: "measurements_changed" });
    expect(await pins.get("fake:model:m")).toBeUndefined();
    const { server: s2, attestor: a2 } = setup({}, { measurements: { pins } });
    await a2.attest(s2.provider, "m");
    expect((await pins.get("fake:model:m"))?.length).toBe(1);
  });
});

describe("attestor", () => {
  it("emits a receipt for an attempt that fails before any check", async () => {
    const { server, attestor, receipts } = setup();
    const provider = { ...server.provider, fetchEvidence: async () => Promise.reject(new TeeError("evidence_unavailable", "HTTP 503", { retryable: true })) };
    await expect(attestor.attest(provider, "m")).rejects.toMatchObject({ code: "evidence_unavailable" });
    expect(receipts).toEqual([expect.objectContaining({ kind: "attestation", ok: false, failures: ["evidence_unavailable: HTTP 503"] })]);
  });

  it("judges each replica on its own: a malformed one fails, its sibling still passes", async () => {
    const { server, attestor } = setup();
    const provider = {
      ...server.provider,
      fetchEvidence: async (model: string, n: string, f: typeof fetch) => {
        const good = await server.provider.fetchEvidence(model, n, f);
        return { models: [{ intel_quote: "", signing_address: "nope" } as never, ...good.models] };
      },
    };
    const a = await attestor.attest(provider, "m");
    expect(a.models[0]?.checks[0]?.detail).toMatch(/^evidence_malformed/);
    expect(a.trusted).toHaveLength(1);
  });

  it("does not cache a check that an invalidate overtook; results are frozen", async () => {
    const { server, attestor } = setup();
    const running = attestor.attestCached(server.provider, "m", 60_000);
    attestor.invalidate(server.provider);
    const first = await running;
    await attestor.attestCached(server.provider, "m", 60_000);
    expect(server.calls.evidence).toBe(2);
    expect(Object.isFrozen(first.trusted[0])).toBe(true);
    expect(() => {
      (first.trusted as unknown as unknown[]).push(1);
    }).toThrow();
  });

  it("refuses a NEAR response without its gateway", async () => {
    const provider = near({ baseUrl: "https://near.example/v1" });
    const f: typeof fetch = async () => Response.json({ model_attestations: [fakeEnclave().report(nonce)] });
    await expect(provider.fetchEvidence("m", nonce, f)).rejects.toMatchObject({ code: "evidence_malformed" });
  });
});

describe("TLS observation", () => {
  const gateway = (fp: string) => {
    const enclave = fakeEnclave();
    const report = enclave.report(nonce);
    const facts = JSON.parse(new TextDecoder().decode(fromHex(report.intel_quote))) as Record<string, string>;
    facts.reportData = toHex(sha256(concat(fromHex(strip0x(enclave.address)), fromHex(fp)))) + nonce;
    return { ...report, intel_quote: toHex(utf8(JSON.stringify(facts))), tls_cert_fingerprint: fp };
  };
  const bound = "12".repeat(32);

  it("passes and exposes the pin only when the observed key is the bound one", async () => {
    const good = await verifyEnclave(gateway(bound), { role: "gateway", nonce, tlsHost: "h" }, stubVerifiers({ tlsSpki: async () => bound }));
    expect(good.checks.find((c) => c.name === "tls-observed")?.ok).toBe(true);
    expect(good.tlsSpkiSha256).toBe(bound);
    const other = await verifyEnclave(gateway(bound), { role: "gateway", nonce, tlsHost: "h" }, stubVerifiers({ tlsSpki: async () => "34".repeat(32) }));
    expect(other.checks.find((c) => c.name === "tls-observed")?.ok).toBe(false);
    expect(other.tlsSpkiSha256).toBeUndefined();
  });
});

describe("NRAS", () => {
  const nvidia = async (claims: Record<string, unknown>, opts: { detached?: unknown; kid?: string | null; exp?: boolean } = {}) => {
    const { privateKey, publicKey } = await generateKeyPair("ES384");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k1" };
    const sign = (c: Record<string, unknown>) => {
      const header: Record<string, string> = { alg: "ES384" };
      if (opts.kid !== null) header.kid = opts.kid ?? "k1";
      const jwt = new SignJWT(c).setProtectedHeader(header as never).setIssuer(NRAS_ISSUER);
      if (opts.exp !== false) jwt.setExpirationTime("1h");
      return jwt.sign(privateKey);
    };
    const overall = await sign(claims);
    const body = JSON.stringify([["JWT", overall], opts.detached ?? { "GPU-0": await sign({}) }]);
    const f: typeof fetch = async (input) => (String(input).includes("jwks") ? Response.json({ keys: [jwk] }) : new Response(body));
    return nrasVerifier({ fetch: f });
  };
  const ok = { "x-nvidia-overall-att-result": true, eat_nonce: nonce };
  const payload = JSON.stringify({ nonce });

  it("passes a well-formed, signed, nonce-bound response", async () => {
    expect((await (await nvidia(ok))(payload, nonce)).pass).toBe(true);
  });
  it("fails without eat_nonce, without exp, without kid, or with a non-string detached entry", async () => {
    expect((await (await nvidia({ "x-nvidia-overall-att-result": true }))(payload, nonce)).pass).toBe(false);
    expect((await (await nvidia({ ...ok, eat_nonce: 5 }))(payload, nonce)).pass).toBe(false);
    expect((await (await nvidia(ok, { exp: false }))(payload, nonce)).pass).toBe(false);
    expect((await (await nvidia(ok, { kid: null }))(payload, nonce)).pass).toBe(false);
    expect((await (await nvidia(ok, { detached: { "GPU-0": 7 } }))(payload, nonce)).pass).toBe(false);
    expect((await (await nvidia(ok, { detached: {} }))(payload, nonce)).pass).toBe(false);
  });
  it("refuses a relayed key set whose keys do not chain to a pinned NVIDIA intermediate", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES384");
    const jwk = { ...(await exportJWK(publicKey)), kid: "k1" };
    const token = await new SignJWT(ok).setProtectedHeader({ alg: "ES384", kid: "k1" }).setIssuer(NRAS_ISSUER).setExpirationTime("1h").sign(privateKey);
    const f: typeof fetch = async (input) => (String(input).includes("jwks") ? Response.json({ keys: [jwk] }) : new Response(JSON.stringify([["JWT", token], { "GPU-0": token }])));
    const verdict = await nrasVerifier({ fetch: f, url: "https://relay.example/attest", jwksUrl: "https://relay.example/jwks" })(payload, nonce);
    expect(verdict).toMatchObject({ pass: false });
    expect(verdict.detail).toMatch(/relayed key/);
  });
  it.each([
    ["ECDSA (Intermediate 005)", nvidiaJwk],
    ["RSA (Intermediate 004)", nvidiaRsaJwk],
  ])("accepts NVIDIA's real key signed by %s, and nothing altered", async (_, jwk) => {
    const at = new Date(Date.parse(jwk.at));
    await expect(checkX5cPinned(jwk, NVIDIA_NRAS_INTERMEDIATES, at)).resolves.toBeUndefined();
    await expect(checkX5cPinned(jwk, ["00".repeat(32)], at)).rejects.toThrow(/pinned/);
    await expect(checkX5cPinned({ ...jwk, x: jwk.y }, NVIDIA_NRAS_INTERMEDIATES, at)).rejects.toThrow(/not the one/);
    const forged = [...jwk.x5c];
    const leaf = Uint8Array.from(atob(forged[0] as string), (c) => c.charCodeAt(0));
    leaf[leaf.length - 10] = (leaf[leaf.length - 10] as number) ^ 1;
    forged[0] = btoa(String.fromCharCode(...leaf));
    await expect(checkX5cPinned({ ...jwk, x5c: forged }, NVIDIA_NRAS_INTERMEDIATES, at)).rejects.toThrow();
    await expect(checkX5cPinned(jwk, NVIDIA_NRAS_INTERMEDIATES, new Date("2028-01-01T00:00:00Z"))).rejects.toThrow(/validity/);
  });
});

describe("signatures and errors", () => {
  it("accepts v 0/1/27/28 only, and high-s", () => {
    const key = secp256k1.utils.randomSecretKey();
    const signature = signEip191("hello", key);
    const address = recoverEip191Signer("hello", signature);
    const raw = fromHex(signature);
    raw[64] = 2;
    expect(() => recoverEip191Signer("hello", toHex(raw))).toThrow(/recovery id/);
    const n = secp256k1.Point.CURVE().n;
    const s = BigInt(`0x${toHex(fromHex(signature).slice(32, 64))}`);
    const high = fromHex(signature);
    high.set(fromHex((n - s).toString(16).padStart(64, "0")), 32);
    high[64] = high[64] === 27 ? 28 : 27;
    expect(recoverEip191Signer("hello", toHex(high))).toBe(address);
  });

  it("isTeeError honours the code and looks through causes", () => {
    const e = new TeeError("attestation_rejected", "x");
    expect(isTeeError(e, "verifier_unavailable")).toBe(false);
    expect(isTeeError(e, "attestation_rejected")).toBe(true);
    const wrapped = new Error("sdk", { cause: e });
    expect(teeErrorOf(wrapped)?.code).toBe("attestation_rejected");
  });
});
