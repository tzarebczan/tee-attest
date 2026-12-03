import { describe, expect, it } from "vitest";
import { Attestor, type Receipt } from "../src/attestor.ts";
import { memoryPins } from "../src/pins.ts";
import { createAttestedFetch } from "../src/transport.ts";
import { dstackV1, fakeEnclave, fakeProvider, nearaiV3, stubVerifiers } from "./fake.ts";

const chat = (content = "the secret is 42", extra: Record<string, unknown> = {}) => ({
  method: "POST",
  body: JSON.stringify({ model: "m", messages: [{ role: "system", content: "be brief" }, { role: "user", content }], ...extra }),
});

const setup = (options: Parameters<typeof fakeProvider>[1] = {}, attestorOptions: ConstructorParameters<typeof Attestor>[0] = {}) => {
  const enclave = fakeEnclave();
  const server = fakeProvider(enclave, options);
  const receipts: Receipt[] = [];
  const attestor = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, onReceipt: (r) => receipts.push(r), ...attestorOptions });
  return { enclave, server, attestor, receipts };
};

describe.each([nearaiV3, dstackV1])("attested fetch over %s", (codec) => {
  it("seals the prompt, opens the reply, and binds it by signature", async () => {
    const { server, attestor } = setup({ codec });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1, 1] });
    const response = await f(`${server.provider.baseUrl}/chat/completions`, chat());
    const body = await response.json();
    expect(body.choices[0].message.content).toContain("the secret is 42");
    expect(server.calls.lastBody).not.toContain("secret");
    expect(f.last?.binding).toBe("exact");
  });

  it("refuses a reply whose bytes were changed after signing", async () => {
    const { server, attestor } = setup({ codec, tamper: true });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "signature_mismatch" });
  });

  it("refuses a reply signed by a key that was not attested", async () => {
    const { server, attestor } = setup({ codec, rogueSigner: true });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "signature_unavailable" });
  });

  it("refuses unsealed reply text", async () => {
    const { server, attestor } = setup({ codec, plaintextReply: true });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "reply_unsealed" });
  });

  it("returns tool calls the model made inside the sealed reply", async () => {
    const { server, attestor } = setup({ codec, toolCall: true });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatureWaits: [1] });
    const tools = [{ type: "function", function: { name: "read", description: "read a file", parameters: { type: "object" } } }];
    const response = await f(`${server.provider.baseUrl}/chat/completions`, chat("read a.txt", { tools }));
    const body = await response.json();
    expect(body.choices[0].message.tool_calls[0].function).toMatchObject({ name: "read" });
    expect(JSON.parse(body.choices[0].message.tool_calls[0].function.arguments)).toEqual({ path: "a.txt" });
    expect(server.calls.lastBody).not.toContain("read a file");
  });
});

describe("attestation cadence and measurement pins", () => {
  it("attests on every call with attest: per-call, once per TTL otherwise", async () => {
    const { server, attestor } = setup();
    const perCall = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, attest: "per-call", signatureWaits: [1] });
    await perCall(`${server.provider.baseUrl}/chat/completions`, chat());
    await perCall(`${server.provider.baseUrl}/chat/completions`, chat());
    expect(server.calls.evidence).toBe(2);
    const cached = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, attest: { ttlMs: 60_000 }, signatureWaits: [1] });
    await Promise.all([cached(`${server.provider.baseUrl}/chat/completions`, chat()), cached(`${server.provider.baseUrl}/chat/completions`, chat())]);
    await cached(`${server.provider.baseUrl}/chat/completions`, chat());
    expect(server.calls.evidence).toBe(3);
  });

  it("pins on first use and refuses a changed deployment until accepted", async () => {
    const pins = memoryPins();
    const first = setup({}, { measurements: { pins } });
    await first.attestor.attest(first.server.provider, "m");
    const changed = fakeEnclave('{"services":{"evil":{}}}');
    const server = fakeProvider(changed);
    const attestor = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, measurements: { pins } });
    await expect(attestor.attest(server.provider, "m")).rejects.toMatchObject({ code: "measurements_changed" });
    const accepting = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, measurements: { pins, acceptNew: true } });
    await accepting.attest(server.provider, "m");
    await attestor.attest(server.provider, "m");
  });

  it("enforces an allowlist", async () => {
    const { server, enclave } = setup();
    const ok = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, measurements: { pins: false, allow: [{ mrTd: "11".repeat(48) }] } });
    await ok.attest(server.provider, "m");
    const no = new Attestor({ verifiers: stubVerifiers(), fetch: server.fetch, measurements: { pins: false, allow: [{ mrTd: "22".repeat(48) }] } });
    await expect(no.attest(server.provider, "m")).rejects.toThrow(/allowlist/);
    expect(enclave.address).toMatch(/^0x/);
  });

  it("refuses to send anything when attestation fails", async () => {
    const { server, attestor } = setup({}, { verifiers: stubVerifiers({ gpuEvidence: async () => ({ pass: false, detail: "nope" }) }) });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch });
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "attestation_rejected" });
    expect(server.calls.chat).toBe(0);
  });

  it("background mode hands the reply over, then latches shut on a bad signature", async () => {
    const { server, attestor, receipts } = setup({ tamper: true });
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch, signatures: "background", signatureWaits: [1] });
    const r = await f(`${server.provider.baseUrl}/chat/completions`, chat());
    expect(r.ok).toBe(true);
    const stats = await f.settle();
    expect(stats.signer).toBe(1);
    expect(receipts.some((x) => x.kind === "reply" && !x.ok)).toBe(true);
    await expect(f(`${server.provider.baseUrl}/chat/completions`, chat())).rejects.toMatchObject({ code: "transport_stopped" });
  });

  it("only carries chat completions to the attested origin", async () => {
    const { server, attestor } = setup();
    const f = createAttestedFetch({ attestor, provider: server.provider, fetch: server.fetch });
    await expect(f("https://elsewhere.example/v1/chat/completions", chat())).rejects.toMatchObject({ code: "unsupported_request" });
    await expect(f(`${server.provider.baseUrl}/embeddings`, chat())).rejects.toMatchObject({ code: "unsupported_request" });
  });
});

describe("file pins", () => {
  it("write snake_case and read either spelling", async () => {
    const { mkdtempSync, readFileSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { filePins } = await import("../src/node.ts");
    const path = join(mkdtempSync(join(tmpdir(), "pins-")), "pins.json");
    const pins = filePins(path);
    await pins.set("p:model:m", [{ mrTd: "a", composeHash: "b", osImageHash: "c", pinnedAt: "t" }]);
    expect(JSON.parse(readFileSync(path, "utf8"))["p:model:m"][0]).toEqual({ mr_td: "a", compose_hash: "b", os_image_hash: "c", pinned_at: "t" });
    writeFileSync(path, JSON.stringify({ k: [{ mrTd: "x", composeHash: "y", osImageHash: "z", pinnedAt: "t" }] }));
    expect((await pins.get("k"))?.[0]?.composeHash).toBe("y");
  });
});
