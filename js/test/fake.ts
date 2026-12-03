// A fake dstack enclave and provider for tests: real keys, real report-data
// binding, a real event log; only Intel's and NVIDIA's signatures are stubbed.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { e2eeDecrypt, e2eeEncrypt, ethAddress, sha256Hex, signEip191 } from "../src/crypto.ts";
import { concat, fromHex, strip0x, toHex, utf8 } from "../src/hex.ts";
import type { RawReport } from "../src/enclave.ts";
import type { E2eeCodec } from "../src/e2ee.ts";
import { dstackV1, nearaiV3 } from "../src/e2ee.ts";
import type { Provider } from "../src/providers/types.ts";
import type { QuoteFacts, Verifiers } from "../src/verifiers.ts";

export interface FakeEnclave {
  secret: Uint8Array;
  publicKey: string;
  address: string;
  compose: string;
  report(nonce: string, tweak?: Partial<{ tcbStatus: string; debug: boolean; mrTd: string }>): RawReport;
}

export function fakeEnclave(compose = '{"services":{"vllm":{}}}'): FakeEnclave {
  const secret = secp256k1.utils.randomSecretKey();
  const publicKey = toHex(secp256k1.getPublicKey(secret, false));
  const address = ethAddress(fromHex(publicKey));
  const composeHash = toHex(sha256(utf8(compose)));
  const event = (name: string, payload: string) => {
    const type = new Uint8Array([0x01, 0x00, 0x00, 0x08]);
    const digest = toHex(sha384(concat(type, utf8(":"), utf8(name), utf8(":"), fromHex(payload))));
    return { imr: 3, event_type: 0x08000001, digest, event: name, event_payload: payload };
  };
  const events = [event("app-id", "aa".repeat(20)), event("compose-hash", composeHash), event("os-image-hash", "bb".repeat(32))];
  let rtmr: Uint8Array = new Uint8Array(48);
  for (const e of events) rtmr = sha384(concat(rtmr, fromHex(e.digest)));
  return {
    secret,
    publicKey,
    address,
    compose,
    report(nonce, tweak = {}) {
      const facts = {
        tcbStatus: tweak.tcbStatus ?? "UpToDate",
        advisoryIds: [],
        debugEnabled: tweak.debug ?? false,
        reportData: strip0x(address).padEnd(64, "0") + nonce,
        mrTd: tweak.mrTd ?? "11".repeat(48),
        mrConfigId: `01${composeHash}`.padEnd(96, "0"),
        rtMr3: toHex(rtmr),
      };
      return {
        signing_address: address,
        signing_public_key: publicKey.slice(2),
        request_nonce: nonce,
        // Tests' quote verifier reads the facts straight out of the "quote".
        intel_quote: toHex(utf8(JSON.stringify(facts))),
        nvidia_payload: JSON.stringify({ nonce }),
        event_log: events,
        info: { tcb_info: { app_compose: compose }, compose_hash: composeHash, os_image_hash: "bb".repeat(32) },
      };
    },
  };
}

export const stubVerifiers = (overrides: Partial<Verifiers> = {}): Verifiers => ({
  tdxQuote: async (hex) => {
    const f = JSON.parse(new TextDecoder().decode(fromHex(hex))) as Record<string, any>;
    return {
      tcbStatus: f.tcbStatus,
      advisoryIds: f.advisoryIds,
      debugEnabled: f.debugEnabled,
      reportData: fromHex(f.reportData),
      mrTd: fromHex(f.mrTd),
      mrConfigId: fromHex(f.mrConfigId),
      rtMr3: fromHex(f.rtMr3),
    } satisfies QuoteFacts;
  },
  gpuEvidence: async (payload, nonce) => {
    const ok = (JSON.parse(payload) as { nonce?: string }).nonce === nonce;
    return { pass: ok, detail: ok ? "stub NRAS pass" : "GPU evidence nonce is not ours" };
  },
  ...overrides,
});

export interface FakeServerOptions {
  codec?: E2eeCodec;
  /** Change the reply bytes after signing them (a relay that tampers). */
  tamper?: boolean;
  /** Sign with a key that was not attested. */
  rogueSigner?: boolean;
  /** Send this reply text unsealed. */
  plaintextReply?: boolean;
  /** The reply asks for a tool, as text (v1) or a sealed tool call (v3). */
  toolCall?: boolean;
  signedPrefixModel?: boolean;
}

/** A provider plus the fetch that serves it: evidence, sealed chat, signatures. */
export function fakeProvider(enclave: FakeEnclave, options: FakeServerOptions = {}) {
  const codec = options.codec ?? nearaiV3;
  const base = "https://fake.example/v1";
  const signatures = new Map<string, { text: string; signature: string }>();
  const calls = { evidence: 0, chat: 0, signature: 0, lastBody: "" };
  const rogue = secp256k1.utils.randomSecretKey();
  const provider: Provider = {
    id: "fake",
    baseUrl: base,
    headers: { authorization: "Bearer test" },
    wires: ["e2ee"],
    e2ee: { codec, headers: (client, model) => ({ "x-client-pub-key": client, "x-model-pub-key": model }) },
    fetchEvidence: async (model, nonce, f) => {
      const r = await f(`${base}/attestation?nonce=${nonce}&model=${model}`);
      return { models: [(await r.json()) as RawReport] };
    },
    signatureUrl: (model, id) => `${base}/signature/${id}?model=${model}`,
    signedText: ({ model, requestHash, responseHash }) => ({ exact: `${model}:${requestHash}:${responseHash}` }),
    bytesPreserved: true,
  };
  const seal = (text: string, clientKey: string) => e2eeEncrypt(text, clientKey.length === 128 ? `04${clientKey}` : clientKey);
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.pathname.endsWith("/attestation")) {
      calls.evidence++;
      return Response.json(enclave.report(url.searchParams.get("nonce")!));
    }
    if (url.pathname.includes("/signature/")) {
      calls.signature++;
      const s = signatures.get(url.pathname.split("/").pop()!);
      return s ? Response.json(s) : new Response("not yet", { status: 404 });
    }
    calls.chat++;
    const body = String(init?.body);
    calls.lastBody = body;
    const headers = new Headers(init?.headers);
    const clientKey = headers.get("x-client-pub-key")!;
    const request = JSON.parse(body) as { model: string; messages: Array<{ content: string }> };
    // The enclave opens the last message to prove sealing reached it.
    const last = request.messages.at(-1)!.content;
    let heard: string;
    try {
      heard = codec.id === "nearai-v3" ? e2eeDecrypt(last, { secretKey: enclave.secret }, concat(utf8("nearai-e2ee-request-v3"), new Uint8Array([1]), fromHex(`04${clientKey}`), new Uint8Array([0]), utf8("messages[].content"))) : e2eeDecrypt(last, { secretKey: enclave.secret });
    } catch {
      return new Response("cannot open", { status: 400 });
    }
    const id = `chatcmpl-${calls.chat}`;
    const word = (t: string) => (options.plaintextReply ? t : seal(t, clientKey));
    const chunks: unknown[] = [];
    const answer = `you said: ${heard.slice(-40)}`;
    if (options.toolCall && codec.id === "dstack-v1") chunks.push({ id, choices: [{ index: 0, delta: { content: word('```action\n{"action": "read", "input": {"path": "a.txt"}}\n```') } }] });
    else if (options.toolCall) chunks.push({ id, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: "c1", type: "function", function: { name: word("read"), arguments: word('{"path":"a.txt"}') } }] } }] });
    else chunks.push({ id, choices: [{ index: 0, delta: { role: "assistant", content: word(answer) } }] });
    chunks.push({ id, choices: [{ index: 0, delta: {}, finish_reason: options.toolCall ? "tool_calls" : "stop" }] });
    const sse = `${chunks.map((c) => `data: ${JSON.stringify(c)}\n\n`).join("")}data: [DONE]\n\n`;
    const text = `${request.model}:${sha256Hex(body)}:${sha256Hex(sse)}`;
    signatures.set(id, { text, signature: signEip191(text, options.rogueSigner ? rogue : enclave.secret) });
    const sent = options.tamper ? sse.replace("[DONE]", "[DONE]\n\n") : sse;
    return new Response(sent, { headers: { "content-type": "text/event-stream" } });
  };
  return { provider, fetch, calls };
}

export { dstackV1, nearaiV3 };
