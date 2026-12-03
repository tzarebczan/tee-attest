// The attested fetch: a drop-in `fetch` for OpenAI-compatible chat completions.
// Per call it
//   1. attests (fresh nonce every call, or a result younger than a TTL),
//   2. seals every message (and the tool list, tool calls and tool results, moved
//      into message text) to the attested model enclave key, or pins TLS to the
//      key the provider's gateway enclave attested,
//   3. opens the reply, refusing anything in it that was not sealed to this request,
//   4. fetches the enclave's signature for the exchange and checks who signed it and what:
//        exact   the signed hashes are of the very bytes we sent and received
//        signer  an attested enclave signed for this reply id, but over bytes a relay re-serialized
//        none    no signature, or not from an attested enclave
//      and, by mode, holds the reply until that is known ("await"), checks it after
//      handing it over ("background"), or skips it ("off").

import type { Attestation, Attestor, Receipt } from "./attestor.ts";
import { recoverEip191Signer, sha256Hex } from "./crypto.ts";
import type { E2eeSession } from "./e2ee.ts";
import type { VerifiedEnclave } from "./enclave.ts";
import { TeeError } from "./errors.ts";
import type { Provider } from "./providers/types.ts";
import { canonical, ReplyReader, type ReplyEvent, readReply, topId } from "./sse.ts";

export type Binding = "exact" | "signer" | "none";
export type Wire = "e2ee" | "tls-pinned-gateway";

export interface AttestedFetchOptions {
  attestor: Attestor;
  provider: Provider;
  /** Default: e2ee when the provider offers it, else tls-pinned-gateway. */
  wire?: Wire;
  /** "per-call": a fresh attestation before every request. Default `{ ttlMs: 600_000 }`. */
  attest?: "per-call" | { ttlMs: number };
  /** Default "await": no reply is handed over before its signature is checked. */
  signatures?: "await" | "background" | "off";
  /** The weakest binding accepted. Default: "exact" where the provider preserves bytes, else "signer". */
  require?: Exclude<Binding, "none">;
  /** Background mode only: what a failed check does. "stop" latches this fetch shut. Default "stop". */
  onUnverified?: "stop" | "warn";
  /** e2ee: move tool definitions/calls/results into sealed text (default true). False refuses requests carrying tools. */
  sealTools?: boolean;
  /** The fetch used for inference. tls-pinned-gateway needs one bound to the attested key: see `pinnedFetch` in /node. */
  fetch?: typeof globalThis.fetch;
  /** tls-pinned-gateway: make a fetch that only completes TLS with this SPKI sha256. */
  pinnedFetch?: (spkiSha256: string) => typeof globalThis.fetch;
  /** Waits between signature polls, in ms. */
  signatureWaits?: readonly number[];
}

export interface ReplyProof {
  readonly responseId: string | null;
  readonly binding: Binding;
  readonly signer?: string;
  readonly requestHash: string;
  readonly responseHash: string;
  readonly detail: string;
}

export interface Stats {
  exact: number;
  signer: number;
  none: number;
}

export type AttestedFetch = typeof globalThis.fetch & {
  /** Wait for background checks; returns the totals. */
  settle(): Promise<Stats>;
  readonly stats: Readonly<Stats>;
  /** The proof for the most recent reply whose check finished. */
  readonly last: ReplyProof | undefined;
  /** The attestation the most recent request was sent under. */
  readonly attestation: Attestation | undefined;
};

type Message = { role: string; content: unknown; [key: string]: unknown };

/** Re-read a reply stream through `open`, event by event, and write each event out in canonical form. */
export function openSse(open: (value: unknown, final: boolean) => unknown): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const reader = new ReplyReader();
  const write = (events: ReplyEvent[], controller: TransformStreamDefaultController<Uint8Array>) => {
    const out = events.map((e) => (e.done ? canonical(e) : canonical({ done: false, value: open(e.value, false) }))).join("");
    if (out) controller.enqueue(encoder.encode(out));
  };
  return new TransformStream({
    transform: (chunk, controller) => write(reader.feed(decoder.decode(chunk, { stream: true })), controller),
    flush: (controller) => write(reader.feed(`${decoder.decode()}\n\n`), controller),
  });
}

/** Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects. */
export function aggregateSse(sse: string): Record<string, unknown> {
  const { events } = readReply(sse);
  let base: Record<string, unknown> = {};
  const choices = new Map<number, { content: string; reasoning: string; tool_calls: Map<number, { id?: string; type: "function"; function: { name: string; arguments: string } }>; finish_reason: string | null }>();
  let usage: unknown;
  for (const event of events) {
    if (event.done) continue;
    const value = event.value as Record<string, unknown> & { choices?: Array<{ index?: number; delta?: Record<string, unknown>; finish_reason?: string | null }> };
    const { choices: parts, usage: u, ...rest } = value;
    base = { ...base, ...rest };
    if (u) usage = u;
    for (const part of parts ?? []) {
      const index = part.index ?? 0;
      const c = choices.get(index) ?? { content: "", reasoning: "", tool_calls: new Map(), finish_reason: null };
      choices.set(index, c);
      const d = part.delta ?? {};
      if (typeof d.content === "string") c.content += d.content;
      if (typeof d.reasoning_content === "string") c.reasoning += d.reasoning_content;
      for (const call of (d.tool_calls as Array<{ index?: number; id?: string; function?: { name?: string; arguments?: string } }> | undefined) ?? []) {
        const i = call.index ?? 0;
        const t = c.tool_calls.get(i) ?? { type: "function" as const, function: { name: "", arguments: "" } };
        if (call.id) t.id = call.id;
        t.function.name += call.function?.name ?? "";
        t.function.arguments += call.function?.arguments ?? "";
        c.tool_calls.set(i, t);
      }
      if (part.finish_reason) c.finish_reason = part.finish_reason;
    }
  }
  return {
    ...base,
    object: "chat.completion",
    choices: [...choices.entries()].map(([index, c]) => ({
      index,
      message: {
        role: "assistant",
        content: c.content,
        ...(c.reasoning ? { reasoning_content: c.reasoning } : {}),
        ...(c.tool_calls.size ? { tool_calls: [...c.tool_calls.values()] } : {}),
      },
      finish_reason: c.finish_reason,
    })),
    ...(usage ? { usage } : {}),
  };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const DEFAULT_WAITS = [500, 1000, 2000, 3000, 5000, 8000, 13000];

/** Fetch the enclave signature for one exchange and judge it. Never throws. */
export async function checkReplySignature(input: {
  provider: Provider;
  model: string;
  attestation: Attestation;
  responseId: string;
  requestHash: string;
  responseHash: string;
  fetch: typeof globalThis.fetch;
  waits?: readonly number[];
}): Promise<ReplyProof> {
  const { provider, model, attestation, responseId, requestHash, responseHash } = input;
  const proof = (binding: Binding, detail: string, signer?: string): ReplyProof => ({
    responseId,
    binding,
    requestHash,
    responseHash,
    detail,
    ...(signer ? { signer } : {}),
  });
  const waits = input.waits ?? DEFAULT_WAITS;
  let last = "no signature";
  for (let attempt = 0; attempt <= waits.length; attempt++) {
    try {
      const response = await input.fetch(provider.signatureUrl(model, responseId), { headers: { accept: "application/json", ...provider.headers } });
      if (response.ok) {
        const body = (await response.json()) as { text?: string; signature?: string; error_code?: string };
        if (body.text && body.signature && !body.error_code) {
          let signer: string;
          try {
            signer = recoverEip191Signer(body.text, body.signature).toLowerCase();
          } catch {
            return proof("none", "the signature is malformed");
          }
          const enclave: VerifiedEnclave | undefined = attestation.trusted.find((e) => e.signingAddress.toLowerCase() === signer);
          if (!enclave) return proof("none", `signer ${signer} is not an attested enclave`, signer);
          const expected = provider.signedText({ model, role: enclave.role, requestHash, responseHash });
          const covers = expected.exact !== undefined ? body.text === expected.exact : expected.suffix !== undefined && body.text.endsWith(expected.suffix);
          if (covers) return proof("exact", `the ${enclave.role} enclave signed the hashes of the bytes exchanged`, signer);
          return proof("signer", `the ${enclave.role} enclave signed for this reply, over other bytes (signed …${body.text.slice(-40)})`, signer);
        }
        last = body.error_code ? `provider reported ${body.error_code}` : "empty signature";
      } else {
        last = `HTTP ${response.status}`;
        if (response.status !== 404 && response.status !== 429 && response.status < 500) break;
        if (response.status === 429) {
          const wait = Math.min(Number(response.headers.get("retry-after")) || 0, 30);
          if (wait > 0) await sleep(wait * 1000);
        }
      }
    } catch (error) {
      last = String(error);
    }
    const wait = waits[attempt];
    if (wait === undefined) break;
    await sleep(wait);
  }
  return proof("none", `no signature could be had: ${last}`);
}

const rank: Record<Binding, number> = { none: 0, signer: 1, exact: 2 };

export function createAttestedFetch(options: AttestedFetchOptions): AttestedFetch {
  const { attestor, provider } = options;
  const wire: Wire = options.wire ?? (provider.wires.includes("e2ee") ? "e2ee" : "tls-pinned-gateway");
  if (!provider.wires.includes(wire)) throw new TeeError("unsupported_request", `${provider.id} does not offer the ${wire} wire`);
  if (wire === "e2ee" && !provider.e2ee) throw new TeeError("unsupported_request", `${provider.id} has no e2ee adapter`);
  const mode = options.signatures ?? "await";
  const require = options.require ?? (provider.bytesPreserved ? "exact" : "signer");
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const stats: Stats = { exact: 0, signer: 0, none: 0 };
  const pending = new Set<Promise<unknown>>();
  let stopped: string | undefined;
  let last: ReplyProof | undefined;
  let current: Attestation | undefined;
  const pinned = new Map<string, typeof globalThis.fetch>();

  const ensure = async (model: string) => {
    if (stopped) throw new TeeError("transport_stopped", `stopped: ${stopped}`);
    const attestation = options.attest === "per-call" ? await attestor.attest(provider, model) : await attestor.attestCached(provider, model, options.attest?.ttlMs ?? 600_000);
    current = attestation;
    return attestation;
  };

  const record = (model: string, p: ReplyProof): ReplyProof => {
    last = p;
    stats[p.binding]++;
    const receipt: Receipt = { kind: "reply", at: new Date().toISOString(), ok: rank[p.binding] >= rank[require], provider: provider.id, model, binding: p.binding, detail: p.detail, requestHash: p.requestHash, responseHash: p.responseHash, ...(p.responseId ? { responseId: p.responseId } : {}), ...(p.signer ? { signer: p.signer } : {}) };
    attestor.receipt(receipt);
    return p;
  };

  const judge = async (model: string, attestation: Attestation, responseId: string | null, requestHash: string, responseHash: string) => {
    if (!responseId) return record(model, { responseId: null, binding: "none", requestHash, responseHash, detail: "the reply carried no id to check its signature by" });
    return record(model, await checkReplySignature({ provider, model, attestation, responseId, requestHash, responseHash, fetch: doFetch, ...(options.signatureWaits ? { waits: options.signatureWaits } : {}) }));
  };

  const refuse = (p: ReplyProof) => {
    // A reply that fails its check means the cached attestation should not be trusted to keep going.
    attestor.invalidate(provider);
    return new TeeError(p.binding === "none" ? "signature_unavailable" : "signature_mismatch", `The reply was not shown to be the attested enclave's answer to this request (${p.binding}, needed ${require}): ${p.detail}`);
  };

  const afterwards = (model: string, run: Promise<ReplyProof>) => {
    const tracked = run.then((p) => {
      if (rank[p.binding] < rank[require] && (options.onUnverified ?? "stop") === "stop") stopped = p.detail;
    });
    pending.add(tracked);
    void tracked.finally(() => pending.delete(tracked));
  };

  const attestedFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const base = new URL(provider.baseUrl);
    if (url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) throw new TeeError("unsupported_request", `${url.origin}${url.pathname} is not under the attested provider's ${provider.baseUrl}`);
    if (!url.pathname.endsWith("/chat/completions")) throw new TeeError("unsupported_request", `only chat completions are carried, not ${url.pathname}`);
    if (typeof init?.body !== "string") throw new TeeError("unsupported_request", "the request body must be JSON text");
    const payload = JSON.parse(init.body) as { model?: unknown; stream?: boolean; messages?: Message[]; tools?: unknown[] };
    if (typeof payload.model !== "string") throw new TeeError("unsupported_request", "the request names no model");
    const model = payload.model;
    const attestation = await ensure(model);

    const headers = new Headers(init.headers);
    headers.set("content-type", "application/json");
    headers.set("accept-encoding", "identity");
    for (const [k, v] of Object.entries(provider.headers)) if (!headers.has(k)) headers.set(k, v);
    for (const [k, v] of Object.entries(provider.requestHeaders?.(wire) ?? {})) headers.set(k, v);

    let body = init.body;
    let session: E2eeSession | undefined;
    let sendWith = doFetch;
    const wantedStream = payload.stream === true;
    if (wire === "e2ee") {
      const enclave = attestation.trusted.find((e) => e.role === "model" && e.signingPublicKey);
      if (!enclave?.signingPublicKey) throw new TeeError("e2ee_failed", "no attested model enclave key to seal to");
      if (options.sealTools === false && (payload.tools?.length ?? 0) > 0) throw new TeeError("unsupported_request", "tools would travel readable; enable sealTools");
      const sealed = provider.e2ee!.codec.seal(payload as Record<string, unknown>, enclave.signingPublicKey);
      session = sealed.session;
      body = JSON.stringify(sealed.body);
      for (const [k, v] of Object.entries(provider.e2ee!.headers(sealed.clientPublicKey, enclave.signingPublicKey))) headers.set(k, v);
    } else {
      const spki = attestation.gateway?.tlsSpkiSha256;
      if (!spki) throw new TeeError("unsupported_request", "no TLS key observed in the gateway's attestation to pin to (tls-pinned-gateway needs Node)");
      if (!options.pinnedFetch) throw new TeeError("unsupported_request", "tls-pinned-gateway needs options.pinnedFetch (see /node)");
      sendWith = pinned.get(spki) ?? options.pinnedFetch(spki);
      pinned.set(spki, sendWith);
    }

    const requestHash = sha256Hex(body);
    let response: Response;
    try {
      response = await sendWith(url.href, { method: "POST", headers, body, ...(init.signal ? { signal: init.signal } : {}) });
    } catch (cause) {
      const pin = `${String(cause)} ${String((cause as { cause?: unknown })?.cause ?? "")}`.includes("TLS_PIN_MISMATCH");
      throw new TeeError("network_error", pin ? "TLS_PIN_MISMATCH: the server's key is not the one the gateway attested" : `the inference request failed: ${String(cause)}`, { retryable: !pin, cause });
    }
    if (!response.ok || !response.body) return response;
    const keep = { status: response.status, statusText: response.statusText };

    if (session) {
      // A sealed reply is read whole: it is opened, checked and only then handed over.
      const bytes = new Uint8Array(await response.arrayBuffer());
      const responseHash = sha256Hex(bytes);
      const opened = await new Response(new Response(bytes).body!.pipeThrough(openSse(provider.e2ee!.codec.opener(session)))).text();
      const id = readReply(opened).id;
      const out = () =>
        wantedStream
          ? new Response(opened, { ...keep, headers: { "content-type": "text/event-stream" } })
          : new Response(JSON.stringify(aggregateSse(opened)), { ...keep, headers: { "content-type": "application/json" } });
      if (mode === "off") return out();
      if (mode === "background") {
        afterwards(model, judge(model, attestation, id, requestHash, responseHash));
        return out();
      }
      const p = await judge(model, attestation, id, requestHash, responseHash);
      if (rank[p.binding] < rank[require]) throw refuse(p);
      return out();
    }

    if (mode === "off") return response;
    const isJson = (response.headers.get("content-type") ?? "").includes("json");
    if (mode === "await") {
      const bytes = new Uint8Array(await response.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      const id = isJson ? topId(JSON.parse(text)) : readReply(text).id;
      const p = await judge(model, attestation, id, requestHash, sha256Hex(bytes));
      if (rank[p.binding] < rank[require]) throw refuse(p);
      return new Response(bytes, { ...keep, headers: response.headers });
    }
    const [forCaller, forCheck] = response.body.tee();
    afterwards(
      model,
      new Response(forCheck).arrayBuffer().then(
        (buffer) => {
          const bytes = new Uint8Array(buffer);
          const text = new TextDecoder().decode(bytes);
          let id: string | null = null;
          try {
            id = isJson ? topId(JSON.parse(text)) : readReply(text).id;
          } catch {
            id = null;
          }
          return judge(model, attestation, id, requestHash, sha256Hex(bytes));
        },
        (error) => record(model, { responseId: null, binding: "none", requestHash, responseHash: "", detail: `the reply stream broke: ${String(error)}` }),
      ),
    );
    return new Response(forCaller, { ...keep, headers: response.headers });
  };

  // defineProperties, not Object.assign: assign would read each getter once and freeze its value.
  return Object.defineProperties(attestedFetch, {
    settle: {
      value: async () => {
        while (pending.size) await Promise.allSettled([...pending]);
        return { ...stats };
      },
    },
    stats: { get: () => ({ ...stats }) },
    last: { get: () => last },
    attestation: { get: () => current },
  }) as AttestedFetch;
}
