// The attested fetch: a drop-in `fetch` for OpenAI-compatible chat completions.
// Per call it
//   1. attests (fresh nonce every call, or a result younger than a TTL),
//   2. seals every message (and the tool list, tool calls and tool results, moved
//      into message text) to the attested model enclave key, or pins TLS to the
//      key the provider's gateway enclave attested,
//   3. opens the reply, refusing anything in it that was not sealed to this request,
//   4. fetches the enclave's signature for the exchange and checks who signed it and what:
//        exact   the signed hashes are of the very bytes we sent and received
//        signer  an attested address signed the returned text, which does not commit to our bytes;
//                this does NOT tie the reply to the enclave (SPEC §9). Opt-in only.
//        none    no signature, or not from an attested enclave
//      and, by mode, holds the reply until that is known ("await"), checks it after
//      handing it over ("background"), or skips it ("off").
import { recoverEip191Signer, sha256Hex } from "./crypto.js";
import { TeeError } from "./errors.js";
import { canonical, ReplyReader, readReply, topId } from "./sse.js";
/** Re-read a reply stream through `open`, event by event, and write each event out in canonical form. */
export function openSse(open) {
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    const reader = new ReplyReader();
    const write = (events, controller) => {
        // At the end, the opener may still hold text (a codec that parses across events): it is flushed before [DONE].
        const flushed = (e) => {
            const tail = open(null, true);
            return `${tail == null ? "" : canonical({ done: false, value: tail })}${canonical(e)}`;
        };
        const out = events.map((e) => (e.done ? flushed(e) : canonical({ done: false, value: open(e.value, false) }))).join("");
        if (out)
            controller.enqueue(encoder.encode(out));
    };
    return new TransformStream({
        transform: (chunk, controller) => write(reader.feed(decoder.decode(chunk, { stream: true })), controller),
        flush: (controller) => write(reader.feed(`${decoder.decode()}\n\n`), controller),
    });
}
const wholeIndex = (value) => {
    if (value === undefined)
        return 0;
    if (typeof value !== "number" || !Number.isInteger(value) || value < 0)
        throw new TeeError("reply_unsealed", "The reply was refused: an index is not a whole number.");
    return value;
};
/** Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects (SPEC §10): `delta` and `message` events, every opened field kept. */
export function aggregateSse(sse) {
    const { events } = readReply(sse);
    let base = {};
    const choices = new Map();
    let usage;
    const text = (v) => (typeof v === "string" ? v : Array.isArray(v) ? v.map((p) => p?.text ?? "").join("") : "");
    for (const event of events) {
        if (event.done)
            continue;
        const value = event.value;
        const { choices: parts, usage: u, ...rest } = value;
        base = { ...base, ...rest };
        if (u)
            usage = u;
        for (const part of parts ?? []) {
            const index = wholeIndex(part.index);
            const c = choices.get(index) ?? { content: "", reasoning_content: "", reasoning: "", refusal: "", tool_calls: new Map(), finish_reason: null, role: "assistant" };
            choices.set(index, c);
            for (const d of [part.delta, part.message]) {
                if (!d)
                    continue;
                if (typeof d.role === "string")
                    c.role = d.role;
                c.content += text(d.content);
                for (const f of ["reasoning_content", "reasoning", "refusal"])
                    if (typeof d[f] === "string")
                        c[f] += d[f];
                for (const call of d.tool_calls ?? []) {
                    const i = wholeIndex(call.index);
                    const t = c.tool_calls.get(i) ?? { type: "function", function: { name: "", arguments: "" } };
                    if (call.id)
                        t.id = call.id;
                    t.function.name += call.function?.name ?? "";
                    t.function.arguments += call.function?.arguments ?? "";
                    c.tool_calls.set(i, t);
                }
                const fc = d.function_call;
                if (fc && typeof fc === "object") {
                    c.function_call ??= { name: "", arguments: "" };
                    c.function_call.name += fc.name ?? "";
                    c.function_call.arguments += fc.arguments ?? "";
                }
                const audio = d.audio;
                if (audio && typeof audio === "object") {
                    c.audio ??= { data: "" };
                    if (audio.id)
                        c.audio.id = audio.id;
                    c.audio.data += audio.data ?? "";
                }
                if (d.nearai_tool_result != null)
                    c.nearai_tool_result = d.nearai_tool_result;
            }
            if (part.finish_reason)
                c.finish_reason = part.finish_reason;
        }
    }
    return {
        ...base,
        object: "chat.completion",
        choices: [...choices.entries()].map(([index, c]) => ({
            index,
            message: {
                role: c.role,
                content: c.content,
                ...(c.reasoning_content ? { reasoning_content: c.reasoning_content } : {}),
                ...(c.reasoning ? { reasoning: c.reasoning } : {}),
                ...(c.refusal ? { refusal: c.refusal } : {}),
                ...(c.tool_calls.size ? { tool_calls: [...c.tool_calls.entries()].sort(([a], [b]) => a - b).map(([, t]) => t) } : {}),
                ...(c.function_call ? { function_call: c.function_call } : {}),
                ...(c.audio ? { audio: c.audio } : {}),
                ...(c.nearai_tool_result !== undefined ? { nearai_tool_result: c.nearai_tool_result } : {}),
            },
            finish_reason: c.finish_reason,
        })),
        ...(usage ? { usage } : {}),
    };
}
const sleep = (ms, signal) => new Promise((resolve, reject) => {
    if (signal?.aborted)
        return reject(signal.reason);
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener("abort", () => (clearTimeout(timer), reject(signal.reason)), { once: true });
});
const DEFAULT_WAITS = [500, 1000, 2000, 3000, 5000, 8000, 13000];
/** Fetch the enclave signature for one exchange and judge it. Never throws. */
export async function checkReplySignature(input) {
    const { provider, model, attestation, responseId, requestHash, responseHash } = input;
    const proof = (binding, detail, signer) => ({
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
            const response = await input.fetch(provider.signatureUrl(model, responseId), {
                headers: { accept: "application/json", ...provider.headers },
                redirect: "error",
                ...(input.signal ? { signal: input.signal } : {}),
            });
            if (response.ok) {
                const body = (await response.json());
                if (body.text && body.signature && !body.error_code) {
                    let signer;
                    try {
                        signer = recoverEip191Signer(body.text, body.signature).toLowerCase();
                    }
                    catch {
                        return proof("none", "the signature is malformed");
                    }
                    const enclave = attestation.trusted.find((e) => e.signingAddress.toLowerCase() === signer);
                    if (!enclave)
                        return proof("none", `signer ${signer} is not an attested enclave`, signer);
                    const expected = provider.signedText({ model, role: enclave.role, requestHash, responseHash });
                    const covers = expected.exact !== undefined ? body.text === expected.exact : expected.suffix !== undefined && body.text.endsWith(expected.suffix);
                    if (covers)
                        return proof("exact", `the ${enclave.role} enclave signed the hashes of the bytes exchanged`, signer);
                    return proof("signer", `the ${enclave.role} enclave's key signed text that does not commit to these bytes (signed …${body.text.slice(-40)}); this does not tie the reply to the enclave`, signer);
                }
                last = body.error_code ? `provider reported ${body.error_code}` : "empty signature";
            }
            else {
                last = `HTTP ${response.status}`;
                if (response.status !== 404 && response.status !== 429 && response.status < 500)
                    break;
                if (response.status === 429) {
                    const wait = Math.min(Number(response.headers.get("retry-after")) || 0, 30);
                    if (wait > 0)
                        await sleep(wait * 1000, input.signal);
                }
            }
        }
        catch (error) {
            if (input.signal?.aborted)
                return proof("none", "the caller cancelled before a signature was had");
            last = String(error);
        }
        const wait = waits[attempt];
        if (wait === undefined)
            break;
        try {
            await sleep(wait, input.signal);
        }
        catch {
            return proof("none", "the caller cancelled before a signature was had");
        }
    }
    return proof("none", `no signature could be had: ${last}`);
}
const rank = { none: 0, signer: 1, exact: 2 };
export function createAttestedFetch(options) {
    const { attestor, provider } = options;
    const oneOf = (name, value, allowed, fallback) => {
        if (value === undefined)
            return fallback;
        if (!allowed.includes(value))
            throw new TeeError("unsupported_request", `${name} must be one of ${allowed.join(", ")}, not ${JSON.stringify(value)}`);
        return value;
    };
    const wire = oneOf("wire", options.wire, ["e2ee", "tls-pinned-gateway"], provider.wires.includes("e2ee") ? "e2ee" : "tls-pinned-gateway");
    if (!provider.wires.includes(wire))
        throw new TeeError("unsupported_request", `${provider.id} does not offer the ${wire} wire`);
    if (wire === "e2ee" && !provider.e2ee)
        throw new TeeError("unsupported_request", `${provider.id} has no e2ee adapter`);
    if (wire === "tls-pinned-gateway" && new URL(provider.baseUrl).protocol !== "https:")
        throw new TeeError("unsupported_request", "tls-pinned-gateway needs an https provider URL (a pin means nothing over plain HTTP)");
    const mode = oneOf("signatures", options.signatures, ["await", "background", "off"], "await");
    const require = oneOf("require", options.require, ["exact", "signer"], "exact");
    const onUnverified = oneOf("onUnverified", options.onUnverified, ["stop", "warn"], "stop");
    const attestMode = options.attest;
    if (attestMode !== undefined && attestMode !== "per-call" && !(typeof attestMode === "object" && Number.isFinite(attestMode.ttlMs) && attestMode.ttlMs >= 0))
        throw new TeeError("unsupported_request", `attest must be "per-call" or { ttlMs: n >= 0 }`);
    const deadline = options.backgroundDeadlineMs ?? 120_000;
    const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    const stats = { exact: 0, signer: 0, none: 0 };
    const pending = new Set();
    let stopped;
    let last;
    let current;
    const pinned = new Map();
    const admit = () => {
        if (stopped)
            throw new TeeError("transport_stopped", `stopped after a reply failed its check: ${stopped}`);
    };
    const ensure = async (model) => {
        admit();
        const attestation = options.attest === "per-call" ? await attestor.attest(provider, model) : await attestor.attestCached(provider, model, options.attest?.ttlMs ?? 600_000);
        current = attestation;
        return attestation;
    };
    const record = (model, p) => {
        last = p;
        stats[p.binding]++;
        const receipt = { kind: "reply", at: new Date().toISOString(), ok: rank[p.binding] >= rank[require], provider: provider.id, model, binding: p.binding, detail: p.detail, requestHash: p.requestHash, responseHash: p.responseHash, ...(p.responseId ? { responseId: p.responseId } : {}), ...(p.signer ? { signer: p.signer } : {}) };
        attestor.receipt(receipt);
        return p;
    };
    const judge = async (model, attestation, responseId, requestHash, responseHash, signal) => {
        if (!responseId)
            return record(model, { responseId: null, binding: "none", requestHash, responseHash, detail: "the reply carried no id to check its signature by" });
        return record(model, await checkReplySignature({ provider, model, attestation, responseId, requestHash, responseHash, fetch: doFetch, ...(options.signatureWaits ? { waits: options.signatureWaits } : {}), ...(signal ? { signal } : {}) }));
    };
    const refuse = (p) => {
        // A reply that fails its check means the cached attestation should not be trusted to keep going.
        attestor.invalidate(provider);
        return new TeeError(p.binding === "none" ? "signature_unavailable" : "signature_mismatch", `The reply was not shown to be the attested enclave's answer to this request (${p.binding}, needed ${require}): ${p.detail}`);
    };
    const afterwards = (model, run) => {
        const tracked = run.then((p) => {
            if (rank[p.binding] < rank[require] && onUnverified === "stop")
                stopped = p.detail;
        });
        pending.add(tracked);
        void tracked.finally(() => pending.delete(tracked));
    };
    const attestedFetch = async (input, init) => {
        const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
        const base = new URL(provider.baseUrl);
        const chatPath = `${base.pathname.replace(/\/$/, "")}/chat/completions`;
        if (url.origin !== base.origin || url.pathname !== chatPath)
            throw new TeeError("unsupported_request", `only POST ${base.origin}${chatPath} is carried, not ${url.origin}${url.pathname}`);
        const method = (init?.method ?? (input instanceof Request ? input.method : "POST")).toUpperCase();
        if (method !== "POST")
            throw new TeeError("unsupported_request", `only POST is carried, not ${method}`);
        if (typeof init?.body !== "string")
            throw new TeeError("unsupported_request", "the request body must be JSON text");
        let payload;
        try {
            payload = JSON.parse(init.body);
        }
        catch {
            throw new TeeError("unsupported_request", "the request body is not JSON");
        }
        if (typeof payload.model !== "string")
            throw new TeeError("unsupported_request", "the request names no model");
        const model = payload.model;
        const attestation = await ensure(model);
        const headers = new Headers(init.headers);
        headers.set("content-type", "application/json");
        headers.set("accept-encoding", "identity");
        for (const [k, v] of Object.entries(provider.headers))
            if (!headers.has(k))
                headers.set(k, v);
        for (const [k, v] of Object.entries(provider.requestHeaders?.(wire) ?? {}))
            headers.set(k, v);
        let body = init.body;
        let session;
        let sendWith = doFetch;
        const wantedStream = payload.stream === true;
        if (wire === "e2ee") {
            const enclave = attestation.trusted.find((e) => e.role === "model" && e.signingPublicKey);
            if (!enclave?.signingPublicKey)
                throw new TeeError("e2ee_failed", "no attested model enclave key to seal to");
            if (options.sealTools === false && (payload.tools?.length ?? 0) > 0)
                throw new TeeError("unsupported_request", "tools would travel readable; enable sealTools");
            const sealed = provider.e2ee.codec.seal(payload, enclave.signingPublicKey);
            session = sealed.session;
            body = JSON.stringify(sealed.body);
            for (const [k, v] of Object.entries(provider.e2ee.headers(sealed.clientPublicKey, enclave.signingPublicKey)))
                headers.set(k, v);
        }
        else {
            const spki = attestation.gateway?.tlsSpkiSha256;
            if (!spki)
                throw new TeeError("unsupported_request", "no TLS key observed in the gateway's attestation to pin to (tls-pinned-gateway needs Node)");
            if (!options.pinnedFetch)
                throw new TeeError("unsupported_request", "tls-pinned-gateway needs options.pinnedFetch (see /node)");
            if (url.protocol !== "https:")
                throw new TeeError("unsupported_request", "tls-pinned-gateway only sends over https");
            sendWith = pinned.get(spki) ?? options.pinnedFetch(spki);
            pinned.set(spki, sendWith);
        }
        const requestHash = sha256Hex(body);
        const signal = init.signal ?? undefined;
        const networkError = (cause) => {
            if (cause instanceof TeeError)
                return cause;
            const pin = `${String(cause)} ${String(cause?.cause ?? "")}`.includes("TLS_PIN_MISMATCH");
            return new TeeError("network_error", pin ? "TLS_PIN_MISMATCH: the server's key is not the one the gateway attested" : `the inference request failed: ${String(cause)}`, { retryable: !pin, cause });
        };
        // A reply that failed its check while this request waited on attestation closes the door here too.
        admit();
        let response;
        try {
            response = await sendWith(url.href, { method: "POST", headers, body, redirect: "error", ...(signal ? { signal } : {}) });
        }
        catch (cause) {
            throw networkError(cause);
        }
        if (!response.ok || !response.body)
            return response;
        const keep = { status: response.status, statusText: response.statusText };
        const encoding = (response.headers.get("content-encoding") ?? "identity").toLowerCase();
        const compressed = encoding !== "identity" && encoding !== "";
        const readAll = async (r) => {
            try {
                return new Uint8Array(await r.arrayBuffer());
            }
            catch (cause) {
                throw networkError(cause);
            }
        };
        const compressedProof = (model, responseHash) => record(model, { responseId: null, binding: "none", requestHash, responseHash, detail: `compressed reply (content-encoding ${encoding}): its hash cannot be checked` });
        if (session) {
            // A sealed reply is read whole: it is opened, checked and only then handed over.
            const bytes = await readAll(response);
            const responseHash = sha256Hex(bytes);
            let text;
            try {
                text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
            }
            catch {
                throw new TeeError("reply_unsealed", "The reply is not valid UTF-8, so it was refused.");
            }
            const opened = await new Response(new Response(text).body.pipeThrough(openSse(provider.e2ee.codec.opener(session)))).text();
            const id = readReply(opened).id;
            const out = () => wantedStream
                ? new Response(opened, { ...keep, headers: { "content-type": "text/event-stream" } })
                : new Response(JSON.stringify(aggregateSse(opened)), { ...keep, headers: { "content-type": "application/json" } });
            const check = () => (compressed ? Promise.resolve(compressedProof(model, responseHash)) : judge(model, attestation, id, requestHash, responseHash, signal));
            if (mode === "off")
                return out();
            if (mode === "background") {
                afterwards(model, check());
                return out();
            }
            const p = await check();
            if (rank[p.binding] < rank[require])
                throw refuse(p);
            return out();
        }
        if (mode === "off")
            return response;
        const isJson = (response.headers.get("content-type") ?? "").includes("json");
        const idOf = (bytes) => {
            try {
                const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
                return isJson ? topId(JSON.parse(text)) : readReply(text).id;
            }
            catch {
                return null;
            }
        };
        if (mode === "await") {
            const bytes = await readAll(response);
            const p = compressed ? compressedProof(model, sha256Hex(bytes)) : await judge(model, attestation, idOf(bytes), requestHash, sha256Hex(bytes), signal);
            if (rank[p.binding] < rank[require])
                throw refuse(p);
            return new Response(bytes, { ...keep, headers: response.headers });
        }
        const [forCaller, forCheck] = response.body.tee();
        let timer;
        const timedOut = new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error(`incomplete: the reply was not read within ${deadline} ms`)), deadline);
        });
        const reading = new Response(forCheck).arrayBuffer();
        afterwards(model, Promise.race([reading, timedOut])
            .finally(() => clearTimeout(timer))
            .then((buffer) => {
            const bytes = new Uint8Array(buffer);
            return compressed ? compressedProof(model, sha256Hex(bytes)) : judge(model, attestation, idOf(bytes), requestHash, sha256Hex(bytes));
        }, (error) => record(model, { responseId: null, binding: "none", requestHash, responseHash: "", detail: `the reply was not checked: ${String(error?.message ?? error)}` })));
        return new Response(forCaller, { ...keep, headers: response.headers });
    };
    // defineProperties, not Object.assign: assign would read each getter once and freeze its value.
    return Object.defineProperties(attestedFetch, {
        settle: {
            value: async () => {
                while (pending.size)
                    await Promise.allSettled([...pending]);
                return { ...stats };
            },
        },
        stats: { get: () => ({ ...stats }) },
        last: { get: () => last },
        attestation: { get: () => current },
    });
}
//# sourceMappingURL=transport.js.map