// Vendor collateral for the engine: fetched from Intel and AMD, cached, shared between callers.
//
// Nothing here is trusted. Every piece is signed by its vendor, and the engine checks those
// signatures against the roots it pins on every call. A cache entry or a relay that lies can
// make a verification fail; it cannot make one pass. What it can do is hand out an older
// answer that the vendor signed and that has not expired yet (a TCB info or a revocation list
// from before an update): the times to live below bound that for an honest cache.
//
// Only Web APIs are used, so this runs in Node, in a Worker and in a browser.

import { fromBase64, isObject, sha256Hex, text, toBase64, toHex, utf8 } from "./bytes.js";
import { plausibleBinary, rawContentType, rawTarget } from "./raw.js";
import { createMemoryStore } from "./store.js";

/** The only hosts ever contacted, with the paths the engine's needs use on each. */
const VENDORS = new Map([
  ["api.trustedservices.intel.com", { vendor: "intel", paths: ["/sgx/certification/", "/tdx/certification/"] }],
  ["certificates.trustedservices.intel.com", { vendor: "intel", paths: ["/IntelSGXRootCA.der"] }],
  ["kdsintf.amd.com", { vendor: "amd", paths: ["/vcek/v1/", "/vlek/v1/"] }],
]);

export const VENDOR_HOSTS = Object.freeze([...VENDORS.keys()]);

const DEFAULT_TTL = { amd: 30 * 24 * 3600, intel: 3600, negative: 60 };
const DEFAULT_LIMITS = { perHost: 2, maxQueue: 256, cooldownSeconds: 30, maxCooldownSeconds: 600, timeoutMs: 15_000, maxResponseBytes: 1024 * 1024 };

/** The response headers that carry a part of the collateral. Nothing else of a response is kept. */
const KEPT_HEADERS = ["sgx-pck-crl-issuer-chain", "tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain", "sgx-enclave-identity-issuer-chain"];

const keptHeaders = (raw) => raw ? ["content-type", ...(raw.issuers ?? [])] : KEPT_HEADERS;

const RETRYABLE = new Set(["rate_limited", "busy", "upstream"]);

/**
 * Why collateral could not be had. `code`:
 *   not_allowed   a need names an address that is not a vendor's; nothing was fetched
 *   rate_limited  the vendor host is cooling down; `retryAfterSeconds` says how long
 *   busy          too many requests are already waiting for that vendor
 *   upstream      the vendor could not be reached or answered with an error
 *   not_found     the vendor has no such certificate or document
 *   unfetchable   the need is for something no public service hands out (a VLEK certificate)
 *   malformed     the vendor's answer is not in the shape its interface documents
 */
export class CollateralError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {{ retryAfterSeconds?: number, host?: string, status?: number }} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "CollateralError";
    this.code = code;
    this.retryable = RETRYABLE.has(code);
    this.retryAfterSeconds = details.retryAfterSeconds;
    this.host = details.host;
    this.status = details.status;
  }
}

/** The address of a need, if it is one this module may fetch. Throws before anything is sent. */
function vendorUrl(value) {
  const refuse = (why) => new CollateralError("not_allowed", `refusing to fetch collateral: ${why}`);
  if (typeof value !== "string" || value.length > 2048) throw refuse("the address is not text");
  let url;
  try {
    url = new URL(value);
  } catch {
    throw refuse("the address is not a URL");
  }
  const rule = VENDORS.get(url.hostname);
  if (url.protocol !== "https:") throw refuse("the address is not https");
  if (!rule || url.port !== "" || url.username !== "" || url.password !== "") throw refuse(`${url.hostname} is not a vendor's collateral host`);
  if (!rule.paths.some((prefix) => url.pathname.startsWith(prefix))) throw refuse(`${url.hostname} serves no collateral at that path`);
  url.hash = "";
  return url;
}

/** Seconds to stay away from a host that answered 429 or 5xx. `Retry-After` is seconds or an HTTP date. */
function pauseSeconds(header, now, limits) {
  let seconds = limits.cooldownSeconds;
  if (typeof header === "string" && /^\s*\d+\s*$/.test(header)) seconds = Number(header);
  else if (typeof header === "string" && !Number.isNaN(Date.parse(header))) seconds = Math.ceil(Date.parse(header) / 1000 - now);
  return Math.min(Math.max(1, seconds), limits.maxCooldownSeconds);
}

/** Reject when `promise` has not settled after `ms`: a wait must never outlive its caller's patience. */
function withDeadline(promise, ms, late) {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(late()), ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

/**
 * At most `max` requests to one host at a time; the rest wait in line.
 *
 * A turn is given up after `leaseMs` even if nobody returned it. On a Worker a request can be
 * cancelled between two awaits, and then its `finally` never runs: without the lease one
 * cancelled request would hold a turn for as long as the isolate lives.
 */
function createLimiter(max, maxQueue, leaseMs) {
  /** @type {Map<string, { leases: Set<{ since: number }>, waiting: { grant: (release: () => void) => void }[] }>} */
  const hosts = new Map();
  const grant = (state) => {
    const lease = { since: Date.now() };
    state.leases.add(lease);
    return () => {
      if (!state.leases.delete(lease)) return;
      state.waiting.shift()?.grant(grant(state));
    };
  };
  return function acquire(host) {
    let state = hosts.get(host);
    if (!state) hosts.set(host, (state = { leases: new Set(), waiting: [] }));
    for (const lease of state.leases) if (Date.now() - lease.since > leaseMs) state.leases.delete(lease);
    if (state.leases.size < max) return Promise.resolve(grant(state));
    if (state.waiting.length >= maxQueue) throw new CollateralError("busy", `too many requests are waiting for ${host}`, { retryAfterSeconds: 1, host });
    return new Promise((resolve, reject) => {
      const waiter = {
        grant: (release) => {
          clearTimeout(timer);
          resolve(release);
        },
      };
      const timer = setTimeout(() => {
        state.waiting = state.waiting.filter((other) => other !== waiter);
        reject(new CollateralError("busy", `gave up waiting for a turn at ${host}`, { retryAfterSeconds: 1, host }));
      }, leaseMs);
      state.waiting.push(waiter);
    });
  };
}

/** Read a response body, giving up once it is larger than a vendor answer can be. */
async function readBounded(response, limit, host) {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw new CollateralError("malformed", `${host} answered with more than ${limit} bytes`, { host });
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

const WHITESPACE = " \t\r\n";

function skipSpace(source, at) {
  while (at < source.length && WHITESPACE.includes(source[at])) at++;
  return at;
}

function stringEnd(source, at) {
  if (source[at] !== '"') return -1;
  for (let i = at + 1; i < source.length; i++) {
    if (source[i] === "\\") i++;
    else if (source[i] === '"') return i + 1;
  }
  return -1;
}

function valueEnd(source, at) {
  if (source[at] === '"') return stringEnd(source, at);
  if (source[at] !== "{" && source[at] !== "[") {
    let i = at;
    while (i < source.length && !",}]".includes(source[i]) && !WHITESPACE.includes(source[i])) i++;
    return i;
  }
  let depth = 0;
  for (let i = at; i < source.length; i++) {
    const c = source[i];
    if (c === '"') {
      const end = stringEnd(source, i);
      if (end < 0) return -1;
      i = end - 1;
    } else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

/** The text of one member's value in a JSON object, byte for byte as the sender wrote it. */
function memberText(source, name) {
  let at = skipSpace(source, 0);
  if (source[at] !== "{") return undefined;
  at = skipSpace(source, at + 1);
  while (at < source.length && source[at] !== "}") {
    const keyEnd = stringEnd(source, at);
    if (keyEnd < 0) return undefined;
    const key = source.slice(at, keyEnd);
    at = skipSpace(source, keyEnd);
    if (source[at] !== ":") return undefined;
    const start = skipSpace(source, at + 1);
    const end = valueEnd(source, start);
    if (end < 0) return undefined;
    if (key === JSON.stringify(name)) return source.slice(start, end);
    at = skipSpace(source, end);
    if (source[at] === ",") at = skipSpace(source, at + 1);
  }
  return undefined;
}

/**
 * Intel answers `{ "<member>": {...}, "signature": "<hex>" }` and signs the member's bytes as
 * it sent them. The member is therefore cut out of the answer, never parsed and written again:
 * writing it again would only verify for as long as our JSON writer agrees with Intel's.
 */
function signedDocument(answer, member, what) {
  const bad = (why) => new CollateralError("malformed", `Intel's ${what} ${why}`);
  let source;
  let parsed;
  try {
    source = text(answer.body);
    parsed = JSON.parse(source);
  } catch {
    throw bad("is not JSON");
  }
  const inner = memberText(source, member);
  const signature = parsed?.signature;
  if (!isObject(parsed) || !isObject(parsed[member]) || inner === undefined) throw bad(`has no ${member}`);
  if (JSON.stringify(JSON.parse(inner)) !== JSON.stringify(parsed[member])) throw bad(`names ${member} twice`);
  if (typeof signature !== "string" || !/^([0-9a-fA-F]{2})+$/.test(signature)) throw bad("has no signature");
  return { text: inner, signature: signature.toLowerCase(), document: parsed[member] };
}

/** Intel sends each issuer chain as a URL-encoded PEM text in a response header. */
function issuerChain(answer, names, what) {
  const value = names.map((name) => answer.headers[name]).find((v) => typeof v === "string" && v !== "");
  if (value === undefined) throw new CollateralError("malformed", `Intel's ${what} came without its issuer chain`);
  try {
    return decodeURIComponent(value);
  } catch {
    throw new CollateralError("malformed", `Intel's ${what} issuer chain is not URL-encoded text`);
  }
}

/**
 * @typedef {{ get(key: string): unknown, set(key: string, value: string, ttlSeconds: number): unknown }} Store
 * @typedef {{ url: string, from: "cache" | "upstream" }} Source
 * @typedef {{ tdx?: Record<string, string>, snp_certs?: string[] }} Collateral
 */

/**
 * @param {{
 *   fetch: typeof fetch,
 *   store?: Store,
 *   now?: () => number,
 *   ttl?: { amd?: number, intel?: number, negative?: number },
 *   limits?: { perHost?: number, maxQueue?: number, cooldownSeconds?: number, maxCooldownSeconds?: number, timeoutMs?: number, maxResponseBytes?: number },
 * }} options `now` gives Unix seconds or milliseconds (12+ digits). TTLs are in seconds.
 */
export function createCollateralSource(options) {
  // Called as a plain function: a Worker's fetch refuses to run as a method of another object.
  const doFetch = options?.fetch;
  if (typeof doFetch !== "function") throw new TypeError("createCollateralSource needs the fetch to reach the vendors with");
  const store = options.store ?? createMemoryStore();
  const clock = options.now;
  const nowMs = () => {
    if (!clock) return Date.now();
    const value = clock();
    return value >= 100_000_000_000 ? value : value * 1000;
  };
  const now = () => nowMs() / 1000;
  const ttl = { ...DEFAULT_TTL, ...options.ttl };
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const rawLimit = Math.min(512 * 1024, limits.maxResponseBytes);
  const leaseMs = limits.timeoutMs + 5000;
  const acquire = createLimiter(limits.perHost, limits.maxQueue, leaseMs);
  // A slow store costs a cache miss, never the vendor answer or an unbounded wait.
  const cacheOperation = (work) => withDeadline(work, Math.min(1000, limits.timeoutMs), () => new Error("cache timeout"));

  const counters = { hits: 0, misses: 0, coalesced: 0, rate_limited: 0, cooldown_fast_fails: 0, upstream_errors: 0, store_errors: 0 };
  /** @type {Record<string, number>} */
  const upstreamRequests = Object.fromEntries(VENDOR_HOSTS.map((host) => [host, 0]));
  /** @type {Map<string, { expiresAt: number, promise: ReturnType<typeof lookup> }>} */
  const inflight = new Map();
  /** @type {Map<string, number>} */
  const coolingUntil = new Map();

  function refuseWhileCooling(host) {
    const left = Math.ceil((coolingUntil.get(host) ?? 0) - now());
    if (left <= 0) return;
    counters.cooldown_fast_fails++;
    throw new CollateralError("rate_limited", `${host} is cooling down for ${left} s`, { retryAfterSeconds: left, host });
  }

  // Validate both vendor and stored answers. The raw route has no engine step after this.
  function checkRaw(answer, raw) {
    const { body, headers } = answer;
    const bad = new CollateralError("malformed", "unexpected vendor collateral");
    if (!body.length || body.length > rawLimit) throw bad;
    headers["content-type"] = rawContentType(headers["content-type"], raw.format);
    const atMs = nowMs();
    let deadlineMs = Infinity;
    try {
      if (raw.issuers) {
        const present = raw.issuers.filter((name) => headers[name] !== undefined);
        if (!present.length) throw bad;
        for (const name of present) {
          const chain = issuerChain(answer, [name], raw.format);
          const begin = chain.indexOf("-----BEGIN CERTIFICATE-----");
          if (/[^ -~]/.test(headers[name]) || begin < 0 || chain.indexOf("-----END CERTIFICATE-----", begin) < 0) throw bad;
        }
      }
      if (raw.format === "tcbInfo" || raw.format === "enclaveIdentity") {
        const { document, signature } = signedDocument(answer, raw.format, raw.format);
        if (!Number.isInteger(document.version) || document.version < 1 || signature.length < 128) throw bad;
        if (typeof document.issueDate !== "string" || !Number.isFinite(Date.parse(document.issueDate))) throw bad;
        deadlineMs = Date.parse(document.nextUpdate);
        if (typeof document.nextUpdate !== "string" || !(deadlineMs > atMs)) throw bad;
      } else if (!plausibleBinary(body, raw.format)) throw bad;
    } catch {
      throw bad;
    }
    answer.hardDeadlineMs = deadlineMs;
    answer.expires = Math.min(answer.expires ?? Infinity, deadlineMs / 1000, atMs / 1000 + raw.ttl);
    answer.staleUntil = Math.min(answer.expires + raw.stale, deadlineMs / 1000);
  }

  async function read(key, raw) {
    let record;
    try {
      const stored = await cacheOperation(store.get(key));
      if (typeof stored !== "string") return undefined;
      record = JSON.parse(stored);
      // An entry that is not ours, or is past its time, is the same as no entry.
      if (!isObject(record) || record.v !== 1 || !Number.isFinite(record.expires)) return undefined;
      if (record.status !== 200 && record.status !== 404) return undefined;
      const stale = raw && record.status === 200 ? raw.stale : 0;
      if (record.expires + stale <= now()) return undefined;
      const headers = {};
      for (const name of keptHeaders(raw)) if (typeof record.headers?.[name] === "string") headers[name] = record.headers[name];
      if (raw && record.body?.length > 4 * Math.ceil(rawLimit / 3)) return undefined;
      const answer = { status: record.status, headers, body: fromBase64(typeof record.body === "string" ? record.body : ""), expires: record.expires };
      if (raw && answer.status === 200) checkRaw(answer, raw);
      return answer;
    } catch {
      counters.store_errors++;
      return undefined;
    }
  }

  async function write(key, answer, seconds) {
    if (!(seconds > 0)) return;
    const at = now();
    const expires = answer.expires ?? at + Math.floor(seconds);
    const record = { v: 1, status: answer.status, headers: answer.headers, body: toBase64(answer.body), expires };
    // KV must retain the entry past its fresh lifetime for a bounded stale fallback.
    const retain = (answer.staleUntil ?? expires) - at;
    try {
      await cacheOperation(store.set(key, JSON.stringify(record), Math.floor(retain)));
    } catch {
      // A store that cannot write costs a fetch next time, not this answer.
      counters.store_errors++;
    }
  }

  /** How long an answer may be reused: AMD's certificates never change; Intel's documents say when they do. */
  function lifetime(url, answer) {
    if (VENDORS.get(url.hostname).vendor === "amd") return ttl.amd;
    let nextUpdate;
    try {
      const parsed = JSON.parse(text(answer.body));
      nextUpdate = Date.parse((parsed.tcbInfo ?? parsed.enclaveIdentity)?.nextUpdate) / 1000;
    } catch {
      // The revocation lists are binary; for them the time to live alone applies.
    }
    return Number.isFinite(nextUpdate) ? Math.min(ttl.intel, nextUpdate - now()) : ttl.intel;
  }

  async function fromUpstream(url, isCurrent, key, raw) {
    const host = url.hostname;
    refuseWhileCooling(host);
    const release = await acquire(host);
    try {
      // The pause may have been asked for while this request waited for its turn.
      refuseWhileCooling(host);
      upstreamRequests[host]++;
      let response;
      try {
        // "manual", then refusing every redirect below: Workers do not offer redirect: "error".
        response = await doFetch(url.href, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(limits.timeoutMs) });
      } catch {
        counters.upstream_errors++;
        throw new CollateralError("upstream", `could not reach ${host}`, { host });
      }
      const status = response.status;
      if (status === 429 || (status >= 500 && status < 600)) {
        const at = now();
        const until = at + pauseSeconds(response.headers.get("retry-after"), at, limits);
        coolingUntil.set(host, Math.max(coolingUntil.get(host) ?? 0, until));
        counters.rate_limited++;
        await response.body?.cancel().catch(() => {});
        const seconds = Math.max(0, Math.ceil(coolingUntil.get(host) - now()));
        throw new CollateralError("rate_limited", `${host} answered HTTP ${status}, cooling down for ${seconds} s`, { retryAfterSeconds: seconds, host, status });
      }
      if (status === 404) {
        await response.body?.cancel().catch(() => {});
        const answer = { status: 404, headers: {}, body: new Uint8Array(0) };
        if (isCurrent()) await write(key, answer, ttl.negative);
        return answer;
      }
      if (status !== 200 || response.redirected) {
        counters.upstream_errors++;
        await response.body?.cancel().catch(() => {});
        const what = response.redirected || response.type === "opaqueredirect" || (status >= 300 && status < 400) ? "a redirect, which is not followed" : `HTTP ${status}`;
        throw new CollateralError("upstream", `${host} answered with ${what}`, { host, status });
      }
      let body;
      try {
        body = await readBounded(response, raw ? rawLimit : limits.maxResponseBytes, host);
      } catch (error) {
        counters.upstream_errors++;
        throw error instanceof CollateralError ? error : new CollateralError("upstream", `the answer of ${host} broke off`, { host });
      }
      const headers = {};
      for (const name of keptHeaders(raw)) {
        const value = response.headers.get(name);
        if (value !== null) headers[name] = value;
      }
      const answer = { status: 200, headers, body };
      if (raw) {
        try {
          const length = response.headers.get("content-length");
          if (length !== null && !response.headers.has("content-encoding") && Number(length) !== body.length) {
            throw new CollateralError("malformed", "incomplete vendor collateral");
          }
          checkRaw(answer, raw);
        } catch (error) {
          counters.upstream_errors++;
          throw error;
        }
      }
      if (isCurrent()) await write(key, answer, raw ? answer.expires - now() : lifetime(url, answer));
      return answer;
    } finally {
      release();
    }
  }

  async function lookup(url, raw, isCurrent, cacheOnly) {
    // Keep the raw policy separate from engine answers. PCK URLs can exceed KV's key limit.
    const key = raw ? `raw:${await sha256Hex(utf8(url.href))}` : url.href;
    const cached = await read(key, raw);
    if (cached && cached.expires > now()) {
      counters.hits++;
      return { answer: cached, from: /** @type {const} */ ("cache") };
    }
    if (cacheOnly) return undefined;
    counters.misses++;
    try {
      const answer = await fromUpstream(url, isCurrent, key, raw);
      return { answer, from: /** @type {const} */ ("upstream") };
    } catch (error) {
      if (error.code !== "rate_limited" || !(cached?.staleUntil > now())) throw error;
      counters.hits++;
      return { answer: cached, from: /** @type {const} */ ("cache") };
    }
  }

  /** Share the cache lookup, any refresh and its write under one lease per canonical URL. */
  function load(url, raw, cacheOnly = false) {
    // A cache-only miss must never suppress a normal caller's refresh.
    const key = cacheOnly ? `cache:${url.href}` : raw ? `raw:${url.href}` : url.href;
    const late = () => new CollateralError("upstream", `gave up waiting for ${url.hostname}`, { host: url.hostname });
    // A cancelled Worker's timers and finally may never run. Check the lease here too.
    const pending = inflight.get(key);
    const at = Date.now();
    if (pending && pending.expiresAt > at) {
      counters.coalesced++;
      return withDeadline(pending.promise, pending.expiresAt - at, late);
    }

    // Defer all I/O until the complete entry is visible to other callers.
    const isCurrent = () => inflight.get(key) === entry && Date.now() < entry.expiresAt;
    const work = Promise.resolve().then(() => lookup(url, raw, isCurrent, cacheOnly));
    const entry = { expiresAt: at + leaseMs, promise: withDeadline(work, leaseMs, late) };
    inflight.set(key, entry);
    return entry.promise.finally(() => {
      if (inflight.get(key) === entry) inflight.delete(key);
    });
  }

  async function intel(need, sources) {
    if (!isObject(need.urls)) throw new CollateralError("unfetchable", "the quote does not name its platform, so Intel's collateral for it cannot be chosen");
    const fetchOne = async (name, what) => {
      const url = vendorUrl(need.urls[name]);
      const { answer, from } = await load(url);
      if (answer.status !== 200) throw new CollateralError("not_found", `Intel has no ${what} for this platform`);
      sources.push({ url: url.href, from });
      return answer;
    };
    const [pckCrl, tcb, qe, rootCrl] = await Promise.all([
      fetchOne("pck_crl", "PCK revocation list"),
      fetchOne("tcb_info", "TCB info"),
      fetchOne("qe_identity", "QE identity"),
      fetchOne("root_ca_crl", "root revocation list"),
    ]);
    const tcbInfo = signedDocument(tcb, "tcbInfo", "TCB info");
    const qeIdentity = signedDocument(qe, "enclaveIdentity", "QE identity");
    // The object dcap-qvl reads (QuoteCollateralV3). The PCK certificate chain is left out:
    // the engine reads it from the quote.
    return {
      pck_crl_issuer_chain: issuerChain(pckCrl, ["sgx-pck-crl-issuer-chain"], "PCK revocation list"),
      root_ca_crl: toHex(rootCrl.body),
      pck_crl: toHex(pckCrl.body),
      tcb_info_issuer_chain: issuerChain(tcb, ["tcb-info-issuer-chain", "sgx-tcb-info-issuer-chain"], "TCB info"),
      tcb_info: tcbInfo.text,
      tcb_info_signature: tcbInfo.signature,
      qe_identity_issuer_chain: issuerChain(qe, ["sgx-enclave-identity-issuer-chain"], "QE identity"),
      qe_identity: qeIdentity.text,
      qe_identity_signature: qeIdentity.signature,
    };
  }

  const pemOrDer = (body) => {
    const head = String.fromCharCode(...body.subarray(0, 10));
    return head === "-----BEGIN" ? text(body) : `base64:${toBase64(body)}`;
  };

  /**
   * AMD: a version 2 report does not name its processor, so the engine lists one VCEK address
   * per product that could have made it. Only the right product has a certificate for the chip.
   */
  async function amd(needs, sources) {
    const leaves = needs.filter((need) => need.kind === "amd-kds-vcek").map((need) => ({ product: need.product, url: vendorUrl(need.url) }));
    const chains = needs.filter((need) => need.kind === "amd-kds-chain").map((need) => ({ product: need.product, url: vendorUrl(need.url) }));
    let cooldown;
    const loadCandidate = async (url) => {
      // After the first cooldown error, only fresh entries can complete a candidate.
      if (cooldown) return load(url, undefined, true);
      try {
        return await load(url);
      } catch (error) {
        if (!(error instanceof CollateralError) || error.code !== "rate_limited") throw error;
        cooldown = error;
        return undefined;
      }
    };
    const chainOf = async ({ url }) => {
      const loaded = await loadCandidate(url);
      if (loaded?.answer.status !== 200) return undefined;
      let pem;
      try {
        pem = text(loaded.answer.body);
      } catch {
        pem = "";
      }
      if (!pem.includes("-----BEGIN CERTIFICATE-----")) throw new CollateralError("malformed", "AMD's certificate chain is not PEM text");
      return { pem, source: { url: url.href, from: loaded.from } };
    };

    if (leaves.length === 0) {
      // The VCEK came with the evidence. With several products possible, each chain is a
      // candidate; the engine accepts only the one that signed the VCEK.
      const found = [];
      for (const chain of chains) {
        const loaded = await chainOf(chain);
        if (!loaded) continue;
        sources.push(loaded.source);
        found.push({ snp_certs: [loaded.pem] });
      }
      if (found.length === 0) throw cooldown ?? new CollateralError("not_found", "AMD has no certificate chain for this report");
      return { collateral: found[0], alternatives: found.slice(1), ...(cooldown && { cooldownError: cooldown }) };
    }

    let failure;
    for (const leaf of leaves) {
      let loaded;
      try {
        loaded = await loadCandidate(leaf.url);
      } catch (error) {
        if (!(error instanceof CollateralError) || error.code !== "upstream") throw error;
        failure ??= error;
        continue;
      }
      if (loaded?.answer.status !== 200) continue;
      const certs = [pemOrDer(loaded.answer.body)];
      const chain = chains.find((candidate) => candidate.product === leaf.product);
      const issuer = chain && await chainOf(chain);
      if (chain && !issuer) {
        if (cooldown) continue;
        throw new CollateralError("not_found", `AMD has no ${leaf.product} certificate chain`);
      }
      sources.push({ url: leaf.url.href, from: loaded.from });
      if (issuer) {
        sources.push(issuer.source);
        certs.push(issuer.pem);
      }
      return { collateral: { snp_certs: certs }, alternatives: [] };
    }
    throw cooldown ?? failure ?? new CollateralError("not_found", "AMD has no VCEK certificate for this report's chip and TCB");
  }

  return {
    /** The original signed bytes for one public, strictly allowlisted vendor URL. */
    async raw(value) {
      const target = rawTarget(value);
      if (!target) throw new CollateralError("not_allowed", "expected an allowlisted vendor collateral URL");
      const vendor = VENDORS.get(target.url.hostname).vendor;
      target.ttl = Math.min(target.ttl, ttl[vendor]);
      const { answer } = await load(target.url, target);
      if (answer.status !== 200) throw new CollateralError("not_found", "no such vendor collateral");
      // A write or a joined flight can finish after Intel's deadline, even on a fresh fetch.
      const atMs = nowMs();
      if (!(atMs < answer.hardDeadlineMs)) throw new CollateralError("upstream", "Intel collateral reached nextUpdate");
      const left = Math.floor(answer.expires - atMs / 1000);
      return { body: answer.body, headers: answer.headers, cacheControl: left > 0 ? `public, max-age=${left}` : "no-store" };
    },

    /**
     * Fetch what the engine listed in a verdict's `error.needs` (or an inspection's `needs`).
     * Every address is checked before the first request is sent.
     *
     * `alternatives` is only filled when a report's VCEK came without AMD's chain and the
     * report does not name its processor: one collateral per further product to try.
     * `cooldownError` means the candidate list is incomplete if none of the chains verify.
     *
     * @param {unknown} needs
     * @returns {Promise<{ collateral: Collateral, sources: Source[], alternatives: Collateral[], cooldownError?: CollateralError }>}
     */
    async forNeeds(needs) {
      if (!Array.isArray(needs) || needs.some((need) => !isObject(need))) throw new CollateralError("malformed", "needs must be the list the engine gave");
      const kinds = new Set(["intel-pcs-tdx", "amd-kds-vcek", "amd-kds-chain", "amd-vlek"]);
      for (const need of needs) {
        if (!kinds.has(need.kind)) throw new CollateralError("unfetchable", "the engine asked for a kind of collateral this router does not know");
        if (need.kind === "intel-pcs-tdx" && isObject(need.urls)) for (const name of ["pck_crl", "tcb_info", "qe_identity", "root_ca_crl"]) vendorUrl(need.urls[name]);
        if (need.kind === "amd-kds-vcek" || need.kind === "amd-kds-chain") vendorUrl(need.url);
      }
      if (needs.some((need) => need.kind === "amd-vlek")) {
        throw new CollateralError("unfetchable", "a VLEK certificate comes from the cloud provider with the evidence; AMD does not hand it out");
      }
      /** @type {Source[]} */
      const sources = [];
      /** @type {Collateral} */
      const collateral = {};
      const intelNeed = needs.find((need) => need.kind === "intel-pcs-tdx");
      if (intelNeed) collateral.tdx = await intel(intelNeed, sources);
      const amdNeeds = needs.filter((need) => need.kind === "amd-kds-vcek" || need.kind === "amd-kds-chain");
      if (amdNeeds.length > 0) {
        const found = await amd(amdNeeds, sources);
        return { ...found, collateral: { ...collateral, ...found.collateral }, sources };
      }
      return { collateral, sources, alternatives: [] };
    },

    /** Counters since this source was made. `upstream_requests` counts the requests sent, per host. */
    stats() {
      return { ...counters, upstream_requests: { ...upstreamRequests } };
    },
  };
}
