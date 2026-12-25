// One WebAssembly instance of the engine and the calls into it (UNIVERSAL §10.2).
//
// Nothing here is specific to a platform: it needs WebAssembly, TextEncoder and, to find the
// default module, either fetch or Node's fs. The module has no imports, so it can only compute.

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** The engine could not answer. Never a verdict: a caller must treat it as "not verified". */
export class EngineError extends Error {
  constructor(message, options) {
    super(message, options);
    this.name = "EngineError";
  }
}

const EXPORTS = ["memory", "tee_attest_alloc", "tee_attest_call", "tee_attest_free"];

/** Refuse anything that is not the engine: a module that wants imports could reach outside. */
function assertEngineModule(module) {
  if (!(module instanceof WebAssembly.Module)) throw new TypeError("expected a WebAssembly.Module");
  const imports = WebAssembly.Module.imports(module);
  if (imports.length > 0) throw new EngineError(`the module asks for ${imports.length} import(s); the engine has none`);
  const names = WebAssembly.Module.exports(module).map((e) => e.name).sort();
  if (names.length !== EXPORTS.length || names.some((name, i) => name !== EXPORTS[i])) throw new EngineError(`the module does not export the engine interface (found ${names.join(", ")})`);
}

async function defaultSource() {
  const url = new URL("../pkg/tee_attest.wasm", import.meta.url);
  if (url.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
    const { readFile } = await import("node:fs/promises");
    return readFile(url);
  }
  return fetch(url);
}

/** Compile whatever the caller has: a module, bytes, a URL or a fetch response. */
export async function compile(source) {
  let from = await (source ?? defaultSource());
  if (from instanceof WebAssembly.Module) return from;
  if (typeof from === "string" || from instanceof URL) from = await fetch(from);
  if (typeof Response !== "undefined" && from instanceof Response) {
    if (!from.ok) throw new EngineError(`could not load the engine: HTTP ${from.status}`);
    from = await from.arrayBuffer();
  }
  return WebAssembly.compile(from);
}

/**
 * Where in a request JSON would silently change what the caller wrote: `undefined` is left
 * out, and a number that is not finite is written as `null`. Either would drop an expectation
 * or a limit the caller believes is checked.
 */
function lossyAt(value, path, depth = 0) {
  if (value === undefined || typeof value === "function" || typeof value === "symbol" || typeof value === "bigint") return path;
  if (typeof value === "number") return Number.isFinite(value) ? undefined : path;
  if (value === null || typeof value !== "object") return undefined;
  if (depth > 64) return path;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const at = `${path}[${i}]`;
      if (!(i in value)) return at;
      const found = lossyAt(value[i], at, depth + 1);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  for (const [key, item] of Object.entries(value)) {
    const found = lossyAt(item, `${path}.${key}`, depth + 1);
    if (found !== undefined) return found;
  }
  return undefined;
}

/**
 * The verdict for a request that cannot be written as JSON without loss, or undefined when it
 * can. Such a request is refused here, before the engine sees a weaker one.
 */
export function refusal(request) {
  const at = lossyAt(request, "request");
  if (at === undefined) return undefined;
  const message = `${at} is undefined or not a finite number: JSON would drop it, and with it a check the request asks for`;
  return unsupported(request, message);
}

export function unsupported(request, message) {
  return { ...unavailable(request, message), result: "unsupported_request", error: { code: "unsupported_request", message } };
}

/** The host's part of a call. The engine has no clock: the time comes from here. */
export function hostAt(host) {
  return { ...host, now: host?.now ?? Math.floor(Date.now() / 1000) };
}

export class Engine {
  #module;
  #exports;

  /** Use `Engine.load()` unless you already hold a compiled module and an instance of it. */
  constructor(module, instance) {
    assertEngineModule(module);
    this.#module = module;
    this.#exports = instance?.exports;
  }

  /** Load and instantiate the engine without blocking: the form for a browser's main thread. */
  static async load(source) {
    const module = await compile(source);
    assertEngineModule(module);
    return new Engine(module, await WebAssembly.instantiate(module, {}));
  }

  /** Instantiate synchronously from a compiled module (workers, Cloudflare Workers, Node). */
  static fromModule(module) {
    return new Engine(module);
  }

  get module() {
    return this.#module;
  }

  /** One call with the input as UTF-8 bytes, answered as text. Throws EngineError if the engine fails. */
  callBytes(op, input) {
    let x;
    try {
      x = this.#exports ??= new WebAssembly.Instance(this.#module, {}).exports;
    } catch (cause) {
      throw new EngineError("the engine could not be started", { cause });
    }
    const opBytes = encoder.encode(op);
    try {
      const opAt = x.tee_attest_alloc(opBytes.length);
      const inputAt = x.tee_attest_alloc(input.length);
      if (opAt === 0 || inputAt === 0) throw new Error("out of memory");
      // Each view is made after the last allocation: growing the memory detaches older ones.
      new Uint8Array(x.memory.buffer).set(opBytes, opAt);
      new Uint8Array(x.memory.buffer).set(input, inputAt);
      const packed = x.tee_attest_call(opAt, opBytes.length, inputAt, input.length);
      x.tee_attest_free(opAt, opBytes.length);
      x.tee_attest_free(inputAt, input.length);
      const at = Number(packed >> 32n);
      const length = Number(packed & 0xffffffffn);
      if (at === 0) throw new Error("the engine returned no answer");
      const text = decoder.decode(new Uint8Array(x.memory.buffer, at, length));
      x.tee_attest_free(at, length);
      return text;
    } catch (cause) {
      // A trap leaves the instance in an unknown state: drop it. The next call starts a clean one.
      this.#exports = undefined;
      throw new EngineError(`the engine failed during ${op}: ${cause?.message ?? cause}`, { cause });
    }
  }

  /** One call with a JSON value in and a JSON value out. */
  call(op, input) {
    const text = this.callBytes(op, encoder.encode(JSON.stringify(input ?? {})));
    try {
      return JSON.parse(text);
    } catch (cause) {
      throw new EngineError(`the engine's answer to ${op} is not JSON`, { cause });
    }
  }

  /** Verify evidence. `host.now` defaults to this machine's time. Never throws for bad evidence: that is a verdict. */
  verify(request, host) {
    return refusal(request) ?? this.call("verify", { request, host: hostAt(host) });
  }

  /** Read evidence without verifying it, and list the collateral a verification needs. */
  inspect(request, host) {
    const refused = refusal(request);
    if (refused) return { error: refused.error };
    return this.call("inspect", { request, host: hostAt(host) });
  }

  /** The providers this engine knows, with the host's own after them. */
  providers(host) {
    const answer = this.call("providers", host ? { host: hostAt(host) } : {});
    if (answer.error) throw new EngineError(answer.error.message);
    return answer.providers;
  }

  /** RFC 8446 §7.5 exporter from a connection's exporter master secret (all hex). */
  tls13Exporter({ hash, exporterMasterSecret, label = "EXPORTER-Channel-Binding", context = "", length = 32 }) {
    const answer = this.call("tls13_exporter", { hash, exporter_master_secret: exporterMasterSecret, label, context, length });
    if (answer.error) throw new EngineError(answer.error.message);
    return answer.value;
  }

  /** The digest of a `workload/v1` manifest: what a guest binds into its evidence and a caller pins. */
  computeWorkloadDigest(manifest) {
    const lossy = lossyAt(manifest, "manifest");
    if (lossy !== undefined) throw new EngineError(`${lossy} is undefined or not a finite number`);
    const answer = this.call("workload_digest", { manifest });
    if (answer.error) throw new EngineError(answer.error.message);
    return answer.value;
  }

  /** The engine's name and version, the hardware it verifies and the roots it pins. */
  version() {
    return this.call("version", {});
  }
}

/** A verdict for a call the engine could not answer: never ok, and marked as worth retrying. */
export function unavailable(request, message) {
  return {
    ok: false,
    result: "verifier_unavailable",
    provider: typeof request?.provider === "string" ? request.provider : "",
    trust_anchors: "production",
    checks: [],
    facts: {},
    measurements: {},
    error: { code: "verifier_unavailable", message },
    engine: { name: "tee-attest-wasm", version: "0.1.0" },
  };
}
