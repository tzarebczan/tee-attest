// Parallel verification over a pool of workers (UNIVERSAL §10.3).
//
// "workers": plain message passing. Works in every browser and runtime with workers, with no
//            special HTTP headers.
// "shared":  a batch's inputs sit once in a SharedArrayBuffer and the workers claim them with
//            Atomics, so no thread hands work out. Needs SharedArrayBuffer, which a browser
//            page has only when it is cross-origin isolated (COOP and COEP headers).
// "inline":  no workers (Cloudflare Workers, or size 0): the calls run here, one after another.
//
// A worker that dies or an engine that traps never yields a passing verdict: its calls come
// back as `verifier_unavailable`.

import { compile, Engine, EngineError, hostAt, refusal, unavailable, unsupported } from "./engine.js";

const encoder = new TextEncoder();
const isNode = typeof process !== "undefined" && !!process.versions?.node && typeof Deno === "undefined" && typeof Bun === "undefined";

function sharedMemoryUsable() {
  if (typeof SharedArrayBuffer === "undefined" || typeof Atomics === "undefined") return false;
  // In a browser, SharedArrayBuffer may exist and still not be postable unless the page is isolated.
  return typeof crossOriginIsolated === "boolean" ? crossOriginIsolated : true;
}

function defaultSize() {
  const cores = globalThis.navigator?.hardwareConcurrency ?? 4;
  return Math.max(1, Math.min(8, cores));
}

async function spawn(workerUrl) {
  const url = workerUrl ?? new URL("./worker.js", import.meta.url);
  if (isNode) {
    const { Worker } = await import("node:worker_threads");
    // A worker inherits the process's flags; --input-type is only valid for --eval and would stop it.
    const evalFlag = (flag) => flag.startsWith("--input-type");
    const worker = new Worker(url, process.execArgv.some(evalFlag) ? { execArgv: process.execArgv.filter((flag) => !evalFlag(flag)) } : {});
    return {
      post: (message) => worker.postMessage(message),
      listen: (onMessage, onDeath) => {
        worker.on("message", onMessage);
        worker.on("error", (error) => onDeath(String(error?.message ?? error)));
        worker.on("exit", (code) => onDeath(`worker exited with code ${code}`));
      },
      terminate: () => worker.terminate(),
      // An idle worker must not keep a Node process alive; a working one must.
      ref: () => worker.ref(),
      unref: () => worker.unref(),
    };
  }
  if (typeof Worker === "undefined") return undefined;
  const worker = new Worker(url, { type: "module" });
  return {
    post: (message) => worker.postMessage(message),
    listen: (onMessage, onDeath) => {
      worker.onmessage = (event) => onMessage(event.data);
      worker.onerror = (event) => onDeath(String(event?.message ?? "worker error"));
    },
    terminate: () => worker.terminate(),
    ref: () => {},
    unref: () => {},
  };
}

export class VerifierPool {
  #module;
  #workerUrl;
  #workers = [];
  #queue = [];
  #calls = new Map();
  #batches = new Map();
  #nextId = 1;
  #inline;
  #closed = false;
  mode;

  constructor(module, mode, workerUrl) {
    this.#module = module;
    this.mode = mode;
    this.#workerUrl = workerUrl;
    this.#inline = Engine.fromModule(module);
  }

  /**
   * @param {{ size?: number, mode?: "auto" | "workers" | "shared" | "inline", source?: unknown, workerUrl?: URL | string }} [options]
   */
  static async create(options = {}) {
    const module = await compile(options.source);
    let mode = options.mode ?? "auto";
    const size = options.size ?? defaultSize();
    if (mode === "shared" && !sharedMemoryUsable()) throw new EngineError("shared mode needs SharedArrayBuffer: in a browser the page must be cross-origin isolated (COOP and COEP headers)");
    if (mode === "auto") mode = sharedMemoryUsable() ? "shared" : "workers";
    if (size === 0) mode = "inline";
    const pool = new VerifierPool(module, mode, options.workerUrl);
    if (mode !== "inline") {
      const started = await Promise.allSettled(Array.from({ length: size }, () => pool.#start()));
      const failure = started.find((outcome) => outcome.status === "rejected");
      if (failure) {
        // A pool in which one worker cannot run the engine is not started with the rest.
        await pool.close();
        throw failure.reason;
      }
      if (started.some((outcome) => !outcome.value)) {
        // No workers on this platform: do the work here.
        await pool.close();
        return new VerifierPool(module, "inline", options.workerUrl);
      }
    }
    return pool;
  }

  get size() {
    return this.#workers.length;
  }

  async #start() {
    const handle = await spawn(this.#workerUrl);
    if (!handle) return undefined;
    const worker = { handle, busy: undefined, batch: undefined, dead: false };
    const ready = new Promise((resolve, reject) => {
      handle.listen(
        (message) => {
          if (message.type === "ready") resolve();
          else if (message.type === "error" && !worker.ready) reject(new EngineError(message.message));
          else this.#onMessage(worker, message);
        },
        (why) => {
          reject(new EngineError(why));
          this.#onDeath(worker, why);
        },
      );
      handle.post({ type: "init", module: this.#module });
    });
    try {
      await ready;
    } catch (error) {
      worker.dead = true;
      await handle.terminate();
      throw error;
    }
    worker.ready = true;
    handle.unref();
    this.#workers.push(worker);
    return worker;
  }

  #onMessage(worker, message) {
    if (message.type === "result" || message.type === "failed") {
      const call = this.#calls.get(message.id);
      this.#calls.delete(message.id);
      worker.busy = undefined;
      worker.handle.unref();
      if (call) message.type === "result" ? call.resolve(message.output) : call.reject(new EngineError(message.message));
      this.#dispatch();
    } else if (message.type === "item") {
      const batch = this.#batches.get(message.batch);
      if (batch) batch.settle(message.index, message.output, message.failed);
    } else if (message.type === "drained") {
      worker.batch = undefined;
      worker.handle.unref();
      this.#batches.get(message.batch)?.workerDone();
      this.#dispatch();
    }
  }

  #onDeath(worker, why) {
    if (worker.dead) return;
    worker.dead = true;
    this.#workers = this.#workers.filter((w) => w !== worker);
    if (worker.busy !== undefined) {
      this.#calls.get(worker.busy)?.reject(new EngineError(`a pool worker died: ${why}`));
      this.#calls.delete(worker.busy);
    }
    if (worker.batch !== undefined) this.#batches.get(worker.batch)?.workerDone();
    if (!this.#closed && this.#workers.length === 0) {
      // Nobody is left to take queued work.
      for (const queued of this.#queue.splice(0)) queued.reject(new EngineError(`every pool worker died: ${why}`));
    } else this.#dispatch();
  }

  #dispatch() {
    for (const worker of this.#workers) {
      if (this.#queue.length === 0) return;
      if (worker.busy !== undefined || worker.batch !== undefined) continue;
      const next = this.#queue.shift();
      const id = this.#nextId++;
      worker.busy = id;
      worker.handle.ref();
      this.#calls.set(id, next);
      worker.handle.post({ type: "call", id, op: next.op, input: next.input });
    }
  }

  /** One call on any free worker; the answer as text. */
  #callText(op, input) {
    if (this.#closed) return Promise.reject(new EngineError("the pool is closed"));
    if (this.mode === "inline") {
      return new Promise((resolve, reject) => {
        // Let the event loop turn between calls.
        setTimeout(() => {
          try {
            resolve(this.#inline.callBytes(op, encoder.encode(input)));
          } catch (error) {
            reject(error);
          }
        }, 0);
      });
    }
    if (this.#workers.length === 0) return Promise.reject(new EngineError("the pool has no live workers"));
    return new Promise((resolve, reject) => {
      this.#queue.push({ op, input, resolve, reject });
      this.#dispatch();
    });
  }

  async #verdict(op, request, host) {
    const refused = refusal(request);
    if (refused) return op === "verify" ? refused : { error: refused.error };
    try {
      return JSON.parse(await this.#callText(op, JSON.stringify({ request, host: hostAt(host) })));
    } catch (error) {
      return unavailable(request, String(error?.message ?? error));
    }
  }

  /** Verify one piece of evidence on a worker. Resolves to a verdict; an engine failure is `verifier_unavailable`, never ok. */
  verify(request, host) {
    return this.#verdict("verify", request, host);
  }

  /** Read evidence without verifying it. */
  inspect(request, host) {
    return this.#verdict("inspect", request, host);
  }

  /**
   * Verify many, in parallel. Results come back in the order of `calls`. One bad or failing item
   * never affects another, and never throws: it is that item's verdict.
   * @param {{ request: unknown, host?: unknown }[]} calls
   * @param {{ host?: unknown, onResult?: (index: number, verdict: unknown) => void }} [options]
   */
  async verifyBatch(calls, options = {}) {
    if (this.#closed) throw new EngineError("the pool is closed");
    // A request JSON cannot carry whole is refused here; the engine is handed an empty call in
    // its place, and whatever it answers to that is not used.
    const refused = new Array(calls.length);
    const inputs = [];
    for (let i = 0; i < calls.length; i++) {
      try {
        const { request, host } = calls[i];
        refused[i] = refusal(request);
        inputs.push(refused[i] ? "{}" : JSON.stringify({ request, host: hostAt(host ?? options.host) }));
      } catch {
        // Even reading the provider again can throw if a getter failed during preflight.
        refused[i] = unsupported(undefined, "this call could not be serialized as JSON");
        inputs.push("{}");
      }
    }
    const failed = (index, why) => refused[index] ?? unavailable(calls[index].request, why);
    const parse = (index, text) => {
      if (refused[index]) return refused[index];
      try {
        return JSON.parse(text);
      } catch {
        return failed(index, "the engine's answer is not JSON");
      }
    };
    const report = (index, verdict) => {
      options.onResult?.(index, verdict);
      return verdict;
    };
    if (this.mode !== "shared" || calls.length < 2 || this.#workers.length === 0) {
      return Promise.all(inputs.map((input, index) => this.#callText("verify", input).then((text) => report(index, parse(index, text)), (error) => report(index, failed(index, String(error?.message ?? error))))));
    }

    // Shared mode: lay the inputs out once, let every idle worker drain them.
    const encoded = inputs.map((input) => encoder.encode(input));
    const total = encoded.reduce((sum, bytes) => sum + bytes.length, 0);
    const buffer = new SharedArrayBuffer(8 + 4 * (calls.length + 1) + total);
    const header = new Int32Array(buffer, 0, 2);
    const offsets = new Uint32Array(buffer, 8, calls.length + 1);
    const bytes = new Uint8Array(buffer, 8 + 4 * (calls.length + 1));
    let at = 0;
    encoded.forEach((item, index) => {
      offsets[index] = at;
      bytes.set(item, at);
      at += item.length;
    });
    offsets[calls.length] = at;
    Atomics.store(header, 1, calls.length);

    const id = this.#nextId++;
    const results = new Array(calls.length);
    const idle = this.#workers.filter((worker) => worker.busy === undefined && worker.batch === undefined);
    if (idle.length === 0) return Promise.all(inputs.map((input, index) => this.#callText("verify", input).then((text) => report(index, parse(index, text)), (error) => report(index, failed(index, String(error?.message ?? error))))));
    return new Promise((resolve) => {
      let settled = 0;
      let active = idle.length;
      const finish = () => {
        this.#batches.delete(id);
        // A claimed input whose worker died has no answer: it is not verified.
        for (let index = 0; index < calls.length; index++) results[index] ??= report(index, failed(index, "the worker verifying this item died"));
        resolve(results);
      };
      this.#batches.set(id, {
        settle: (index, output, why) => {
          if (results[index] !== undefined) return;
          results[index] = report(index, why === undefined ? parse(index, output) : failed(index, why));
          settled++;
        },
        workerDone: () => {
          active--;
          if (active === 0) finish();
        },
        abort: finish,
      });
      for (const worker of idle) {
        worker.batch = id;
        worker.handle.ref();
        worker.handle.post({ type: "batch", batch: id, op: "verify", buffer });
      }
    });
  }

  /** The providers this engine knows. */
  providers(host) {
    return this.#inline.providers(host);
  }

  /** Stop the workers. Calls still waiting are answered `verifier_unavailable`. */
  async close() {
    this.#closed = true;
    for (const queued of this.#queue.splice(0)) queued.reject(new EngineError("the pool was closed"));
    const workers = this.#workers.splice(0);
    await Promise.all(workers.map((worker) => worker.handle.terminate()));
    for (const call of this.#calls.values()) call.reject(new EngineError("the pool was closed"));
    this.#calls.clear();
    for (const batch of [...this.#batches.values()]) batch.abort();
  }
}
