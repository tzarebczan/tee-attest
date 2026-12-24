// A pool worker: one engine instance, fed either one call at a time or a shared batch.
// Runs as a Node worker thread or as a Web Worker (browsers, Deno, Bun).

import { Engine } from "./engine.js";

const encoder = new TextEncoder();
let engine;

/** @param {(message: unknown) => void} post */
function handler(post) {
  return (message) => {
    try {
      if (message.type === "init") {
        engine = Engine.fromModule(message.module);
        engine.version();
        post({ type: "ready" });
      } else if (message.type === "call") {
        try {
          post({ type: "result", id: message.id, output: engine.callBytes(message.op, encoder.encode(message.input)) });
        } catch (error) {
          post({ type: "failed", id: message.id, message: String(error?.message ?? error) });
        }
      } else if (message.type === "batch") {
        // Shared-memory batch: [cursor, count] then count+1 offsets, then the inputs' bytes.
        // Workers claim the next input by adding to the cursor; nobody hands work out.
        const header = new Int32Array(message.buffer, 0, 2);
        const count = Atomics.load(header, 1);
        const offsets = new Uint32Array(message.buffer, 8, count + 1);
        const bytes = new Uint8Array(message.buffer, 8 + 4 * (count + 1));
        for (;;) {
          const index = Atomics.add(header, 0, 1);
          if (index >= count) break;
          try {
            post({ type: "item", batch: message.batch, index, output: engine.callBytes(message.op, bytes.subarray(offsets[index], offsets[index + 1])) });
          } catch (error) {
            post({ type: "item", batch: message.batch, index, failed: String(error?.message ?? error) });
          }
        }
        post({ type: "drained", batch: message.batch });
      }
    } catch (error) {
      post({ type: "error", message: String(error?.message ?? error) });
    }
  };
}

if (typeof process !== "undefined" && process.versions?.node && typeof WorkerGlobalScope === "undefined") {
  const { parentPort } = await import("node:worker_threads");
  parentPort.on("message", handler((message) => parentPort.postMessage(message)));
} else {
  self.onmessage = ((handle) => (event) => handle(event.data))(handler((message) => self.postMessage(message)));
}
