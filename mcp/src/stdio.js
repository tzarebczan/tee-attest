// MCP's stdio transport: one JSON-RPC message per line in, one per line out.
//
// Standard output carries nothing but messages. Whatever else there is to say goes to the
// caller's `onError`, which the command line entry writes to standard error.

import { failure, INVALID_REQUEST, PARSE_ERROR } from "./protocol.js";

const NEWLINE = 10;

/**
 * @param {ReturnType<typeof import("./protocol.js").createMcpServer>} server
 * @param {{
 *   input?: import("node:stream").Readable,
 *   output?: import("node:stream").Writable,
 *   maxMessageBytes?: number,
 *   maxInFlight?: number,
 *   onError?: (error: unknown) => void,
 * }} [options]
 * @returns {{ done: Promise<void> }} `done` settles when the input has ended and every message
 *   that came before the end has been answered.
 */
export function serveStdio(server, options = {}) {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const max = options.maxMessageBytes ?? 2 * 1024 * 1024;
  const maxInFlight = options.maxInFlight ?? 16;
  if (!Number.isInteger(maxInFlight) || maxInFlight < 1) throw new RangeError("maxInFlight must be a positive integer");
  const session = {};
  let held = [];
  let size = 0;
  // Inside a line that already went over the limit: dropped up to its end.
  let skipping = false;
  let running = 0;
  let ended = false;
  let pending;
  let blocked = false;
  let finish;
  const done = new Promise((resolve) => {
    finish = resolve;
  });
  const settle = () => {
    if (ended && !pending && !blocked && running === 0) finish();
  };
  const stop = () => {
    input.pause();
    pending = undefined;
    reset();
    blocked = false;
    ended = true;
    settle();
  };

  const send = (message) => {
    if (message === undefined || output.destroyed || output.writableEnded) return;
    // JSON.stringify writes no line break, so a message is always exactly one line.
    if (!output.write(`${JSON.stringify(message)}\n`) && !blocked) {
      blocked = true;
      input.pause();
      output.once("drain", () => {
        blocked = false;
        pump();
      });
    }
  };

  function take(line) {
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(line).trim();
    } catch {
      send(failure(null, PARSE_ERROR, "parse error: the message is not UTF-8"));
      return;
    }
    if (text === "") return;
    running += 1;
    server
      .handleText(text, session)
      .then(send, (error) => options.onError?.(error))
      .finally(() => {
        running -= 1;
        pump();
      });
  }

  const tooLarge = () => send(failure(null, INVALID_REQUEST, `the message is larger than ${max} bytes`));
  const reset = () => {
    held = [];
    size = 0;
  };

  // pause() stops future chunks only. Keep the unread slice until both a handler
  // and stdout have capacity, including when end arrives with a final partial line.
  function pump() {
    while (pending?.length && running < maxInFlight && !blocked) {
      const end = pending.indexOf(NEWLINE);
      const piece = end < 0 ? pending : pending.subarray(0, end);
      pending = end < 0 ? undefined : pending.subarray(end + 1);
      if (!skipping && size + piece.length > max) {
        skipping = true;
        reset();
        tooLarge();
      }
      if (!skipping) {
        if (end >= 0) take(held.length === 0 ? piece : Buffer.concat([...held, piece]));
        else {
          held.push(piece);
          size += piece.length;
        }
      }
      if (end >= 0) {
        skipping = false;
        reset();
      }
    }
    if (!pending?.length) pending = undefined;
    if (blocked || running >= maxInFlight) {
      input.pause();
    } else if (ended) {
      if (!skipping && size > 0) take(Buffer.concat(held));
      reset();
    } else {
      input.resume();
    }
    settle();
  }

  input.on("data", (chunk) => {
    const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    pending = pending?.length ? Buffer.concat([pending, bytes]) : bytes;
    pump();
  });
  input.on("end", () => {
    ended = true;
    pump();
  });
  input.on("error", (error) => {
    options.onError?.(error);
    stop();
  });
  // The reader went away: there is nobody left to answer.
  output.once("close", stop);
  output.on("error", (error) => {
    options.onError?.(error);
    stop();
  });

  return { done };
}
