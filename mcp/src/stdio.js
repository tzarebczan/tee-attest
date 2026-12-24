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
  const session = {};
  let held = [];
  let size = 0;
  // Inside a line that already went over the limit: dropped up to its end.
  let skipping = false;
  let running = 0;
  let ended = false;
  let finish;
  const done = new Promise((resolve) => {
    finish = resolve;
  });
  const settle = () => {
    if (ended && running === 0) finish();
  };
  const stop = () => {
    ended = true;
    settle();
  };

  const send = (message) => {
    if (message === undefined || output.destroyed || output.writableEnded) return;
    // JSON.stringify writes no line break, so a message is always exactly one line.
    output.write(`${JSON.stringify(message)}\n`);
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
    // A client that sends faster than it is answered waits in the pipe, not in memory.
    if (running >= maxInFlight) input.pause();
    server
      .handleText(text, session)
      .then(send, (error) => options.onError?.(error))
      .finally(() => {
        running -= 1;
        if (!ended && running < maxInFlight) input.resume();
        settle();
      });
  }

  const tooLarge = () => send(failure(null, INVALID_REQUEST, `the message is larger than ${max} bytes`));
  const reset = () => {
    held = [];
    size = 0;
  };

  input.on("data", (chunk) => {
    let start = 0;
    for (let end = chunk.indexOf(NEWLINE, start); end !== -1; end = chunk.indexOf(NEWLINE, start)) {
      const piece = chunk.subarray(start, end);
      start = end + 1;
      if (skipping) {
        skipping = false;
      } else if (size + piece.length > max) {
        tooLarge();
      } else {
        take(held.length === 0 ? piece : Buffer.concat([...held, piece]));
      }
      reset();
    }
    if (skipping) return;
    const rest = chunk.subarray(start);
    if (size + rest.length > max) {
      skipping = true;
      reset();
      tooLarge();
    } else if (rest.length > 0) {
      held.push(rest);
      size += rest.length;
    }
  });
  input.on("end", () => {
    if (!skipping && size > 0) take(Buffer.concat(held));
    reset();
    stop();
  });
  input.on("error", (error) => {
    options.onError?.(error);
    stop();
  });
  // The reader went away: there is nobody left to answer.
  output.on("error", (error) => {
    options.onError?.(error);
    input.pause();
    stop();
  });

  return { done };
}
