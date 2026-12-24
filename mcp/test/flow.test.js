import assert from "node:assert/strict";
import { PassThrough, Writable } from "node:stream";
import { test } from "node:test";
import { serveStdio } from "../src/stdio.js";

test("five requests in one chunk respect maxInFlight and the last unterminated line", { timeout: 2000 }, async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  let out = "";
  output.setEncoding("utf8");
  output.on("data", (chunk) => { out += chunk; });
  const started = [];
  let running = 0;
  let peak = 0;
  const server = {
    async handleText(text) {
      started.push(text);
      peak = Math.max(peak, ++running);
      await new Promise(setImmediate);
      running--;
      return JSON.parse(text);
    },
  };
  const { done } = serveStdio(server, { input, output, maxInFlight: 1 });
  input.end("1\n2\n3\n4\n5");
  await done;
  assert.equal(peak, 1);
  assert.deepEqual(started, ["1", "2", "3", "4", "5"]);
  assert.equal(out, "1\n2\n3\n4\n5\n");
});

test("buffered requests wait for stdout to drain", { timeout: 2000 }, async () => {
  const input = new PassThrough();
  let release;
  const output = new Writable({
    highWaterMark: 1,
    write(chunk, encoding, callback) {
      if (!release) release = callback;
      else callback();
    },
  });
  const seen = [];
  const server = { async handleText(text) { seen.push(text); return text; } };
  const { done } = serveStdio(server, { input, output, maxInFlight: 1 });
  input.end("1\n2\n");
  await new Promise(setImmediate);
  assert.deepEqual(seen, ["1"]);
  release();
  await done;
  assert.deepEqual(seen, ["1", "2"]);
});
