// Loaded with --import by the tests that start the real command: the vendors answer from the
// recorded fixtures and the clock stands at the time those fixtures verify. Nothing in the
// command itself knows about this file.

import { fakeVendors } from "../../router/test/helpers.js";

const vendors = fakeVendors();
globalThis.fetch = async (input, init) => {
  process.stderr.write(`test-vendor: ${String(input)}\n`);
  return vendors.fetch(input, init);
};

const now = Number(process.env.TEE_ATTEST_TEST_NOW);
if (!Number.isSafeInteger(now)) throw new Error("TEE_ATTEST_TEST_NOW must hold Unix seconds");
Date.now = () => now * 1000;
