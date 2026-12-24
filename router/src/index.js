// @tzarebczan/tee-attest-router: verification over HTTP, with the vendor collateral fetched
// and cached for the caller.
//
//   const router = createRouter({ engine, collateral: createCollateralSource({ fetch }) });
//   export default { fetch: router.fetch };
//
// Everything here uses Web APIs only. The Node server is bin/serve.mjs, the Worker worker.js.

export { canonicalJson } from "./bytes.js";
export { CollateralError, createCollateralSource, VENDOR_HOSTS } from "./collateral.js";
export { generateReceiptKey, importReceiptKey, RECEIPT_TYPE, ReceiptError, receiptPayload, signReceipt, verifyReceipt } from "./receipt.js";
export { createRouter } from "./router.js";
export { createMemoryStore } from "./store.js";
export { createVerifier } from "./verify.js";
