// Cloudflare Workers entry. A Worker cannot compile WebAssembly from bytes at run time: the
// module is imported, and the Workers build turns that import into a compiled module.
//
//   import { engine } from "@tzarebczan/tee-attest-wasm/workerd";

import wasm from "../pkg/tee_attest.wasm";
import { Engine } from "./engine.js";

export * from "./index.js";
export const module = wasm;
export const engine = Engine.fromModule(wasm);
