// The import-free engine ABI, shared with the JavaScript package’s embedded TPM verifier.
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
export function assertEngineModule(module) {
  if (!(module instanceof WebAssembly.Module)) throw new TypeError("expected a WebAssembly.Module");
  const imports = WebAssembly.Module.imports(module);
  if (imports.length > 0) throw new EngineError(`the module asks for ${imports.length} import(s); the engine has none`);
  const names = WebAssembly.Module.exports(module).map((e) => e.name).sort();
  if (names.length !== EXPORTS.length || names.some((name, i) => name !== EXPORTS[i])) throw new EngineError(`the module does not export the engine interface (found ${names.join(", ")})`);
}

export class EngineAbi {
  #module;
  #exports;

  constructor(module, instance) {
    assertEngineModule(module);
    this.#module = module;
    this.#exports = instance?.exports;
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
}
