// Build the engine for wasm32-unknown-unknown and put it in pkg/, with a record of what was built.
// Run: node build.mjs   (needs rustup target add wasm32-unknown-unknown)

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { gzipSync, brotliCompressSync } from "node:zlib";

const here = new URL("./", import.meta.url);
const env = { ...process.env, CARGO_BUILD_JOBS: process.env.CARGO_BUILD_JOBS ?? "8" };
execFileSync("cargo", ["build", "--release", "--locked", "--target", "wasm32-unknown-unknown"], { cwd: here, env, stdio: "inherit" });

mkdirSync(new URL("pkg/", here), { recursive: true });
const built = new URL("target/wasm32-unknown-unknown/release/tee_attest_wasm.wasm", here);
copyFileSync(built, new URL("pkg/tee_attest.wasm", here));
const bytes = readFileSync(built);
const module = new WebAssembly.Module(bytes);
const imports = WebAssembly.Module.imports(module);
if (imports.length > 0) throw new Error(`the engine must import nothing; it imports ${JSON.stringify(imports)}`);
const version = new WebAssembly.Instance(module, {});
void version;
const record = {
  file: "tee_attest.wasm",
  bytes: bytes.length,
  gzip_bytes: gzipSync(bytes, { level: 9 }).length,
  brotli_bytes: brotliCompressSync(bytes).length,
  sha256: createHash("sha256").update(bytes).digest("hex"),
  target: "wasm32-unknown-unknown",
  rustc: execFileSync("rustc", ["--version"], { encoding: "utf8" }).trim(),
  imports: imports.length,
  exports: WebAssembly.Module.exports(module).map((e) => e.name).sort(),
};
writeFileSync(new URL("pkg/BUILD.json", here), `${JSON.stringify(record, null, 2)}\n`);
console.log(record);
