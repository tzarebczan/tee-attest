// Node-only pieces: observe a host's TLS key, pin a fetch to it, keep pins in a file.

import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { addAbortSignal } from "node:stream";
import tls from "node:tls";
import { TeeError } from "./errors.ts";
import type { Pin, PinStore } from "./pins.ts";

export const spkiSha256 = (spkiDer: Uint8Array): string => createHash("sha256").update(spkiDer).digest("hex");

/** SHA-256 of the SPKI a host presents on port 443. */
export function tlsSpki(host: string, port = 443, signal?: AbortSignal): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(port, host, { servername: host }, () => {
      const certificate = socket.getPeerX509Certificate();
      socket.end();
      if (!certificate) reject(new TeeError("verifier_unavailable", `no certificate from ${host}`, { retryable: true }));
      else resolve(spkiSha256(certificate.publicKey.export({ type: "spki", format: "der" })));
    });
    if (signal) addAbortSignal(signal, socket);
    socket.setTimeout(15_000, () => socket.destroy(new Error("timed out")));
    socket.on("error", (error) => reject(new TeeError("verifier_unavailable", `${host}: ${error.message}`, { retryable: true, cause: error })));
  });
}

/** A fetch whose TLS handshakes only complete with the given SPKI sha256. Needs `undici`. */
export async function pinnedFetchFactory(): Promise<(spki: string) => typeof globalThis.fetch> {
  const { Agent, fetch } = await import("undici");
  return (spki) => {
    const dispatcher = new Agent({
      connect: {
        checkServerIdentity: (_host: string, certificate: { raw: Buffer }) => {
          const seen = spkiSha256(new X509Certificate(certificate.raw).publicKey.export({ type: "spki", format: "der" }));
          return seen === spki ? undefined : new Error("TLS_PIN_MISMATCH: the key is not the one bound in the gateway's attestation");
        },
      } as never,
    });
    return ((input: string | URL, init?: RequestInit) => {
      // Pinning only means something over TLS, and only to the host we checked: no plain HTTP, no redirects.
      if (new URL(String(input)).protocol !== "https:") throw new TeeError("unsupported_request", "the pinned wire only sends over https");
      return fetch(input, { ...(init as object), redirect: "error", dispatcher } as never);
    }) as unknown as typeof globalThis.fetch;
  };
}

/** Pins in a JSON file (snake_case fields, as SPEC §6 and the other languages write them). A corrupt file is an error, never "no pins". Writes are atomic. */
export function filePins(path: string): PinStore {
  type Stored = { mr_td?: string; compose_hash?: string; os_image_hash?: string; pinned_at?: string; mrTd?: string; composeHash?: string; osImageHash?: string; pinnedAt?: string };
  const fromStored = (p: Stored): Pin => ({
    mrTd: p.mr_td ?? p.mrTd ?? "",
    composeHash: p.compose_hash ?? p.composeHash ?? "",
    osImageHash: p.os_image_hash ?? p.osImageHash ?? "",
    pinnedAt: p.pinned_at ?? p.pinnedAt ?? "",
  });
  const toStored = (p: Pin) => ({ mr_td: p.mrTd, compose_hash: p.composeHash, os_image_hash: p.osImageHash, pinned_at: p.pinnedAt });
  const load = (): Record<string, Stored[]> => {
    if (!existsSync(path)) return {};
    try {
      const value = JSON.parse(readFileSync(path, "utf8")) as unknown;
      if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("not an object");
      return value as Record<string, Stored[]>;
    } catch (error) {
      throw new Error(`pin file ${path} is malformed (${(error as Error).message}); fix or remove it deliberately`);
    }
  };
  return {
    get: async (key) => load()[key]?.map(fromStored),
    set: async (key, list) => {
      const all = load();
      all[key] = list.map(toStored);
      mkdirSync(dirname(path), { recursive: true });
      // A uniquely named sibling, then an atomic rename: never the target itself, never shared.
      const temp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
      writeFileSync(temp, `${JSON.stringify(all, null, 2)}\n`, { flag: "wx" });
      renameSync(temp, path);
    },
  };
}
