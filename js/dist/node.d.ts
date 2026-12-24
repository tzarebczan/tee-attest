import type { PinStore } from "./pins.ts";
export declare const spkiSha256: (spkiDer: Uint8Array) => string;
/** SHA-256 of the SPKI a host presents on port 443. */
export declare function tlsSpki(host: string, port?: number, signal?: AbortSignal): Promise<string>;
/** A fetch whose TLS handshakes only complete with the given SPKI sha256. Needs `undici`. */
export declare function pinnedFetchFactory(): Promise<(spki: string) => typeof globalThis.fetch>;
/** Pins in a JSON file (snake_case fields, as SPEC §6 and the other languages write them). A corrupt file is an error, never "no pins". Writes are atomic. */
export declare function filePins(path: string): PinStore;
