// The TLS 1.3 exporter (RFC 8446 §7.5) and the channel binding built on it (UNIVERSAL §5.2).
//
// A TLS stack normally computes the exporter itself (Node: `socket.exportKeyingMaterial`).
// This derives the same value from the connection's exporter master secret, for stacks that
// expose only the secret, and so that the rule has vectors every implementation is held to.

import { expand } from "@noble/hashes/hkdf.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8Bytes } from "./encoding.ts";

/** RFC 9266: the registered label of the `tls-exporter` channel binding, used with an empty context and 32 bytes of output. */
export const CHANNEL_BINDING_LABEL = "EXPORTER-Channel-Binding";
export const CHANNEL_BINDING_LENGTH = 32;

/** The domain of the `channel/v1` report-data rule. */
export const CHANNEL_V1_DOMAIN = "tee-attest/channel/v1";

export type SuiteHash = "sha256" | "sha384";

const HASH = { sha256: { fn: sha256, length: 32 }, sha384: { fn: sha384, length: 48 } } as const;

/** RFC 8446 §7.1: `HKDF-Expand-Label(Secret, Label, Context, Length)`. Throws a plain Error with the reason. */
export function hkdfExpandLabel(hash: SuiteHash, secret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array {
  const full = concatBytes(utf8Bytes("tls13 "), utf8Bytes(label));
  if (full.length > 255 || context.length > 255 || length > 0xffff) throw new Error("label, context or length too long for HkdfLabel");
  const info = concatBytes(Uint8Array.of(length >> 8, length & 0xff, full.length), full, Uint8Array.of(context.length), context);
  const { fn, length: hashLength } = HASH[hash];
  if (secret.length < hashLength) throw new Error("the secret or the length does not fit this hash");
  if (length > 255 * hashLength) throw new Error("length too long");
  return expand(fn, secret, info, length);
}

/**
 * RFC 8446 §7.5: `TLS-Exporter(label, context_value, key_length)` from the connection's
 * exporter master secret. `hash` is the cipher suite's.
 */
export function tls13ExporterBytes(hash: SuiteHash, exporterMasterSecret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array {
  const { fn, length: hashLength } = HASH[hash];
  if (exporterMasterSecret.length !== hashLength) throw new Error("the exporter master secret is not the size of the suite's hash");
  const derived = hkdfExpandLabel(hash, exporterMasterSecret, label, fn(new Uint8Array(0)), hashLength);
  return hkdfExpandLabel(hash, derived, "exporter", fn(context), length);
}
