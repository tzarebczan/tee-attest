// Just enough X.509 to check one thing: that a JWKS key's x5c leaf certificate
// carries that key and is signed (ECDSA P-384, SHA-384) by an intermediate we
// pinned. Used when NVIDIA's key set reached us through a relay, so TLS to
// NVIDIA did not authenticate it (SPEC §4). No general path building.

import { p384 } from "@noble/curves/nist.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { toHex } from "./hex.ts";

interface Tlv {
  readonly tag: number;
  /** The whole element, header included. */
  readonly all: Uint8Array;
  /** The contents. */
  readonly body: Uint8Array;
}

function readTlv(bytes: Uint8Array, at = 0): Tlv & { end: number } {
  const tag = bytes[at];
  let length = bytes[at + 1];
  if (tag === undefined || length === undefined) throw new Error("truncated DER");
  let offset = at + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error("unsupported DER length");
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (bytes[offset + i] ?? Number.NaN);
    offset += count;
  }
  const end = offset + length;
  if (!Number.isFinite(end) || end > bytes.length) throw new Error("truncated DER");
  return { tag, all: bytes.subarray(at, end), body: bytes.subarray(offset, end), end };
}

function children(body: Uint8Array): Tlv[] {
  const out: Tlv[] = [];
  for (let at = 0; at < body.length; ) {
    const tlv = readTlv(body, at);
    out.push(tlv);
    at = tlv.end;
  }
  return out;
}

const OID_ECDSA_SHA384 = "06082a8648ce3d040303";
const OID_RSA_SHA256 = "06092a864886f70d01010b";

export interface ParsedCertificate {
  readonly tbs: Uint8Array;
  readonly signatureAlgorithm: string;
  /** The signature (the BIT STRING contents without the unused-bits byte): DER for ECDSA, raw for RSA. */
  readonly signature: Uint8Array;
  readonly spki: Uint8Array;
  /** The SPKI's key bits (for EC, the uncompressed point). */
  readonly publicPoint: Uint8Array;
  readonly notBefore: Date;
  readonly notAfter: Date;
}

function parseTime(t: Tlv): Date {
  const text = new TextDecoder().decode(t.body);
  const m = /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
  if (!m) throw new Error("unsupported certificate time");
  let year = Number(m[1]);
  if (t.tag === 0x17) year += year < 50 ? 2000 : 1900; // UTCTime
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])));
}

export function parseCertificate(der: Uint8Array): ParsedCertificate {
  const [tbs, algorithm, signature] = children(readTlv(der).body);
  if (!tbs || !algorithm || !signature || signature.tag !== 0x03) throw new Error("not a certificate");
  const fields = children(tbs.body);
  const start = fields[0]?.tag === 0xa0 ? 1 : 0; // [0] version
  const validity = fields[start + 3];
  const spki = fields[start + 5];
  if (!validity || !spki) throw new Error("not a certificate");
  const [notBefore, notAfter] = children(validity.body);
  const [, point] = children(spki.body);
  if (!notBefore || !notAfter || !point || point.tag !== 0x03) throw new Error("not a certificate");
  return {
    tbs: tbs.all,
    signatureAlgorithm: toHex(children(algorithm.body)[0]?.all ?? new Uint8Array()),
    signature: signature.body.subarray(1),
    spki: spki.all,
    publicPoint: point.body.subarray(1),
    notBefore: parseTime(notBefore),
    notAfter: parseTime(notAfter),
  };
}

export const spkiSha256Hex = (spki: Uint8Array): string => toHex(sha256(spki));

const b64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const b64url = (text: string) => b64(text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "="));

/**
 * Check a P-384 JWK against its x5c chain: the leaf carries exactly this key, is
 * within its validity, and is signed by x5c[1], whose SPKI sha256 is pinned.
 * NVIDIA's intermediates sign with ECDSA P-384/SHA-384 (005) or RSA/SHA-256 (004).
 * Throws with the reason otherwise.
 */
export async function checkX5cPinned(jwk: { x?: string; y?: string; x5c?: readonly string[] }, pinnedIntermediates: readonly string[], now = new Date()): Promise<void> {
  if (!jwk.x5c || jwk.x5c.length < 2 || !jwk.x || !jwk.y) throw new Error("the key carries no certificate chain");
  const leaf = parseCertificate(b64(jwk.x5c[0] as string));
  const issuer = parseCertificate(b64(jwk.x5c[1] as string));
  if (!pinnedIntermediates.includes(spkiSha256Hex(issuer.spki))) throw new Error("the key's issuing certificate is not a pinned NVIDIA intermediate");
  const expected = toHex(new Uint8Array([4, ...b64url(jwk.x), ...b64url(jwk.y)]));
  if (toHex(leaf.publicPoint) !== expected) throw new Error("the key is not the one in its certificate");
  if (now < leaf.notBefore || now > leaf.notAfter) throw new Error("the key's certificate is outside its validity");
  let ok: boolean;
  if (leaf.signatureAlgorithm === OID_ECDSA_SHA384) ok = p384.verify(leaf.signature, sha384(leaf.tbs), issuer.publicPoint, { prehash: false, format: "der", lowS: false });
  else if (leaf.signatureAlgorithm === OID_RSA_SHA256) {
    const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const key = await crypto.subtle.importKey("spki", issuer.spki as BufferSource, algorithm, false, ["verify"]);
    ok = await crypto.subtle.verify(algorithm, key, leaf.signature as BufferSource, leaf.tbs as BufferSource);
  } else throw new Error("the key's certificate uses a signature algorithm not accepted here");
  if (!ok) throw new Error("the key's certificate is not signed by the pinned intermediate");
}
