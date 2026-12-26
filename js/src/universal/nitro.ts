// AWS Nitro Enclaves: the attestation document (UNIVERSAL §4.3).
//
// A document is a COSE_Sign1 (RFC 9052) signed with ES384 by a certificate that the document
// carries, with its chain up to the AWS Nitro root. The root is pinned by the hash of its DER.

import { type Cbor, CborError, bytesHeader, decode, decodeNitroPayload, get, getInt } from "./cbor.ts";
import { concatBytes, hexEncode, utf8Bytes } from "./encoding.ts";
import { type HardwareEvidence, type HardwareFacts, type Inspection, malformed, rejected } from "./hardware.ts";
import type { Host } from "./model.ts";
import { nitroRoots } from "./trust.ts";
import { Cert, verifyP384Raw } from "./x509.ts";

const COSE_ES384_ARGUMENT = 34n;
const COSE_HEADER_ALG = 1n;
const COSE_HEADER_CRIT = 2n;
const COSE_SIGN1_TAG = 18n;
const MAX_DOCUMENT = 64 * 1024;

interface Document {
  protected: Uint8Array;
  payload: Uint8Array;
  signature: Uint8Array;
  moduleId: string;
  digest: string;
  timestampMs: bigint;
  /** By index, in ascending order. */
  pcrs: [index: number, value: Uint8Array][];
  certificate: Uint8Array;
  cabundle: Uint8Array[];
  publicKey?: Uint8Array;
  userData?: Uint8Array;
  nonce?: Uint8Array;
}

function optionalBytes(payload: Cbor, name: string, max: number): Uint8Array | undefined {
  const value = get(payload, name);
  if (value === undefined || value.kind === "null") return undefined;
  if (value.kind === "bytes" && value.value.length <= max) return value.value;
  throw malformed(`${name} is not a byte string of at most ${max} bytes`);
}

function decodePart(what: string, bytes: Uint8Array, decoder = decode): Cbor {
  try {
    return decoder(bytes);
  } catch (error) {
    if (!(error instanceof CborError)) throw error;
    throw malformed(what === "" ? error.message : `${what}: ${error.message}`);
  }
}

function parse(bytes: Uint8Array): Document {
  if (bytes.length > MAX_DOCUMENT) throw malformed("the attestation document is too large");
  let outer = decodePart("", bytes);
  if (outer.kind === "tag" && outer.tag === COSE_SIGN1_TAG) outer = outer.value;
  if (outer.kind !== "array") throw malformed("not a COSE_Sign1 array");
  const [protectedPart, unprotected, payloadPart, signaturePart] = outer.value;
  if (outer.value.length !== 4 || protectedPart?.kind !== "bytes" || unprotected?.kind !== "map" || payloadPart?.kind !== "bytes" || signaturePart?.kind !== "bytes") {
    throw malformed("not a COSE_Sign1 of protected, unprotected, payload, signature");
  }
  const header = decodePart("the protected header", protectedPart.value);
  const algorithm = getInt(header, COSE_HEADER_ALG);
  if (algorithm?.kind !== "nint" || algorithm.value !== COSE_ES384_ARGUMENT) throw malformed("the signature algorithm is not ES384");
  if (getInt(header, COSE_HEADER_CRIT) !== undefined) throw malformed("the document marks a header critical that this verifier does not know");
  if (signaturePart.value.length !== 96) throw malformed("the signature is not 96 bytes");

  const doc = decodePart("the payload", payloadPart.value, decodeNitroPayload);
  if (doc.kind !== "map") throw malformed("the payload is not a map");
  const moduleId = get(doc, "module_id");
  if (moduleId?.kind !== "text" || moduleId.value === "") throw malformed("module_id is missing or empty");
  const digest = get(doc, "digest");
  if (digest?.kind !== "text" || digest.value !== "SHA384") throw malformed("digest is not SHA384");
  const timestamp = get(doc, "timestamp");
  if (timestamp?.kind !== "uint" || timestamp.value === 0n) throw malformed("timestamp is missing or zero");

  // NitroTPM shares the AWS root but its PCRs describe the parent VM.
  if (get(doc, "nitrotpm_pcrs") !== undefined) throw malformed("NitroTPM documents cannot establish Nitro enclave measurements");
  const pcrEntries = get(doc, "pcrs");
  if (pcrEntries?.kind !== "map" || pcrEntries.value.length === 0 || pcrEntries.value.length > 32) throw malformed("pcrs is missing, empty or has more than 32 entries");
  const pcrs = new Map<number, Uint8Array>();
  for (const [key, value] of pcrEntries.value) {
    if (key.kind !== "uint" || key.value >= 32n || value.kind !== "bytes" || ![32, 48, 64].includes(value.value.length)) throw malformed("a PCR has a bad index or length");
    pcrs.set(Number(key.value), value.value);
  }
  const certificate = get(doc, "certificate");
  if (certificate?.kind !== "bytes" || certificate.value.length === 0 || certificate.value.length > 1024) throw malformed("certificate is missing or not 1 to 1024 bytes");
  const bundle = get(doc, "cabundle");
  if (bundle?.kind !== "array" || bundle.value.length === 0) throw malformed("cabundle is missing or empty");
  const cabundle = bundle.value.map((item) => {
    if (item.kind !== "bytes" || item.value.length === 0 || item.value.length > 1024) throw malformed("a cabundle entry is not 1 to 1024 bytes");
    return item.value;
  });
  const publicKey = optionalBytes(doc, "public_key", 1024);
  const userData = optionalBytes(doc, "user_data", 512);
  const nonce = optionalBytes(doc, "nonce", 512);
  return {
    protected: protectedPart.value,
    payload: payloadPart.value,
    signature: signaturePart.value,
    moduleId: moduleId.value,
    digest: digest.value,
    timestampMs: timestamp.value,
    pcrs: [...pcrs].sort(([a], [b]) => a - b),
    certificate: certificate.value,
    cabundle,
    ...(publicKey !== undefined && publicKey.length > 0 ? { publicKey } : {}),
    ...(userData !== undefined ? { userData } : {}),
    ...(nonce !== undefined ? { nonce } : {}),
  };
}

/** COSE `Sig_structure` for a Sign1 with no external data: `["Signature1", protected, h'', payload]`. */
function sigStructure(protectedBytes: Uint8Array, payload: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0x84, 0x6a), utf8Bytes("Signature1"), bytesHeader(protectedBytes.length), protectedBytes, Uint8Array.of(0x40), bytesHeader(payload.length), payload);
}

/** Verify `cabundle` (root first) down to the enclave certificate, and return that certificate's key. */
async function verifyChain(doc: Document, host: Host): Promise<{ key: Uint8Array; custom: boolean }> {
  const { pins, custom } = nitroRoots(host);
  const chain = [...doc.cabundle, doc.certificate].map((der, i) => {
    const cert = Cert.tryParse(der);
    if (!cert) throw rejected(`certificate ${i} of the chain: not an X.509 certificate`);
    return cert;
  });
  const root = chain[0]!;
  if (!pins.includes(root.derSha256Hex())) throw rejected("the chain does not start at a pinned AWS Nitro root");
  if (!root.isSelfIssued()) throw rejected("the pinned root is not self-issued");
  if (!root.isP384()) throw rejected("the pinned root does not have a P-384 key");
  const rootProblem = await root.notSignedBy(root);
  if (rootProblem !== undefined) throw rejected(`the root's own signature: ${rootProblem}`);
  const last = chain.length - 1;
  for (const [i, cert] of chain.entries()) {
    // Nitro's chain is ECDSA P-384 from the root down; no other key is an issuer or a signer here.
    if (!cert.isP384()) throw rejected(`certificate ${i} of the chain does not have a P-384 key`);
    const unknown = cert.unknownCriticalExtension();
    if (unknown) throw rejected(`certificate ${i} of the chain has a critical extension this verifier does not know (${unknown})`);
    const invalid = cert.invalidAt(host.now);
    if (invalid !== undefined) throw rejected(`certificate ${i} of the chain: ${invalid}`);
    if (i === last) break;
    // Certificates still to come below this one, the leaf not counted. One byte, as in the Rust engine.
    const below = (last - i - 1) & 0xff;
    const limit = cert.caPathLen();
    if (limit === null) throw rejected(`certificate ${i} of the chain is not a CA`);
    if (limit !== undefined && below > limit) throw rejected(`certificate ${i} of the chain has too many certificates below it`);
    const next = chain[i + 1]!;
    if (!next.issuedByName(cert)) throw rejected(`certificate ${i + 1} of the chain is not issued by the one before it`);
    const problem = await next.notSignedBy(cert);
    if (problem !== undefined) throw rejected(`certificate ${i + 1} of the chain: ${problem}`);
  }
  const key = chain[last]!.publicKey();
  if (key.kind !== "p384") throw rejected("the enclave certificate's key is not on P-384");
  return { key: key.point, custom };
}

function factsOf(doc: Document): { facts: Record<string, unknown>; measurements: Record<string, string> } {
  const pcrs: Record<string, string> = {};
  const measurements: Record<string, string> = {};
  for (const [index, value] of doc.pcrs) {
    pcrs[String(index)] = hexEncode(value);
    measurements[`pcr${index}`] = hexEncode(value);
  }
  const hexOrNull = (value: Uint8Array | undefined): string | null => (value === undefined ? null : hexEncode(value));
  return {
    facts: {
      module_id: doc.moduleId,
      digest: doc.digest,
      timestamp_ms: Number(doc.timestampMs),
      pcrs,
      public_key: hexOrNull(doc.publicKey),
      user_data: hexOrNull(doc.userData),
      nonce: hexOrNull(doc.nonce),
    },
    measurements,
  };
}

export function inspect(evidence: HardwareEvidence): Inspection {
  return { summary: factsOf(parse(evidence.body)).facts, needs: [] };
}

export async function verify(evidence: HardwareEvidence, host: Host): Promise<HardwareFacts> {
  const doc = parse(evidence.body);
  const { key, custom } = await verifyChain(doc, host);
  if (!verifyP384Raw(key, sigStructure(doc.protected, doc.payload), doc.signature)) {
    throw rejected("the document's signature by the enclave certificate: the ECDSA signature does not verify");
  }
  const { facts, measurements } = factsOf(doc);
  // A debug-mode enclave attests with PCR0 (its image) all zero.
  const pcr0 = doc.pcrs.find(([index]) => index === 0)?.[1];
  return {
    reportData: new Uint8Array(0),
    debug: pcr0 === undefined || pcr0.every((b) => b === 0),
    details: { kind: "nitro", timestampMs: doc.timestampMs, ...(doc.nonce ? { nonce: doc.nonce } : {}), ...(doc.publicKey ? { publicKey: doc.publicKey } : {}), ...(doc.userData ? { userData: doc.userData } : {}) },
    measurements,
    facts,
    customAnchors: custom,
  };
}
