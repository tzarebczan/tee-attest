// Signed receipts: the router's statement of what it verified, as a compact JWS (Ed25519).
//
// A receipt is not evidence. It moves trust from the hardware vendor's signature, which
// anyone can check, to the operator of the router that signed it. It is for a party that has
// decided to trust that operator and wants a record that is small and quick to check.
// A receipt is signed for every verdict, also one that is not ok: read `ok`.

import { canonicalJson, fromBase64Url, isObject, sha256Hex, text, toBase64Url, utf8 } from "./bytes.js";

export const RECEIPT_TYPE = "tee-attest-receipt+jws";
const ALGORITHM = "EdDSA";
const MAX_JWS = 1024 * 1024;
/** A receipt dated this far ahead of the reader's clock is still read: clocks differ. */
const CLOCK_SKEW_SECONDS = 60;

/**
 * Why a receipt was not accepted. `code`: malformed, unsupported_algorithm, unknown_key,
 * bad_signature, expired, not_yet_valid, request_mismatch.
 */
export class ReceiptError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ReceiptError";
    this.code = code;
  }
}

const isEd25519 = (jwk) => isObject(jwk) && jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string";

/** RFC 7638: SHA-256 over the required members of the key, in this order, as base64url. */
async function thumbprint(jwk) {
  const digest = await crypto.subtle.digest("SHA-256", utf8(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })));
  return toBase64Url(new Uint8Array(digest));
}

const publicKeyOf = (jwk) => crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, true, ["verify"]);

/**
 * Read a private Ed25519 JWK (`{ kty: "OKP", crv: "Ed25519", x, d }`) into a signing key.
 * @param {JsonWebKey | string} privateJwk the key, or its JSON text
 * @returns {Promise<{ privateKey: CryptoKey, publicJwk: JsonWebKey & { kid: string }, kid: string }>}
 */
export async function importReceiptKey(privateJwk) {
  let jwk = privateJwk;
  if (typeof jwk === "string") {
    try {
      jwk = JSON.parse(jwk);
    } catch {
      throw new TypeError("the receipt key is not JSON");
    }
  }
  if (!isEd25519(jwk) || typeof jwk.d !== "string") throw new TypeError("the receipt key must be a private Ed25519 JWK (kty OKP, crv Ed25519, x and d)");
  let privateKey;
  try {
    privateKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x, d: jwk.d }, { name: "Ed25519" }, false, ["sign"]);
    // A key whose public part is not the one of its private part would publish a key that
    // verifies none of our receipts.
    const probe = utf8("tee-attest-receipt-key");
    const signature = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, probe);
    if (!(await crypto.subtle.verify({ name: "Ed25519" }, await publicKeyOf(jwk), signature, probe))) throw new Error("mismatch");
  } catch {
    throw new TypeError("the receipt key is not a usable Ed25519 key: its public part must belong to its private part");
  }
  const kid = await thumbprint(jwk);
  return { privateKey, kid, publicJwk: { kty: "OKP", crv: "Ed25519", x: jwk.x, kid, alg: ALGORITHM, use: "sig" } };
}

/**
 * A new signing key. `privateJwk` is what to keep (as a secret) and give to `importReceiptKey`
 * on the next start; `publicJwk` is what readers of receipts need.
 */
export async function generateReceiptKey() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const exported = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const privateJwk = { kty: "OKP", crv: "Ed25519", x: exported.x, d: exported.d };
  return { ...(await importReceiptKey(privateJwk)), privateJwk };
}

const outcome = (check) => (check.ok ? "pass" : check.optional ? "optional" : "fail");

/**
 * What a receipt says. `expect` is the request's own, so the receipt is tied to the caller's
 * nonce, channel and key; `request_sha256` covers the whole request, policy included.
 */
export async function receiptPayload({ verdict, request, verifiedAt, issuer, issuedAt }) {
  const evidence = isObject(request) ? request.evidence : undefined;
  const ok = verdict.ok === true && verdict.result === "ok";
  // A VLEK identifies the signing provider. Keep it separate from image measurements.
  const cspId = ok && verdict.hardware === "sev-snp" && verdict.facts?.signer === "vlek" ? verdict.facts.csp_id : undefined;
  return {
    iss: issuer,
    iat: issuedAt,
    engine: verdict.engine ?? null,
    provider: verdict.provider ?? null,
    hardware: verdict.hardware ?? null,
    binding: verdict.binding ?? null,
    trust_anchors: verdict.trust_anchors ?? null,
    ok,
    result: verdict.result,
    checks: (verdict.checks ?? []).map((check) => [check.name, outcome(check)]),
    measurements: verdict.measurements ?? {},
    ...(typeof cspId === "string" && cspId.length > 0 ? { csp_id: cspId } : {}),
    // Only what the engine verified: a digest the request or the evidence merely names is not here.
    workload_digest: ok ? (verdict.workload_digest ?? null) : null,
    expect: isObject(request) && isObject(request.expect) ? request.expect : {},
    evidence_sha256: await sha256Hex(utf8(canonicalJson(evidence ?? null))),
    request_sha256: await sha256Hex(utf8(canonicalJson(request ?? null))),
    verified_at: verifiedAt,
  };
}

/**
 * Sign a receipt for a verdict.
 *
 * @param {{ verdict: object, request: unknown, verifiedAt: number }} subject the verdict, the
 *   request as the caller sent it, and the host time the engine judged at
 * @param {{ privateKey: CryptoKey, kid: string }} key
 * @param {{ issuer?: string, now?: number }} [options] `now`: Unix seconds, for `iat`
 * @returns {Promise<string>} a compact JWS
 */
export async function signReceipt(subject, key, options = {}) {
  const payload = await receiptPayload({
    ...subject,
    issuer: options.issuer ?? "tee-attest-router",
    issuedAt: options.now ?? Math.floor(Date.now() / 1000),
  });
  const header = { alg: ALGORITHM, typ: RECEIPT_TYPE, kid: key.kid };
  const signed = `${toBase64Url(utf8(JSON.stringify(header)))}.${toBase64Url(utf8(JSON.stringify(payload)))}`;
  const signature = await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, utf8(signed));
  return `${signed}.${toBase64Url(new Uint8Array(signature))}`;
}

/** The key a receipt names, from one key or a key set. Never a key the receipt brings itself. */
async function chooseKey(jwkOrJwks, kid) {
  const keys = isObject(jwkOrJwks) && Array.isArray(jwkOrJwks.keys) ? jwkOrJwks.keys : [jwkOrJwks];
  for (const jwk of keys) {
    if (!isEd25519(jwk)) continue;
    if ((typeof jwk.kid === "string" ? jwk.kid : await thumbprint(jwk)) === kid) return jwk;
  }
  throw new ReceiptError("unknown_key", "the receipt was not signed with a key you gave");
}

/**
 * Check a receipt's signature and age and return what it says.
 *
 * A receipt that verifies is the router's statement, not a passing verdict: read `ok`. With
 * `request`, the receipt must also be for exactly that request.
 *
 * @param {string} jws
 * @param {object} jwkOrJwks the router's public key, or the key set of its `/v1/keys`
 * @param {{ now?: number | (() => number), maxAgeSeconds?: number, request?: unknown }} [options]
 *   `maxAgeSeconds` defaults to 600. `now` is Unix seconds.
 * @returns {Promise<Record<string, any>>} the payload
 */
export async function verifyReceipt(jws, jwkOrJwks, options = {}) {
  const malformed = (why) => new ReceiptError("malformed", `not a receipt: ${why}`);
  if (typeof jws !== "string" || jws.length > MAX_JWS) throw malformed("it is not text");
  const parts = jws.split(".");
  if (parts.length !== 3) throw malformed("a compact JWS has three parts");
  let header;
  let payload;
  let signature;
  try {
    header = JSON.parse(text(fromBase64Url(parts[0])));
    payload = JSON.parse(text(fromBase64Url(parts[1])));
    signature = fromBase64Url(parts[2]);
  } catch {
    throw malformed("its parts are not base64url JSON");
  }
  if (!isObject(header) || !isObject(payload)) throw malformed("its header and payload must be objects");
  // The algorithm is fixed here. It is never chosen by what the receipt says about itself.
  if (header.alg !== ALGORITHM) throw new ReceiptError("unsupported_algorithm", "a receipt is signed with EdDSA (Ed25519) and nothing else");
  if (header.typ !== RECEIPT_TYPE || header.crit !== undefined || typeof header.kid !== "string") throw malformed("its header is not a receipt's");
  if (signature.length !== 64) throw new ReceiptError("bad_signature", "the receipt's signature does not verify");

  const jwk = await chooseKey(jwkOrJwks, header.kid);
  let valid = false;
  try {
    valid = await crypto.subtle.verify({ name: "Ed25519" }, await publicKeyOf(jwk), signature, utf8(`${parts[0]}.${parts[1]}`));
  } catch {
    valid = false;
  }
  if (!valid) throw new ReceiptError("bad_signature", "the receipt's signature does not verify");

  if (!Number.isFinite(payload.iat) || typeof payload.ok !== "boolean" || typeof payload.result !== "string" || payload.ok !== (payload.result === "ok")) {
    throw malformed("its payload is not a receipt's");
  }
  const now = typeof options.now === "function" ? options.now() : (options.now ?? Math.floor(Date.now() / 1000));
  const maxAge = options.maxAgeSeconds ?? 600;
  if (payload.iat > now + CLOCK_SKEW_SECONDS) throw new ReceiptError("not_yet_valid", "the receipt is dated in the future");
  if (now - payload.iat > maxAge) throw new ReceiptError("expired", `the receipt is older than ${maxAge} s`);
  if (options.request !== undefined && payload.request_sha256 !== (await sha256Hex(utf8(canonicalJson(options.request))))) {
    throw new ReceiptError("request_mismatch", "the receipt is for another request");
  }
  return payload;
}
