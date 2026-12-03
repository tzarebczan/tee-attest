// Signature recovery and the secp256k1 end-to-end encryption used by dstack
// inference enclaves (NEAR AI Cloud's private-ml-sdk, and Venice, which relays
// to the same kind of enclave). noble implementations only: Node and browser.
//
//   ECDH(secp256k1) -> HKDF-SHA256(info "ecdsa_encryption") -> AES-256-GCM
//   wire, lowercase hex: ephemeral public key (65) | nonce (12) | ciphertext+tag

import { gcm } from "@noble/ciphers/aes.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { concat, fromHex, toHex, utf8 } from "./hex.ts";


export const sha256Hex = (bytes: Uint8Array | string): string =>
  toHex(sha256(typeof bytes === "string" ? utf8(bytes) : bytes));

/** Ethereum address of an uncompressed secp256k1 public key (65 bytes, 04||x||y). */
export function ethAddress(publicKey: Uint8Array): string {
  if (publicKey.length !== 65 || publicKey[0] !== 4) throw new Error("not an uncompressed secp256k1 key");
  return `0x${toHex(keccak_256(publicKey.slice(1)).slice(12))}`;
}

/** Normalise a provider's public key field to 04||x||y hex, or null. */
export function normalisePublicKey(value: string | undefined | null): string | null {
  if (!value) return null;
  const clean = value.replace(/^0x/i, "").toLowerCase();
  if (clean.length === 128) return `04${clean}`;
  if (clean.length === 130 && clean.startsWith("04")) return clean;
  return null;
}

const eip191Digest = (text: string): Uint8Array => {
  const message = utf8(text);
  return keccak_256(concat(utf8(`\x19Ethereum Signed Message:\n${message.length}`), message));
};

/** Recover the signer address of an EIP-191 personal message. `signature` is r||s||v hex (65 bytes). */
export function recoverEip191Signer(text: string, signature: string): string {
  const raw = fromHex(signature);
  if (raw.length !== 65) throw new Error("signature is not 65 bytes");
  const v = raw[64] as number;
  if (v !== 0 && v !== 1 && v !== 27 && v !== 28) throw new Error(`signature recovery id ${v} is not 0, 1, 27 or 28`);
  let parity = v >= 27 ? v - 27 : v;
  let s = BigInt(`0x${toHex(raw.slice(32, 64))}`);
  // High-s is accepted (SPEC §9): normalise to low-s and flip the parity with it.
  const n = secp256k1.Point.CURVE().n;
  if (s > n / 2n) {
    s = n - s;
    parity ^= 1;
  }
  const recovered = new Uint8Array(65);
  recovered[0] = parity;
  recovered.set(raw.slice(0, 32), 1);
  recovered.set(fromHex(s.toString(16).padStart(64, "0")), 33);
  const compressed = secp256k1.recoverPublicKey(recovered, eip191Digest(text), { prehash: false });
  return ethAddress(secp256k1.Point.fromBytes(compressed).toBytes(false));
}

/** For tests and fixtures: sign as an enclave would. */
export function signEip191(text: string, secretKey: Uint8Array): string {
  const signature = secp256k1.sign(eip191Digest(text), secretKey, { prehash: false, format: "recovered" });
  return toHex(new Uint8Array([...signature.slice(1), (signature[0] as number) + 27]));
}

function deriveKey(secretKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  const shared = secp256k1.getSharedSecret(secretKey, peerPublicKey, true).slice(1); // x coordinate
  return hkdf(sha256, shared, undefined, utf8("ecdsa_encryption"), 32);
}

export interface E2eeSession {
  readonly secretKey: Uint8Array;
  readonly publicKeyHex: string;
}

/** A fresh key pair for one request: replies are sealed to its public half. */
export function newE2eeSession(): E2eeSession {
  const secretKey = secp256k1.utils.randomSecretKey();
  return { secretKey, publicKeyHex: toHex(secp256k1.getPublicKey(secretKey, false)) };
}

/** Seal one message to an enclave key. A fresh ephemeral key is used per message. */
export function e2eeEncrypt(plaintext: string, recipientPublicKeyHex: string, aad?: Uint8Array): string {
  const ephemeral = secp256k1.utils.randomSecretKey();
  const ephemeralPublic = secp256k1.getPublicKey(ephemeral, false);
  const recipient = normalisePublicKey(recipientPublicKeyHex);
  if (!recipient) throw new Error("not a secp256k1 public key");
  const key = deriveKey(ephemeral, fromHex(recipient));
  ephemeral.fill(0);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const body = gcm(key, nonce, aad).encrypt(utf8(plaintext));
  key.fill(0);
  return toHex(concat(ephemeralPublic, nonce, body));
}

/** 65 + 12 + 16 bytes, as hex: the shortest sealed message. */
export const E2EE_MIN_HEX = 186;

export function looksEncrypted(value: string): boolean {
  return value.length >= E2EE_MIN_HEX && value.length % 2 === 0 && /^[0-9a-f]+$/.test(value) && value.startsWith("04");
}

/** Open a message sealed to our session key. Throws if it was tampered with. */
export function e2eeDecrypt(payloadHex: string, session: Pick<E2eeSession, "secretKey">, aad?: Uint8Array): string {
  const payload = fromHex(payloadHex);
  if (payload.length < 65 + 12 + 16 || payload[0] !== 4) throw new Error("not a sealed message");
  const key = deriveKey(session.secretKey, payload.slice(0, 65));
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(gcm(key, payload.slice(65, 77), aad).decrypt(payload.slice(77)));
  } finally {
    key.fill(0);
  }
}
