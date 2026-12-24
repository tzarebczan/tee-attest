// Byte and text helpers that exist in every runtime with Web APIs (no Buffer).

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder("utf-8", { fatal: true });

export const utf8 = (text) => encoder.encode(text);

/** Decode UTF-8, throwing on bytes that are not UTF-8 instead of replacing them. */
export const text = (bytes) => strictDecoder.decode(bytes);

export function toHex(bytes) {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function toBase64(bytes) {
  let binary = "";
  // In pieces: a call with one argument per byte runs out of stack on a large input.
  for (let at = 0; at < bytes.length; at += 0x8000) binary += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  return btoa(binary);
}

export function fromBase64(value) {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export const toBase64Url = (bytes) => toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

/** Strict base64url without padding, as a JWS uses it. Throws on anything else. */
export function fromBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) throw new TypeError("not base64url");
  return fromBase64(value.replaceAll("-", "+").replaceAll("_", "/"));
}

export async function sha256Hex(bytes) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

/**
 * JSON with the keys of every object sorted (by UTF-16 code unit) and no whitespace, so two
 * parties that hold the same value hash the same bytes. Numbers and strings are written as
 * JSON.stringify writes them (the RFC 8785 rules).
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    const out = JSON.stringify(value);
    if (out === undefined) throw new TypeError("the value is not JSON");
    return out;
  }
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  const members = [];
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) members.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  }
  return `{${members.join(",")}}`;
}

/** Whether a JSON value nests deeper than `max`. Walks without recursion: the input is a stranger's. */
export function nestsDeeperThan(value, max) {
  const pending = [[value, 1]];
  while (pending.length > 0) {
    const [item, depth] = pending.pop();
    if (item === null || typeof item !== "object") continue;
    if (depth > max) return true;
    for (const child of Array.isArray(item) ? item : Object.values(item)) pending.push([child, depth + 1]);
  }
  return false;
}

export const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
