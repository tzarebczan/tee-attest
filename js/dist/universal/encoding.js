// How bytes travel in a request (UNIVERSAL §3.1): hex unless the value starts with "base64:".
// Certificates may also be PEM text.
import { sha256 } from "@noble/hashes/sha2.js";
import { VerifyError } from "./model.js";
const HEX = "0123456789abcdef";
const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
export function hexEncode(bytes) {
    let out = "";
    for (const byte of bytes)
        out += HEX[byte >> 4] + HEX[byte & 15];
    return out;
}
const nibble = (code) => {
    if (code >= 0x30 && code <= 0x39)
        return code - 0x30;
    if (code >= 0x61 && code <= 0x66)
        return code - 0x57;
    if (code >= 0x41 && code <= 0x46)
        return code - 0x37;
    return -1;
};
/** Hex of either case and even length, with no prefix. Undefined for anything else. */
export function hexDecode(text) {
    if (text.length % 2 !== 0)
        return undefined;
    const out = new Uint8Array(text.length / 2);
    for (let i = 0; i < out.length; i++) {
        const high = nibble(text.charCodeAt(2 * i));
        const low = nibble(text.charCodeAt(2 * i + 1));
        if (high < 0 || low < 0)
            return undefined;
        out[i] = (high << 4) | low;
    }
    return out;
}
export const isHexDigits = (text) => /^[0-9a-fA-F]*$/.test(text);
/** Standard base64 with its padding and no stray bits: one text for one value. */
export function base64Decode(text) {
    if (text.length % 4 !== 0)
        return undefined;
    const padding = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
    const out = new Uint8Array((text.length / 4) * 3 - padding);
    let at = 0;
    for (let i = 0; i < text.length; i += 4) {
        const last = i + 4 === text.length;
        let word = 0;
        for (let j = 0; j < 4; j++) {
            const char = text[i + j];
            const value = last && j >= 4 - padding ? (char === "=" ? 0 : -1) : BASE64.indexOf(char);
            if (value < 0)
                return undefined;
            word = (word << 6) | value;
        }
        const kept = last ? 3 - padding : 3;
        if (last && padding > 0 && (word & ((1 << (8 * padding)) - 1)) !== 0)
            return undefined;
        for (let j = 0; j < kept; j++)
            out[at++] = (word >> (16 - 8 * j)) & 0xff;
    }
    return out;
}
export const sha256Hex = (bytes) => hexEncode(sha256(bytes));
const strip0x = (value) => (value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value);
/** Decode one binary field. `max` bounds the decoded length. */
export function binary(field, value, max) {
    let bytes;
    if (value.startsWith("base64:")) {
        bytes = base64Decode(value.slice(7));
        if (!bytes)
            throw VerifyError.malformed(`${field} is not canonical base64`);
    }
    else {
        bytes = hexDecode(strip0x(value));
        if (!bytes)
            throw VerifyError.malformed(`${field} is not hex (prefix base64 with "base64:")`);
    }
    if (bytes.length === 0)
        throw VerifyError.malformed(`${field} is empty`);
    if (bytes.length > max)
        throw VerifyError.malformed(`${field} is longer than ${max} bytes`);
    return bytes;
}
/** A hex field of a bounded byte length. */
export function hexBounded(field, value, min, max) {
    const bytes = hexDecode(strip0x(value));
    if (!bytes)
        throw VerifyError.unsupported(`${field} is not hex`);
    if (bytes.length < min || bytes.length > max)
        throw VerifyError.unsupported(`${field} must be ${min} to ${max} bytes, got ${bytes.length}`);
    return bytes;
}
const MAX_CERT = 16 * 1024;
const MAX_CERTS = 16;
/** One or more certificates: PEM text (any number of blocks) or one DER value as a binary field. */
export function certificates(field, value) {
    if (value.includes("-----BEGIN"))
        return pemCertificates(field, value);
    return [binary(field, value, MAX_CERT)];
}
/** Every CERTIFICATE block of a PEM text, as DER. */
export function pemCertificates(field, text) {
    const BEGIN = "-----BEGIN CERTIFICATE-----";
    const END = "-----END CERTIFICATE-----";
    const out = [];
    let rest = text;
    for (;;) {
        const start = rest.indexOf(BEGIN);
        if (start < 0)
            break;
        const after = rest.slice(start + BEGIN.length);
        const end = after.indexOf(END);
        if (end < 0)
            throw VerifyError.malformed(`${field}: a PEM block does not end`);
        const der = base64Decode(after.slice(0, end).replace(/[ \t\n\f\r]/g, ""));
        if (!der)
            throw VerifyError.malformed(`${field}: a PEM block is not base64`);
        if (der.length === 0 || der.length > MAX_CERT)
            throw VerifyError.malformed(`${field}: a certificate is empty or too large`);
        out.push(der);
        if (out.length > MAX_CERTS)
            throw VerifyError.malformed(`${field}: more than ${MAX_CERTS} certificates`);
        rest = after.slice(end + END.length);
    }
    if (out.length === 0)
        throw VerifyError.malformed(`${field}: no certificate in the PEM text`);
    return out;
}
/** A hex value shortened for a detail line; anything that is not hex is never echoed. */
export function shortHex(text) {
    if (text === "")
        return "(none)";
    return isHexDigits(text) ? `${text.slice(0, 16)}…` : "(not hex)";
}
export function equalBytes(a, b) {
    if (a.length !== b.length)
        return false;
    for (let i = 0; i < a.length; i++)
        if (a[i] !== b[i])
            return false;
    return true;
}
export function compareBytes(a, b) {
    const shared = Math.min(a.length, b.length);
    for (let i = 0; i < shared; i++)
        if (a[i] !== b[i])
            return a[i] - b[i];
    return a.length - b.length;
}
export function concatBytes(...parts) {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}
const encoder = new TextEncoder();
export const utf8Bytes = (text) => encoder.encode(text);
//# sourceMappingURL=encoding.js.map