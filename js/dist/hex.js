// Byte helpers that work the same in Node and a browser.
const te = new TextEncoder();
export function fromHex(value) {
    const clean = value.replace(/^0x/i, "");
    if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean))
        throw new Error("not hex");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
}
export const toHex = (value) => Array.from(value, (b) => b.toString(16).padStart(2, "0")).join("");
export const utf8 = (text) => te.encode(text);
export function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}
export const strip0x = (value) => value.replace(/^0x/i, "").toLowerCase();
/** 32 random bytes as hex: the nonce every attestation commits to. */
export const freshNonce = () => toHex(crypto.getRandomValues(new Uint8Array(32)));
//# sourceMappingURL=hex.js.map