import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { e2eeDecrypt, e2eeEncrypt, ethAddress, looksEncrypted, newE2eeSession, normalisePublicKey, recoverEip191Signer } from "../src/crypto.ts";
import { fromHex } from "../src/hex.ts";

const vectors = JSON.parse(readFileSync(new URL("../../spec/vectors/crypto.json", import.meta.url), "utf8"));

describe("shared crypto vectors", () => {
  it("derives addresses", () => {
    for (const v of vectors.eth_address) expect(ethAddress(fromHex(normalisePublicKey(v.public_key)!))).toBe(v.address);
  });
  it("recovers EIP-191 signers", () => {
    for (const v of vectors.eip191) expect(recoverEip191Signer(v.text, v.signature)).toBe(v.signer);
  });
  it("opens sealed messages", () => {
    for (const v of vectors.e2ee) expect(e2eeDecrypt(v.ciphertext, { secretKey: fromHex(v.recipient_secret) }, v.aad_hex ? fromHex(v.aad_hex) : undefined)).toBe(v.plaintext);
  });
  it("refuses a sealed message under the wrong associated data", () => {
    for (const v of vectors.e2ee_must_fail) expect(() => e2eeDecrypt(v.ciphertext, { secretKey: fromHex(v.recipient_secret) }, fromHex(v.aad_hex))).toThrow();
  });
});

describe("e2ee", () => {
  it("round-trips and detects tampering", () => {
    const s = newE2eeSession();
    const sealed = e2eeEncrypt("secret prompt", s.publicKeyHex);
    expect(looksEncrypted(sealed)).toBe(true);
    expect(e2eeDecrypt(sealed, s)).toBe("secret prompt");
    const flipped = sealed.slice(0, -2) + (sealed.endsWith("00") ? "01" : "00");
    expect(() => e2eeDecrypt(flipped, s)).toThrow();
  });
});
