import { expect, it } from "vitest";
import { CborError, decode, decodeNitroPayload } from "../src/universal/cbor.ts";

it("accepts a break only at a key boundary in the outer Nitro payload map", () => {
  const payload = Uint8Array.of(0xbf, 1, 0x41, 0xff, 0xff);
  expect(decodeNitroPayload(payload)).toEqual(decode(Uint8Array.of(0xa1, 1, 0x41, 0xff)));
  expect(() => decode(payload)).toThrow(CborError);
  for (const bytes of [
    [0xbf, 1, 2], // missing break
    [0xbf, 1, 0xff], // missing value
    [0xbf, 1, 2, 1, 3, 0xff], // duplicate key
    [0xbf, 0xff, 0xff], // trailing break
    [0xbf, 1, 0xbf, 0xff, 0xff], // nested map
    [0xa1, 1, 0xbf, 0xff], // nested map under a definite map
    [0x9f, 0xff], // indefinite array
    [0xbf, 1, 0x5f, 0xff, 0xff], // indefinite byte string
  ]) {
    expect(() => decodeNitroPayload(Uint8Array.from(bytes))).toThrow(CborError);
  }
});
