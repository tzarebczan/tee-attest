export declare function fromHex(value: string): Uint8Array;
export declare const toHex: (value: Uint8Array) => string;
export declare const utf8: (text: string) => Uint8Array;
export declare function concat(...parts: Uint8Array[]): Uint8Array;
export declare const strip0x: (value: string) => string;
/** 32 random bytes as hex: the nonce every attestation commits to. */
export declare const freshNonce: () => string;
