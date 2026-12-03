export declare const sha256Hex: (bytes: Uint8Array | string) => string;
/** Ethereum address of an uncompressed secp256k1 public key (65 bytes, 04||x||y). */
export declare function ethAddress(publicKey: Uint8Array): string;
/** Normalise a provider's public key field to 04||x||y hex, or null. */
export declare function normalisePublicKey(value: string | undefined | null): string | null;
/** Recover the signer address of an EIP-191 personal message. `signature` is r||s||v hex (65 bytes). */
export declare function recoverEip191Signer(text: string, signature: string): string;
/** For tests and fixtures: sign as an enclave would. */
export declare function signEip191(text: string, secretKey: Uint8Array): string;
export interface E2eeSession {
    readonly secretKey: Uint8Array;
    readonly publicKeyHex: string;
}
/** A fresh key pair for one request: replies are sealed to its public half. */
export declare function newE2eeSession(): E2eeSession;
/** Seal one message to an enclave key. A fresh ephemeral key is used per message. */
export declare function e2eeEncrypt(plaintext: string, recipientPublicKeyHex: string, aad?: Uint8Array): string;
/** 65 + 12 + 16 bytes, as hex: the shortest sealed message. */
export declare const E2EE_MIN_HEX = 186;
export declare function looksEncrypted(value: string): boolean;
/** Open a message sealed to our session key. Throws if it was tampered with. */
export declare function e2eeDecrypt(payloadHex: string, session: Pick<E2eeSession, "secretKey">, aad?: Uint8Array): string;
