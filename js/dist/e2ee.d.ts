export type { E2eeSession } from "./crypto.ts";
import { type E2eeSession } from "./crypto.ts";
type Json = Record<string, unknown>;
export interface SealedRequest {
    readonly body: Json;
    readonly session: E2eeSession;
    /** Headers naming the keys, for the provider adapter to spell. */
    readonly clientPublicKey: string;
}
export interface E2eeCodec {
    readonly id: "dstack-v1" | "nearai-v3";
    seal(payload: Json, modelPublicKey: string): SealedRequest;
    /** A reply opener for one request: takes each SSE event's JSON, returns it opened. Throws on anything unsealed. */
    opener(session: E2eeSession): (value: unknown, final: boolean) => unknown;
}
/** dstack-v1 request shape, including what the tool shim can carry faithfully. */
export declare function checkDstackV1Request(payload: Json, toolShim: boolean): void;
/** nearai-v3 request shape: every content-bearing field is one the codec seals. */
export declare function checkNearaiV3Request(payload: Json): void;
export declare const dstackV1: E2eeCodec;
export declare const nearaiV3: E2eeCodec;
