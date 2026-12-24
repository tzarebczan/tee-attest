import { type Json } from "./json.ts";
/** One event of a dstack event log, validated: hex fields are lowercase without `0x`. */
export interface DstackEvent {
    imr: number;
    event_type: number;
    digest: string;
    event: string;
    event_payload: string;
}
/** The event log cannot be read or replayed. The message is shown in a check's detail. */
export declare class EventLogError extends Error {
}
/**
 * Decode an event log given as a JSON array or as JSON text of one (SPEC §5.9): `imr` and
 * `event_type` integers with `0 ≤ imr ≤ 3` and `0 ≤ event_type < 2^32`; `digest` and
 * `event_payload` hex, an optional `0x` ignored.
 */
export declare function decodeEventLog(value: Json | undefined): DstackEvent[];
/** The RTMR3 events whose payloads become measurements. */
export declare const MEASURED_EVENTS: readonly ["compose-hash", "os-image-hash", "app-id"];
/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each runtime event.
 * Every digest is recomputed; a logged digest that disagrees is an error, never trusted.
 * Returns the replayed RTMR3 as lowercase hex.
 */
export declare function replayRtmr3(events: DstackEvent[]): string;
/** The payload of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id". */
export declare function eventValue(events: DstackEvent[], name: string): string | undefined;
/** sha256 of the app compose text, lowercase hex. */
export declare const composeHashOf: (appCompose: string) => string;
