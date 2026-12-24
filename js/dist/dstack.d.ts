export interface DstackEvent {
    readonly imr: number;
    readonly event_type: number;
    readonly digest: string;
    readonly event: string;
    readonly event_payload: string;
}
/** Decode and validate an event log (SPEC §5.8): an array; integer imr 0..3 and event_type 0..2^32-1; hex digest and payload; RTMR3 names without a colon; one event per measured value. */
export declare function decodeEventLog(value: unknown): DstackEvent[];
/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each
 * runtime event. Every digest is recomputed; a logged digest that disagrees
 * is an error, never trusted.
 */
export declare function replayRtmr3(events: readonly DstackEvent[]): string;
/** The value of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id". */
export declare const eventValue: (events: readonly DstackEvent[], name: string) => string | undefined;
export declare const composeHashOf: (appCompose: string) => string;
