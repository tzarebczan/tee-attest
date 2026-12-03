// dstack measured-boot helpers: the runtime event log and the app compose hash.
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { concat, fromHex, toHex, utf8 } from "./hex.js";
const isHex = (value) => /^(0x)?([0-9a-fA-F]{2})*$/.test(value);
const unhex = (value) => value.replace(/^0x/, "").toLowerCase();
/** Decode and validate an event log (SPEC §5.8): an array; integer imr 0..3 and event_type 0..2^32-1; hex digest and payload. */
export function decodeEventLog(value) {
    const list = typeof value === "string" ? JSON.parse(value) : value;
    if (!Array.isArray(list))
        throw new Error("the event log is not a list");
    return list.map((item) => {
        const e = item;
        if (!Number.isInteger(e.imr) ||
            e.imr < 0 ||
            e.imr > 3 ||
            !Number.isInteger(e.event_type) ||
            e.event_type < 0 ||
            e.event_type > 0xffffffff ||
            typeof e.digest !== "string" ||
            !isHex(e.digest) ||
            typeof e.event !== "string" ||
            typeof e.event_payload !== "string" ||
            !isHex(e.event_payload))
            throw new Error("an event in the log is malformed");
        return { imr: e.imr, event_type: e.event_type, digest: unhex(e.digest), event: e.event, event_payload: unhex(e.event_payload) };
    });
}
/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each
 * runtime event. Every digest is recomputed; a logged digest that disagrees
 * is an error, never trusted.
 */
export function replayRtmr3(events) {
    let rtmr = new Uint8Array(48);
    for (const event of events) {
        if (event.imr !== 3)
            continue;
        const type = new Uint8Array(4);
        new DataView(type.buffer).setUint32(0, event.event_type, true);
        const computed = sha384(concat(type, utf8(":"), utf8(event.event), utf8(":"), fromHex(event.event_payload)));
        if (event.digest && event.digest !== toHex(computed))
            throw new Error(`event log digest mismatch for RTMR3 event "${event.event}"`);
        rtmr = sha384(concat(rtmr, computed));
    }
    return toHex(rtmr);
}
/** The value of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id". */
export const eventValue = (events, name) => events.find((e) => e.imr === 3 && e.event === name)?.event_payload;
export const composeHashOf = (appCompose) => toHex(sha256(utf8(appCompose)));
//# sourceMappingURL=dstack.js.map