// dstack measured-boot helpers: the runtime event log and the app compose hash (SPEC §5.8, §5.9).

import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { concatBytes, hexDecode, hexEncode, utf8Bytes } from "./encoding.ts";
import { type Json, JsonError, Num, field, parseJson } from "./json.ts";

/** One event of a dstack event log, validated: hex fields are lowercase without `0x`. */
export interface DstackEvent {
  imr: number;
  event_type: number;
  digest: string;
  event: string;
  event_payload: string;
}

/** The event log cannot be read or replayed. The message is shown in a check's detail. */
export class EventLogError extends Error {}

/** A JSON number with no fractional part in `0..=max`. */
function integer(value: Json | undefined, max: number): number | undefined {
  if (!(value instanceof Num)) return undefined;
  const n = value.float;
  return Number.isFinite(n) && Number.isInteger(n) && n >= 0 && n <= max ? n : undefined;
}

/** Hex with an optional `0x`, lowercased; undefined when it is not hex. */
function hexText(value: Json | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const s = value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
  return s.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(s) ? s.toLowerCase() : undefined;
}

/**
 * Decode an event log given as a JSON array or as JSON text of one (SPEC §5.9): `imr` and
 * `event_type` integers with `0 ≤ imr ≤ 3` and `0 ≤ event_type < 2^32`; `digest` and
 * `event_payload` hex, an optional `0x` ignored.
 */
export function decodeEventLog(value: Json | undefined): DstackEvent[] {
  if (value === undefined) throw new EventLogError("there is no event log");
  let list = value;
  if (typeof value === "string") {
    try {
      list = parseJson(value);
    } catch (error) {
      if (!(error instanceof JsonError)) throw error;
      throw new EventLogError(`the event log is not JSON: ${error.message}`);
    }
  }
  if (!Array.isArray(list)) throw new EventLogError("the event log is not a list");
  const events = list.map((item): DstackEvent => {
    const event = field(item, "event");
    const imr = integer(field(item, "imr"), 3);
    const eventType = integer(field(item, "event_type"), 0xffff_ffff);
    const digest = hexText(field(item, "digest"));
    const payload = hexText(field(item, "event_payload"));
    if (imr === undefined || eventType === undefined || digest === undefined || typeof event !== "string" || payload === undefined) throw new EventLogError("an event in the log is malformed");
    return { imr, event_type: eventType, digest, event, event_payload: payload };
  });
  unambiguous(events);
  return events;
}

/** The RTMR3 events whose payloads become measurements. */
export const MEASURED_EVENTS = ["compose-hash", "os-image-hash", "app-id"] as const;

/**
 * Refuse a log that can be read in two ways. Each RTMR3 digest is over `type ":" name ":"
 * payload`, so a name with a colon moves bytes between the name and the payload under the same
 * digest. A second event with a measured name would be a second value for one measurement.
 */
function unambiguous(events: DstackEvent[]): void {
  const runtime = events.filter((e) => e.imr === 3);
  const colon = runtime.find((e) => e.event.includes(":"));
  if (colon) throw new EventLogError(`the RTMR3 event name ${JSON.stringify(colon.event)} contains a colon, so the log can be read in two ways`);
  for (const name of MEASURED_EVENTS) {
    if (runtime.filter((e) => e.event === name).length > 1) throw new EventLogError(`the log has more than one RTMR3 event named "${name}"`);
  }
}

/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each runtime event.
 * Every digest is recomputed; a logged digest that disagrees is an error, never trusted.
 * Returns the replayed RTMR3 as lowercase hex.
 */
export function replayRtmr3(events: DstackEvent[]): string {
  // Also here: a caller may have built the events itself instead of decoding them.
  unambiguous(events);
  let rtmr: Uint8Array = new Uint8Array(48);
  for (const event of events) {
    if (event.imr !== 3) continue;
    const payload = hexDecode(event.event_payload);
    if (!payload) throw new EventLogError(`RTMR3 event "${event.event}" payload is not hex`);
    const type = new Uint8Array(4);
    new DataView(type.buffer).setUint32(0, event.event_type, true);
    const computed = sha384(concatBytes(type, utf8Bytes(":"), utf8Bytes(event.event), utf8Bytes(":"), payload));
    if (event.digest !== "" && event.digest !== hexEncode(computed)) throw new EventLogError(`event log digest mismatch for RTMR3 event "${event.event}"`);
    rtmr = sha384(concatBytes(rtmr, computed));
  }
  return hexEncode(rtmr);
}

/** The payload of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id". */
export function eventValue(events: DstackEvent[], name: string): string | undefined {
  return events.find((e) => e.imr === 3 && e.event === name)?.event_payload;
}

/** sha256 of the app compose text, lowercase hex. */
export const composeHashOf = (appCompose: string): string => hexEncode(sha256(utf8Bytes(appCompose)));
