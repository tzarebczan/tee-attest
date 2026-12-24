// dstack measured-boot helpers: the runtime event log and the app compose hash.

import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { concat, fromHex, toHex, utf8 } from "./hex.ts";

export interface DstackEvent {
  readonly imr: number;
  readonly event_type: number;
  readonly digest: string;
  readonly event: string;
  readonly event_payload: string;
}

const isHex = (value: string) => /^(0x)?([0-9a-fA-F]{2})*$/.test(value);
const unhex = (value: string) => value.replace(/^0x/, "").toLowerCase();

/** The names whose RTMR3 payloads are read as measured values. */
const MEASURED_EVENTS = ["compose-hash", "os-image-hash", "app-id"];

/**
 * An RTMR3 event is hashed as type ":" name ":" payload, so a name with a colon in it has the
 * digest of another name with another payload: such a log could be relabelled without changing
 * RTMR3. It is refused, and so is a second event for a value the verifier reads (SPEC §5.8).
 */
function unambiguous(events: readonly DstackEvent[]): void {
  const runtime = events.filter((e) => e.imr === 3);
  const colon = runtime.find((e) => e.event.includes(":"));
  if (colon) throw new Error(`the RTMR3 event name ${JSON.stringify(colon.event)} contains a colon, so the log can be read in two ways`);
  for (const name of MEASURED_EVENTS)
    if (runtime.filter((e) => e.event === name).length > 1) throw new Error(`the log has more than one RTMR3 event named "${name}"`);
}

/** Decode and validate an event log (SPEC §5.8): an array; integer imr 0..3 and event_type 0..2^32-1; hex digest and payload; RTMR3 names without a colon; one event per measured value. */
export function decodeEventLog(value: unknown): DstackEvent[] {
  const list: unknown = typeof value === "string" ? JSON.parse(value) : value;
  if (!Array.isArray(list)) throw new Error("the event log is not a list");
  const events = list.map((item) => {
    const e = item as Partial<DstackEvent>;
    if (
      !Number.isInteger(e.imr) ||
      (e.imr as number) < 0 ||
      (e.imr as number) > 3 ||
      !Number.isInteger(e.event_type) ||
      (e.event_type as number) < 0 ||
      (e.event_type as number) > 0xffffffff ||
      typeof e.digest !== "string" ||
      !isHex(e.digest) ||
      typeof e.event !== "string" ||
      typeof e.event_payload !== "string" ||
      !isHex(e.event_payload)
    )
      throw new Error("an event in the log is malformed");
    return { imr: e.imr as number, event_type: e.event_type as number, digest: unhex(e.digest), event: e.event, event_payload: unhex(e.event_payload) };
  });
  unambiguous(events);
  return events;
}

/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each
 * runtime event. Every digest is recomputed; a logged digest that disagrees
 * is an error, never trusted.
 */
export function replayRtmr3(events: readonly DstackEvent[]): string {
  unambiguous(events);
  let rtmr: Uint8Array = new Uint8Array(48);
  for (const event of events) {
    if (event.imr !== 3) continue;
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
export const eventValue = (events: readonly DstackEvent[], name: string): string | undefined =>
  events.find((e) => e.imr === 3 && e.event === name)?.event_payload;

export const composeHashOf = (appCompose: string): string => toHex(sha256(utf8(appCompose)));
