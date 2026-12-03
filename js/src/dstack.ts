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

export function decodeEventLog(value: unknown): DstackEvent[] {
  const list: unknown = typeof value === "string" ? JSON.parse(value) : value;
  if (!Array.isArray(list)) throw new Error("the event log is not a list");
  return list.map((item) => {
    const e = item as Partial<DstackEvent>;
    if (
      typeof e.imr !== "number" ||
      typeof e.event_type !== "number" ||
      typeof e.digest !== "string" ||
      typeof e.event !== "string" ||
      typeof e.event_payload !== "string"
    )
      throw new Error("an event in the log is malformed");
    return e as DstackEvent;
  });
}

/**
 * dstack extends RTMR3 with sha384(type_le32 ":" name ":" payload) for each
 * runtime event. Every digest is recomputed; a logged digest that disagrees
 * is an error, never trusted.
 */
export function replayRtmr3(events: readonly DstackEvent[]): string {
  let rtmr: Uint8Array = new Uint8Array(48);
  for (const event of events) {
    if (event.imr !== 3) continue;
    const type = new Uint8Array(4);
    new DataView(type.buffer).setUint32(0, event.event_type >>> 0, true);
    const computed = sha384(concat(type, utf8(":"), utf8(event.event), utf8(":"), fromHex(event.event_payload)));
    if (event.digest && event.digest.toLowerCase() !== toHex(computed))
      throw new Error(`event log digest mismatch for RTMR3 event "${event.event}"`);
    rtmr = sha384(concat(rtmr, computed));
  }
  return toHex(rtmr);
}

/** The value of a named RTMR3 event, e.g. "compose-hash", "os-image-hash", "app-id". */
export const eventValue = (events: readonly DstackEvent[], name: string): string | undefined =>
  events.find((e) => e.imr === 3 && e.event === name)?.event_payload;

export const composeHashOf = (appCompose: string): string => toHex(sha256(utf8(appCompose)));
