// Reading an OpenAI-style SSE reply exactly once, with one parser, and writing
// every event out again in one plain form, so what a caller is handed is what
// was checked. Ported from desk-v2's reply-check.ts.

import { createParser, type EventSourceParser } from "eventsource-parser";
import { TeeError } from "./errors.ts";

export type ReplyEvent = { done: true } | { done: false; value: unknown };

const malformed = (why: string) => new TeeError("reply_unsealed", `The reply was refused: ${why}`);

export function topId(value: unknown): string | null {
  const id = (value as { id?: unknown } | null)?.id;
  return typeof value === "object" && value !== null && typeof id === "string" ? id : null;
}

/** Reads a reply stream into events as text arrives. Refuses data that is not JSON, anything after the end, and events naming different replies. */
export class ReplyReader {
  #parser: EventSourceParser;
  #events: ReplyEvent[] = [];
  #ended = false;
  #id: string | null = null;

  constructor() {
    this.#parser = createParser({ onEvent: ({ data }) => this.#take(data) });
  }

  #take(data: string): void {
    if (this.#ended) throw malformed("it went on after its end.");
    if (data === "[DONE]") {
      this.#ended = true;
      this.#events.push({ done: true });
      return;
    }
    let value: unknown;
    try {
      value = JSON.parse(data);
    } catch {
      throw malformed("a part of it is not JSON.");
    }
    const id = topId(value);
    if (id !== null) {
      if (this.#id !== null && id !== this.#id) throw malformed("its parts name different replies.");
      this.#id = id;
    }
    this.#events.push({ done: false, value });
  }

  feed(text: string): ReplyEvent[] {
    if (text) this.#parser.feed(text);
    return this.#events.splice(0);
  }

  get id(): string | null {
    return this.#id;
  }
}

export function readReply(text: string): { events: ReplyEvent[]; id: string | null } {
  const reader = new ReplyReader();
  const events = reader.feed(text.endsWith("\n\n") ? text : `${text}\n\n`);
  return { events, id: reader.id };
}

export const canonical = (event: ReplyEvent): string => (event.done ? "data: [DONE]\n\n" : `data: ${JSON.stringify(event.value)}\n\n`);

/** Whether a value asks for a tool anywhere in it. Too deep to look through is taken to ask. */
export function asksForTool(value: unknown, depth = 0): boolean {
  if (typeof value !== "object" || value === null) return false;
  if (depth > 32) return true;
  if (Array.isArray(value)) return value.some((item) => asksForTool(item, depth + 1));
  for (const [key, inner] of Object.entries(value)) {
    if ((key === "tool_calls" || key === "function_call") && inner != null && !(Array.isArray(inner) && inner.length === 0)) return true;
    if (asksForTool(inner, depth + 1)) return true;
  }
  return false;
}

export const replyActs = (events: ReplyEvent[]): boolean => events.some((e) => !e.done && asksForTool(e.value));
