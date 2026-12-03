// Reading an OpenAI-style SSE reply exactly once, with one parser, and writing
// every event out again in one plain form, so what a caller is handed is what
// was checked. Ported from desk-v2's reply-check.ts.
import { createParser } from "eventsource-parser";
import { TeeError } from "./errors.js";
const malformed = (why) => new TeeError("reply_unsealed", `The reply was refused: ${why}`);
export function topId(value) {
    const id = value?.id;
    return typeof value === "object" && value !== null && typeof id === "string" ? id : null;
}
/** Reads a reply stream into events as text arrives. Refuses data that is not JSON, anything after the end, and events naming different replies. */
export class ReplyReader {
    #parser;
    #events = [];
    #ended = false;
    #id = null;
    constructor() {
        this.#parser = createParser({ onEvent: ({ data }) => this.#take(data) });
    }
    #take(data) {
        if (this.#ended)
            throw malformed("it went on after its end.");
        if (data === "[DONE]") {
            this.#ended = true;
            this.#events.push({ done: true });
            return;
        }
        let value;
        try {
            value = JSON.parse(data);
        }
        catch {
            throw malformed("a part of it is not JSON.");
        }
        const id = topId(value);
        if (id !== null) {
            if (this.#id !== null && id !== this.#id)
                throw malformed("its parts name different replies.");
            this.#id = id;
        }
        this.#events.push({ done: false, value });
    }
    feed(text) {
        if (text)
            this.#parser.feed(text);
        return this.#events.splice(0);
    }
    get id() {
        return this.#id;
    }
}
export function readReply(text) {
    const reader = new ReplyReader();
    const events = reader.feed(text.endsWith("\n\n") ? text : `${text}\n\n`);
    return { events, id: reader.id };
}
export const canonical = (event) => (event.done ? "data: [DONE]\n\n" : `data: ${JSON.stringify(event.value)}\n\n`);
/** Whether a value asks for a tool anywhere in it. Too deep to look through is taken to ask. */
export function asksForTool(value, depth = 0) {
    if (typeof value !== "object" || value === null)
        return false;
    if (depth > 32)
        return true;
    if (Array.isArray(value))
        return value.some((item) => asksForTool(item, depth + 1));
    for (const [key, inner] of Object.entries(value)) {
        if ((key === "tool_calls" || key === "function_call") && inner != null && !(Array.isArray(inner) && inner.length === 0))
            return true;
        if (asksForTool(inner, depth + 1))
            return true;
    }
    return false;
}
export const replyActs = (events) => events.some((e) => !e.done && asksForTool(e.value));
//# sourceMappingURL=sse.js.map