export type ReplyEvent = {
    done: true;
} | {
    done: false;
    value: unknown;
};
export declare function topId(value: unknown): string | null;
/** Reads a reply stream into events as text arrives. Refuses data that is not JSON, anything after the end, and events naming different replies. */
export declare class ReplyReader {
    #private;
    constructor();
    feed(text: string): ReplyEvent[];
    get id(): string | null;
}
export declare function readReply(text: string): {
    events: ReplyEvent[];
    id: string | null;
};
export declare const canonical: (event: ReplyEvent) => string;
/** Whether a value asks for a tool anywhere in it. Too deep to look through is taken to ask. */
export declare function asksForTool(value: unknown, depth?: number): boolean;
export declare const replyActs: (events: ReplyEvent[]) => boolean;
