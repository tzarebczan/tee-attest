export declare const TOOL_CALL_OPEN = "<tool_call>";
export declare const TOOL_CALL_CLOSE = "</tool_call>";
export declare const ACTION_OPEN = "```action";
export declare const ACTION_CLOSE = "\n```";
export type OpenAiToolCall = {
    readonly id: string;
    readonly type: "function";
    readonly function: {
        readonly name: string;
        readonly arguments: string;
    };
};
export type ParsedChunk = {
    readonly content: string;
    readonly toolCalls: ReadonlyArray<OpenAiToolCall>;
};
export declare const toolCallId: () => string;
/** Parses one block body; null when it is not a tool call (the caller keeps it as text). */
/**
 * Escapes raw line breaks and tabs inside JSON strings. A model writing a file
 * through an action puts the file's lines straight into the "content" string.
 */
export declare function escapeControlCharsInStrings(text: string): string;
/**
 * Every action in a block body: one object, several objects one after another, or an array
 * of them. Null unless each one parses to an action, so a block is never half-run.
 */
export declare function parseToolCallBlock(body: string): OpenAiToolCall[] | null;
export declare function parseToolCallBody(body: string): OpenAiToolCall | null;
/**
 * Incremental splitter: `push` returns the prose that is safe to show now and
 * any tool calls completed by this chunk. A block that does not parse comes
 * back as visible text, tags included, so a turn is never silently lost.
 */
export declare class ToolCallStreamParser {
    private pending;
    sawToolCall: boolean;
    push(text: string): ParsedChunk;
    /** End of stream: an unclosed block is parsed if it can be, otherwise returned as text. */
    flush(): ParsedChunk;
    /**
     * A block ends at the first closing delimiter after which its body parses, so a
     * file written through an action may contain ``` fences of its own. Until one
     * parses, the block waits for more text; at the end of the stream a block that
     * never parsed is returned as text up to its first delimiter.
     */
    private drain;
}
type HistoryMessage = {
    role: string;
    content: unknown;
    tool_calls?: unknown;
    [key: string]: unknown;
};
/**
 * Moves assistant `tool_calls` into the message text, in the same tagged form
 * the model writes, and drops the plaintext field. Tool results keep their role
 * and `tool_call_id`; their content is encrypted with every other message.
 */
export declare function renderToolHistory(messages: Array<HistoryMessage>): void;
export declare const TOOL_RESPONSE_OPEN = "<result>";
export declare const TOOL_RESPONSE_CLOSE = "</result>";
type ToolDefinition = {
    type?: string;
    function?: {
        name?: string;
        description?: string;
        parameters?: unknown;
    };
};
/** The tool list as instructions, so it travels encrypted instead of in the plaintext `tools` field. */
export declare function toolSystemPrompt(tools: ReadonlyArray<ToolDefinition>): string | null;
/**
 * Prepares a chat request for an encrypted channel: the tool list moves into a
 * system message, earlier calls into the assistant text, and tool results into
 * user messages, so no plaintext field carries any of them.
 */
export declare function renderToolRequest(payload: {
    messages: Array<HistoryMessage>;
    tools?: ReadonlyArray<ToolDefinition>;
    tool_choice?: unknown;
    parallel_tool_calls?: unknown;
}): void;
export {};
