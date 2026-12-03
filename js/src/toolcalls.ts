// Tool calling over an end-to-end encrypted channel. Ported from desk-v2 (itself
// from zstack tee-attest ToolCalls.ts).
//
// Behind Venice E2EE the provider cannot read the model's output, so it cannot
// turn the model's tool-call text into OpenAI `tool_calls`. The model writes
//
//   ```action
//   {"action": "read", "input": {"path": "src/index.ts"}}
//   ```
//
// inside its (encrypted) content. The format deliberately avoids looking like
// a tool call: asked for `<tool_call>` tags, DeepSeek V4 drifts into its native
// tool-call tokens, which the server strips and treats as the end of the reply.
// `<tool_call>` blocks are still accepted. After decryption, `ToolCallStreamParser`
// splits those blocks out of the text and returns them as OpenAI tool calls.
// On the way back, `renderToolHistory` writes earlier calls into the assistant
// message text, so they are encrypted with the rest of the content instead of
// travelling in the plaintext `tool_calls` field.

export const TOOL_CALL_OPEN = "<tool_call>";
export const TOOL_CALL_CLOSE = "</tool_call>";
export const ACTION_OPEN = "```action";
export const ACTION_CLOSE = "\n```";
const ACTION_TAG_OPEN = "<action>";
const ACTION_TAG_CLOSE = "</action>";
/** Block delimiters the parser recognises, the requested format first. */
const BLOCKS: ReadonlyArray<readonly [string, string]> = [
  [ACTION_OPEN, ACTION_CLOSE],
  [ACTION_TAG_OPEN, ACTION_TAG_CLOSE],
  [TOOL_CALL_OPEN, TOOL_CALL_CLOSE],
];

export type OpenAiToolCall = {
  readonly id: string;
  readonly type: "function";
  readonly function: { readonly name: string; readonly arguments: string };
};

export type ParsedChunk = {
  readonly content: string;
  readonly toolCalls: ReadonlyArray<OpenAiToolCall>;
};

export const toolCallId = (): string =>
  `call_${Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("")}`;

/** Parses one block body; null when it is not a tool call (the caller keeps it as text). */
/**
 * Escapes raw line breaks and tabs inside JSON strings. A model writing a file
 * through an action puts the file's lines straight into the "content" string.
 */
export function escapeControlCharsInStrings(text: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i]!;
    if (inString) {
      if (char === "\\") {
        out += char + (text[i + 1] ?? "");
        i++;
        continue;
      }
      if (char === '"') inString = false;
      out += char === "\n" ? "\\n" : char === "\r" ? "\\r" : char === "\t" ? "\\t" : char;
      continue;
    }
    if (char === '"') inString = true;
    out += char;
  }
  return out;
}

function parseLenient(text: string): unknown {
  const escaped = escapeControlCharsInStrings(text);
  // Models miscount the closing braces of nested objects: try one or two fewer, or one more.
  const variants = [
    text,
    escaped,
    ...[1, 2]
      .map((n) => escaped.replace(new RegExp(`\\}{${n}}\\s*$`), ""))
      .filter((v) => v !== escaped),
    `${escaped}}`,
  ];
  for (const candidate of variants) {
    try {
      return JSON.parse(candidate);
    } catch {
      // try the next form
    }
  }
  return undefined;
}

/**
 * Every action in a block body: one object, several objects one after another, or an array
 * of them. Null unless each one parses to an action, so a block is never half-run.
 */
export function parseToolCallBlock(body: string): OpenAiToolCall[] | null {
  const single = parseToolCallBody(body);
  if (single) return [single];
  const text = body.trim();
  if (text.startsWith("[")) {
    const value = parseLenient(text);
    if (Array.isArray(value) && value.length > 0) {
      const calls = value.map((item) => parseToolCallBody(JSON.stringify(item)));
      return calls.every((call) => call !== null) ? (calls as OpenAiToolCall[]) : null;
    }
  }
  const pieces = topLevelObjects(text);
  if (!pieces || pieces.length < 2) return null;
  const calls = pieces.map((piece) => parseToolCallBody(piece));
  return calls.every((call) => call !== null) ? (calls as OpenAiToolCall[]) : null;
}

/** Splits `{..}\n{..}` at top level, string-aware; null if anything but whitespace or commas sits between. */
function topLevelObjects(text: string): string[] | null {
  const pieces: string[] = [];
  let depth = 0;
  let inString = false;
  let start = -1;
  for (let i = 0; i < text.length; i++) {
    const char = text[i]!;
    if (inString) {
      if (char === "\\") i++;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') {
      if (depth === 0) return null;
      inString = true;
    } else if (char === "{") {
      if (depth === 0) start = i;
      depth++;
    } else if (char === "}") {
      depth--;
      if (depth < 0) return null;
      if (depth === 0) pieces.push(text.slice(start, i + 1));
    } else if (depth === 0 && !/[\s,]/.test(char)) return null;
  }
  return depth === 0 ? pieces : null;
}

export function parseToolCallBody(body: string): OpenAiToolCall | null {
  const text = body
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "");
  // The model sometimes fuses the fence and the object's start: ```action":"exec",...
  const value: unknown =
    parseLenient(text) ?? (/^"\s*:/.test(text) ? parseLenient(`{"action${text}`) : undefined);
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const fn =
    record.function && typeof record.function === "object"
      ? (record.function as Record<string, unknown>)
      : record;
  const name = fn.name ?? fn.action;
  if (typeof name !== "string" || name.length === 0) return null;
  // Arguments under any of the usual keys, or, failing that, the block's other top-level keys.
  const rest = Object.fromEntries(
    Object.entries(fn).filter(
      ([key]) => !["name", "action", "type", "id", "function"].includes(key),
    ),
  );
  const raw = fn.arguments ?? fn.input ?? fn.parameters ?? fn.args ?? rest;
  const args = typeof raw === "string" ? raw : JSON.stringify(raw);
  return { id: toolCallId(), type: "function", function: { name, arguments: args } };
}

/**
 * Incremental splitter: `push` returns the prose that is safe to show now and
 * any tool calls completed by this chunk. A block that does not parse comes
 * back as visible text, tags included, so a turn is never silently lost.
 */
export class ToolCallStreamParser {
  private pending = "";
  sawToolCall = false;

  push(text: string): ParsedChunk {
    this.pending += text;
    return this.drain(false);
  }

  /** End of stream: an unclosed block is parsed if it can be, otherwise returned as text. */
  flush(): ParsedChunk {
    return this.drain(true);
  }

  /**
   * A block ends at the first closing delimiter after which its body parses, so a
   * file written through an action may contain ``` fences of its own. Until one
   * parses, the block waits for more text; at the end of the stream a block that
   * never parsed is returned as text up to its first delimiter.
   */
  private drain(final: boolean): ParsedChunk {
    let content = "";
    const toolCalls: Array<OpenAiToolCall> = [];
    for (;;) {
      const found = BLOCKS.map(([open, close]) => ({ open, close, at: this.pending.indexOf(open) }))
        .filter((block) => block.at !== -1)
        .sort((a, b) => a.at - b.at)[0];
      if (!found) {
        // Hold back a tail that could be the start of an opening tag split across chunks.
        const keep = final ? 0 : partialTagLength(this.pending);
        content += this.pending.slice(0, this.pending.length - keep);
        this.pending = this.pending.slice(this.pending.length - keep);
        break;
      }
      content += this.pending.slice(0, found.at);
      this.pending = this.pending.slice(found.at);
      const bodyStart = found.open.length;
      let calls: OpenAiToolCall[] | null = null;
      let end = -1;
      for (
        let close = this.pending.indexOf(found.close, bodyStart);
        close !== -1;
        close = this.pending.indexOf(found.close, close + 1)
      ) {
        calls = parseToolCallBlock(this.pending.slice(bodyStart, close));
        if (calls) {
          end = close + found.close.length;
          break;
        }
      }
      if (calls) {
        toolCalls.push(...calls);
        this.sawToolCall = true;
        this.pending = this.pending.slice(end);
        continue;
      }
      if (!final) break;
      const firstClose = this.pending.indexOf(found.close, bodyStart);
      if (firstClose === -1) {
        const unclosed = parseToolCallBlock(this.pending.slice(bodyStart).replace(/`+\s*$/, ""));
        if (unclosed) {
          toolCalls.push(...unclosed);
          this.sawToolCall = true;
        } else {
          content += this.pending;
        }
        this.pending = "";
        break;
      }
      content += this.pending.slice(0, firstClose + found.close.length);
      this.pending = this.pending.slice(firstClose + found.close.length);
    }
    return { content: this.sawToolCall ? content.replace(/^\s+$/, "") : content, toolCalls };
  }
}

function partialTagLength(text: string): number {
  let keep = 0;
  for (const [open] of BLOCKS) {
    for (let length = Math.min(open.length - 1, text.length); length > keep; length--) {
      if (open.startsWith(text.slice(text.length - length))) {
        keep = length;
        break;
      }
    }
  }
  return keep;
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
export function renderToolHistory(messages: Array<HistoryMessage>): void {
  for (const message of messages) {
    if (
      message.role !== "assistant" ||
      !Array.isArray(message.tool_calls) ||
      message.tool_calls.length === 0
    )
      continue;
    const blocks = (
      message.tool_calls as Array<{ function?: { name?: string; arguments?: string } }>
    ).map((call) => {
      let args: unknown = call.function?.arguments ?? "{}";
      try {
        args = JSON.parse(String(args));
      } catch {
        // Keep a malformed argument string as the model produced it.
      }
      return `${ACTION_OPEN}\n${JSON.stringify({ action: call.function?.name ?? "", input: args })}${ACTION_CLOSE}`;
    });
    const text = typeof message.content === "string" ? message.content : "";
    message.content = [text, ...blocks].filter((part) => part.length > 0).join("\n");
    delete message.tool_calls;
  }
}

export const TOOL_RESPONSE_OPEN = "<result>";
export const TOOL_RESPONSE_CLOSE = "</result>";

type ToolDefinition = {
  type?: string;
  function?: { name?: string; description?: string; parameters?: unknown };
};

/** The tool list as instructions, so it travels encrypted instead of in the plaintext `tools` field. */
export function toolSystemPrompt(tools: ReadonlyArray<ToolDefinition>): string | null {
  const defined = tools.flatMap((tool) => (tool.function?.name ? [tool.function] : []));
  if (defined.length === 0) return null;
  return [
    "# Actions",
    "",
    "You act by writing action requests. Available actions, as JSON:",
    "",
    ...defined.map((fn) =>
      JSON.stringify({
        name: fn.name,
        description: fn.description ?? "",
        parameters: fn.parameters ?? { type: "object", properties: {} },
      }),
    ),
    "",
    "To request an action, write a fenced block like this and then stop writing:",
    "",
    ACTION_OPEN,
    '{"action": "<name>", "input": {<input as a JSON object>}}',
    "```",
    "",
    "You may write several blocks in one reply. Do not use any other syntax to act.",
    "Until your work is finished, every reply must contain at least one action block; a reply without one ends your turn.",
    `The results come back in the next user message as ${TOOL_RESPONSE_OPEN} blocks, in the order you wrote the requests.`,
  ].join("\n");
}

/**
 * Prepares a chat request for an encrypted channel: the tool list moves into a
 * system message, earlier calls into the assistant text, and tool results into
 * user messages, so no plaintext field carries any of them.
 */
export function renderToolRequest(payload: {
  messages: Array<HistoryMessage>;
  tools?: ReadonlyArray<ToolDefinition>;
  tool_choice?: unknown;
  parallel_tool_calls?: unknown;
}): void {
  const prompt = payload.tools ? toolSystemPrompt(payload.tools) : null;
  delete payload.tools;
  delete payload.tool_choice;
  delete payload.parallel_tool_calls;
  renderToolHistory(payload.messages);
  const rendered: Array<HistoryMessage> = [];
  for (const message of payload.messages) {
    if (message.role !== "tool") {
      rendered.push(message);
      continue;
    }
    const text =
      typeof message.content === "string"
        ? message.content
        : Array.isArray(message.content)
          ? (message.content as Array<{ text?: string }>).map((part) => part.text ?? "").join("\n")
          : "";
    const block = `${TOOL_RESPONSE_OPEN}\n${text}\n${TOOL_RESPONSE_CLOSE}`;
    const previous = rendered.at(-1);
    // Consecutive results share one user message, in call order.
    if (
      previous?.role === "user" &&
      previous.toolResults === true &&
      typeof previous.content === "string"
    )
      previous.content += `\n${block}`;
    else rendered.push({ role: "user", content: block, toolResults: true });
  }
  for (const message of rendered) delete message.toolResults;
  if (prompt) {
    const system = rendered.find((message) => message.role === "system");
    if (system)
      system.content = `${typeof system.content === "string" ? system.content : ""}\n\n${prompt}`;
    else rendered.unshift({ role: "system", content: prompt });
  }
  payload.messages.splice(0, payload.messages.length, ...rendered);
}
