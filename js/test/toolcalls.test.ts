import assert from "node:assert/strict";
import { test } from "vitest";
import { renderToolHistory, ToolCallStreamParser } from "../src/toolcalls.ts";

const call = '<tool_call>\n{"name": "read", "arguments": {"path": "src/index.ts"}}\n</tool_call>';

test("a tool call split across chunks becomes one call, prose passes through", () => {
	const parser = new ToolCallStreamParser();
	const pieces = ["Let me look.\n\n<tool", "_call>\n{\"name\": \"read\", ", "\"arguments\": {\"path\": \"src/index.ts\"}}\n</tool_", "call>"];
	const out = pieces.map((piece) => parser.push(piece));
	const tail = parser.flush();
	assert.equal(out.map((o) => o.content).join("") + tail.content, "Let me look.\n\n");
	const calls = out.flatMap((o) => o.toolCalls);
	assert.equal(calls.length, 1);
	assert.equal(calls[0]!.function.name, "read");
	assert.deepEqual(JSON.parse(calls[0]!.function.arguments), { path: "src/index.ts" });
	assert.match(calls[0]!.id, /^call_[0-9a-f]{24}$/);
	assert.equal(parser.sawToolCall, true);
});

test("a block that is not a call stays visible, and prose without calls is untouched", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push("Use <tool_call>not json</tool_call> carefully. a < b");
	const tail = parser.flush();
	assert.equal(out.content + tail.content, "Use <tool_call>not json</tool_call> carefully. a < b");
	assert.equal(out.toolCalls.length, 0);
	assert.equal(parser.sawToolCall, false);
});

test("an unclosed block at the end of the stream is still parsed", () => {
	const parser = new ToolCallStreamParser();
	parser.push('<tool_call>{"name":"list","arguments":{"path":"."}}');
	const tail = parser.flush();
	assert.equal(tail.toolCalls.length, 1);
	assert.equal(tail.toolCalls[0]!.function.name, "list");
});

test("OpenAI-shaped and string arguments are accepted", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push('<tool_call>{"function":{"name":"grep","arguments":"{\\"q\\":\\"x\\"}"}}</tool_call><tool_call>```json\n{"name":"ls","parameters":{}}\n```</tool_call>');
	assert.deepEqual(out.toolCalls.map((c) => [c.function.name, c.function.arguments]), [["grep", '{"q":"x"}'], ["ls", "{}"]]);
});

test("earlier tool calls move into the assistant text and the plaintext field is dropped", () => {
	const messages: Array<{ role: string; content: unknown; tool_calls?: unknown; tool_call_id?: string }> = [
		{ role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "read", arguments: '{"path":"a.ts"}' } }] },
		{ role: "tool", content: "file text", tool_call_id: "call_1" },
	];
	renderToolHistory(messages);
	assert.equal(messages[0]!.tool_calls, undefined);
	assert.equal(messages[0]!.content, '```action\n{"action":"read","input":{"path":"a.ts"}}\n```');
	assert.equal(messages[1]!.tool_call_id, "call_1");
});

test("a request carries tools, calls and results only inside messages", async () => {
	const { renderToolRequest } = await import("../src/toolcalls.ts");
	const payload: Parameters<typeof renderToolRequest>[0] = {
		tools: [{ type: "function", function: { name: "read", description: "Read a file", parameters: { type: "object" } } }],
		tool_choice: "auto",
		messages: [
			{ role: "system", content: "Audit." },
			{ role: "user", content: "go" },
			{ role: "assistant", content: null, tool_calls: [
				{ id: "a", type: "function", function: { name: "read", arguments: '{"path":"x"}' } },
				{ id: "b", type: "function", function: { name: "read", arguments: '{"path":"y"}' } },
			] },
			{ role: "tool", tool_call_id: "a", content: "X" },
			{ role: "tool", tool_call_id: "b", content: "Y" },
		],
	};
	renderToolRequest(payload);
	assert.equal(payload.tools, undefined);
	assert.equal(payload.tool_choice, undefined);
	assert.match(payload.messages[0]!.content as string, /^Audit\.\n\n# Actions[\s\S]*"name":"read"/);
	assert.deepEqual(payload.messages.map((m) => m.role), ["system", "user", "assistant", "user"]);
	assert.equal(payload.messages[3]!.content, "<result>\nX\n</result>\n<result>\nY\n</result>");
	assert.ok(payload.messages.every((m) => m.tool_calls === undefined && m.tool_call_id === undefined));
});

test("fenced action blocks, split across chunks and several per reply, become calls", () => {
	const parser = new ToolCallStreamParser();
	const reply = 'Surveying.\n\n```action\n{"action": "list", "input": {"path": "."}}\n```\n\n```action\n{"action": "read", "input": {"path": "runs"}}\n```';
	const out = [reply.slice(0, 15), reply.slice(15, 40), reply.slice(40, 77), reply.slice(77)].map((piece) => parser.push(piece));
	const tail = parser.flush();
	const calls = [...out.flatMap((o) => o.toolCalls), ...tail.toolCalls];
	assert.deepEqual(calls.map((c) => [c.function.name, JSON.parse(c.function.arguments)]), [["list", { path: "." }], ["read", { path: "runs" }]]);
	assert.equal(out.map((o) => o.content).join("") + tail.content, "Surveying.\n\n");
});

test("a broken trailing action block is kept as text, not dropped", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push('```action\n{"action": "list", "input": {}}\n```\n\n```action": "list", "input":');
	const tail = parser.flush();
	assert.equal(out.toolCalls.length, 1);
	assert.equal(tail.toolCalls.length, 0);
	assert.match(out.content + tail.content, /```action": "list", "input":$/);
});

test("an <action> block and top-level arguments are accepted too", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push('<action>\n{"action":"exec","command":"ls -la"}\n</action>');
	assert.equal(out.toolCalls.length, 1);
	assert.equal(out.toolCalls[0]!.function.name, "exec");
	assert.deepEqual(JSON.parse(out.toolCalls[0]!.function.arguments), { command: "ls -la" });
});

test("a fence fused with the object start is repaired", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push('```action":"exec","input":{"command":"ls"}}\n```');
	assert.equal(out.toolCalls.length, 1);
	assert.deepEqual(JSON.parse(out.toolCalls[0]!.function.arguments), { command: "ls" });
});

test("a write whose content has raw newlines and its own code fences is one call", () => {
	const parser = new ToolCallStreamParser();
	const body = '```action\n{"action":"write","path":"IDEAS.md","content":"# Ideas\nSee:\n```ts\nconst x = 1\n```\nend"}\n```';
	const out = [body.slice(0, 50), body.slice(50, 90), body.slice(90)].map((piece) => parser.push(piece));
	const tail = parser.flush();
	const calls = [...out.flatMap((o) => o.toolCalls), ...tail.toolCalls];
	assert.equal(calls.length, 1);
	const args = JSON.parse(calls[0]!.function.arguments);
	assert.equal(args.path, "IDEAS.md");
	assert.equal(args.content, "# Ideas\nSee:\n```ts\nconst x = 1\n```\nend");
});

test("one closing brace too many or too few is tolerated", () => {
	for (const body of ['```action\n{"action":"write","path":"a","content":"x"}}\n```', '```action\n{"action":"exec","input":{"command":"ls"}\n```']) {
		const parser = new ToolCallStreamParser();
		const out = parser.push(body);
		const tail = parser.flush();
		assert.equal(out.toolCalls.length + tail.toolCalls.length, 1, body);
	}
});

test("one block with several actions, as lines or as an array, runs them all", () => {
	for (const body of [
		'```action\n{"action": "read", "input": {"path": "a"}}\n{"action": "read", "input": {"path": "b"}}\n{"action": "exec", "input": {"command": "echo \'}\'"}}\n```',
		'```action\n[{"action": "read", "input": {"path": "a"}}, {"action": "read", "input": {"path": "b"}}, {"action": "exec", "input": {"command": "ls"}}]\n```',
	]) {
		const parser = new ToolCallStreamParser();
		const calls = [...parser.push(body).toolCalls, ...parser.flush().toolCalls];
		assert.deepEqual(calls.map((c) => c.function.name), ["read", "read", "exec"], body);
	}
});

test("a block whose second object is not an action runs none of it", () => {
	const parser = new ToolCallStreamParser();
	const out = parser.push('```action\n{"action": "read", "input": {"path": "a"}}\n{"note": "x"}\n```');
	const tail = parser.flush();
	assert.equal(out.toolCalls.length + tail.toolCalls.length, 0);
});
