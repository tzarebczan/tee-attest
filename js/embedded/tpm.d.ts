/** Generated sibling embeds the Rust engine; it never accepts a module from the caller. */
export function load(): Promise<{ callBytes(op: string, input: Uint8Array): string }>;
