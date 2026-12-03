export declare function attestationProxy(options?: {
    prefix?: string;
    fetch?: typeof globalThis.fetch;
}): (request: Request) => Promise<Response | null>;
