/** RFC 9266: the registered label of the `tls-exporter` channel binding, used with an empty context and 32 bytes of output. */
export declare const CHANNEL_BINDING_LABEL = "EXPORTER-Channel-Binding";
export declare const CHANNEL_BINDING_LENGTH = 32;
/** The domain of the `channel/v1` report-data rule. */
export declare const CHANNEL_V1_DOMAIN = "tee-attest/channel/v1";
export type SuiteHash = "sha256" | "sha384";
/** RFC 8446 §7.1: `HKDF-Expand-Label(Secret, Label, Context, Length)`. Throws a plain Error with the reason. */
export declare function hkdfExpandLabel(hash: SuiteHash, secret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array;
/**
 * RFC 8446 §7.5: `TLS-Exporter(label, context_value, key_length)` from the connection's
 * exporter master secret. `hash` is the cipher suite's.
 */
export declare function tls13ExporterBytes(hash: SuiteHash, exporterMasterSecret: Uint8Array, label: string, context: Uint8Array, length: number): Uint8Array;
