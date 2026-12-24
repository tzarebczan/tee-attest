import { type HardwareEvidence, type HardwareFacts, type Inspection } from "./hardware.ts";
import { type Host } from "./model.ts";
export declare const REPORT_LEN = 1184;
export declare const KDS_URL = "https://kdsintf.amd.com";
export declare const POLICY_MIGRATE_MA: bigint;
export declare const POLICY_DEBUG: bigint;
export declare const POLICY_SINGLE_SOCKET: bigint;
export declare function inspect(evidence: HardwareEvidence): Inspection;
export declare function verify(evidence: HardwareEvidence, host: Host): Promise<HardwareFacts>;
/**
 * The certificates of an SEV-SNP certificate table (the extended report's second blob): 24-byte
 * entries of GUID, offset and length, ended by a zero GUID. Throws VerifyError when it cannot be read.
 */
export declare function certTable(table: Uint8Array): Uint8Array[];
