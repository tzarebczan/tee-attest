import { type HardwareEvidence, type HardwareFacts, type Inspection } from "./hardware.ts";
import type { Host } from "./model.ts";
export declare function inspect(evidence: HardwareEvidence): Inspection;
export declare function verify(evidence: HardwareEvidence, host: Host): Promise<HardwareFacts>;
