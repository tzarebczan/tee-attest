import { type HardwareEvidence, type HardwareFacts, type Inspection } from "./hardware.ts";
import { type Host } from "./model.ts";
export declare const INTEL_PCS_URL = "https://api.trustedservices.intel.com";
export declare const INTEL_ROOT_CRL_URL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
export declare function inspect(evidence: HardwareEvidence): Inspection;
export declare function verify(evidence: HardwareEvidence, host: Host): HardwareFacts;
