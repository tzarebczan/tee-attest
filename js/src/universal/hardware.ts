// Layer 1: what a hardware verifier is given and what it says (UNIVERSAL §4).

import type { Json } from "./json.ts";
import type { SnpTcb } from "./model.ts";

export type HardwareKind = "tdx" | "sev-snp" | "nitro";

export const HARDWARE_KINDS: readonly HardwareKind[] = ["tdx", "sev-snp", "nitro"];

export interface HardwareEvidence {
  kind: HardwareKind;
  /** The quote, report or document. */
  body: Uint8Array;
  /** SEV-SNP: the certificates that came with the report or the request, DER, any order. */
  certs: Uint8Array[];
  /** TDX: Intel's collateral, when the request carries it. */
  collateral?: Json;
  /** SEV-SNP: the product the evidence names, used only to say what to fetch. */
  productHint?: string;
}

/**
 * Why hardware evidence was not verified. `rejected`: the vendor's check failed, which is a
 * verdict. `unavailable`: collateral is missing, and `needs` says what to fetch. `malformed`:
 * the evidence cannot be read.
 */
export class HardwareError extends Error {
  readonly kind: "rejected" | "unavailable" | "malformed";
  readonly needs: unknown[];
  constructor(kind: "rejected" | "unavailable" | "malformed", message: string, needs: unknown[] = []) {
    super(message);
    this.kind = kind;
    this.needs = needs;
  }
}

export const rejected = (why: string): HardwareError => new HardwareError("rejected", why);
export const malformed = (why: string): HardwareError => new HardwareError("malformed", why);
export const unavailable = (message: string, needs: unknown[]): HardwareError => new HardwareError("unavailable", message, needs);

export type Details =
  | { kind: "tdx"; tcbStatus: string; advisoryIds: string[]; tcbEvaluationDataNumber?: number; mrConfigId: Uint8Array; rtmr3: Uint8Array }
  | { kind: "snp"; reportedTcb: SnpTcb; policy: bigint; vmpl: number; guestSvn: number; product: string; signer: "vcek" | "vlek" }
  | { kind: "nitro"; nonce?: Uint8Array; publicKey?: Uint8Array; userData?: Uint8Array; timestampMs: bigint };

/** What verified hardware evidence says. Nothing here exists unless the vendor's signature held. */
export interface HardwareFacts {
  reportData: Uint8Array;
  debug: boolean;
  details: Details;
  measurements: Record<string, string>;
  facts: Record<string, unknown>;
  customAnchors: boolean;
}

/** What evidence says before anything is verified, and what a verification still needs. */
export interface Inspection {
  summary: Record<string, unknown>;
  needs: unknown[];
}
