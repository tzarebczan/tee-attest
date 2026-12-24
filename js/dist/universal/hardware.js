// Layer 1: what a hardware verifier is given and what it says (UNIVERSAL §4).
export const HARDWARE_KINDS = ["tdx", "sev-snp", "nitro"];
/**
 * Why hardware evidence was not verified. `rejected`: the vendor's check failed, which is a
 * verdict. `unavailable`: collateral is missing, and `needs` says what to fetch. `malformed`:
 * the evidence cannot be read.
 */
export class HardwareError extends Error {
    kind;
    needs;
    constructor(kind, message, needs = []) {
        super(message);
        this.kind = kind;
        this.needs = needs;
    }
}
export const rejected = (why) => new HardwareError("rejected", why);
export const malformed = (why) => new HardwareError("malformed", why);
export const unavailable = (message, needs) => new HardwareError("unavailable", message, needs);
//# sourceMappingURL=hardware.js.map