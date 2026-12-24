import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decodeEventLog, replayRtmr3 } from "../src/dstack.ts";
import { DEFAULT_POLICY, type RawReport, verifyEnclave } from "../src/enclave.ts";
import { fromHex } from "../src/hex.ts";
import type { Verifiers } from "../src/verifiers.ts";
import { fakeEnclave, stubVerifiers } from "./fake.ts";

const load = (name: string) => JSON.parse(readFileSync(new URL(`../../spec/vectors/${name}`, import.meta.url), "utf8"));

// biome-ignore lint: vector JSON
const fromFacts = (f: Record<string, any>): Verifiers => ({
  tdxQuote: async () => ({
    tcbStatus: f.tcb_status,
    advisoryIds: f.advisory_ids,
    debugEnabled: f.debug_enabled,
    reportData: fromHex(f.report_data),
    mrTd: fromHex(f.mr_td),
    mrConfigId: fromHex(f.mr_config_id),
    rtMr3: fromHex(f.rt_mr3),
  }),
  gpuEvidence: async (payload, nonce) => ({ pass: JSON.parse(payload).nonce === nonce, detail: "stub" }),
});

describe.each(["live-venice.json", "live-near.json"])("recorded evidence %s", (file) => {
  const vector = load(file);
  for (const c of vector.cases) {
    it(`passes every check for the ${c.role} enclave`, async () => {
      const e = await verifyEnclave(c.report, { role: c.role, nonce: vector.nonce }, fromFacts(c.quote_facts));
      expect(e.checks.filter((x) => !x.ok)).toEqual([]);
      expect(e.measurements.composeHash).toBe(c.expected.compose_hash);
    });
    it(`fails the nonce check for the ${c.role} enclave under another nonce`, async () => {
      const e = await verifyEnclave(c.report, { role: c.role, nonce: "00".repeat(32) }, fromFacts(c.quote_facts));
      expect(e.ok).toBe(false);
      expect(e.checks.find((x) => x.name === "nonce")?.ok).toBe(false);
    });
    it(`fails rtmr3 for the ${c.role} enclave when the log is edited`, async () => {
      const report = structuredClone(c.report) as RawReport & { info: { tcb_info: { event_log: unknown } } };
      type Event = { imr: number; event: string; event_payload: string; digest: string };
      const raw = report.event_log ?? report.info.tcb_info.event_log;
      const log = (typeof raw === "string" ? JSON.parse(raw) : raw) as Event[];
      const target = log.find((e) => e.imr === 3 && e.event === "compose-hash")!;
      target.event_payload = "00".repeat(32);
      target.digest = "";
      if (report.event_log !== undefined) report.event_log = log;
      else report.info.tcb_info.event_log = log;
      const e = await verifyEnclave(report, { role: c.role, nonce: vector.nonce }, fromFacts(c.quote_facts));
      expect(e.checks.find((x) => x.name === "rtmr3")?.ok).toBe(false);
    });
    it(`fails rtmr3 for the ${c.role} enclave when an event is relabelled without changing RTMR3`, async () => {
      const report = structuredClone(c.report) as RawReport & { info: { tcb_info: { event_log: unknown } } };
      type Event = { imr: number; event: string; event_payload: string; digest: string };
      const raw = report.event_log ?? report.info.tcb_info.event_log;
      const log = (typeof raw === "string" ? JSON.parse(raw) : raw) as Event[];
      // An event is hashed as type ":" name ":" payload. The key-provider payload is JSON text:
      // cut at its first colon, the same bytes read as a longer name and a shorter payload.
      const target = log.find((e) => e.imr === 3 && e.event === "key-provider")!;
      const payload = Buffer.from(target.event_payload, "hex");
      const at = payload.indexOf(0x3a);
      expect(at).toBeGreaterThan(0);
      const relabelled = { event: `${target.event}:${payload.subarray(0, at).toString("utf8")}`, event_payload: payload.subarray(at + 1).toString("hex") };
      expect(replayRtmr3(decodeEventLog(log))).toBe(c.expected.rtmr3);
      // The digest does not see the cut: both readings extend RTMR3 with the same value.
      const digest = (name: string, payloadHex: string) => createHash("sha384").update(Buffer.from([1, 0, 0, 8])).update(`:${name}:`).update(Buffer.from(payloadHex, "hex")).digest("hex");
      expect(digest(relabelled.event, relabelled.event_payload)).toBe(digest(target.event, target.event_payload));
      Object.assign(target, relabelled);
      expect(() => decodeEventLog(log)).toThrow(/colon/);
      if (report.event_log !== undefined) report.event_log = log;
      else report.info.tcb_info.event_log = log;
      const e = await verifyEnclave(report, { role: c.role, nonce: vector.nonce }, fromFacts(c.quote_facts));
      expect(e.ok).toBe(false);
      expect(e.checks.find((x) => x.name === "rtmr3")?.ok).toBe(false);
      expect(e.checks.find((x) => x.name === "compose")?.ok).toBe(false);
    });
  }
});

describe("an event log that can be read in two ways", () => {
  const event = (name: string, payload: string) => ({ imr: 3, event_type: 0x08000001, digest: "", event: name, event_payload: payload });
  it("is refused when two events carry one measured value", () => {
    for (const name of ["app-id", "compose-hash", "os-image-hash"]) expect(() => decodeEventLog([event(name, "aa"), event(name, "bb")])).toThrow(/more than one/);
    expect(decodeEventLog([event("instance-id", "aa"), event("instance-id", "bb")])).toHaveLength(2);
  });
  it("is refused when an RTMR3 event name has a colon, and only then", () => {
    expect(() => decodeEventLog([event("app-id:", "aa")])).toThrow(/colon/);
    expect(() => replayRtmr3([event("app-id:", "aa")])).toThrow(/colon/);
    // The firmware's registers are not replayed from names: their events are left alone.
    expect(decodeEventLog([{ ...event("a:b", "aa"), imr: 0 }])).toHaveLength(1);
  });
});

describe("checks on a fake enclave", () => {
  const nonce = "ab".repeat(32);
  it("passes", async () => {
    const enclave = fakeEnclave();
    const e = await verifyEnclave(enclave.report(nonce), { role: "model", nonce }, stubVerifiers());
    expect(e.checks.filter((x) => !x.ok)).toEqual([]);
    expect(e.ok).toBe(true);
    expect(e.signingPublicKey).toBe(enclave.publicKey);
  });
  it("refuses a swapped encryption key (relay keeps the quote, substitutes its key)", async () => {
    const report = fakeEnclave().report(nonce);
    report.signing_public_key = fakeEnclave().publicKey;
    const e = await verifyEnclave(report, { role: "model", nonce }, stubVerifiers());
    expect(e.checks.find((x) => x.name === "key-binding")?.ok).toBe(false);
    expect(e.ok).toBe(false);
  });
  it("refuses debug enclaves and stale TCB", async () => {
    const enclave = fakeEnclave();
    const debug = await verifyEnclave(enclave.report(nonce, { debug: true }), { role: "model", nonce }, stubVerifiers());
    expect(debug.checks.find((x) => x.name === "no-debug")?.ok).toBe(false);
    const old = await verifyEnclave(enclave.report(nonce, { tcbStatus: "OutOfDate" }), { role: "model", nonce }, stubVerifiers());
    expect(old.ok).toBe(false);
    const allowed = await verifyEnclave(enclave.report(nonce, { tcbStatus: "OutOfDate" }), { role: "model", nonce }, stubVerifiers(), { ...DEFAULT_POLICY, allowedTcbStatuses: ["UpToDate", "OutOfDate"] });
    expect(allowed.ok).toBe(true);
  });
  it("requires GPU evidence unless the policy says otherwise, and can mark a check optional", async () => {
    const report = fakeEnclave().report(nonce);
    report.nvidia_payload = null;
    expect((await verifyEnclave(report, { role: "model", nonce }, stubVerifiers())).ok).toBe(false);
    expect((await verifyEnclave(report, { role: "model", nonce }, stubVerifiers(), { ...DEFAULT_POLICY, requireGpu: false })).ok).toBe(true);
    const optional = await verifyEnclave(report, { role: "model", nonce }, stubVerifiers(), { ...DEFAULT_POLICY, optionalChecks: ["gpu"] });
    expect(optional.ok).toBe(true);
    expect(optional.checks.find((x) => x.name === "gpu")).toMatchObject({ ok: false, optional: true });
  });
  it("treats a bad quote as a failed check, unreachable collateral as an error", async () => {
    const report = fakeEnclave().report(nonce);
    const bad = await verifyEnclave(report, { role: "model", nonce }, stubVerifiers({ tdxQuote: async () => { throw new Error("bad signature"); } }));
    expect(bad.checks).toEqual([expect.objectContaining({ name: "quote", ok: false })]);
    await expect(
      verifyEnclave(report, { role: "model", nonce }, stubVerifiers({ tdxQuote: async () => { throw Object.assign(new Error("down"), { code: "verifier_unavailable" }); } })),
    ).rejects.toThrow("down");
  });
});
