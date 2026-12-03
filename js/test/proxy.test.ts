import { describe, expect, it } from "vitest";
import { attestationProxy } from "../src/proxy.ts";

describe("attestation relay", () => {
  const seen: string[] = [];
  const relay = attestationProxy({
    prefix: "/a",
    fetch: async (input) => {
      const url = String(input);
      seen.push(url);
      if (url.endsWith("IntelSGXRootCA.der")) return new Response(new Uint8Array([1, 2, 255]));
      return new Response("{}", { headers: { "TCB-Info-Issuer-Chain": "chain", "set-cookie": "x=1", "content-type": "application/json" } });
    },
  });
  it("forwards only fixed Intel and NVIDIA paths, with Intel's issuer-chain headers", async () => {
    const r = (await relay(new Request("http://x/a/intel/tdx/certification/v4/tcb?fmspc=00806f050000")))!;
    expect(r.headers.get("tcb-info-issuer-chain")).toBe("chain");
    expect(r.headers.get("set-cookie")).toBeNull();
    expect(seen.at(-1)).toBe("https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000");
    expect(await relay(new Request("http://x/a/intel/../../etc/passwd"))).toBeNull();
    expect((await relay(new Request("http://x/a/intel/sgx/certification/v4/%2e%2e/x")))!.status).toBe(404);
    expect((await relay(new Request("http://x/a/intel/sgx/certification/v4/pckcert")))!.status).toBe(404);
    expect(await relay(new Request("http://x/other"))).toBeNull();
  });
  it("serves the root CA CRL in the hex form a PCCS uses", async () => {
    expect(await (await relay(new Request("http://x/a/intel/sgx/certification/v4/rootcacrl")))!.text()).toBe("0102ff");
  });
  it("relays NRAS posts and the JWKS", async () => {
    await relay(new Request("http://x/a/nvidia/attest", { method: "POST", body: "{}" }));
    expect(seen.at(-1)).toBe("https://nras.attestation.nvidia.com/v3/attest/gpu");
    await relay(new Request("http://x/a/nvidia/jwks"));
    expect(seen.at(-1)).toBe("https://nras.attestation.nvidia.com/.well-known/jwks.json");
  });
});
