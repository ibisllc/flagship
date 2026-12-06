import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalTunnelHelloV3, legacyPolicyState, tunnelBindingDigestHex, verifyHelloBinding, verifyTunnelHelloV3 } from "../src/index.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(__dirname, "../test-vectors/tunnel-hello-v3/vectors.json"), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

describe("hybrid tunnel hello (tunnelHelloV3.ts, pq-suites.md §36)", () => {
  it("the file is what the generator writes", () => {
    execFileSync("npx", ["tsx", resolve(ROOT, "tools/tunnel-hello-vectors.ts"), "--check"], { cwd: ROOT });
  });

  it("every vector gives its code", () => {
    for (const c of V.cases) {
      let got = "ok";
      try {
        const binding = verifyHelloBinding(c.bindingWire, { serverId: c.serverId, stkEd25519PubHex: c.stkPubHex, digestHex: c.digestHex, now: c.now });
        verifyTunnelHelloV3({
          hello: { serverId: c.serverId, nonce: unhex(c.nonceHex), issuedAt: c.issuedAt },
          envelope: { suite: c.suite, signature: c.signature },
          stkEd25519PubHex: c.stkPubHex,
          binding,
          policy: legacyPolicyState({ kind: "installation", id: V.serverId }),
          now: c.now,
        });
      } catch (e) {
        got = (e as { code?: string }).code ?? "error";
      }
      expect(got, c.name).toBe(c.expect);
    }
  });

  it("a hello with no binding on file is refused", () => {
    const c = V.cases[0];
    expect(() =>
      verifyTunnelHelloV3({
        hello: { serverId: c.serverId, nonce: unhex(c.nonceHex), issuedAt: c.issuedAt },
        envelope: { suite: c.suite, signature: c.signature },
        stkEd25519PubHex: c.stkPubHex,
        binding: null,
        policy: legacyPolicyState({ kind: "installation", id: V.serverId }),
        now: c.now,
      }),
    ).toThrow("hello-binding");
  });

  it("the committed digest is the SHA-256 of the ML-DSA key", () => {
    expect(tunnelBindingDigestHex(V.stk.mldsaPubHex)).toBe(V.digestHex);
    expect(() => tunnelBindingDigestHex("zz")).toThrow("hello-binding");
  });

  it("the canonical bytes are fixed", () => {
    const c = V.cases[0];
    expect(new TextDecoder().decode(canonicalTunnelHelloV3({ serverId: c.serverId, nonce: unhex(c.nonceHex), issuedAt: c.issuedAt }, c.stkPubHex))).toBe(V.canonical);
  });

  it("malformed fields never reach a signature", () => {
    const c = V.cases[0];
    expect(() => canonicalTunnelHelloV3({ serverId: "Bad Name", nonce: unhex(c.nonceHex), issuedAt: 1 }, c.stkPubHex)).toThrow("hello-malformed");
    expect(() => canonicalTunnelHelloV3({ serverId: c.serverId, nonce: new Uint8Array(31), issuedAt: 1 }, c.stkPubHex)).toThrow("hello-malformed");
    expect(() => canonicalTunnelHelloV3({ serverId: c.serverId, nonce: unhex(c.nonceHex), issuedAt: -1 }, c.stkPubHex)).toThrow("hello-malformed");
  });
});
