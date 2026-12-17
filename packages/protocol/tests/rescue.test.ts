import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  RESCUE_HELLO_TTL_MS,
  checkRescueHello,
  parseRescueExchange,
  rescueHelloFromBody,
  rescueDiscoveryId,
  rescueHelloCanonicalBytes,
  rescueHelloDigest,
  signRescueHello,
  verifyRescueHello,
  type RescueExchange,
} from "../src/rescue.js";
import { hex } from "../src/canonicalBase.js";
import { hybridSign } from "../src/pqHybrid.js";
import { rescueHistoryBytes, TAG_RESCUE_HISTORY } from "../src/rescue.js";
import { deriveSTK, deriveSWK } from "../src/keys.js";
import { OPS } from "../src/commandOps.js";

const V = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../test-vectors/rescue/vectors.json"), "utf8")) as {
  umkSeedHex: string;
  cases: Array<RescueExchange & { stkPub: string; helloCanonical: string; helloSignature: string; helloDigest: string; discoveryId: string }>;
  invalid: RescueExchange[];
};
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const umk = { seed: fromHex(V.umkSeedHex) };

describe("rescue vectors (test-vectors/rescue/vectors.json)", () => {
  it.each(V.cases.map((c, i) => [i, c] as const))("case #%i", (_i, c) => {
    const x: RescueExchange = { serverDomain: c.serverDomain, clientNonce: c.clientNonce, boxNonce: c.boxNonce, certSha256: c.certSha256, issuedAt: c.issuedAt };
    const stk = deriveSTK(deriveSWK(umk, c.serverDomain));
    expect(hex(stk.publicKey)).toBe(c.stkPub);
    expect(new TextDecoder().decode(rescueHelloCanonicalBytes(x))).toBe(c.helloCanonical);
    expect(hex(signRescueHello(x, stk))).toBe(c.helloSignature);
    expect(verifyRescueHello(x, fromHex(c.helloSignature), stk.publicKey)).toBe(true);
    expect(rescueDiscoveryId(stk.publicKey, c.serverDomain)).toBe(c.discoveryId);
    expect(rescueDiscoveryId(stk.publicKey, c.serverDomain.toUpperCase())).toBe(c.discoveryId);
    expect(rescueHelloDigest(x)).toBe(c.helloDigest);
    expect(parseRescueExchange(x)).toEqual(x);
  });
  it("every field is covered by the hello's signature and by the digest a server.rescue command names", () => {
    const c = V.cases[0]!;
    const x: RescueExchange = { serverDomain: c.serverDomain, clientNonce: c.clientNonce, boxNonce: c.boxNonce, certSha256: c.certSha256, issuedAt: c.issuedAt };
    const stk = deriveSTK(deriveSWK(umk, c.serverDomain));
    const sig = fromHex(c.helloSignature);
    for (const t of [
      { ...x, serverDomain: "other.harry.flagship.services" },
      { ...x, clientNonce: "11".repeat(16) },
      { ...x, boxNonce: "22".repeat(16) },
      { ...x, certSha256: "33".repeat(32) },
      { ...x, issuedAt: x.issuedAt + 1 },
    ]) {
      expect(verifyRescueHello(t, sig, stk.publicKey)).toBe(false);
      expect(rescueHelloDigest(t)).not.toBe(rescueHelloDigest(x));
    }
    expect(rescueHelloDigest(x)).toMatch(/^[0-9a-f]{64}$/);
  });
  it.each(V.invalid.map((c, i) => [i, c] as const))("refuses invalid #%i", (_i, c) => {
    expect(parseRescueExchange(c)).toBeNull();
    expect(() => rescueHelloCanonicalBytes(c)).toThrow();
  });
  it("the owner's answer is a command on the last confirmed head: admin, no fresh receipt, never a share's", () => {
    for (const op of ["server.rescue", "server.offline-control"]) {
      expect(OPS[op]).toMatchObject({ target: "server", permission: "admin", fresh: "-", sensitive: true, share: false });
    }
  });
});

describe("rescue history vector", () => {
  const h = (V as unknown as { history: { edSeedHex: string; mldsaSeedHex: string; helloDigest: string; after: number; canonical: string; signature: string } }).history;
  it("pins the canonical bytes and the deterministic hybrid signature", () => {
    const payload = rescueHistoryBytes(h.helloDigest, h.after);
    expect(new TextDecoder().decode(payload)).toBe(h.canonical);
    expect(hex(hybridSign(Buffer.from(h.edSeedHex + h.mldsaSeedHex, "hex"), TAG_RESCUE_HISTORY, payload, { deterministic: true }))).toBe(h.signature);
  });
});

describe("checkRescueHello (what the phone checks before it signs)", () => {
  const c = V.cases[0]!;
  const hello: RescueExchange = { serverDomain: c.serverDomain, clientNonce: c.clientNonce, boxNonce: c.boxNonce, certSha256: c.certSha256, issuedAt: c.issuedAt };
  const stk = deriveSTK(deriveSWK(umk, c.serverDomain));
  const sig = fromHex(c.helloSignature);
  const expectOk = { serverDomain: c.serverDomain, clientNonce: c.clientNonce, seenCertSha256: c.certSha256, now: c.issuedAt + 1000 };

  it("accepts the box's hello for the connection it came on", () => {
    expect(checkRescueHello(hello, sig, stk.publicKey, expectOk)).toEqual({ ok: true });
  });
  it("refuses a hello signed by another key (a machine that is not the box)", () => {
    const other = deriveSTK(deriveSWK(umk, "other.harry.flagship.services"));
    expect(checkRescueHello(hello, sig, other.publicKey, expectOk)).toEqual({ ok: false, reason: "bad-signature" });
  });
  it("refuses a certificate other than the one the connection presented (a man in the middle)", () => {
    expect(checkRescueHello(hello, sig, stk.publicKey, { ...expectOk, seenCertSha256: "cd".repeat(32) })).toEqual({ ok: false, reason: "cert-mismatch" });
  });
  it("refuses another server, an old nonce, a stale hello and one from the future", () => {
    expect(checkRescueHello(hello, sig, stk.publicKey, { ...expectOk, serverDomain: "x.harry.flagship.services" })).toEqual({ ok: false, reason: "wrong-server" });
    expect(checkRescueHello(hello, sig, stk.publicKey, { ...expectOk, clientNonce: "99".repeat(16) })).toEqual({ ok: false, reason: "wrong-nonce" });
    expect(checkRescueHello(hello, sig, stk.publicKey, { ...expectOk, now: c.issuedAt + RESCUE_HELLO_TTL_MS + 1 })).toEqual({ ok: false, reason: "expired" });
    expect(checkRescueHello(hello, sig, stk.publicKey, { ...expectOk, now: c.issuedAt - 10 * 60_000 })).toEqual({ ok: false, reason: "not-yet-valid" });
  });
  it("does not care whether the certificate has expired: only that it is the one on the wire", () => {
    // The check takes a hash, never a certificate: an expired Let's Encrypt cert works as long as it matches.
    expect(checkRescueHello(hello, sig, stk.publicKey, expectOk).ok).toBe(true);
  });
});

describe("the hello body carries no server name", () => {
  const body = { clientNonce: "11".repeat(16), boxNonce: "22".repeat(16), certSha256: "ab".repeat(32), issuedAt: 5 };
  it("the phone puts back the name it connected to", () => {
    expect(rescueHelloFromBody(body, "Home.Harry.flagship.services")).toEqual({ ...body, serverDomain: "home.harry.flagship.services" });
  });
  it("a name in the body is not trusted over the phone's own", () => {
    expect(rescueHelloFromBody({ ...body, serverDomain: "evil.example" }, "home.harry.flagship.services")?.serverDomain).toBe("home.harry.flagship.services");
  });
  it("a malformed body is refused", () => {
    expect(rescueHelloFromBody(null, "home.harry.flagship.services")).toBeNull();
    expect(rescueHelloFromBody({ ...body, boxNonce: "zz" }, "home.harry.flagship.services")).toBeNull();
  });
});
