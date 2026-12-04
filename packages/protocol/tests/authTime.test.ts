import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ed, signAuthTime, parseAuthTime, verifyAuthTime, canonicalAuthTime, type CaTrustChain } from "../src/index.js";

const PIN = "ab".repeat(32);
const K = JSON.parse(readFileSync(new URL("../test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const caPriv = unhex(K.caEd25519SeedHex);
const ca = { privateKey: caPriv, publicKey: ed.getPublicKey(caPriv) };
const hybrid = { edSeed: caPriv, mldsaSeed: unhex(K.caMldsaSeedHex), caPq: K.caPq };
const trust = { holderBindings: [K.holderBinding], caLeasePqPin: K.pin, pinnedMandateHash: PIN };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const chain = (keys: string[]): CaTrustChain => ({ authorizedCaKeys: () => keys }) as unknown as CaTrustChain;
const NONCE = "0123456789abcdef0123456789abcdef";
const T = 1_800_000_000_000;

describe("authenticated time", () => {
  it("a stamp for this nonce, signed hybrid by an authorized CA key, verifies", () => {
    const s = signAuthTime(NONCE, T, ca, hybrid);
    expect(verifyAuthTime(s, NONCE, chain([hex(ca.publicKey)]), trust)).toEqual({ ok: true });
    expect(verifyAuthTime(parseAuthTime(JSON.parse(JSON.stringify(s)))!, NONCE, chain([hex(ca.publicKey)]), trust)).toEqual({ ok: true });
    expect(new TextDecoder().decode(canonicalAuthTime(NONCE, 5))).toBe(`flagship/auth-time/v1|${NONCE}|5`);
  });

  it("a classical-only stamp, a hybrid half over other bytes, or an unknown ca-track holder is refused", () => {
    const classical = signAuthTime(NONCE, T, ca);
    expect(verifyAuthTime(classical, NONCE, chain([hex(ca.publicKey)]), trust)).toEqual({ ok: false, reason: "pq-required" });
    const s = signAuthTime(NONCE, T, ca, hybrid);
    const other = signAuthTime(NONCE, T + 1, ca, hybrid);
    expect(verifyAuthTime({ ...s, pq: other.pq! }, NONCE, chain([hex(ca.publicKey)]), trust)).toEqual({ ok: false, reason: "ca-pq-signature" });
    expect(verifyAuthTime(s, NONCE, chain([hex(ca.publicKey)]), { ...trust, holderBindings: [] })).toEqual({ ok: false, reason: "ca-pq-holder-unknown" });
  });

  it("a replayed stamp (another nonce), an unauthorized key and no chain are refused", () => {
    const s = signAuthTime(NONCE, T, ca, hybrid);
    expect(verifyAuthTime(s, "f".repeat(32), chain([hex(ca.publicKey)]), trust)).toEqual({ ok: false, reason: "wrong-nonce" });
    const other = ed.getPublicKey(new Uint8Array(32).fill(9));
    expect(verifyAuthTime(s, NONCE, chain([hex(other)]), trust).ok).toBe(false);
    expect(verifyAuthTime(s, NONCE, null, trust).ok).toBe(false);
  });

  it("a stamp with a changed time does not verify, and junk does not parse", () => {
    const s = signAuthTime(NONCE, T, ca, hybrid);
    expect(verifyAuthTime({ ...s, nowMs: T + 1 }, NONCE, chain([hex(ca.publicKey)]), trust).ok).toBe(false);
    expect(parseAuthTime({ ...s, nonceHex: "xyz" })).toBeNull();
    expect(parseAuthTime(null)).toBeNull();
    expect(parseAuthTime(s)).toEqual(s);
  });
});
