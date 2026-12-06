import { describe, expect, it } from "vitest";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { base64UrlDecode, PUSH_SEAL_MAX_FIELD, sealPushFields, hybridSealKeygen, isPushSealKey, openPushPayload, sealPushPayload, PUSH_SEAL_MAX_PLAINTEXT } from "../src/index.js";

const VEC = fileURLToPath(new URL("../test-vectors/push-seal/vectors.json", import.meta.url));
const seed = new Uint8Array(32).map((_, i) => i + 1);
const eseed = new Uint8Array(64).map((_, i) => 200 - i);
const tokenId = "0123456789abcdef0123456789abcdef";
const payload = new TextEncoder().encode(JSON.stringify({ kind: "approval", id: "abc" }));

describe("push seal (Q01 P39 B-15)", () => {
  const kp = hybridSealKeygen(seed);
  it("round-trips and fits the APNs payload", () => {
    const sealed = sealPushPayload(kp.publicKey, tokenId, payload, 1_800_000_000, eseed);
    expect(sealed.length).toBeLessThan(2048 + 1400);
    const r = openPushPayload(seed, tokenId, sealed);
    expect(bytesToHex(r.payload)).toBe(bytesToHex(payload));
    expect(r.issuedAt).toBe(1_800_000_000);
  });
  it("bounds the encoded provider field and leaves room for a content-free alert", () => {
    const fields = { kind: "approval", id: "abc" };
    const envelope = sealPushFields(kp.publicKey, tokenId, fields, 1);
    expect(envelope.sealedPush.length).toBeLessThanOrEqual(PUSH_SEAL_MAX_FIELD);
    expect(Buffer.byteLength(JSON.stringify({ aps: { alert: "Flagship" }, ...envelope }))).toBeLessThan(4096);
    expect(JSON.parse(new TextDecoder().decode(openPushPayload(seed, tokenId, base64UrlDecode(envelope.sealedPush)!).payload))).toEqual(fields);
    expect(() => sealPushFields(kp.publicKey, tokenId, { body: "a".repeat(2000) }, 1)).toThrow(/encoded payload too large/);
  });
  it("binds the token id", () => {
    const sealed = sealPushPayload(kp.publicKey, tokenId, payload, 1);
    expect(() => openPushPayload(seed, "f".repeat(32), sealed)).toThrow();
  });
  it("refuses a classical key, a bad token id and a long payload", () => {
    expect(isPushSealKey(new Uint8Array(32))).toBe(false);
    expect(isPushSealKey(kp.publicKey)).toBe(true);
    expect(() => sealPushPayload(new Uint8Array(32), tokenId, payload, 1)).toThrow();
    expect(() => sealPushPayload(kp.publicKey, "zz", payload, 1)).toThrow();
    expect(() => sealPushPayload(kp.publicKey, tokenId, new Uint8Array(PUSH_SEAL_MAX_PLAINTEXT + 1), 1)).toThrow();
  });
  it("matches the shared vector", () => {
    const sealed = bytesToHex(sealPushPayload(kp.publicKey, tokenId, payload, 1_800_000_000, eseed));
    const doc = { seedHex: bytesToHex(seed), eseedHex: bytesToHex(eseed), tokenId, payloadHex: bytesToHex(payload), issuedAt: 1_800_000_000, sealedHex: sealed };
    if (!existsSync(VEC) || process.env.REGEN_VECTORS) writeFileSync(VEC, JSON.stringify(doc, null, 2) + "\n");
    const v = JSON.parse(readFileSync(VEC, "utf8"));
    expect(v.sealedHex).toBe(sealed);
    expect(bytesToHex(openPushPayload(hexToBytes(v.seedHex), v.tokenId, hexToBytes(v.sealedHex)).payload)).toBe(v.payloadHex);
  });
});
