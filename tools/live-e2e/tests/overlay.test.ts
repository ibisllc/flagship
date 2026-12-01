// The overlay group's own parts, offline: the harness's STUN client against the relay's own echo code (two ports on
// loopback, one socket: an independent mapping), the offer it builds, and the dialer's check of a box's punch answer.
import { afterEach, describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalOverlayQuicKey, type PunchOffer } from "@flagship/protocol";
import { startUdpEcho, type RunningUdpEcho } from "../../../apps/web/src/lib/udpEcho.js";
import { askStunEcho, checkPunchAnswer, harnessOffer, leaksCandidate } from "../lib/overlayFlow.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { overlay } from "../groups/release05/overlay.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
let echo: RunningUdpEcho | null = null;
afterEach(async () => {
  await echo?.close();
  echo = null;
});

describe("overlay group helpers", () => {
  it("asks two echo ports from one socket: one mapping toward both is independent", async () => {
    echo = await startUdpEcho("127.0.0.1", [0, 0]);
    const a = await askStunEcho(echo.ports.map((port) => ({ address: "127.0.0.1", port })));
    expect(a.answers).toHaveLength(2);
    expect(a.answers.every((x) => x.mapped.address === "127.0.0.1" && x.mapped.port === a.localPort)).toBe(true);
    expect(a.mapping).toBe("independent");
    // Loopback is never a candidate, so the offer carries none here (live it carries the public reflexive address).
    expect(harnessOffer(a.answers, a.mapping).candidates).toEqual([]);
    expect(harnessOffer([{ server: "a:1", mapped: { address: "203.0.114.9", port: 5000 } }, { server: "b:2", mapped: { address: "203.0.114.9", port: 5000 } }], "independent").candidates).toEqual([
      { kind: "srflx", address: "203.0.114.9", port: 5000 },
    ]);
  });

  it("an echo that never answers leaves the mapping unknown", async () => {
    const a = await askStunEcho([{ address: "127.0.0.1", port: 9 }], { timeoutMs: 100, tries: 1 });
    expect(a).toMatchObject({ answers: [], mapping: "unknown" });
  });

  it("checks a box's punch answer the way a dialer does", () => {
    const seed = new Uint8Array(32).fill(7);
    const stk = hex(ed25519.getPublicKey(seed));
    const now = Date.now();
    const binding = { role: "box-stk" as const, nodeKeyHex: stk, spkiSha256: "ab".repeat(32), issuedAt: now - 1000, expiresAt: now + 3_600_000 };
    const quicKey = { binding, signatureHex: hex(ed25519.sign(canonicalOverlayQuicKey(binding), seed)) };
    const offer: PunchOffer = { v: 1, nonce: "cd".repeat(16), candidates: [], mapping: "unknown" };
    const answer = { v: 1, nonce: offer.nonce, candidates: [{ kind: "host", address: "203.0.114.20", port: 41641 }], mapping: "independent", quicKey, windowMs: 3000 };
    expect(checkPunchAnswer(answer, offer, stk, now)).toMatch(/^1 candidate\(s\) \(host\), mapping independent, QUIC key signed by the STK/);
    expect(() => checkPunchAnswer({ ...answer, nonce: "ef".repeat(16) }, offer, stk, now)).toThrow(/another attempt/);
    expect(() => checkPunchAnswer(answer, offer, hex(ed25519.getPublicKey(new Uint8Array(32).fill(8))), now)).toThrow(/key-mismatch/);
    expect(() => checkPunchAnswer({ ...answer, quicKey: { binding, signatureHex: "00".repeat(64) } }, offer, stk, now)).toThrow(/bad-signature/);
    expect(() => checkPunchAnswer({ ...answer, candidates: [{ kind: "host", address: "10.0.0.1", port: 0 }] }, offer, stk, now)).toThrow(/no node may offer/);
    expect(() => checkPunchAnswer({ v: 1, nonce: offer.nonce, refused: "not-available" }, offer, stk, now)).toThrow(/refused the punch: not-available/);
    expect(leaksCandidate(JSON.stringify(answer), [])).toBe(true);
    expect(leaksCandidate('{"error":"unauthorized"}', ["203.0.114.20"])).toBe(false);
    expect(leaksCandidate('{"seen":"203.0.114.20"}', ["203.0.114.20"])).toBe(true);
  });

  it("is registered once, after app-copy, on home and home2", () => {
    expect(RELEASE_05_GROUPS).toContain(overlay);
    expect(GROUPS.filter((g) => g.name === "overlay")).toHaveLength(1);
    expect(overlay.needs).toEqual(["A1", "A2"]);
    expect(overlay.phase).toBeGreaterThan(GROUPS.find((g) => g.name === "app-copy")!.phase);
  });
});
