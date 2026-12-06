/**
 * V01 adversarial suite: the rescue session and offline control (docs/data-sovereignty.md). The
 * attacker is on the owner's LAN or reaches the box through the relay, holds no owner key, and may
 * replay, relabel or lift anything it has seen; or it is a compromised daemon asking keyd to sign.
 * The owner's answers are `server.rescue` and `server.offline-control` commands (Q01 P29c); the end-to-end
 * refusals (a member, a stranger credential, replay, stale, other session, a machine in the middle, flooded hellos)
 * live in packages/server-daemon/tests/rescue.test.ts against real TLS; these are the protocol-level ones.
 *
 *   AT-RSC-01  a hello's signature lifted to an owner message, and the reverse   -> refused
 *   AT-RSC-02  a command moved to another hello, server, action or target        -> a different digest, a different command
 *   AT-RSC-03  keyd signs only well-formed hellos, and never an owner message    -> refused
 *   AT-RSC-04  the discovery id names no server and differs per server           -> nothing to read off the LAN
 */
import { describe, expect, it } from "vitest";
import {
  commandCanonical,
  commandOpId,
  ed,
  rescueDiscoveryId,
  rescueHelloCanonicalBytes,
  rescueHelloDigest,
  verifyRescueHello,
  type CommandUnsigned,
  type RescueExchange,
} from "../../../packages/protocol/src/index.js";
import { BOX_SIGN_PURPOSES, checkSign } from "../../../packages/keyd/src/policy.js";

const key = (n: number) => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const owner = key(1);
const box = key(2);
const hex32 = (c: string) => c.repeat(32);
const ex: RescueExchange = { serverDomain: "home.alice.flagship.services", clientNonce: hex32("a"), boxNonce: hex32("b"), certSha256: "c".repeat(64), issuedAt: 1_800_000_000_000 };
const unsigned = (op: string, payload: Record<string, unknown>): CommandUnsigned => ({
  v: 1, op, accountId: hex32("1").slice(0, 32), serverId: "ab".repeat(32), signer: "cd".repeat(32), authVersion: 3, stateHash: "ef".repeat(32),
  payload: { ...payload, opId: commandOpId(ex.issuedAt) }, nonce: hex32("d"), issuedAt: ex.issuedAt, expiresAt: ex.issuedAt + 60_000,
});
const refusal = (f: () => unknown): string => {
  try {
    f();
    return "allowed";
  } catch (e) {
    return (e as Error).message;
  }
};

describe("AT-RSC-01 a signature lifted between the hello and an owner message", () => {
  it("the box's hello signature is not a command's signature, and a command's is not a hello's", () => {
    const hello = ed.sign(rescueHelloCanonicalBytes(ex), box.privateKey);
    const cmd = unsigned("server.rescue", { helloDigest: rescueHelloDigest(ex) });
    expect(ed.verify(hello, new TextEncoder().encode(commandCanonical(cmd)), box.publicKey)).toBe(false);
    const sig = ed.sign(new TextEncoder().encode(commandCanonical(cmd)), owner.privateKey);
    expect(verifyRescueHello(ex, sig, owner.publicKey)).toBe(false);
  });
});

describe("AT-RSC-02 a command moved to another hello, server, action or target", () => {
  const base = unsigned("server.offline-control", { helloDigest: rescueHelloDigest(ex), action: "app-stop", target: "alice--notes" });
  const canon = commandCanonical(base);
  for (const [what, moved] of [
    ["another hello (a cert hash)", { ...base, payload: { ...base.payload, helloDigest: rescueHelloDigest({ ...ex, certSha256: "d".repeat(64) }) } }],
    ["another hello (a box nonce)", { ...base, payload: { ...base.payload, helloDigest: rescueHelloDigest({ ...ex, boxNonce: hex32("e") }) } }],
    ["another server", { ...base, serverId: "ba".repeat(32) }],
    ["another action", { ...base, payload: { ...base.payload, action: "app-start" } }],
    ["another app", { ...base, payload: { ...base.payload, target: "alice--wiki" } }],
    ["another nonce", { ...base, nonce: hex32("f") }],
    ["another time", { ...base, issuedAt: base.issuedAt + 1 }],
  ] as const) {
    it(`covers ${what} in the signed bytes`, () => expect(commandCanonical(moved as CommandUnsigned)).not.toBe(canon));
  }
  it("a hello's digest covers every field of the hello", () => {
    for (const t of [{ serverDomain: "home.mallory.flagship.services" }, { clientNonce: hex32("9") }, { boxNonce: hex32("8") }, { certSha256: "7".repeat(64) }, { issuedAt: ex.issuedAt + 1 }]) {
      expect(rescueHelloDigest({ ...ex, ...t })).not.toBe(rescueHelloDigest(ex));
    }
  });
});

describe("AT-RSC-03 keyd signs only well-formed hellos, and never an owner message", () => {
  const msg = (s: string) => new TextEncoder().encode(s);
  const pub = "00".repeat(32);
  it("signs a real hello", () => {
    expect(refusal(() => checkSign(rescueHelloCanonicalBytes(ex), pub))).toBe("allowed");
  });
  it("refuses a hello-tagged message that is anything else", () => {
    for (const bad of [
      "flagship/rescue-hello/v1|anything at all",
      `flagship/rescue-hello/v1|${ex.serverDomain}|${hex32("a")}|${hex32("b")}|${"c".repeat(64)}|1|extra`,
      `flagship/rescue-hello/v1|${ex.serverDomain}|zz|${hex32("b")}|${"c".repeat(64)}|1`,
      `flagship/rescue-hello/v1|${ex.serverDomain}|${hex32("a")}|${hex32("b")}|${"c".repeat(63)}|1`,
      `flagship/rescue-hello/v1|${ex.serverDomain}|${hex32("a")}|${hex32("b")}|${"c".repeat(64)}|-1`,
    ]) expect(refusal(() => checkSign(msg(bad), pub)), bad).toContain("rescue hello");
  });
  it("the owner's messages are not box purposes", () => {
    expect(BOX_SIGN_PURPOSES.has("flagship/rescue-session/v1")).toBe(false);
    expect(BOX_SIGN_PURPOSES.has("flagship/offline-control/v1")).toBe(false);
    expect(BOX_SIGN_PURPOSES.has("flagship/command/v1")).toBe(false);
    expect(refusal(() => checkSign(msg(commandCanonical(unsigned("server.rescue", { helloDigest: rescueHelloDigest(ex) }))), pub))).toContain("does not sign");
  });
});

describe("AT-RSC-04 what the box announces on the LAN", () => {
  it("the discovery id differs per server and per key, and contains neither the name nor the key", () => {
    const a = rescueDiscoveryId(box.publicKey, "home.alice.flagship.services");
    const b = rescueDiscoveryId(box.publicKey, "nas.alice.flagship.services");
    const c = rescueDiscoveryId(owner.publicKey, "home.alice.flagship.services");
    expect(new Set([a, b, c]).size).toBe(3);
    expect(a).toMatch(/^[0-9a-f]{16}$/);
    expect(Buffer.from(box.publicKey).toString("hex")).not.toContain(a);
  });
});
