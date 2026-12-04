/**
 * The per-server re-keys after an account-key change (serverRekeyConsumer.ts): a box that was off
 * finds them waiting, a re-key that failed halfway is applied from what the box kept, and a strict
 * box takes one only with its hybrid half.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  buildCgkRekey,
  buildSwkRekey,
  canonicalPqKeyBinding,
  ed,
  hybridSign,
  hybridSigKeygen,
  messagePurpose,
  openAtBox,
  hybridSealKeygen,
  rekeyCanonical,
  swkCommitHex,
  verifyPqKeyBinding,
  type PolicyState,
  type RekeyCarrier,
} from "@flagship/protocol";
import { AccountKeyEpochGate, type AccountKeyPin, type AccountKeyPinStore } from "../src/accountKeyRotationConsumer.js";
import { checkRekey, inProcessRekeyApplier, pollServerRekeys, type ServerRekeyApply, type ServerRekeyOptions } from "../src/serverRekeyConsumer.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const FQDN = "home.alice.flagship.services";
const BOX = { seed: seed(0x31), pub: ed.getPublicKey(seed(0x31)) };
const BOX_KEM_SEED = seed(0x32);
const BOX_KEM = hybridSealKeygen(BOX_KEM_SEED).publicKey;
const ROOT = { seed: seed(0x32), pub: ed.getPublicKey(seed(0x32)) };
const OTHER = seed(0x33);
const IRK = ed.getPublicKey(seed(0x34));
const OLD_SWK = seed(0x41);
const NEW_SWK = seed(0x42);
const NEW_CGK = seed(0x43);
const sign = (s: Uint8Array) => (m: Uint8Array) => ed.sign(m, s);

const cgkRekey = (epoch = 1, signer = ROOT.seed) => buildCgkRekey({ serverDomain: FQDN, toEpoch: epoch, cgk: NEW_CGK, boxKemPub: BOX_KEM, issuedAt: 10, adminRoot: sign(signer) });
const swkRekey = (epoch = 1, oldSwk = OLD_SWK) => buildSwkRekey({ serverDomain: FQDN, toEpoch: epoch, oldSwk, newSwk: NEW_SWK, boxKemPub: BOX_KEM, issuedAt: 11, adminRoot: sign(ROOT.seed) });

function memPin(initial: AccountKeyPin): AccountKeyPinStore & { pin: AccountKeyPin } {
  const s = {
    pin: initial,
    async read() {
      return s.pin;
    },
    async write(p: AccountKeyPin) {
      s.pin = p;
    },
  };
  return s;
}

const pinAt = (epoch: number, rekeyDue = ["cgk", "swk"]): AccountKeyPin => ({
  epoch, irkPubHex: hex(IRK), aidPubHex: null, adminRootPubHex: hex(ROOT.pub), laneConsumed: 1, lastDigestHex: null, updatedAt: 0, rekeyDue,
});

/** `.com`'s lane: consume-once, every deposit at once. */
function lane(deposits: RekeyCarrier[]) {
  const box = { deposits: [...deposits], reads: 0 };
  const fetchImpl = (async () => {
    box.reads++;
    const out = box.deposits;
    box.deposits = [];
    return new Response(JSON.stringify({ deposits: out }), { status: out.length ? 200 : 404 });
  }) as unknown as typeof fetch;
  return { box, fetchImpl };
}

/** A box's keys in memory, as the in-process applier swaps them. */
function memKeys() {
  const k = { swk: OLD_SWK as Uint8Array | null, cgk: seed(0x44) as Uint8Array | null, retired: [] as Uint8Array[], failNext: false };
  const files = {
    currentSwk: () => k.swk,
    currentCgk: () => k.cgk,
    openRekey: (kind: "cgk-rekey" | "swk-rekey", toEpoch: number, b: Uint8Array) =>
      openAtBox({ kemSeed: BOX_KEM_SEED, purpose: kind === "cgk-rekey" ? "flagship/cgk-rekey-seal/v1" : "flagship/swk-rekey-seal/v1", serverDomain: FQDN, toEpoch, sealed: b }),
    replaceSwk: async (old: Uint8Array, next: Uint8Array) => {
      k.retired.push(old);
      if (k.failNext) {
        k.failNext = false;
        throw new Error("disk full");
      }
      k.swk = next;
    },
    replaceCgk: async (next: Uint8Array) => {
      k.cgk = next;
    },
  };
  return { k, applier: inProcessRekeyApplier(files, swkCommitHex) };
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "rekey-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function opts(over: Partial<ServerRekeyOptions> & { applier: ServerRekeyApply; pinStore: AccountKeyPinStore; fetchImpl: typeof fetch }) {
  const notes: { kind: string; ok: boolean }[] = [];
  const restarts: string[] = [];
  const o: ServerRekeyOptions = {
    serverDomain: FQDN, username: "alice", controlPlaneBaseUrl: "https://com.example", gate: new AccountKeyEpochGate(),
    adminRootPub: () => ROOT.pub, ownerIrkPub: () => IRK, pendingPath: join(dir, "server-rekey-pending.json"), pq: null,
    note: (kind, _d, ok) => notes.push({ kind, ok }), restart: (r) => restarts.push(r), ...over,
  };
  return { o, notes, restarts };
}

describe("server re-keys after an account-key change", () => {
  it("a box that was off applies both re-keys when it comes back, once", async () => {
    const pins = memPin(pinAt(1));
    const { k, applier } = memKeys();
    const l = lane([cgkRekey(), swkRekey()]);
    const { o, restarts, notes } = opts({ applier, pinStore: pins, fetchImpl: l.fetchImpl });
    expect(await pollServerRekeys(o)).toEqual({ kind: "applied", families: ["cgk", "swk"] });
    expect(k.cgk).toEqual(NEW_CGK);
    expect(k.swk).toEqual(NEW_SWK);
    expect(k.retired).toEqual([OLD_SWK]);
    expect(pins.pin.rekeyDue).toEqual([]);
    expect(restarts).toHaveLength(1);
    expect(notes.map((n) => n.kind)).toEqual(["account.key.rekeyed"]);
    // Nothing is due any more: the lane is not even read.
    expect(await pollServerRekeys(o)).toEqual({ kind: "idle" });
    expect(l.box.reads).toBe(1);
  });

  it("a re-key that failed halfway is applied from what the box kept, without the lane", async () => {
    const pins = memPin(pinAt(1));
    const { k, applier } = memKeys();
    k.failNext = true;
    const l = lane([swkRekey(), cgkRekey()]);
    const { o, restarts } = opts({ applier, pinStore: pins, fetchImpl: l.fetchImpl });
    expect(await pollServerRekeys(o)).toEqual({ kind: "applied", families: ["cgk"] });
    expect(pins.pin.rekeyDue).toEqual(["swk"]);
    expect(k.swk).toEqual(OLD_SWK);
    // The deposit was consumed on .com; the box applies it from its own copy.
    expect(await pollServerRekeys(o)).toEqual({ kind: "applied", families: ["swk"] });
    expect(k.swk).toEqual(NEW_SWK);
    expect(pins.pin.rekeyDue).toEqual([]);
    expect(restarts).toHaveLength(2);
  });

  it("after a crash between the key swap and the pin, the same re-key answers already", async () => {
    const pins = memPin(pinAt(1, ["swk"]));
    const { k, applier } = memKeys();
    k.swk = NEW_SWK;
    const { o, restarts } = opts({ applier, pinStore: pins, fetchImpl: lane([swkRekey()]).fetchImpl });
    expect(await pollServerRekeys(o)).toEqual({ kind: "applied", families: ["swk"] });
    expect(restarts).toHaveLength(0);
    expect(pins.pin.rekeyDue).toEqual([]);
  });

  it("keeps one for an epoch it has not verified, drops stale ones, refuses another signer", async () => {
    const pins = memPin(pinAt(1, ["cgk"]));
    const { k, applier } = memKeys();
    const { o, notes } = opts({ applier, pinStore: pins, fetchImpl: lane([cgkRekey(2), cgkRekey(1, OTHER)]).fetchImpl });
    expect(await pollServerRekeys(o)).toEqual({ kind: "waiting", pending: 1 });
    expect(notes).toEqual([{ kind: "account.key.rekey.refused", ok: false }]);
    expect(k.cgk).toEqual(seed(0x44));
    // The box verifies the next hop: the kept re-key now applies, with no new deposit.
    pins.pin = pinAt(2, ["cgk"]);
    expect(await pollServerRekeys(opts({ applier, pinStore: pins, fetchImpl: lane([]).fetchImpl }).o)).toEqual({ kind: "applied", families: ["cgk"] });
    expect(k.cgk).toEqual(NEW_CGK);
    const ctx = { serverDomain: FQDN, username: "alice", pin: pinAt(3), adminRootPub: ROOT.pub, ownerIrkPub: IRK, pq: null };
    expect(checkRekey(cgkRekey(2), ctx)).toBe("stale");
    expect(checkRekey(swkRekey(3), { ...ctx, pin: pinAt(3, ["cgk"]) })).toBe("not-due");
    expect(checkRekey({ ...cgkRekey(3), rekey: { ...cgkRekey(3).rekey, serverDomain: "other.alice.flagship.services" } }, ctx)).toBe("wrong-server");
  });

  it("an SWK re-key applies only on top of the key the box holds", async () => {
    const { k, applier } = memKeys();
    await expect(applier.apply(swkRekey(1, seed(9)))).rejects.toThrow(/does not replace the SWK/);
    k.swk = null;
    await expect(applier.apply(swkRekey())).rejects.toThrow(/no SWK/);
  });

  it("a strict box takes a re-key only with the admin root's hybrid half", () => {
    const T = 1_790_000_000_000;
    const sk = Uint8Array.from([...ROOT.seed, ...seed(0x52)]);
    const hyb = (m: Uint8Array) => ({ suite: "hybrid-ed25519-mldsa65/v1", signature: hex(hybridSign(sk, messagePurpose(m), m)) });
    const st = { role: "admin-root" as const, subjectId: "alice", ed25519PubHex: hex(ROOT.pub), mldsaPubHex: hex(hybridSigKeygen(ROOT.seed, seed(0x52)).publicKey.subarray(32)), issuedAt: T };
    const binding = verifyPqKeyBinding({ v: 1, ...st, signature: hyb(canonicalPqKeyBinding(st)).signature }, { role: "admin-root", subjectId: "alice", ed25519PubHex: hex(ROOT.pub), now: T });
    const strict: PolicyState = { scope: { kind: "installation", id: FQDN }, profile: "strict", rollout: "enforced", generation: 1, headDigest: "a".repeat(64), enforcedEver: true };
    const pq = { policy: () => strict, bindingFor: (p: string) => (p === hex(ROOT.pub) ? binding : null) };
    const ctx = { serverDomain: FQDN, username: "alice", pin: pinAt(1), adminRootPub: ROOT.pub, ownerIrkPub: IRK, pq };
    const c = cgkRekey();
    expect(checkRekey(c, ctx)).toBe("bad-signature");
    expect(checkRekey({ ...c, pqSignature: hyb(rekeyCanonical(c)) }, ctx)).toBe("ok");
    expect(checkRekey({ ...c, pqSignature: hyb(rekeyCanonical(cgkRekey(2))) }, ctx)).toBe("bad-signature");
  });
});

describe("the in-process key custodian after an SWK re-key", async () => {
  const { KeyCustodian } = await import("../src/keyCustodian.js");
  const { deriveServiceSecret, sealLlmPayload, openLlmPayload, encryptChunk } = await import("@flagship/protocol");
  it("seals with the new SWK, opens what the old one sealed, keeps member ids on the first", () => {
    const before = sealLlmPayload(new TextEncoder().encode("old"), OLD_SWK);
    const chunk = encryptChunk(new TextEncoder().encode("chunk"), OLD_SWK);
    const c = new KeyCustodian({ identityPriv: BOX.seed, swk: NEW_SWK, swkRetired: [OLD_SWK] });
    expect(new TextDecoder().decode(c.openWithSwk(before))).toBe("old");
    expect(new TextDecoder().decode(c.decryptChunkWithSwk(chunk))).toBe("chunk");
    expect(openLlmPayload(c.sealWithSwk(new TextEncoder().encode("new")), NEW_SWK)).toEqual(new TextEncoder().encode("new"));
    expect(c.deriveServiceSecret("notes")).toEqual(deriveServiceSecret(OLD_SWK, "notes"));
    expect(() => new KeyCustodian({ identityPriv: BOX.seed, swk: NEW_SWK }).openWithSwk(before)).toThrow();
  });
});
