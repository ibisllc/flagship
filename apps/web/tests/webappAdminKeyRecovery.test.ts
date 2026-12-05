// Recovering the admin key after its device is lost, from the webapp (docs/account-key-rotation.md "Lost the device
// that held the admin key"): the shared vectors, then the browser's ask → wait → release against the real `.com`
// handlers, an admin's veto, the recovery window's check of a held-back escrow, and the change that follows.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ADMIN_ROOT_RECOVERY_WAIT_MS,
  ed,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleCancelAdminRootRecovery,
  handleGetAdminRootRecovery,
  handleReleaseAdminRootRecovery,
  handleStartAdminRootRecovery,
  handleVetoAdminRootRecovery,
} from "@flagship/control-plane";
import { mintRecoveryProof, recoveryRecordBinding } from "../../../packages/control-plane/src/recoveryProof.js";
import * as akr from "../public/webapp/lib/adminKeyRecovery.js";
import { ciphertextMismatch } from "../public/recovery/recoveryRecordCheck.js";
import { wrapKeyBytes, HKDF_ADMIN_ROOT_SALT } from "../public/recovery/recoveryWrap.js";
import { planRotation } from "../public/webapp/lib/accountKeyChange.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../../packages/protocol/test-vectors/admin-root-recovery/vectors.json"), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const SECRET = "w".repeat(64);
const FETCH_HASH = await recoveryRecordBinding("dW1r");
const ROOT_SEED = Buffer.from(V.escrow.adminRootSeedHex, "hex");
const ROOT_PUB = V.escrow.adminRootPubHex;
const UMK = new Uint8Array(32).fill(7);

function memoryStorage() {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
}

describe("admin-root recovery vectors (webapp)", () => {
  const canon: Record<string, (f: never) => Uint8Array> = {
    request: akr.canonicalRequest as never,
    veto: akr.canonicalVeto as never,
    cancel: akr.canonicalCancel as never,
    release: akr.canonicalRelease as never,
  };
  it("builds the same bytes and refuses the same statements", () => {
    for (const s of V.statements) expect(new TextDecoder().decode(canon[s.name]!(s.fields as never))).toBe(s.canonical);
    for (const r of V.refuse) expect(() => canon[r.kind]!(r.fields as never), r.name).toThrow();
  });
  it("derives the wrap key and opens the escrow", async () => {
    const key = await wrapKeyBytes(Buffer.from(V.escrow.prfSecretHex, "hex"), HKDF_ADMIN_ROOT_SALT);
    expect(hex(key)).toBe(V.escrow.wrapKeyHex);
    expect(hex(await akr.unwrapEscrow(V.escrow.wrappedAdminRoot, key))).toBe(V.escrow.adminRootSeedHex);
  });
});

async function world() {
  let clock = 1_800_000_000_000;
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: "alice", irkPubHex: "11".repeat(32), claimedAt: 1, adminRootPubHex: ROOT_PUB });
  await storage.webauthnRecovery.upsert({
    username: "alice", credentialIdHex: "cc".repeat(16), wrappedUmkB64: "dW1r", wrappedAdminRootB64: V.escrow.wrappedAdminRoot,
    irkPubHex: "11".repeat(32), passkey: { coseHex: "aa".repeat(32), alg: -8 }, createdAt: 1, updatedAt: 1,
  });
  const deps = {
    usernames: storage.usernames, recoveries: storage.adminRootRecoveries, webauthnRecovery: storage.webauthnRecovery,
    recoveryProofSecret: SECRET, grants: storage.deviceCapabilityGrants, now: () => clock,
  };
  const fetchImpl = async (url: string, init: { method?: string; body?: string } = {}) => {
    const p = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : undefined;
    let r: { status: number; body: unknown } = { status: 404, body: { error: "no route" } };
    if (p === "/api/username/alice") r = { status: 200, body: { irkPub: "11".repeat(32), adminRootPub: ROOT_PUB } };
    else if (p === "/api/users/alice/admin-root-recovery") r = init.method === "POST" ? await handleStartAdminRootRecovery(deps, "alice", body) : await handleGetAdminRootRecovery(deps, "alice");
    else if (p.endsWith("/veto")) r = await handleVetoAdminRootRecovery(deps, "alice", body);
    else if (p.endsWith("/cancel")) r = await handleCancelAdminRootRecovery(deps, "alice", body);
    else if (p.endsWith("/release")) r = await handleReleaseAdminRootRecovery(deps, "alice", body);
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
  };
  const persisted: Uint8Array[] = [];
  const d = {
    fetch: fetchImpl as typeof fetch, baseUrl: "https://flagshipserver.com", storage: memoryStorage(), now: () => clock,
    persistAdminRootSeed: async (_u: Uint8Array, seed: Uint8Array) => void persisted.push(seed),
  };
  const proof = async () => (await mintRecoveryProof({ username: "alice", recordBindingHex: FETCH_HASH }, SECRET, { now: clock })).token;
  return { d, persisted, proof, tick: (ms: number) => (clock += ms) };
}

describe("asking for the admin key from the webapp", () => {
  it("asks, keeps its half sealed, waits, then gets the root back and stores it", async () => {
    const w = await world();
    const wrapKey = Buffer.from(V.escrow.wrapKeyHex, "hex");
    const rec = await akr.beginAdminKeyRecovery({ username: "alice", umk: UMK, wrapKey, proofToken: await w.proof() }, w.d);
    expect(rec.state).toBe("waiting");
    const mine = await akr.loadLocal("alice", UMK, w.d);
    expect(mine).toMatchObject({ adminRootPubHex: ROOT_PUB, wrapKeyHex: V.escrow.wrapKeyHex });
    // Another account key can't open this browser's half.
    expect(await akr.loadLocal("alice", new Uint8Array(32).fill(8), w.d)).toBeNull();
    await expect(akr.finishAdminKeyRecovery({ username: "alice", umk: UMK }, w.d)).rejects.toMatchObject({ code: "admin-key-recovery-waiting" });
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    const seed = await akr.finishAdminKeyRecovery({ username: "alice", umk: UMK }, w.d);
    expect(hex(seed)).toBe(V.escrow.adminRootSeedHex);
    expect(w.persisted.map(hex)).toEqual([V.escrow.adminRootSeedHex]);
    expect(await akr.loadLocal("alice", UMK, w.d)).toBeNull();
  });

  it("an admin's veto stops it; the asker can stop it too", async () => {
    const w = await world();
    const wrapKey = Buffer.from(V.escrow.wrapKeyHex, "hex");
    await akr.beginAdminKeyRecovery({ username: "alice", umk: UMK, wrapKey, proofToken: await w.proof() }, w.d);
    const rec = await akr.fetchAdminKeyRecovery("alice", w.d);
    const adminGrantKey = { pubHex: hex(ed.getPublicKey(ROOT_SEED)), sign: async (b: Uint8Array) => ed.sign(b, ROOT_SEED) };
    expect(await akr.vetoAdminKeyRecovery({ username: "alice", recovery: rec, adminGrantKey }, w.d)).toBe(true);
    expect((await akr.fetchAdminKeyRecovery("alice", w.d)).state).toBe("vetoed");
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    await expect(akr.finishAdminKeyRecovery({ username: "alice", umk: UMK }, w.d)).rejects.toMatchObject({ code: "admin-key-recovery-vetoed" });

    const again = await world();
    await akr.beginAdminKeyRecovery({ username: "alice", umk: UMK, wrapKey, proofToken: await again.proof() }, again.d);
    expect(await akr.cancelAdminKeyRecovery({ username: "alice", umk: UMK }, again.d)).toBe(true);
    expect((await akr.fetchAdminKeyRecovery("alice", again.d)).state).toBe("cancelled");
  });

  it("refuses an escrow that isn't the one the signed record names", async () => {
    const w = await world();
    await akr.beginAdminKeyRecovery({ username: "alice", umk: UMK, wrapKey: Buffer.from(V.escrow.wrapKeyHex, "hex"), proofToken: await w.proof(), digestHex: "00".repeat(32) }, w.d);
    w.tick(ADMIN_ROOT_RECOVERY_WAIT_MS);
    await expect(akr.finishAdminKeyRecovery({ username: "alice", umk: UMK }, w.d)).rejects.toThrow(/recovery record names/);
    expect(w.persisted).toEqual([]);
  });
});

describe("the recovery window and the change that follows", () => {
  it("does not refuse a record whose admin-root escrow `.com` held back", async () => {
    const umkB64 = Buffer.from("umk").toString("base64");
    const digest = Buffer.from(await crypto.subtle.digest("SHA-256", Buffer.from("umk"))).toString("hex");
    const claim = { wrappedUmkDigestHex: digest, adminRoot: { change: "keep", digestHex: "ab".repeat(32) }, acmeKey: { change: "none" } };
    expect(await ciphertextMismatch(claim, { wrappedUmkB64: umkB64, wrappedAdminRootB64: null, wrappedAcmeAccountKeyB64: null })).toBe("wrappedAdminRoot");
    expect(await ciphertextMismatch(claim, { wrappedUmkB64: umkB64, wrappedAdminRootB64: null, wrappedAcmeAccountKeyB64: null, adminRootHeldBack: true })).toBeNull();
  });

  it("removing the lost device that held the bare root rotates the admin root too", () => {
    const umk = new Uint8Array(32).fill(3);
    const dev = (id: string, pubFill: number) => ({ deviceId: id.repeat(32).slice(0, 32), devicePubHex: hex(ed.getPublicKey(new Uint8Array(32).fill(pubFill))), revokedAt: null, grant: null });
    const directory = { devices: [dev("a", 1), dev("b", 2)], receiveKeys: [] };
    const base = { username: "alice", directory, removedDeviceId: directory.devices[0]!.deviceId, selfDeviceId: directory.devices[1]!.deviceId, umk };
    expect(planRotation(base).removedHeldAdmin).toBe(false);
    expect(planRotation({ ...base, removedHoldsRoot: true }).removedHeldAdmin).toBe(true);
  });
});
