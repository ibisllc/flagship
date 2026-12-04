// Flagship Vault at .com (docs/plans-and-backup-offer.md §10.4): opening, writers, the request ops against a fake
// object store, space in blocks bought with vouchers, the included-space tokens, and the lapse sweep.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_PAYMENTS_CONFIG,
  VAULT_PAD_BYTES,
  deriveVaultId,
  deriveVaultOwnerKey,
  deriveVaultSlot,
  finalizeVoucher,
  newVoucherRequest,
  signVaultOpen,
  signVaultRequest,
  signVaultWriter,
  vaultPartsDigest,
  vaultUnitMs,
  type Keypair,
  type VaultOp,
  type Voucher,
  signBlindedVoucher,
} from "@flagship/protocol";
import { InMemoryBlindVoucherStorage, InMemoryMeterStorage, InMemoryTierStorage, InMemoryVaultStorage, InMemoryVoucherSupplyStorage } from "@flagship/storage";
import { ed } from "../../protocol/src/edSync.js";
import { handleVoucherRedeem, voucherSigningKeysFromEnv } from "../src/blindVouchers.js";
import { meterCheck } from "../src/meter.js";
import { handleVaultIncludedIssue, handleVaultOpen, handleVaultRequest, handleVaultWriter, vaultSweep, type VaultDeps } from "../src/vault.js";
import type { VaultObjectStore } from "../src/vaultObjectStore.js";

const DAY = 86_400_000;
const GB = 1024 ** 3;
const cfg = DEFAULT_PAYMENTS_CONFIG;
const T0 = Date.UTC(2026, 11, 1);
const umk = { seed: new Uint8Array(32).fill(0x2a) };
const vaultId = deriveVaultId(umk);
const owner = deriveVaultOwnerKey(umk);
const slot = deriveVaultSlot(umk, "home.harry.flagship.services");
const otherSlot = deriveVaultSlot(umk, "lab.harry.flagship.services");
const wseed = new Uint8Array(32).fill(7);
const writer: Keypair = { privateKey: wseed, publicKey: ed.getPublicKey(wseed) };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const OBJ = "0123456789abcdef0123456789abcdef";

const voucherKeyFile = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: voucherKeyFile.jwk }]));

function mint(n: number): Voucher[] {
  const reqs = Array.from({ length: n }, () => newVoucherRequest(keys[0]!.pub));
  const sigs = reqs.map((x) => signBlindedVoucher(keys[0]!.sk, x.blinded));
  return reqs.map((x, i) => finalizeVoucher(keys[0]!.pub, x.pending, sigs[i]!));
}

class FakeStore implements VaultObjectStore {
  uploads = new Map<string, { key: string; parts: number }>();
  objects = new Map<string, number>();
  calls: string[] = [];
  async createMultipart(key: string) {
    const id = `u${this.uploads.size + 1}`;
    this.uploads.set(id, { key, parts: 0 });
    return id;
  }
  async presignPart(key: string, uploadId: string, n: number) {
    return `https://store.example/${key}?partNumber=${n}&uploadId=${uploadId}`;
  }
  async complete(key: string, uploadId: string, etags: string[]) {
    this.calls.push(`complete ${key} ${etags.length}`);
    this.uploads.delete(uploadId);
    this.objects.set(key, etags.length);
  }
  async abort(_key: string, uploadId: string) {
    this.calls.push(`abort ${uploadId}`);
    this.uploads.delete(uploadId);
  }
  async presignGet(key: string) {
    return `https://store.example/${key}?get`;
  }
  async delete(key: string) {
    this.calls.push(`delete ${key}`);
    this.objects.delete(key);
  }
  async readRange(_key: string, offset: number, length: number) {
    return { bytes: new Uint8Array(length).fill(offset % 251), total: 0 };
  }
}

function world() {
  const clock = { now: T0 };
  const vaults = new InMemoryVaultStorage();
  const store = new FakeStore();
  const tiers = new InMemoryTierStorage();
  const meter = new InMemoryMeterStorage();
  const vouchers = new InMemoryBlindVoucherStorage();
  const deps: VaultDeps = { vaults, store, config: cfg, meter, tiers, now: () => clock.now };
  const req = (op: VaultOp, s: string, object: string, arg: string, by: Keypair = writer, extra: Record<string, unknown> = {}) => {
    const request = { vaultId, signerPub: hex(by.publicKey), op, slot: s, object, arg, issuedAt: clock.now };
    return handleVaultRequest(deps, { request, signature: signVaultRequest(request, by), ...extra });
  };
  const redeem = (body: Record<string, unknown>) =>
    handleVoucherRedeem(
      {
        keys,
        config: cfg,
        store: vouchers,
        tiers,
        usernames: { get: async () => undefined },
        meter,
        vault: { vaults, config: cfg, voucherKeys: keys, includedKeys: keys.slice(0, 0), store: vouchers },
        now: () => clock.now,
      },
      body,
    );
  return { clock, vaults, store, tiers, meter, vouchers, deps, req, redeem };
}

async function openWithWriter(w: ReturnType<typeof world>) {
  const o = { vaultId, ownerPub: hex(owner.publicKey), issuedAt: w.clock.now };
  expect((await handleVaultOpen(w.deps, { ...o, signature: signVaultOpen(o, owner) })).status).toBe(200);
  const wr = { vaultId, slot, writerPub: hex(writer.publicKey), issuedAt: w.clock.now };
  expect((await handleVaultWriter(w.deps, { ...wr, signature: signVaultWriter(wr, owner) })).status).toBe(200);
}

describe("vault", () => {
  it("opens once per owner key, and only the owner adds writers", async () => {
    const w = world();
    await openWithWriter(w);
    const other = deriveVaultOwnerKey({ seed: new Uint8Array(32).fill(1) });
    const o = { vaultId, ownerPub: hex(other.publicKey), issuedAt: w.clock.now };
    expect((await handleVaultOpen(w.deps, { ...o, signature: signVaultOpen(o, other) })).body).toMatchObject({ code: "vault-taken" });
    const wr = { vaultId, slot, writerPub: hex(writer.publicKey), issuedAt: w.clock.now };
    expect((await handleVaultWriter(w.deps, { ...wr, signature: signVaultWriter(wr, other) })).status).toBe(403);
    // A stale request is refused.
    const request = { vaultId, signerPub: hex(writer.publicKey), op: "status" as const, slot: "", object: "", arg: "", issuedAt: w.clock.now - 10 * 60_000 };
    expect((await handleVaultRequest(w.deps, { request, signature: signVaultRequest(request, writer) })).status).toBe(401);
  });

  it("refuses uploads until there is space, sells blocks, uploads in parts and counts the space", async () => {
    const w = world();
    await openWithWriter(w);
    const two = String(2 * VAULT_PAD_BYTES);
    expect((await w.req("upload-start", slot, OBJ, two)).body).toMatchObject({ code: "vault-full" });
    // One block (50 GB) for a month: 1 voucher.
    const paid = await w.redeem({ v: 1, vault: vaultId, for: "vault", blocks: 1, vouchers: mint(1) });
    expect(paid.status).toBe(200);
    expect((paid.body as { vault: { capacityBytes: number; paidUntil: number } }).vault.capacityBytes).toBe(50 * GB);
    expect((paid.body as { vault: { paidUntil: number } }).vault.paidUntil).toBe(T0 + vaultUnitMs(cfg, 1));
    const start = await w.req("upload-start", slot, OBJ, two);
    expect(start.body).toMatchObject({ parts: 2, partBytes: VAULT_PAD_BYTES });
    // A writer stays in its own slot.
    expect((await w.req("upload-start", otherSlot, OBJ, two)).body).toMatchObject({ code: "not-your-slot" });
    expect((await w.req("upload-part", slot, OBJ, "3")).status).toBe(400);
    expect(((await w.req("upload-part", slot, OBJ, "2")).body as { url: string }).url).toContain("partNumber=2");
    const etags = ['"e1"', '"e2"'];
    expect((await w.req("upload-complete", slot, OBJ, vaultPartsDigest(['"x"', '"y"']), writer, { etags })).body).toMatchObject({ code: "parts-digest" });
    expect((await w.req("upload-complete", slot, OBJ, vaultPartsDigest(etags), writer, { etags })).status).toBe(200);
    expect(w.store.objects.get(`${vaultId}/${slot}/${OBJ}`)).toBe(2);
    expect(((await w.req("status", "", "", "")).body as { usedBytes: number }).usedBytes).toBe(2 * VAULT_PAD_BYTES);
    expect((await meterCheck({ meter: w.meter, tiers: w.tiers, now: () => w.clock.now }, `vault:${vaultId}`, "vault-upload")).used).toBe(2 * VAULT_PAD_BYTES);
    // The owner lists every slot and downloads; the writer deletes its own copy.
    expect(((await w.req("list", "", "", "", owner)).body as { objects: unknown[] }).objects).toHaveLength(1);
    expect(((await w.req("download", slot, OBJ, "", owner)).body as { url: string }).url).toContain("?get");
    // The webapp reads through .com in ranges.
    const range = (await w.req("download", slot, OBJ, "", owner, { range: { offset: 5, length: 3 } })).body as { chunkB64: string; bytes: number };
    expect(Buffer.from(range.chunkB64, "base64")).toEqual(Buffer.from([5, 5, 5]));
    expect(range.bytes).toBe(2 * VAULT_PAD_BYTES);
    expect((await w.req("download", slot, OBJ, "", owner, { range: { offset: 0, length: 9 * 1024 * 1024 } })).status).toBe(400);
    expect((await w.req("delete", slot, OBJ, "")).status).toBe(200);
    expect(((await w.req("status", "", "", "")).body as { usedBytes: number }).usedBytes).toBe(0);
  });

  it("revokes a writer (owner only)", async () => {
    const w = world();
    await openWithWriter(w);
    expect((await w.req("writer-revoke", slot, "", hex(writer.publicKey))).body).toMatchObject({ code: "owner-only" });
    expect((await w.req("writer-revoke", slot, "", hex(writer.publicKey), owner)).status).toBe(200);
    expect((await w.req("status", "", "", "")).body).toMatchObject({ code: "not-a-writer" });
  });

  it("issues included tokens once a month to a paid account, redeemed against the vault without a name", async () => {
    const w = world();
    await openWithWriter(w);
    await w.tiers.put({ username: "alice", tier: "maker", currentPeriodEnd: T0 + 30 * DAY } as never);
    const included = keys; // the test key stands in for the included-space key
    const demo = { get: async () => ({ username: "alice", createdAt: 1 }) } as never;
    const readTokens = { demoUsers: demo, usernames: { get: async () => ({ username: "alice", claimedAt: 0, isDemo: true }) } } as never;
    const reqs = Array.from({ length: cfg.vault.includedBlocks["pro-max"] }, () => newVoucherRequest(included[0]!.pub));
    // The supply ceiling: the included-space key counts under its own purpose, and its spends check against it.
    const supply = new InMemoryVoucherSupplyStorage();
    const store = new InMemoryBlindVoucherStorage(supply);
    const issue = (n: number) =>
      handleVaultIncludedIssue({ vaults: w.vaults, tiers: w.tiers, config: cfg, includedKeys: included, readTokens, supply, now: () => w.clock.now }, "alice", null, {
        k: included[0]!.pub.keyId,
        blinded: reqs.slice(0, n).map((r) => r.blinded),
      });
    expect((await issue(1)).body).toMatchObject({ code: "wrong-amount" });
    const r = await issue(4);
    expect(r.status).toBe(200);
    // A lost reply: the identical batch again gets the same signatures and counts once; another batch is refused.
    expect(await issue(4)).toEqual(r);
    const other = Array.from({ length: 4 }, () => newVoucherRequest(included[0]!.pub).blinded);
    expect(
      (await handleVaultIncludedIssue({ vaults: w.vaults, tiers: w.tiers, config: cfg, includedKeys: included, readTokens, supply, now: () => w.clock.now }, "alice", null, { k: included[0]!.pub.keyId, blinded: other })).body,
    ).toMatchObject({ code: "already-issued" });
    const tokens = reqs.map((x, i) => finalizeVoucher(included[0]!.pub, x.pending, (r.body as { sigs: string[] }).sigs[i]!));
    const red = await handleVoucherRedeem(
      { keys, config: cfg, store, tiers: w.tiers, usernames: { get: async () => undefined }, meter: w.meter, vault: { vaults: w.vaults, config: cfg, voucherKeys: [], includedKeys: included, store }, now: () => w.clock.now },
      { v: 1, vault: vaultId, for: "vault-included", vouchers: tokens },
    );
    expect((red.body as { vault: { capacityBytes: number } }).vault.capacityBytes).toBe(4 * 50 * GB);
    expect(await supply.get(included[0]!.pub.keyId)).toEqual({ keyId: included[0]!.pub.keyId, purpose: "vault-included", signed: 4, spent: 4 });
    // A free account gets none.
    await w.tiers.put({ username: "bob", tier: "free" } as never);
    const free = await handleVaultIncludedIssue({ vaults: w.vaults, tiers: w.tiers, config: cfg, includedKeys: included, readTokens, supply, now: () => w.clock.now }, "bob", null, { k: included[0]!.pub.keyId, blinded: [] });
    expect(free.body).toMatchObject({ code: "no-included-space" });
  });

  it("resolves the included blocks from the rights policy active at the issue; unreadable policy issues nothing", async () => {
    const { InMemoryRightsPolicyStorage } = await import("@flagship/storage");
    const { SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText } = await import("@flagship/protocol");
    const { publishRightsPolicy } = await import("../src/index.js");
    const w = world();
    await w.tiers.put({ username: "alice", tier: "hobby", currentPeriodEnd: T0 + 30 * DAY } as never);
    const rights = new InMemoryRightsPolicyStorage({ policyJson: rightsPolicyText(SEED_RIGHTS_POLICY), digest: rightsPolicyDigest(SEED_RIGHTS_POLICY), activatesAt: 0, publishedAt: 0, publishedBy: "seed", note: "", reactivates: null });
    const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
    p.plans.pro["vault.included-blocks"] = 2;
    await publishRightsPolicy(rights, { prevRevision: 1, policy: p, publishedBy: "ops", maxAheadDays: 35 }, w.clock.now);
    const readTokens = { demoUsers: { get: async () => ({ username: "alice", createdAt: 1 }) }, usernames: { get: async () => ({ username: "alice", claimedAt: 0, isDemo: true }) } } as never;
    const supply = new InMemoryVoucherSupplyStorage();
    const deps = { vaults: w.vaults, tiers: w.tiers, config: cfg, includedKeys: keys, readTokens, supply, rights, now: () => w.clock.now };
    const blinded = (n: number) => Array.from({ length: n }, () => newVoucherRequest(keys[0]!.pub).blinded);
    expect((await handleVaultIncludedIssue(deps, "alice", null, { k: keys[0]!.pub.keyId, blinded: blinded(1) })).body).toMatchObject({ code: "wrong-amount", units: 2 });
    vi.spyOn(rights, "active").mockRejectedValueOnce(new Error("d1 down"));
    expect((await handleVaultIncludedIssue(deps, "alice", null, { k: keys[0]!.pub.keyId, blinded: blinded(2) })).body).toMatchObject({ code: "rights-policy-unavailable" });
    expect((await handleVaultIncludedIssue(deps, "alice", null, { k: keys[0]!.pub.keyId, blinded: blinded(2) })).body).toMatchObject({ blocks: 2 });
  });

  it("goes read-only past the grace, held at 30 days, and deletes every copy at 60", async () => {
    const w = world();
    await openWithWriter(w);
    await w.redeem({ v: 1, vault: vaultId, for: "vault", blocks: 1, vouchers: mint(1) });
    await w.req("upload-start", slot, OBJ, String(VAULT_PAD_BYTES));
    await w.req("upload-complete", slot, OBJ, vaultPartsDigest(['"a"']), writer, { etags: ['"a"'] });
    const end = T0 + vaultUnitMs(cfg, 1);
    w.clock.now = end + 4 * DAY;
    expect((await vaultSweep(w.deps)).lapsed).toBe(1);
    const st = (await w.req("status", "", "", "")).body as { state: string; restoreUntil: number; deleteAt: number };
    expect(st.state).toBe("read-only");
    expect((await w.req("upload-start", slot, "f".repeat(32), String(VAULT_PAD_BYTES))).body).toMatchObject({ code: "vault-read-only" });
    expect((await w.req("download", slot, OBJ, "", owner)).status).toBe(200);
    w.clock.now = st.restoreUntil + 1;
    expect((await w.req("download", slot, OBJ, "", owner)).body).toMatchObject({ code: "vault-held" });
    w.clock.now = st.deleteAt + 1;
    expect((await vaultSweep(w.deps)).deleted).toBe(1);
    expect(w.store.objects.size).toBe(0);
    expect(await w.vaults.get(vaultId)).toBeNull();
  });

  it("gives a new, never paid vault a month before it lapses", async () => {
    const w = world();
    await openWithWriter(w);
    expect(((await w.req("status", "", "", "")).body as { state: string }).state).toBe("active");
    w.clock.now += 10 * DAY;
    expect((await vaultSweep(w.deps)).lapsed).toBe(0);
    w.clock.now += 25 * DAY;
    expect((await vaultSweep(w.deps)).lapsed).toBe(1);
  });

  it("aborts an upload left unfinished for two days", async () => {
    const w = world();
    await openWithWriter(w);
    await w.redeem({ v: 1, vault: vaultId, for: "vault", blocks: 1, vouchers: mint(1) });
    await w.req("upload-start", slot, OBJ, String(VAULT_PAD_BYTES));
    w.clock.now += 3 * DAY;
    expect((await vaultSweep(w.deps)).aborted).toBe(1);
    expect(((await w.req("status", "", "", "")).body as { usedBytes: number }).usedBytes).toBe(0);
  });
});
