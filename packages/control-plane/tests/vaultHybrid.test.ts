// Q01 P39 B-18: a vault's owner and writer keys may be Ed25519 + ML-DSA-65 hybrid keys; `.com` can refuse the legacy form.
import { describe, expect, it } from "vitest";
import {
  DEFAULT_PAYMENTS_CONFIG,
  deriveVaultId,
  deriveVaultOwnerHybridKey,
  deriveVaultSlot,
  hybridSigKeygen,
  signVaultOpen,
  signVaultRequest,
  signVaultWriter,
  vaultSignerPubHex,
  vaultWriterId,
} from "@flagship/protocol";
import { InMemoryMeterStorage, InMemoryTierStorage, InMemoryVaultStorage } from "@flagship/storage";
import { handleVaultOpen, handleVaultRequest, handleVaultWriter, type VaultDeps } from "../src/vault.js";

const T0 = Date.UTC(2026, 11, 1);
const umk = { seed: new Uint8Array(32).fill(0x2a) };
const vaultId = deriveVaultId(umk);
const slot = deriveVaultSlot(umk, "home.harry.flagship.services");
const ownerK = deriveVaultOwnerHybridKey(umk);
const owner = { hybridSecretKey: ownerK.secretKey };
const wsk = new Uint8Array(64).map((_, i) => i + 9);
const writer = { hybridSecretKey: wsk };
const ownerPub = vaultSignerPubHex(owner);
const writerPub = vaultSignerPubHex(writer);

function deps(extra: Partial<VaultDeps> = {}): VaultDeps {
  return {
    vaults: new InMemoryVaultStorage(),
    store: {} as never,
    config: DEFAULT_PAYMENTS_CONFIG,
    meter: new InMemoryMeterStorage(),
    tiers: new InMemoryTierStorage(),
    now: () => T0,
    ...extra,
  };
}

describe("hybrid vault keys", () => {
  it("opens, authorises a writer and answers the writer's status request", async () => {
    const d = deps({ requireHybridKeys: true });
    expect(ownerPub).toHaveLength(3968);
    expect(ownerK.publicKey).toEqual(hybridSigKeygen(ownerK.secretKey.subarray(0, 32), ownerK.secretKey.subarray(32)).publicKey);
    const o = { vaultId, ownerPub, issuedAt: T0 };
    expect((await handleVaultOpen(d, { ...o, signature: signVaultOpen(o, owner) })).status).toBe(200);
    const w = { vaultId, slot, writerPub, issuedAt: T0 };
    expect((await handleVaultWriter(d, { ...w, signature: signVaultWriter(w, owner) })).status).toBe(200);
    expect(await d.vaults.writer(vaultId, vaultWriterId(writerPub))).not.toBeNull();
    const request = { vaultId, signerPub: writerPub, op: "status" as const, slot: "", object: "", arg: "", issuedAt: T0 };
    expect((await handleVaultRequest(d, { request, signature: signVaultRequest(request, writer) })).status).toBe(200);
    const bad = signVaultRequest(request, writer).replace(/.$/, (c) => (c === "0" ? "1" : "0"));
    expect((await handleVaultRequest(d, { request, signature: bad })).status).toBe(403);
  });
  it("refuses a legacy key when hybrid is required, and a legacy signature under a hybrid key", async () => {
    const legacy = { privateKey: new Uint8Array(32).fill(3), publicKey: new Uint8Array(32) };
    const strict = deps({ requireHybridKeys: true });
    const lo = { vaultId, ownerPub: "ab".repeat(32), issuedAt: T0 };
    expect((await handleVaultOpen(strict, { ...lo, signature: "00".repeat(64) })).body).toMatchObject({ code: "classical-key" });
    const d = deps();
    const o = { vaultId, ownerPub, issuedAt: T0 };
    expect((await handleVaultOpen(d, { ...o, signature: "00".repeat(64) })).status).toBe(403);
    void legacy;
  });
});
