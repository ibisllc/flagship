// The box's vault uploader (server-daemon vault/vaultClient.ts) against `.com`'s vault handlers and a fake provider:
// padded parts straight to the provider, two generations kept, a full vault said once, a lapse warned.
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_PAYMENTS_CONFIG,
  VAULT_PAD_BYTES,
  deriveVaultId,
  deriveVaultOwnerKey,
  deriveVaultSlot,
  finalizeVoucher,
  newVoucherRequest,
  signVaultOpen,
  signVaultWriter,
  vaultUnitMs,
  signBlindedVoucher,
} from "@flagship/protocol";
import { InMemoryBlindVoucherStorage, InMemoryMeterStorage, InMemoryTierStorage, InMemoryVaultStorage } from "@flagship/storage";
import { KeydService } from "../../keyd/src/service.js";
import { buildVaultClient } from "../../server-daemon/src/vault/vaultClient.js";
import { voucherSigningKeysFromEnv } from "../src/blindVouchers.js";
import { handleVaultOpen, handleVaultRequest, handleVaultVoucherRedeem, handleVaultWriter, vaultSweep, type VaultDeps } from "../src/vault.js";
import type { VaultObjectStore } from "../src/vaultObjectStore.js";

const DAY = 86_400_000;
const cfg = DEFAULT_PAYMENTS_CONFIG;
const umk = { seed: new Uint8Array(32).fill(0x2a) };
const vaultId = deriveVaultId(umk);
const owner = deriveVaultOwnerKey(umk);
const slot = deriveVaultSlot(umk, "home.harry.flagship.services");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const voucherKeyFile = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: voucherKeyFile.jwk }]));

const dirs: string[] = [];
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
});

function bundle(bytes: number, createdAt: number) {
  const data = randomBytes(bytes);
  return { archiveId: randomBytes(16).toString("hex"), createdAt, bytes, sha256: createHash("sha256").update(data).digest("hex"), read: async (o: number, l: number) => data.subarray(o, o + l) };
}

describe("box vault client against .com", () => {
  it("uploads padded parts, keeps two generations, and warns of a lapse", async () => {
    const clock = { now: Date.UTC(2026, 11, 1) };
    const vaults = new InMemoryVaultStorage();
    const puts: Array<{ url: string; bytes: number }> = [];
    const objects = new Map<string, number>();
    const store: VaultObjectStore = {
      createMultipart: async () => `u${puts.length}`,
      presignPart: async (key, id, n) => `https://store.example/${key}?partNumber=${n}&uploadId=${id}`,
      complete: async (key, _id, etags) => void objects.set(key, etags.length),
      abort: async () => {},
      presignGet: async (key) => `https://store.example/${key}`,
      delete: async (key) => void objects.delete(key),
      readRange: async () => ({ bytes: new Uint8Array(0), total: 0 }),
    };
    const deps: VaultDeps = { vaults, store, config: cfg, meter: new InMemoryMeterStorage(), tiers: new InMemoryTierStorage(), now: () => clock.now };
    const notes: string[] = [];
    let current = bundle(VAULT_PAD_BYTES + 5, clock.now);
    const dir = await mkdtemp(join(tmpdir(), "vault-box-"));
    dirs.push(dir);
    const fetchImpl = (async (url: string, init: RequestInit) => {
      if (url.startsWith("https://store.example/")) {
        puts.push({ url, bytes: (init.body as Buffer).length });
        return new Response(null, { status: 200, headers: { etag: `"${puts.length}"` } });
      }
      expect(url).toBe("https://flagshipserver.com/api/vault/request");
      const r = await handleVaultRequest(deps, JSON.parse(String(init.body)));
      return new Response(JSON.stringify(r.body), { status: r.status });
    }) as typeof fetch;
    const keyd = new KeydService({ identitySeed: randomBytes(32), vaultWriterSeed: randomBytes(32) });
    const client = buildVaultClient({
      dir, comBaseUrl: "https://flagshipserver.com/", enabled: () => true,
      writerPublicKey: () => String(keyd.handle({ id: 1, op: "vault.public", args: {} }).result.publicKey),
      signWriterRequest: (args) => String(keyd.handle({ id: 2, op: "vault.sign", args }).result.sig),
      newestBundle: async () => current, fetch: fetchImpl, note: (k) => void notes.push(k), now: () => clock.now,
    });

    // Not set up yet: the owner's device opens the vault and lets this box's writer key in, then hands it the ids.
    expect(await client.tick()).toBe("not-set-up");
    const writerPub = (await client.status()).writerPub;
    const o = { vaultId, ownerPub: hex(owner.publicKey), issuedAt: clock.now };
    await handleVaultOpen(deps, { ...o, signature: signVaultOpen(o, owner) });
    const w = { vaultId, slot, writerPub, issuedAt: clock.now };
    await handleVaultWriter(deps, { ...w, signature: signVaultWriter(w, owner) });
    const http = client.http({ check: () => null });
    expect((await http({ method: "POST", path: "/api/screens/vault/config", headers: {}, body: Buffer.from(JSON.stringify({ vaultId, slot })) }))!.status).toBe(200);

    // No space: full, said once in Activity.
    expect(await client.tick()).toBe("full");
    expect(notes).toEqual(["server.vault.full"]);
    // Pay for one block; the next try (an hour later) uploads two padded 64 MiB parts.
    const reqs = [newVoucherRequest(keys[0]!.pub)];
    const sigs = reqs.map((r) => signBlindedVoucher(keys[0]!.sk, r.blinded));
    await handleVaultVoucherRedeem({ vaults, config: cfg, voucherKeys: keys, includedKeys: [], store: new InMemoryBlindVoucherStorage(), now: () => clock.now }, { v: 1, vault: vaultId, for: "vault", blocks: 1, vouchers: [finalizeVoucher(keys[0]!.pub, reqs[0]!.pending, sigs[0]!)] });
    clock.now += 2 * 60 * 60_000;
    expect(await client.tick()).toBe("ok");
    expect(puts.map((p) => p.bytes)).toEqual([VAULT_PAD_BYTES, VAULT_PAD_BYTES]);
    expect(objects.size).toBe(1);

    // Two more days, two more generations: the oldest goes.
    for (let i = 0; i < 2; i++) {
      clock.now += DAY + 1;
      current = bundle(10, clock.now);
      expect(await client.tick()).toBe("ok");
    }
    expect(objects.size).toBe(2);
    expect((await client.status()).remote?.usedBytes).toBe(VAULT_PAD_BYTES * 2);

    // The block lapses: read-only, a warning, nothing uploaded.
    clock.now = Date.UTC(2026, 11, 1) + vaultUnitMs(cfg, 1) + 4 * DAY;
    await vaultSweep(deps);
    clock.now += 32 * DAY;
    current = bundle(10, clock.now);
    const before = puts.length;
    expect(await client.tick()).toBe("read-only");
    expect(puts.length).toBe(before);
    expect(notes).toContain("server.vault.lapse");
  });
});
