// This server's part of a UMK rotation (pq-suites.md §33.2 step 4, §33.3-§33.4 R2; P27): the journal moves one step at a
// time against fake LUKS and keyd, waits where a precondition does not hold yet, resumes after a restart from its file
// alone, and keeps the disk `exposed` until the old keyslot is gone and a re-encryption finished.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { accountBackupRecipient, canonicalJson, diskBackupManifestFields, hybridSigKeygen, signDiskBackupManifest, type AuthState, type DiskBackupWire } from "@flagship/protocol";
import { createHash } from "node:crypto";
import { UmkMigrationDriver, type DiskMigrationStep, type UmkMigrationOptions } from "../src/umkMigration.js";

const seed = (n: number) => new Uint8Array(32).fill(n);
const FQDN = "home.alice.flagship.services";
const ACCOUNT_ID = "a1".repeat(16);
const SERVER_ID = "5e".repeat(32);
const MIGRATION = "7c".repeat(16);
const OLD_P = new Uint8Array(64).fill(0x11);
const NEW_P = new Uint8Array(64).fill(0x22);
const STK = hybridSigKeygen(seed(0x36), seed(0x37));

function headAt(epoch: number, umk: Uint8Array): AuthState {
  const r = accountBackupRecipient(umk);
  return {
    body: { accountId: ACCOUNT_ID, umkEpoch: epoch, accountBackupRecipient: r, servers: [{ serverId: SERVER_ID, domain: FQDN }] },
  } as unknown as AuthState;
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "umk-migration-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function harness(over: Partial<UmkMigrationOptions> = {}) {
  const steps: DiskMigrationStep[] = [];
  const world = {
    head: headAt(1, seed(0x51)),
    keydP: OLD_P as Uint8Array,
    keydGen: 3,
    deposits: [] as { backup: DiskBackupWire; manifest: unknown }[],
    wrapsAcked: true,
    reencrypt: "running" as string,
    slots: [OLD_P] as Uint8Array[],
  };
  const o: UmkMigrationOptions = {
    journalPath: join(dir, "umk-migration.key"),
    keyDir: join(dir, "keys"),
    serverFqdn: FQDN,
    runner: {
      async step(s) {
        steps.push(s);
        if (s === "add") world.slots = [OLD_P, NEW_P];
        if (s === "kill") world.slots = [NEW_P];
        if (s === "reencrypt-status") return world.reencrypt;
        return "ok";
      },
    },
    head: () => world.head,
    signManifest: async (backup, next) => {
      const gen = Buffer.from(next).equals(Buffer.from(world.keydP)) ? world.keydGen : world.keydGen + 1;
      const fields = diskBackupManifestFields(backup, gen, next, 1_000);
      return signDiskBackupManifest(fields, STK.secretKey);
    },
    deposit: async (copy) => {
      world.deposits.push(copy);
      return "stored";
    },
    advance: async (current, next) => {
      if (Buffer.from(world.keydP).equals(Buffer.from(next))) return world.keydGen;
      expect(Buffer.from(current)).toEqual(Buffer.from(world.keydP));
      world.keydP = next;
      world.keydGen += 1;
      return world.keydGen;
    },
    wrapsCommitted: async () => world.wrapsAcked,
    keyslotGen: async () => world.keydGen,
    archiveIds: async () => [],
    randomKey: () => NEW_P,
    now: () => 5_000,
    ...over,
  };
  return { o, steps, world, driver: new UmkMigrationDriver(o) };
}
const start = (d: UmkMigrationDriver, compromise: boolean) =>
  d.start({ accountId: ACCOUNT_ID, serverId: SERVER_ID, migrationId: MIGRATION, toEpoch: 2, compromise, currentKey: OLD_P });
const digest = (m: unknown) => createHash("sha256").update(canonicalJson(m)).digest("hex");

describe("UMK migration on the box", () => {
  it("replays the original compromise cutoff after restart before advancing the disk migration", async () => {
    let now = 5_000, fail = true;
    const cutoffs: number[] = [];
    const archive = "ab".repeat(16);
    const h = harness({
      archiveIds: async () => [archive],
      now: () => now,
      onCompromise: async (at) => {
        cutoffs.push(at);
        if (fail) throw new Error("archive state unavailable");
      },
    });
    await expect(start(h.driver, true)).rejects.toThrow("archive state unavailable");
    expect((await h.driver.read())?.pendingCompromiseAt).toBe(5_000);
    h.world.head = headAt(2, seed(0x52));
    const recipient = h.world.head.body.accountBackupRecipient.keyId;
    const restarted = new UmkMigrationDriver(h.o);
    expect(await restarted.authorizesArchiveRecipient(MIGRATION, archive, recipient)).toBe(false);
    await expect(restarted.step()).rejects.toThrow("archive state unavailable");
    expect(h.steps).toEqual([]);

    now = 9_000;
    fail = false;
    expect((await restarted.step())?.step).toBe("backup-sealed");
    expect((await restarted.read())?.pendingCompromiseAt).toBeUndefined();
    expect(await restarted.authorizesArchiveRecipient(MIGRATION, archive, recipient)).toBe(true);
    expect(cutoffs).toEqual([5_000, 5_000, 5_000]);
    await start(restarted, true);
    expect(cutoffs).toHaveLength(3);
  });

  it("preserves both archive acknowledgements when they arrive concurrently", async () => {
    const first = "ab".repeat(16), second = "cd".repeat(16);
    const h = harness({ archiveIds: async () => [first, second] });
    await start(h.driver, false);
    h.world.head = headAt(2, seed(0x52));
    const recipient = h.world.head.body.accountBackupRecipient.keyId;
    await Promise.all([first, second].map(id => h.driver.archiveRewrapped(MIGRATION, id, recipient)));
    expect((await h.driver.read())?.record.archives).toEqual({ [first]: "rewrapped", [second]: "rewrapped" });
  });

  it("binds archive rewrap to the inventoried archive and exact verified recipient epoch", async () => {
    const archive = "ab".repeat(16);
    const h = harness({ archiveIds: async () => [archive] });
    await start(h.driver, false);
    const next = headAt(2, seed(0x52));
    const recipient = next.body.accountBackupRecipient.keyId;
    const allowed = () => h.driver.authorizesArchiveRecipient(MIGRATION, archive, recipient);
    expect(await allowed()).toBe(false);
    h.world.head = next;
    expect(await allowed()).toBe(true);
    expect(await h.driver.authorizesArchiveRecipient(MIGRATION, archive, "00".repeat(32))).toBe(false);
    expect(await h.driver.authorizesArchiveRecipient(MIGRATION, "00".repeat(16), recipient)).toBe(false);
    expect(await h.driver.authorizesArchiveRecipient("00".repeat(16), archive, recipient)).toBe(false);
    h.world.head = { ...next, body: { ...next.body, servers: [] } };
    expect(await allowed()).toBe(false);
    h.world.head = headAt(3, seed(0x52));
    expect(await allowed()).toBe(false);
  });

  it("holds migration when saved-backup inventory is missing or malformed", async () => {
    for (const archiveIds of [undefined, async () => ["invalid"]]) {
      const h = harness({archiveIds});
      await expect(start(h.driver, true)).rejects.toThrow(/inventory/);
      expect(await h.driver.read()).toBeNull();
    }
  });
  it("never inserts an unknown archive into the migration checklist", async () => {
    const id = "ab".repeat(16), h = harness({archiveIds: async () => [id]});
    await start(h.driver, false);
    h.world.head = headAt(2, seed(0x52));
    const recipient = h.world.head.body.accountBackupRecipient.keyId;
    await expect(h.driver.archiveRewrapped(MIGRATION, "cd".repeat(16), recipient)).rejects.toThrow(/committed migration/);
    expect((await h.driver.read())?.record.archives).toEqual({[id]: "pending"});
    await h.driver.archiveRewrapped(MIGRATION, id, recipient);
    expect((await h.driver.read())?.record.archives).toEqual({[id]: "rewrapped"});
  });
  it("waits for the committed state, then stages and verifies the new keyslot before any backup", async () => {
    const h = harness();
    await start(h.driver, true);
    expect((await h.driver.step())?.step).toBe("staged");
    expect(h.steps).toEqual([]);
    h.world.head = headAt(2, seed(0x52));
    const r = await h.driver.step();
    expect(r?.step).toBe("backup-sealed");
    expect(h.steps).toEqual(["add", "test"]);
    // The copy is of P', sealed to the new recipient, at the next keyslot generation.
    const m = h.world.deposits[0]!.manifest as { keyslotGen: number; recipientKeyId: string };
    expect(m.keyslotGen).toBe(4);
    expect(m.recipientKeyId).toBe(accountBackupRecipient(seed(0x52)).keyId);
    expect((await h.driver.view())?.exposure).toBe("exposed");
  });

  it("never retires the old slot before a UMK holder verified the copy and the wraps are acknowledged", async () => {
    const h = harness();
    h.world.head = headAt(2, seed(0x52));
    await start(h.driver, true);
    await h.driver.step();
    expect(h.steps).not.toContain("kill");
    const m = h.world.deposits[0]!.manifest;
    expect(await h.driver.backupVerified(4, "00".repeat(32))).toBe(false);
    expect(await h.driver.backupVerified(3, digest(m))).toBe(false);
    expect(await h.driver.backupVerified(4, digest(m))).toBe(true);
    h.world.wrapsAcked = false;
    expect((await h.driver.step())?.step).toBe("backup-verified");
    expect(h.world.keydGen).toBe(4);
    expect(h.steps).not.toContain("kill");
    h.world.wrapsAcked = true;
    // A restart: a new driver reads only the journal file.
    const again = new UmkMigrationDriver(h.o);
    expect((await again.step())?.step).toBe("reencrypt-running");
    expect(h.steps).toEqual(["add", "test", "kill", "reencrypt-start", "reencrypt-status"]);
    expect((await again.view())?.exposure).toBe("exposed");
    h.world.reencrypt = "done";
    const r = await again.step();
    expect(r?.step).toBe("done");
    expect((await again.view())?.exposure).toBe("clear");
    const j = JSON.parse(readFileSync(h.o.journalPath, "utf8"));
    expect(j.oldKeyHex).toBeUndefined();
    expect(j.newKeyHex).toBeUndefined();
  });

  it("keeps the label after a declined re-encryption and re-enters when the owner asks later", async () => {
    const h = harness();
    h.world.head = headAt(2, seed(0x52));
    await start(h.driver, true);
    await h.driver.reencrypt(MIGRATION, "decline");
    await h.driver.step();
    await h.driver.backupVerified(4, digest(h.world.deposits[0]!.manifest));
    expect((await h.driver.step())?.step).toBe("done");
    expect((await h.driver.view())?.exposure).toBe("exposed");
    expect(h.steps).not.toContain("reencrypt-start");
    await h.driver.reencrypt(MIGRATION, "start");
    h.world.reencrypt = "done";
    await h.driver.step();
    expect((await h.driver.step())?.step).toBe("done");
    expect((await h.driver.view())?.exposure).toBe("clear");
  });

  it("without a compromise reseals the unchanged passphrase to the new recipient and keeps the keyslot", async () => {
    const h = harness();
    h.world.head = headAt(2, seed(0x52));
    await start(h.driver, false);
    await h.driver.step();
    const m = h.world.deposits[0]!.manifest as { keyslotGen: number };
    expect(m.keyslotGen).toBe(3);
    expect((await h.driver.view())?.exposure).toBe("rekeying");
    await h.driver.backupVerified(3, digest(m));
    expect((await h.driver.step())?.step).toBe("done");
    expect(h.steps).toEqual([]);
    expect(h.world.keydGen).toBe(3);
  });

  it("refuses a passphrase that is neither of the running migration's", async () => {
    const h = harness();
    await start(h.driver, true);
    await expect(h.driver.start({ accountId: ACCOUNT_ID, serverId: SERVER_ID, migrationId: MIGRATION, toEpoch: 2, compromise: true, currentKey: new Uint8Array(64).fill(0x33) })).rejects.toThrow(/neither/);
  });
});
