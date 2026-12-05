/**
 * The disk's keyslot change after an account-key change (diskRekey.ts): the order of its steps, the
 * journal a crash resumes from, the rollbacks, and its route through the re-key consumer (a `disk-rekey`
 * carrier signed by the admin root and confirmed by the new account key). The root steps run against
 * a fake volume that reads the key files the way the broker's script does.
 */
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  accountBackupRecipient,
  buildDiskRekey,
  checkDiskBackupManifest,
  checkDiskBackupPassphrase,
  diskBackupManifestFields,
  ed,
  hybridSealKeygen,
  hybridSigKeygen,
  openAtBox,
  openDiskBackup,
  signDiskBackupManifest,
  type DiskBackupManifestWire,
  type DiskBackupWire,
  type RekeyCarrier,
} from "@flagship/protocol";
import { AccountKeyEpochGate, type AccountKeyPin, type AccountKeyPinStore } from "../src/accountKeyRotationConsumer.js";
import { changeDiskKeyslot, diskBackupTarget, type DepositVerdict, type DiskKeyslotRunner, type DiskRekeyOptions, type DiskRekeyStep } from "../src/diskRekey.js";
import { pollServerRekeys, withDiskRekey, type ServerRekeyApply } from "../src/serverRekeyConsumer.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const FQDN = "home.alice.flagship.services";
const BOX = { seed: seed(0x31), pub: ed.getPublicKey(seed(0x31)) };
const BOX_KEM_SEED = seed(0x32);
const BOX_KEM = hybridSealKeygen(BOX_KEM_SEED).publicKey;
const ROOT = { seed: seed(0x32), pub: ed.getPublicKey(seed(0x32)) };
const IRK = { seed: seed(0x34), pub: ed.getPublicKey(seed(0x34)) };
/** The account root whose backup recipient the box's copy is sealed to (pq-suites.md §31). */
const UMK = seed(0x35);
const ACCOUNT_ID = "a1".repeat(16);
const SERVER_ID = "5e".repeat(32);
const TARGET = { recipient: accountBackupRecipient(UMK), accountId: ACCOUNT_ID, serverId: SERVER_ID, umkEpoch: 1 };
const open = (w: DiskBackupWire) => openDiskBackup({ umk: UMK, wire: w, expect: { accountId: ACCOUNT_ID, serverId: SERVER_ID } });
const STK_SECRET = new Uint8Array([...seed(0x36), ...seed(0x37)]);
const STK_PUB = hybridSigKeygen(seed(0x36), seed(0x37)).publicKey;
const OLD = new Uint8Array(64).fill(0x51);
const NEW = new Uint8Array(64).fill(0x52);

/** A LUKS volume's keyslots, changed by the three steps exactly as DISK_REKEY_SCRIPT does. */
function fakeVolume(keyDir: string) {
  const v = { slots: [hex(OLD)], steps: [] as (DiskRekeyStep | "rewrap")[], fail: new Set<DiskRekeyStep>() };
  const file = (n: string) => (existsSync(join(keyDir, n)) ? readFileSync(join(keyDir, n)).toString("hex") : "");
  const runner: DiskKeyslotRunner = {
    async step(s) {
      v.steps.push(s);
      if (v.fail.has(s)) throw new Error(`diskkey ${s}: failed`);
      const [o, n] = [file("old.key"), file("new.key")];
      if (s === "add") {
        if (v.slots.includes(n)) return "new=1";
        if (!v.slots.includes(o)) throw new Error("diskkey add: the current key opens no keyslot");
        v.slots.push(n);
      } else if (s === "kill") {
        if (!v.slots.includes(n)) throw new Error("diskkey kill: the new key does not open the volume");
        v.slots = [n];
      } else {
        if (!v.slots.includes(o)) throw new Error("diskkey drop-new: the current key opens no keyslot");
        v.slots = v.slots.filter((k) => k !== n || k === o);
      }
      return "ok";
    },
  };
  return { v, runner };
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "disk-rekey-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function setup(verdicts: DepositVerdict[] = ["stored"]) {
  const keyDir = join(dir, "run");
  const vol = fakeVolume(keyDir);
  const deposits: DiskBackupWire[] = [];
  const manifests: DiskBackupManifestWire[] = [];
  /** keyd's P and keyslot generation (packages/keyd bootShare.ts), as `disk.backup.sign` / `disk.keyslot.advance` see them. */
  const keyd = { P: hex(OLD), gen: 1, advances: 0, staged: null as string | null, wrapsUnder: hex(OLD), wrapsStored: true };
  const o: DiskRekeyOptions = {
    journalPath: join(dir, "disk-rekey.key"),
    keyDir,
    runner: vol.runner,
    serverFqdn: FQDN,
    backupTarget: async () => TARGET,
    signManifest: async (backup, next) =>
      signDiskBackupManifest(diskBackupManifestFields(backup, hex(next) === keyd.P ? keyd.gen : keyd.gen + 1, next, Date.now()), STK_SECRET),
    rewrap: async (current, next) => {
      vol.v.steps.push("rewrap");
      if (keyd.P !== hex(next)) {
        if (keyd.P !== hex(current)) throw new Error("keyslot-mismatch");
        keyd.staged = hex(next);
      }
      if (!keyd.wrapsStored) throw new Error("the unlock wraps under the new disk key are not stored (deposit-failed)");
      keyd.wrapsUnder = hex(next);
    },
    advance: async (current, next) => {
      if (keyd.P === hex(next)) return;
      if (keyd.P !== hex(current)) throw new Error("keyslot-mismatch");
      // The old keyslot may only have gone once the wraps at .com open the new one.
      if (keyd.staged !== hex(next) || keyd.wrapsUnder !== hex(next)) throw new Error("keyslot-not-staged");
      keyd.staged = null;
      keyd.P = hex(next);
      keyd.gen += 1;
      keyd.advances += 1;
    },
    deposit: async (copy) => {
      deposits.push(copy.backup);
      manifests.push(copy.manifest);
      return verdicts.length > 1 ? verdicts.shift()! : verdicts[0]!;
    },
    randomKey: () => NEW.slice(),
  };
  const journal = () => (existsSync(o.journalPath) ? (JSON.parse(readFileSync(o.journalPath, "utf8")) as { state: string; oldKeyHex?: string }) : null);
  return { o, vol, deposits, manifests, keyd, journal, keyDir };
}

describe("changeDiskKeyslot", () => {
  it("adds, stores the new copy, then leaves the new key as the only keyslot", async () => {
    const t = setup();
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).toBe("done");
    expect(t.vol.v.steps).toEqual(["add", "rewrap", "kill"]);
    expect(t.vol.v.slots).toEqual([hex(NEW)]);
    // `.com`'s copy is the new key, sealed to the new account key.
    expect(open(t.deposits[0]!)).toEqual(NEW);
    // keyd's manifest names generation 2 and commits to the new key; keyd moves P only after the kill.
    const m = checkDiskBackupManifest(t.manifests[0], t.deposits[0], STK_PUB).manifest;
    expect(m.keyslotGen).toBe(2);
    checkDiskBackupPassphrase(m, NEW);
    expect(t.keyd).toMatchObject({ P: hex(NEW), gen: 2, advances: 1 });
    expect(t.journal()).toEqual({ v: 1, toEpoch: 1, state: "done" });
    expect(existsSync(t.keyDir)).toBe(false);
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: NEW })).toBe("already");
  });

  it("keeps both keyslots and sends the copy again when `.com` gave no answer", async () => {
    const t = setup(["unknown", "stored"]);
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).rejects.toThrow(/sent again/);
    expect(t.vol.v.slots).toEqual([hex(OLD), hex(NEW)]);
    expect(t.journal()?.state).toBe("added");
    expect(existsSync(t.keyDir)).toBe(false);
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).toBe("done");
    expect(t.vol.v.steps).toEqual(["add", "rewrap", "kill"]);
    expect(t.deposits.length).toBe(2);
    expect(open(t.deposits[1]!)).toEqual(NEW);
    expect(t.vol.v.slots).toEqual([hex(NEW)]);
  });

  it("rolls the new keyslot back when `.com` refused the copy", async () => {
    const t = setup(["refused"]);
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).rejects.toThrow(/refused/);
    expect(t.vol.v.steps).toEqual(["add", "drop-new"]);
    expect(t.vol.v.slots).toEqual([hex(OLD)]);
    expect(t.journal()).toBeNull();
    // keyd still holds the old key at generation 1: the copy .com keeps is still the right one.
    expect(t.keyd).toMatchObject({ P: hex(OLD), gen: 1, advances: 0 });
  });

  it("rolls back a failed add, and a key that opens nothing changes nothing", async () => {
    const t = setup();
    t.vol.v.fail.add("add");
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).rejects.toThrow(/add/);
    expect(t.vol.v.steps).toEqual(["add", "drop-new"]);
    expect(t.journal()).toBeNull();
    t.vol.v.fail.clear();
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: new Uint8Array(64).fill(9) })).rejects.toThrow(/opens no keyslot/);
    expect(t.vol.v.slots).toEqual([hex(OLD)]);
    expect(t.deposits.length).toBe(0);
  });

  it("never rolls back once the copy is stored: a failed kill is run again", async () => {
    const t = setup();
    t.vol.v.fail.add("kill");
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).rejects.toThrow(/kill/);
    expect(t.journal()?.state).toBe("deposited");
    expect(t.vol.v.slots).toEqual([hex(OLD), hex(NEW)]);
    t.vol.v.fail.clear();
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).toBe("done");
    expect(t.vol.v.steps).toEqual(["add", "rewrap", "kill", "rewrap", "kill"]);
    expect(t.deposits.length).toBe(1);
    expect(t.vol.v.slots).toEqual([hex(NEW)]);
  });

  it("keeps the old keyslot until the wraps under the new key are stored at `.com`", async () => {
    const t = setup();
    t.keyd.wrapsStored = false;
    await expect(changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).rejects.toThrow(/not stored/);
    // Both keyslots still open the disk; the wraps `.com` holds open the old one, so a boot now still unlocks.
    expect(t.vol.v.steps).toEqual(["add", "rewrap"]);
    expect(t.vol.v.slots).toEqual([hex(OLD), hex(NEW)]);
    expect(t.journal()?.state).toBe("deposited");
    expect(t.keyd).toMatchObject({ P: hex(OLD), gen: 1, staged: hex(NEW), wrapsUnder: hex(OLD) });
    t.keyd.wrapsStored = true;
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).toBe("done");
    expect(t.vol.v.steps).toEqual(["add", "rewrap", "rewrap", "kill"]);
    expect(t.vol.v.slots).toEqual([hex(NEW)]);
    expect(t.keyd).toMatchObject({ P: hex(NEW), gen: 2, staged: null, wrapsUnder: hex(NEW) });
    expect(t.deposits.length).toBe(1);
  });

  it("resumes a change interrupted before its add, with the keys it journaled", async () => {
    const t = setup();
    const { writeFileSync } = await import("node:fs");
    writeFileSync(t.o.journalPath, JSON.stringify({ v: 1, toEpoch: 1, state: "started", oldKeyHex: hex(OLD), newKeyHex: hex(new Uint8Array(64).fill(0x53)) }));
    expect(await changeDiskKeyslot(t.o, { toEpoch: 1, currentKey: OLD })).toBe("done");
    expect(t.vol.v.slots).toEqual([hex(new Uint8Array(64).fill(0x53))]);
  });

  it("finishes an earlier change whose copy `.com` holds before starting the next", async () => {
    const t = setup();
    const mid = new Uint8Array(64).fill(0x60);
    const { writeFileSync } = await import("node:fs");
    t.vol.v.slots = [hex(OLD), hex(mid)];
    writeFileSync(t.o.journalPath, JSON.stringify({ v: 1, toEpoch: 1, state: "added", oldKeyHex: hex(OLD), newKeyHex: hex(mid) }));
    // The admin device found `mid` on `.com`: the earlier change's copy did land.
    expect(await changeDiskKeyslot(t.o, { toEpoch: 2, currentKey: mid })).toBe("done");
    expect(t.vol.v.slots).toEqual([hex(NEW)]);
  });
});

describe("diskBackupTarget (pq-suites.md §31.1: the recipient comes from the verified head)", () => {
  const head = (servers: { domain: string; serverId: string }[], xwingPub = TARGET.recipient.xwingPub) =>
    ({ body: { accountId: ACCOUNT_ID, umkEpoch: 2, accountBackupRecipient: { keyId: TARGET.recipient.keyId, xwingPub }, servers }, stateHash: "", records: new Map() }) as unknown as Parameters<typeof diskBackupTarget>[0];
  it("takes the recipient, account, this server's id and the epoch from the head", () => {
    expect(diskBackupTarget(head([{ domain: FQDN, serverId: SERVER_ID }]), FQDN)).toEqual({ ...TARGET, umkEpoch: 2 });
  });
  it("refuses without a head, for a server the head does not list, and a recipient whose id is not its key", () => {
    expect(() => diskBackupTarget(null, FQDN)).toThrow(/no verified/);
    expect(() => diskBackupTarget(head([{ domain: "other.alice.flagship.services", serverId: SERVER_ID }]), FQDN)).toThrow(/does not list/);
    expect(() => diskBackupTarget(head([{ domain: FQDN, serverId: SERVER_ID }], accountBackupRecipient(seed(9)).xwingPub), FQDN)).toThrow();
  });
});

describe("the disk re-key through the consumer", () => {
  const pinAt = (epoch: number, rekeyDue: string[]): AccountKeyPin => ({
    epoch, irkPubHex: hex(IRK.pub), aidPubHex: null, adminRootPubHex: hex(ROOT.pub), laneConsumed: 1, lastDigestHex: null, updatedAt: 0, rekeyDue,
  });
  const memPin = (p: AccountKeyPin): AccountKeyPinStore & { pin: AccountKeyPin } => {
    const s = { pin: p, read: async () => s.pin, write: async (n: AccountKeyPin) => void (s.pin = n) };
    return s;
  };
  const disk = (confirmSeed = IRK.seed, diskKey = OLD) =>
    buildDiskRekey({ serverDomain: FQDN, toEpoch: 1, diskKey, boxKemPub: BOX_KEM, issuedAt: 12, adminRoot: (m) => ed.sign(m, ROOT.seed), newIrk: (m) => ed.sign(m, confirmSeed) });

  async function poll(carrier: RekeyCarrier) {
    const t = setup();
    const store = memPin(pinAt(1, ["disk"]));
    const notes: string[] = [];
    const restarts: string[] = [];
    const base: ServerRekeyApply = { apply: async () => "stored" };
    const applier = withDiskRekey(base, {
      serverDomain: FQDN,
      openSealed: (b) => openAtBox({ kemSeed: BOX_KEM_SEED, purpose: "flagship/disk-rekey-seal/v1", serverDomain: FQDN, sealed: b }),
      change: (req) => changeDiskKeyslot(t.o, req),
    });
    let served = false;
    const fetchImpl = (async () => {
      const body = served ? { deposits: [] } : { deposits: [carrier] };
      served = true;
      return new Response(JSON.stringify(body), { status: body.deposits.length ? 200 : 404 });
    }) as unknown as typeof fetch;
    const out = await pollServerRekeys({
      serverDomain: FQDN, username: "alice", controlPlaneBaseUrl: "https://com.example", fetchImpl, pinStore: store, gate: new AccountKeyEpochGate(),
      adminRootPub: () => ROOT.pub, ownerIrkPub: () => IRK.pub, pendingPath: join(dir, "pending.json"), applier, pq: null,
      note: (kind) => notes.push(kind), restart: (r) => restarts.push(r),
    });
    return { t, store, out, notes, restarts };
  }

  it("changes the keyslot, clears the family and does not restart", async () => {
    const r = await poll(disk());
    expect(r.out).toEqual({ kind: "applied", families: ["disk"] });
    expect(r.store.pin.rekeyDue).toEqual([]);
    expect(r.t.vol.v.slots).toEqual([hex(NEW)]);
    expect(r.notes).toContain("account.key.rekeyed");
    expect(r.restarts).toEqual([]);
  });

  it("refuses one the new account key did not confirm", async () => {
    const r = await poll(disk(seed(0x77)));
    expect(r.notes).toContain("account.key.rekey.refused");
    expect(r.store.pin.rekeyDue).toEqual(["disk"]);
    expect(r.t.vol.v.steps).toEqual([]);
  });
});
