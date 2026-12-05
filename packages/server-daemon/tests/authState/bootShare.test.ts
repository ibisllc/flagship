/**
 * The boot share and unlock wraps (authState/bootShare.ts) with a real keyd service (keyd bootShare.ts): the wraps
 * reach every unlock holder and open to S = P xor K_boot; a revocation rotates K_boot, deposits the new set, and only
 * then drops the old share from /boot; a failed deposit leaves both shares on /boot and the rotation open, and the
 * retry finishes it (pq-suites.md §30.1-§30.3; Q01 P17).
 */
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { hybridSigKeygen, openUnlockWrap, verifyUnlockWrapsDeposit, xorShare, type AuthHop, type AuthState } from "@flagship/protocol";
import { KeydService } from "@flagship/keyd";
import { BOOT_SHARE_KEY_FILE, BootShareCoordinator, DISK_PASSPHRASE_STAGE, FileBootShareCustody, provisionStagedDisk, rewrapForKeyslot, stageDiskPassphrase, type WrapsOutcome } from "../../src/authState/bootShare.js";
import { UNLOCK_AUTHORITY_FILE, UnlockProjectionWriter } from "../../src/authState/projection.js";
import type { UnlockWrapsResult } from "../../src/keydCustodian.js";
import { Chain, newServer, type Cred } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const SEED = new Uint8Array(32).fill(0x42);
const PQ = new Uint8Array(32).fill(0x33);
const TOKEN = new Uint8Array(32).fill(0x7a);
const P = Buffer.alloc(64, 0x11);
const STK = hybridSigKeygen(SEED, PQ).publicKey;

let dir: string;
let boot: string;
let now: number;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "bshare-"));
  boot = join(dir, "boot");
  now = T0 + HOUR;
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

function world(c: Chain) {
  const svc = new KeydService({ identitySeed: SEED, pqSeed: PQ, ceremony: { token: TOKEN, notAfter: now + 60_000 }, authorityPinPath: join(dir, "authority.json"), bootSharePath: join(dir, "boot-share.json"), now: () => now });
  const call = (op: string, args: Record<string, unknown>) => {
    const r = svc.handle({ id: 1, op, args });
    if (r.error) throw new Error(`${r.error.code}: ${r.error.message}`);
    return r.result as never;
  };
  call("authority.pin", { accountId: c.accountId, genesisHash: c.genesisHash, ceremony: Buffer.from(TOKEN).toString("hex") });
  const keyd = {
    projectAuthority: (a: { chain: unknown[]; proposal?: unknown }) => call("authority.project", a),
    bootShareStatus: () => call("boot.share.status", {}),
    unlockWraps: (a: { chain: unknown[]; proposal?: unknown }) => call("unlock.wraps", a),
    commitBootShare: (g: number) => call("boot.share.commit", { shareGen: g }),
    provisionDisk: (p: Uint8Array, ceremony: string) => call("disk.provision", { passphrase: Buffer.from(p).toString("hex"), ceremony }),
  };
  const provision = async (custody: FileBootShareCustody) => {
    const g = call("disk.provision", { passphrase: P.toString("hex"), ceremony: Buffer.from(TOKEN).toString("hex") }) as { shareGen: number; shareId: string; kBoot: string };
    await custody.put(g);
  };
  return { keyd, provision };
}

function setup(c: Chain) {
  const { keyd, provision } = world(c);
  const custody = new FileBootShareCustody(boot);
  const deposits: UnlockWrapsResult["deposit"][] = [];
  let failNext = 0;
  const rotated: number[] = [];
  const head = (): AuthState => ({ body: c.head.body }) as AuthState;
  const writer = new UnlockProjectionWriter({ bootDir: boot, keyd, chain: () => [...c.hops] as AuthHop[], pending: () => null, now: () => now });
  const co = new BootShareCoordinator({
    keyd,
    custody,
    deposit: async (d) => {
      if (failNext > 0) {
        failNext--;
        throw new Error(".com answered 503");
      }
      deposits.push(d);
    },
    chain: () => [...c.hops],
    pending: () => null,
    project: (h) => writer.refresh(h),
    head,
    onRotated: (g) => rotated.push(g),
    retryMs: 3_600_000,
  });
  return { keyd, provision, custody, deposits, rotated, head, writer, co, failAt: (n: number) => (failNext = n) };
}

async function shareOnBoot(gen: number): Promise<Buffer> {
  const f = JSON.parse(await readFile(join(boot, BOOT_SHARE_KEY_FILE), "utf8")) as { shares: { gen: number; key: string }[] };
  return Buffer.from(f.shares.find((s) => s.gen === gen)!.key, "hex");
}
const projection = async () => JSON.parse(await readFile(join(boot, UNLOCK_AUTHORITY_FILE), "utf8")).body;

function opens(c: Chain, who: Cred, d: UnlockWrapsResult["deposit"], kBoot: Buffer): boolean {
  const body = verifyUnlockWrapsDeposit(d, STK, d.body.serverId);
  const w = body.wraps.find((x) => x.credId === who.id);
  if (!w) return false;
  const { share } = openUnlockWrap(who.kemUnlockSeed, w, { accountId: c.accountId, serverId: body.serverId, credId: who.id });
  return Buffer.from(xorShare(share, kBoot)).equals(P);
}

describe("boot share coordinator", () => {
  it("does nothing before keyd holds the passphrase", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    const s = setup(c);
    expect(await s.co.onHead(s.head())).toBe("no-share");
    expect(s.deposits).toHaveLength(0);
  });

  it("deposits a wrap for every unlock holder; each opens to P with the share on /boot", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const s = setup(c);
    await s.provision(s.custody);
    expect(await s.co.onHead(s.head())).toBe("deposited");
    expect(s.deposits).toHaveLength(1);
    const d = s.deposits[0]!;
    expect(d.body.shareGen).toBe(1);
    expect(d.body.wraps.map((w) => w.credId).sort()).toEqual([c.admin.id, c.member.id].sort());
    const k1 = await shareOnBoot(1);
    expect(opens(c, c.admin, d, k1)).toBe(true);
    expect(opens(c, c.member, d, k1)).toBe(true);
    expect((await projection()).shareGen).toBe(1);
    expect((await stat(join(boot, BOOT_SHARE_KEY_FILE))).mode & 0o777).toBe(0o600);
    s.co.stop();
    s.writer.stop();
  });

  it("a revocation rotates the share: new wraps for the remaining holders, the old share leaves /boot last", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const s = setup(c);
    await s.provision(s.custody);
    await s.co.onHead(s.head());
    const k1 = await shareOnBoot(1);
    c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"])] });
    expect(await s.co.onHead(s.head())).toBe("rotated");
    const d = s.deposits[1]!;
    expect(d.body.shareGen).toBe(2);
    expect(d.body.wraps.map((w) => w.credId)).toEqual([c.admin.id]);
    expect(await s.custody.generations()).toEqual([2]);
    const k2 = await shareOnBoot(2);
    expect(k2.equals(k1)).toBe(false);
    expect(opens(c, c.admin, d, k2)).toBe(true);
    // The member's old S no longer opens P with the share the box now holds.
    expect(opens(c, c.member, s.deposits[0]!, k2)).toBe(false);
    const proj = await projection();
    expect(proj.shareGen).toBe(2);
    expect(proj.unlockers.map((u: { id: string }) => u.id)).toEqual([c.admin.id]);
    expect(s.rotated).toEqual([2]);
    // A later head with the same holders deposits again under generation 2, no rotation.
    c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"])] });
    expect(await s.co.onHead(s.head())).toBe("deposited");
    expect(s.deposits[2]!.body.shareGen).toBe(2);
    s.co.stop();
    s.writer.stop();
  });

  it("a failed deposit keeps both shares on /boot and the rotation open; the projection still drops the revoked one", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const s = setup(c);
    await s.provision(s.custody);
    await s.co.onHead(s.head());
    c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"])] });
    s.failAt(1);
    expect(await s.co.onHead(s.head())).toBe("deposit-failed");
    expect(await s.custody.generations()).toEqual([1, 2]);
    const proj = await projection();
    expect(proj.shareGen).toBe(1);
    expect(proj.unlockers.map((u: { id: string }) => u.id)).toEqual([c.admin.id]);
    expect(s.keyd.bootShareStatus()).toMatchObject({ shareGen: 1, pending: { shareGen: 2 } });
    expect(await s.co.onHead(s.head())).toBe("rotated");
    expect(await s.custody.generations()).toEqual([2]);
    expect((await projection()).shareGen).toBe(2);
    expect(opens(c, c.admin, s.deposits[1]!, await shareOnBoot(2))).toBe(true);
    s.co.stop();
    s.writer.stop();
  });

  it("a passphrase staged at install moves into keyd at the first start; the staged copy is removed", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const s = setup(c);
    const data = join(dir, "data");
    await stageDiskPassphrase(data, P);
    const ceremony = Buffer.from(TOKEN).toString("hex");
    expect(await provisionStagedDisk({ dataDir: data, keyd: s.keyd, ceremonyToken: ceremony, custody: s.custody })).toBe("provisioned");
    expect(await s.custody.generations()).toEqual([1]);
    await expect(stat(join(data, DISK_PASSPHRASE_STAGE))).rejects.toThrow();
    expect(await provisionStagedDisk({ dataDir: data, keyd: s.keyd, ceremonyToken: ceremony, custody: s.custody })).toBe("none");
    // keyd holds the staged passphrase: the wraps it makes open to it.
    expect(await s.co.onHead(s.head())).toBe("deposited");
    expect(opens(c, c.admin, s.deposits[0]!, await shareOnBoot(1))).toBe(true);
    s.co.stop();
    s.writer.stop();
  });
});

describe("rewrapForKeyslot (a keyslot change keeps the old keyslot until the new wraps are stored)", () => {
  const head = { body: {} } as unknown as AuthState;
  const run = (outcome: WrapsOutcome, h: AuthState | null = head) => ({ shares: { onHead: async () => outcome }, holder: { head: () => h } });
  it("passes once the wraps are stored, or when the box makes none", async () => {
    await expect(rewrapForKeyslot(run("deposited"))).resolves.toBeUndefined();
    await expect(rewrapForKeyslot(run("rotated"))).resolves.toBeUndefined();
    await expect(rewrapForKeyslot(run("no-chain"))).resolves.toBeUndefined();
    await expect(rewrapForKeyslot(null)).resolves.toBeUndefined();
    await expect(rewrapForKeyslot({ shares: null, holder: { head: () => head } })).resolves.toBeUndefined();
  });
  it("throws while they are not stored, or with no verified head", async () => {
    await expect(rewrapForKeyslot(run("deposit-failed"))).rejects.toThrow(/not stored \(deposit-failed\)/);
    await expect(rewrapForKeyslot(run("refused"))).rejects.toThrow(/not stored/);
    await expect(rewrapForKeyslot(run("no-share"))).rejects.toThrow(/not stored/);
    await expect(rewrapForKeyslot(run("deposited", null))).rejects.toThrow(/no verified/);
  });
});
