/**
 * keyd's disk passphrase and boot share (bootShare.ts; pq-suites.md §30.1-§30.2): provisioned once with the ceremony
 * token, P never returned, one wrap per unlock holder of a chain keyd verifies, signed for `.com`, and K_boot rotated
 * (pending until `boot.share.commit`) when a credential that received S is revoked.
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { applyRecoveryDelta, bootShareId, checkDiskBackupManifest, verifyDiskKeyslotReport, checkDiskBackupPassphrase, sealDiskBackup, hybridSigKeygen, openUnlockWrap, proposalHash, verifyChain, verifyUnlockProjection, verifyUnlockWrapsDeposit, xorShare, type UnlockWrapsDeposit } from "@flagship/protocol";
import { KeydService } from "../src/index.js";
import { Chain, newCred, newServer, type Cred } from "../../server-daemon/tests/authState/fixture.js";
import { KEM_SEED, PQ_SEED, SEED } from "./helpers.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const TOKEN = new Uint8Array(32).fill(0x7a);
const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const P = Uint8Array.from({ length: 64 }, (_, i) => i + 1);
const STK = hybridSigKeygen(SEED, PQ_SEED).publicKey;

interface Wraps {
  deposit: UnlockWrapsDeposit;
  rotated: boolean;
  newShare?: { shareGen: number; shareId: string; kBoot: string };
}

function setup(now: { t: number }) {
  const dir = mkdtempSync(join(tmpdir(), "keyd-bootshare-"));
  const box = newServer("home", { ed: SEED, mldsa: PQ_SEED });
  const chain = new Chain(T0, box);
  const svc = () =>
    new KeydService({
      identitySeed: SEED,
      pqSeed: PQ_SEED,
      kemSeed: KEM_SEED,
      ceremony: { token: TOKEN, notAfter: T0 + 2 * HOUR },
      authorityPinPath: join(dir, "authority.json"),
      bootSharePath: join(dir, "boot-share.json"),
      now: () => now.t,
    });
  const call = (s: KeydService, op: string, args: Record<string, unknown> = {}) => s.handle({ id: 1, op, args }).result as Record<string, unknown>;
  const ready = (s: KeydService) => {
    call(s, "authority.pin", { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: hex(TOKEN) });
    return call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) }) as { shareGen: number; shareId: string; kBoot: string };
  };
  const wraps = (s: KeydService) => call(s, "unlock.wraps", { chain: chain.hops }) as unknown as Wraps;
  return { dir, box, chain, svc, call, ready, wraps, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Opens `c`'s wrap from a deposit and returns P = S xor K_boot. */
function openP(d: UnlockWrapsDeposit, c: Cred, accountId: string, serverId: string, kBoot: string): string {
  const w = d.body.wraps.find((x) => x.credId === c.id);
  if (!w) throw new Error("no wrap for this credential");
  const { share } = openUnlockWrap(c.kemUnlockSeed, w, { accountId, serverId, credId: c.id });
  return hex(xorShare(share, Buffer.from(kBoot, "hex")));
}

describe("keyd boot share and unlock wraps", () => {
  it("takes the passphrase once with the ceremony token and never returns it", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      expect(() => x.call(s, "disk.provision", { passphrase: hex(P), ceremony: "00".repeat(32) })).toThrow(/boot ceremony/);
      expect(x.call(s, "boot.share.status")).toEqual({ provisioned: false });
      const first = x.call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) }) as { stored: boolean; shareGen: number; shareId: string; kBoot: string };
      expect(first).toMatchObject({ stored: true, shareGen: 1 });
      expect(first.shareId).toBe(bootShareId(1, Buffer.from(first.kBoot, "hex")));
      expect(x.call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) })).toMatchObject({ stored: false, already: true, kBoot: first.kBoot });
      expect(() => x.call(s, "disk.provision", { passphrase: "ff".repeat(64), ceremony: hex(TOKEN) })).toThrow(/already holds/);
      expect(x.call(s, "boot.share.status")).toEqual({ provisioned: true, keyslotGen: 1, shareGen: 1, shareId: first.shareId });
      for (const r of [first, x.call(s, "boot.share.status")]) expect(JSON.stringify(r)).not.toContain(hex(P));
      // After the ceremony window the passphrase cannot be set on a fresh keyd.
      now.t = T0 + 3 * HOUR;
      const y = setup(now);
      try {
        expect(() => y.call(y.svc(), "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) })).toThrow(/boot ceremony/);
      } finally {
        y.cleanup();
      }
    } finally {
      x.cleanup();
    }
  });

  it("wraps S for every unlock holder, signs the deposit, and each holder recovers P with K_boot", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      const share = x.ready(s);
      x.chain.change();
      const r = x.wraps(s);
      expect(r.rotated).toBe(false);
      expect(r.newShare).toBeUndefined();
      const body = verifyUnlockWrapsDeposit(r.deposit, STK, x.box.entry.serverId);
      expect(body).toMatchObject({ accountId: x.chain.accountId, shareGen: 1, shareId: share.shareId, authVersion: 2 });
      expect(body.wraps.map((w) => w.credId).sort()).toEqual([x.chain.admin.id, x.chain.member.id].sort());
      for (const c of [x.chain.admin, x.chain.member]) expect(openP(r.deposit, c, x.chain.accountId, x.box.entry.serverId, share.kBoot)).toBe(hex(P));
      // A credential without unlock gets no wrap: the S it could not open is not P alone either.
      const w = body.wraps[0]!;
      expect(() => openUnlockWrap(newCred("phone", "hardware", T0).kemUnlockSeed, w, { accountId: x.chain.accountId, serverId: x.box.entry.serverId, credId: w.credId })).toThrow(/decrypt-failed/);
    } finally {
      x.cleanup();
    }
  });

  it("adding a holder keeps the share; revoking one rotates it, and the projection follows only after commit", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      const g1 = x.ready(s);
      expect(x.wraps(s).rotated).toBe(false);
      x.chain.change(); // the member gains unlock
      expect(x.wraps(s).rotated).toBe(false);
      // The admin revokes the member.
      x.chain.change({ credentials: [x.chain.entry(x.chain.admin, ["admin", "unlock:*"])] });
      const r = x.wraps(s);
      expect(r.rotated).toBe(true);
      expect(r.newShare).toMatchObject({ shareGen: 2 });
      const g2 = r.newShare!;
      expect(g2.kBoot).not.toBe(g1.kBoot);
      expect(r.deposit.body).toMatchObject({ shareGen: 2, shareId: g2.shareId });
      expect(r.deposit.body.wraps.map((w) => w.credId)).toEqual([x.chain.admin.id]);
      expect(openP(r.deposit, x.chain.admin, x.chain.accountId, x.box.entry.serverId, g2.kBoot)).toBe(hex(P));
      // Until commit the box still serves generation 1: the projection says so.
      expect(x.call(s, "boot.share.status")).toEqual({ provisioned: true, keyslotGen: 1, shareGen: 1, shareId: g1.shareId, pending: { shareGen: 2, shareId: g2.shareId } });
      const before = x.call(s, "authority.project", { chain: x.chain.hops }) as { projection: unknown };
      const vb = verifyUnlockProjection(before.projection, STK, 1);
      expect(vb.ok && vb.body.shareGen).toBe(1);
      // A crash before commit: the next call reuses the open rotation (same share), no second rotation.
      const again = x.wraps(x.svc());
      expect(again.rotated).toBe(false);
      expect(again.newShare).toEqual(g2);
      expect(() => x.call(s, "boot.share.commit", { shareGen: 3 })).toThrow(/share-gen-mismatch/);
      expect(x.call(s, "boot.share.commit", { shareGen: 2 })).toEqual({ shareGen: 2, shareId: g2.shareId, retired: 1 });
      expect(x.call(s, "boot.share.status")).toEqual({ provisioned: true, keyslotGen: 1, shareGen: 2, shareId: g2.shareId });
      const after = x.call(s, "authority.project", { chain: x.chain.hops }) as { projection: unknown };
      const va = verifyUnlockProjection(after.projection, STK, 1);
      expect(va.ok && va.body.shareGen).toBe(2);
      expect(va.ok && va.body.shareId).toBe(g2.shareId);
      // A repeated commit of the current generation is a no-op.
      expect(x.call(s, "boot.share.commit", { shareGen: 2 })).toEqual({ shareGen: 2, shareId: g2.shareId, retired: 0 });
      // The file survives a restart byte for byte.
      const file = readFileSync(join(x.dir, "boot-share.json"), "utf8");
      expect(x.call(x.svc(), "boot.share.status")).toEqual({ provisioned: true, keyslotGen: 1, shareGen: 2, shareId: g2.shareId });
      expect(file).not.toContain(g1.kBoot);
    } finally {
      x.cleanup();
    }
  });

  it("a revocation while a rotation is open restarts it with a fresh key under the same generation", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      // Two members with unlock.
      x.chain.change();
      x.wraps(s);
      x.chain.change({ credentials: [x.chain.entry(x.chain.admin, ["admin", "unlock:*"]), x.chain.entry(x.chain.softAdmin, ["unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
      const r1 = x.wraps(s); // member revoked: rotation to gen 2 opens; softAdmin is wrapped under it
      expect(r1.rotated).toBe(true);
      x.chain.change({ credentials: [x.chain.entry(x.chain.admin, ["admin", "unlock:*"])] });
      const r2 = x.wraps(s); // softAdmin revoked before commit: its gen-2 wrap may be at .com
      expect(r2.rotated).toBe(true);
      expect(r2.newShare!.shareGen).toBe(2);
      expect(r2.newShare!.kBoot).not.toBe(r1.newShare!.kBoot);
      expect(r2.deposit.body.wraps.map((w) => w.credId)).toEqual([x.chain.admin.id]);
    } finally {
      x.cleanup();
    }
  });

  it("wraps only for the effective head: a pending recovery's credential gets no wrap until keyd's own 72 h pass", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      const p = x.chain.recoveryProposal(now.t);
      const shown = x.call(s, "unlock.wraps", { chain: x.chain.hops, proposal: p }) as unknown as Wraps;
      expect(shown.deposit.body.wraps.map((w) => w.credId)).toEqual([x.chain.admin.id]);
      const v = verifyChain(x.chain.hops, now.t);
      if (!v.ok) throw new Error(v.code);
      const d = applyRecoveryDelta(v.state, v.state, p);
      if (!d.ok) throw new Error(d.code);
      const cancelBy = p.body.issuedAt + 72 * HOUR;
      const effect = {
        effect: d.state.stateHash,
        delta: p,
        decision: { v: 1, accountId: x.chain.accountId, proposalHash: proposalHash(p), outcome: "effective", baseVersion: p.body.baseVersion, baseHash: p.body.baseHash, cancelBy, decidedAt: cancelBy + 1, cancelDigest: "none" },
      };
      now.t += 72 * HOUR - 1;
      expect(() => x.call(s, "unlock.wraps", { chain: [...x.chain.hops, effect] })).toThrow(/recovery-pending/);
      now.t += 1;
      const after = x.call(s, "unlock.wraps", { chain: [...x.chain.hops, effect] }) as unknown as Wraps;
      expect(after.deposit.body.wraps.map((w) => w.credId)).toEqual([x.chain.recovered.id]);
      // The replaced admin received S, so the share rotates.
      expect(after.rotated).toBe(true);
    } finally {
      x.cleanup();
    }
  });

  it("refuses a chain below its head, a fork, and wraps without a share or a pin", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      expect(() => x.wraps(s)).toThrow(/no account is pinned/);
      x.call(s, "authority.pin", { accountId: x.chain.accountId, genesisHash: x.chain.genesisHash, ceremony: hex(TOKEN) });
      expect(() => x.wraps(s)).toThrow(/no-boot-share/);
      x.call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) });
      x.chain.change();
      x.chain.change();
      x.wraps(s);
      expect(() => x.call(s, "unlock.wraps", { chain: x.chain.hops.slice(0, 2) })).toThrow(/auth-state-rollback/);
      // A box that left the server set gets no wraps.
      const y = setup(now);
      try {
        const s2 = y.svc();
        y.ready(s2);
        y.chain.change({ servers: [newServer("other").entry] });
        expect(() => y.wraps(s2)).toThrow(/wrong-server/);
      } finally {
        y.cleanup();
      }
    } finally {
      x.cleanup();
    }
  });

  it("signs the disk-backup manifest at its keyslot generation and advances P after a keyslot change (§31.2 R2)", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      const head = x.chain.head.body;
      const seal = (pass: Uint8Array, serverId = x.box.entry.serverId) =>
        sealDiskBackup({ recipient: head.accountBackupRecipient, accountId: x.chain.accountId, serverId, umkEpoch: head.umkEpoch, issuedAt: now.t, passphrase: pass });
      const backup = seal(P);
      expect(() => x.call(s, "disk.backup.sign", { backup })).toThrow(/no-boot-share/);
      x.ready(s);
      const m1 = (x.call(s, "disk.backup.sign", { backup }) as { manifest: unknown }).manifest;
      const v1 = checkDiskBackupManifest(m1, backup, STK);
      expect(v1.manifest).toMatchObject({ keyslotGen: 1, issuedAt: now.t, accountId: x.chain.accountId, serverId: x.box.entry.serverId });
      checkDiskBackupPassphrase(v1.manifest, P);
      // Another server's copy, or another account's, is refused.
      expect(() => x.call(s, "disk.backup.sign", { backup: seal(P, "ab".repeat(32)) })).toThrow(/wrong-server/);
      // A keyslot change: the manifest names generation 2 and commits to the new passphrase, before keyd moves.
      const N = new Uint8Array(64).fill(0x5c);
      const nb = seal(N);
      const m2 = checkDiskBackupManifest((x.call(s, "disk.backup.sign", { backup: nb, next: hex(N) }) as { manifest: unknown }).manifest, nb, STK).manifest;
      expect(m2.keyslotGen).toBe(2);
      checkDiskBackupPassphrase(m2, N);
      // The old keyslot may go only once the wraps name the new passphrase: an advance before the stage is refused.
      expect(() => x.call(s, "disk.keyslot.advance", { current: hex(P), next: hex(N) })).toThrow(/keyslot-not-staged/);
      expect(() => x.call(s, "disk.keyslot.stage", { current: "ee".repeat(64), next: hex(N) })).toThrow(/keyslot-mismatch/);
      expect(x.call(s, "disk.keyslot.stage", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 1, already: false });
      expect(x.call(s, "disk.keyslot.stage", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 1, already: true });
      // While both keyslots open the disk, the wraps already open to the passphrase that stays.
      const kBoot = (x.call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) }) as { kBoot: string }).kBoot;
      expect(openP(x.wraps(s).deposit, x.chain.admin, x.chain.accountId, x.box.entry.serverId, kBoot)).toBe(hex(N));
      expect(x.call(s, "boot.share.status")).toMatchObject({ keyslotGen: 1 });
      expect(() => x.call(s, "disk.keyslot.advance", { current: "ee".repeat(64), next: hex(N) })).toThrow(/keyslot-mismatch/);
      expect(() => x.call(s, "disk.keyslot.advance", { current: hex(P), next: "ab".repeat(64) })).toThrow(/keyslot-not-staged/);
      expect(x.call(s, "disk.keyslot.advance", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 2, already: false });
      expect(x.call(s, "disk.keyslot.advance", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 2, already: true });
      expect(x.call(s, "boot.share.status")).toMatchObject({ keyslotGen: 2 });
      const rep = verifyDiskKeyslotReport((x.call(s, "disk.keyslot.report") as { report: unknown }).report, STK);
      expect(rep).toMatchObject({ serverId: x.box.entry.serverId, keyslotGen: 2, issuedAt: now.t });
      // After the move, the same backup still signs at generation 2; the file survives a restart.
      const s2 = x.svc();
      expect(checkDiskBackupManifest((x.call(s2, "disk.backup.sign", { backup: nb }) as { manifest: unknown }).manifest, nb, STK).manifest.keyslotGen).toBe(2);
      const file = readFileSync(join(x.dir, "boot-share.json"), "utf8");
      expect(file).not.toContain(hex(P));
      // The wraps follow the new P.
      const w = x.wraps(s2);
      expect(openP(w.deposit, x.chain.admin, x.chain.accountId, x.box.entry.serverId, (x.call(s2, "disk.provision", { passphrase: hex(N), ceremony: hex(TOKEN) }) as { kBoot: string }).kBoot)).toBe(hex(N));
    } finally {
      x.cleanup();
    }
  });

  it("an unreadable boot share file refuses every boot-share operation", async () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      x.ready(x.svc());
      const { writeFileSync } = await import("node:fs");
      writeFileSync(join(x.dir, "boot-share.json"), "{not json");
      const s = x.svc();
      expect(() => x.call(s, "boot.share.status")).toThrow(/unreadable/);
      expect(() => x.call(s, "disk.provision", { passphrase: hex(P), ceremony: hex(TOKEN) })).toThrow(/unreadable/);
      expect(() => x.wraps(s)).toThrow(/unreadable/);
    } finally {
      x.cleanup();
    }
  });
});

// ── the Rust backend answers the same (rust/crates/flagship-keyd/src/boot_share.rs) ──

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { KeydClient } from "../src/index.js";
import { bootShareJson, checkBootShareState } from "../src/bootShare.js";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const RUST_BIN = process.env.FLAGSHIP_KEYD_RUST_BIN ?? join(ROOT, "rust/target/debug/flagship-keyd");

describe.skipIf(!existsSync(RUST_BIN))("keyd boot share: Rust backend", () => {
  it("provisions, wraps, rotates on revocation, commits, and writes a file the TS backend reads byte for byte", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rkeyd-bootshare-"));
    const { writeFileSync } = await import("node:fs");
    const key = (name: string, b: Uint8Array) => writeFileSync(join(dir, `${name}.key`), hex(b) + "\n", { mode: 0o400 });
    key("identity", SEED);
    key("identity-mldsa", PQ_SEED);
    key("identity-kem", KEM_SEED);
    const sock = join(dir, "k.sock");
    const proc = spawn(RUST_BIN, ["serve"], {
      env: { PATH: process.env.PATH ?? "", FLAGSHIP_KEYD_STATE: dir, FLAGSHIP_KEYD_SOCKET: sock, FLAGSHIP_KEYD_RATE_LIMITS: JSON.stringify({ "*": { perSecond: 100000, burst: 100000 } }) },
      stdio: ["ignore", "pipe", "pipe"],
    });
    try {
      await new Promise<void>((resolve, reject) => {
        let out = "";
        proc.stdout!.on("data", (d) => {
          out += String(d);
          if (out.includes("flagship-keyd serving")) resolve();
        });
        proc.once("exit", (c) => reject(new Error(`rust keyd exited ${c}`)));
      });
      const c = new KeydClient({ socketPath: sock, component: "bootshare-test" });
      await c.connect();
      const token = readFileSync(join(dir, "provision-ceremony.token"), "utf8").trim();
      const box = newServer("home", { ed: SEED, mldsa: PQ_SEED });
      const chain = new Chain(Date.now() - HOUR, box);
      await expect(c.call("boot.share.status", {})).resolves.toEqual({ provisioned: false });
      await c.call("authority.pin", { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: token });
      await expect(c.call("unlock.wraps", { chain: chain.hops })).rejects.toMatchObject({ code: "forbidden", message: "no-boot-share" });
      await expect(c.call("disk.provision", { passphrase: hex(P), ceremony: "00".repeat(32) })).rejects.toMatchObject({ code: "forbidden" });
      const g1 = (await c.call("disk.provision", { passphrase: hex(P), ceremony: token })) as { shareGen: number; shareId: string; kBoot: string };
      expect(g1.shareGen).toBe(1);
      expect(g1.shareId).toBe(bootShareId(1, Buffer.from(g1.kBoot, "hex")));
      chain.change();
      const r1 = (await c.call("unlock.wraps", { chain: chain.hops })) as unknown as Wraps;
      expect(r1.rotated).toBe(false);
      verifyUnlockWrapsDeposit(r1.deposit, STK, box.entry.serverId);
      for (const m of [chain.admin, chain.member]) expect(openP(r1.deposit, m, chain.accountId, box.entry.serverId, g1.kBoot)).toBe(hex(P));
      chain.change({ credentials: [chain.entry(chain.admin, ["admin", "unlock:*"])] });
      const r2 = (await c.call("unlock.wraps", { chain: chain.hops })) as unknown as Wraps;
      expect(r2.rotated).toBe(true);
      expect(r2.newShare!.shareGen).toBe(2);
      expect(r2.deposit.body.wraps.map((w) => w.credId)).toEqual([chain.admin.id]);
      expect(openP(r2.deposit, chain.admin, chain.accountId, box.entry.serverId, r2.newShare!.kBoot)).toBe(hex(P));
      await expect(c.call("boot.share.status", {})).resolves.toEqual({ provisioned: true, keyslotGen: 1, shareGen: 1, shareId: g1.shareId, pending: { shareGen: 2, shareId: r2.newShare!.shareId } });
      // The file Rust wrote with a rotation open: the TS backend parses it and writes the same bytes.
      const mid = readFileSync(join(dir, "boot-share.json"), "utf8");
      expect(bootShareJson(checkBootShareState(JSON.parse(mid)))).toBe(mid);
      await expect(c.call("boot.share.commit", { shareGen: 3 })).rejects.toMatchObject({ code: "forbidden", message: "share-gen-mismatch" });
      expect(await c.call("boot.share.commit", { shareGen: 2 })).toEqual({ shareGen: 2, shareId: r2.newShare!.shareId, retired: 1 });
      const p = (await c.call("authority.project", { chain: chain.hops })) as { projection: unknown };
      const v = verifyUnlockProjection(p.projection, STK, 1);
      expect(v.ok && v.body.shareId).toBe(r2.newShare!.shareId);
      const end = readFileSync(join(dir, "boot-share.json"), "utf8");
      expect(bootShareJson(checkBootShareState(JSON.parse(end)))).toBe(end);
      // The manifest and the keyslot advance (§31.2 R2) answer as the TS backend does.
      const head = chain.head.body;
      const seal = (pass: Uint8Array) =>
        sealDiskBackup({ recipient: head.accountBackupRecipient, accountId: chain.accountId, serverId: box.entry.serverId, umkEpoch: head.umkEpoch, issuedAt: Date.now(), passphrase: pass });
      const b1 = seal(P);
      const m1 = checkDiskBackupManifest(((await c.call("disk.backup.sign", { backup: b1 })) as { manifest: unknown }).manifest, b1, STK).manifest;
      expect(m1.keyslotGen).toBe(1);
      checkDiskBackupPassphrase(m1, P);
      const N = new Uint8Array(64).fill(0x5c);
      const b2 = seal(N);
      const m2 = checkDiskBackupManifest(((await c.call("disk.backup.sign", { backup: b2, next: hex(N) })) as { manifest: unknown }).manifest, b2, STK).manifest;
      expect(m2.keyslotGen).toBe(2);
      checkDiskBackupPassphrase(m2, N);
      await expect(c.call("disk.backup.sign", { backup: { ...b1, v: 2 } })).rejects.toMatchObject({ code: "bad-request" });
      await expect(c.call("disk.keyslot.advance", { current: hex(P), next: hex(N) })).rejects.toMatchObject({ code: "forbidden", message: "keyslot-not-staged" });
      await expect(c.call("disk.keyslot.stage", { current: "ee".repeat(64), next: hex(N) })).rejects.toMatchObject({ code: "forbidden", message: "keyslot-mismatch" });
      expect(await c.call("disk.keyslot.stage", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 1, already: false });
      expect(await c.call("disk.keyslot.stage", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 1, already: true });
      const staged = readFileSync(join(dir, "boot-share.json"), "utf8");
      expect(bootShareJson(checkBootShareState(JSON.parse(staged)))).toBe(staged);
      expect(checkBootShareState(JSON.parse(staged)).nextP).toBe(hex(N));
      await expect(c.call("disk.keyslot.advance", { current: "ee".repeat(64), next: hex(N) })).rejects.toMatchObject({ code: "forbidden", message: "keyslot-mismatch" });
      expect(await c.call("disk.keyslot.advance", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 2, already: false });
      expect(await c.call("disk.keyslot.advance", { current: hex(P), next: hex(N) })).toEqual({ keyslotGen: 2, already: true });
      const moved = readFileSync(join(dir, "boot-share.json"), "utf8");
      expect(bootShareJson(checkBootShareState(JSON.parse(moved)))).toBe(moved);
      expect(checkBootShareState(JSON.parse(moved))).toMatchObject({ keyslotGen: 2, P: hex(N) });
      expect(checkBootShareState(JSON.parse(moved)).nextP).toBeUndefined();
      const rep = verifyDiskKeyslotReport(((await c.call("disk.keyslot.report", {})) as { report: unknown }).report, STK);
      expect(rep).toMatchObject({ serverId: box.entry.serverId, keyslotGen: 2 });
      c.close?.();
    } finally {
      proc.kill("SIGTERM");
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
