/**
 * Saved and scheduled backups (docs/server-backup-and-clone.md, "Scheduled
 * backups"): the same two files as Back up now, sealed with an account slot
 * from the keys an admin device deposited, kept on the server by the
 * schedule's retention, and restorable onto a new server like any backup.
 */
import { mkdtempSync as makeTempDir, rmSync } from "node:fs";
import { mkdir, open, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  accountBackupRecipient,
  archiveRewrapStatement,
  backupWrapDigest,
  ed,
  rewrapAccountWrap,
  backupRecipientPubHex,
  deriveIRK,
  hybridSealKeygen,
  openBackupWithCredential,
  openBackupWithUmk,
  parseBackupFileV3,
  restoreEnvelopeDigest,
  sealRestoreEnvelope,
  signArchiveDownloadApproval,
  signInstallService,
  verifyArchiveDownloadApproval,
  verifyInstallService,
  type Command,
} from "@flagship/protocol";
import { SAVED_DATA_FILE } from "../../src/serverArchive/saved.js";
import { RestoreAuthorizations } from "../../src/serverArchive/restoreAuth.js";
import { buildRestoreWait } from "../../src/serverArchive/restoreWait.js";
import { buildMigratePause, movingPage, type MigratePause } from "../../src/serverArchive/migratePause.js";
import { AppCopyOps } from "../../src/appCopy/ops.js";
import { DataProvisioner, InMemoryFilesAdmin, InMemoryPostgresAdmin } from "../../src/dataLayer/index.js";
import { ServicePlatform } from "../../src/servicePlatform.js";
import { AppRunner, type CommandRunner } from "../../src/serviceRunner.js";
import { InMemoryAppEnvStore } from "../../src/serviceEnvStore.js";
import { buildServerArchiveService, RESTORE_PATH, SAVED_PATH } from "../../src/serverArchive/service.js";
import type { HttpRequest } from "../../src/runtime.js";
import { swkOps, testCustodian } from "../helpers/keyCustody.js";
import { writeSourceTree } from "../../src/llm/serviceSource.js";
import { miniTar } from "../helpers/miniTar.js";
import { KeydServer, KeydService } from "@flagship/keyd";
import { keydCallerFor, keydCustody, type ArchiveKeyCustody } from "../../src/serverArchive/archiveKeys.js";

// Every temp dir a test makes is removed afterwards: the 5 GiB sparse-file test left real 5 GiB
// files behind on NTFS, which filled a disk.
const tempDirs: string[] = [];
const mkdtempSync = (prefix: string): string => {
  const d = makeTempDir(prefix);
  tempDirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const owner = deriveIRK({ seed: new Uint8Array(32).fill(42) });
const stranger = deriveIRK({ seed: new Uint8Array(32).fill(43) });
const srcBox = testCustodian({ identityPriv: new Uint8Array(32).fill(3), swk: new Uint8Array(32).fill(4), cgk: new Uint8Array(32).fill(5) });
const dstBox = testCustodian({ identityPriv: new Uint8Array(32).fill(6), swk: new Uint8Array(32).fill(8), cgk: new Uint8Array(32).fill(5) });
const SRC = "home.harry.flagship.services";
const DST = "clone.harry.flagship.services";
const SERVICE = "harry--notes";
const UMK = new Uint8Array(32).fill(9);
const ACCOUNT_ID = "ab".repeat(16);
const SRC_SID = "51".repeat(32);
const DST_SID = "52".repeat(32);
const MEMBER_CRED = "c1".repeat(32);
const MEMBER_SEED = new Uint8Array(32).fill(0x33);
const BOX_KEM_SEED = new Uint8Array(32).fill(0x71);
const ACCOUNT_REC = accountBackupRecipient(UMK);
const recipients = () => [
  { role: "account" as const, recipientId: ACCOUNT_REC.keyId, pub: ACCOUNT_REC.xwingPub },
  { role: "credential" as const, recipientId: MEMBER_CRED, pub: backupRecipientPubHex(MEMBER_SEED) },
];
const v3 = (w: RestoreAuthorizations, sid: string) => ({
  wraps: async () => ({ accountId: ACCOUNT_ID, serverId: sid, recipients: recipients() }),
  restoreIds: () => ({ serverId: sid, accountId: ACCOUNT_ID }),
  restoreAuth: w,
  boxKemSeed: () => BOX_KEM_SEED,
});
const GB = 1024 ** 3;
const DAY = 24 * 60 * 60_000;
const MANIFEST = {
  schema_version: 1,
  name: "notes",
  version: "0.1.0",
  runtime: { image: "flagship-vibe-harry--notes:1", port: 8080 },
  data: { stores: { postgres: true, files: true } },
  network: { subdomain: "notes" },
  access: { enabled: true, default_role: "viewer" },
  migration: { portable: true, verification: "standard" },
};

const req = (method: string, path: string, body?: unknown | Buffer): HttpRequest => ({
  method,
  path,
  headers: {},
  body: body === undefined ? Buffer.alloc(0) : Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body)),
});

function fakeOps() {
  const images = new Set<string>();
  const restoredDbs: string[] = [];
  const ops: AppCopyOps = {
    saveImage: async () => {
      throw new Error("a backup must never carry an image");
    },
    loadImage: async () => {},
    imageExists: async (i) => images.has(i),
    removeImage: async (i) => void images.delete(i),
    dumpDatabase: async (s, out) => writeFile(out, `rows-of-${s.database}`),
    listDump: async () => "; Archive created\n",
    restoreDatabase: async (_s, p) => void restoredDbs.push(await readFile(p, "utf8")),
    archiveFiles: async (v, _c, out) => writeFile(out, miniTar(`files-of-${v}`)),
    restoreFiles: async () => {},
  };
  return { ops, images, restoredDbs };
}

function platformFor(box: typeof srcBox, nameKey: string) {
  const provisioner = new DataProvisioner({ postgres: new InMemoryPostgresAdmin(), files: new InMemoryFilesAdmin(), nameKey });
  const cmd: CommandRunner = { run: async () => {}, capture: async () => ({ stdout: "", stderr: "" }) };
  const platform = new ServicePlatform({
    host: { username: "harry", irkPub: owner.publicKey },
    hostIdentityPub: box.boxPublicKey(),
    swk: swkOps(new Uint8Array(32).fill(1)),
    appRunner: new AppRunner(cmd),
    dataProvisioner: provisioner,
    startCheck: async () => ({ ok: true }),
  });
  return { platform, provisioner };
}

/** The `server.migrate` command's effect on the old server, as the route answered. */
const toHttp = async (p: Promise<{ status: number; body?: unknown }>) => {
  const r = await p;
  return { status: r.status, json: () => JSON.parse(String(r.body)) as Record<string, any> };
};

async function world(over: { free?: () => number; disk?: number; sized?: number; scheduleActive?: () => boolean; migrate?: { pause: MigratePause }; keys?: ArchiveKeyCustody; denyRewrap?: boolean; rewrapCallback?: () => void | Promise<void> } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "saved-backups-"));
  const clock = { t: Date.UTC(2026, 9, 14, 12) };
  const src = platformFor(srcBox, "s".repeat(40));
  const request = { serverId: SRC, creator: "harry", slug: "notes", manifestJson: JSON.stringify(MANIFEST), addOwnerToMembership: true, issuedAt: Date.now() };
  const installed = await src.platform.install({ request, command: { opId: "00".repeat(16) } });
  if (!installed.ok) throw new Error(installed.reason);
  const sOps = fakeOps();
  const ops: AppCopyOps =
    over.sized !== undefined ? { ...sOps.ops, databaseBytes: async () => over.sized!, filesBytes: async () => 0 } : sOps.ops;
  const srcClones = join(dir, "src-clones");
  await writeSourceTree(join(srcClones, SERVICE), { "flagship.app.json": JSON.stringify(MANIFEST), "server.js": "listen()" });
  const events: Array<{ kind: string; detail: string; ok: boolean }> = [];
  const restoreAuth = new RestoreAuthorizations();
  const rewrapped: string[] = [];
  const make = () =>
    buildServerArchiveService({
      dir: join(dir, "archives"),
      build: { serverFqdn: SRC, apps: () => [src.platform.byServiceId(SERVICE)!], containerName: (id) => `flagship-${id}`, ops, envStore: null, access: null, accessList: null, sourceDir: srcClones },
      restore: { serverFqdn: SRC, platform: src.platform, dataProvisioner: null, ops, signInstall: (r) => srcBox.signInstallService(r), envStore: null, access: null, egress: null, buildImage: async () => ({ ok: true as const }), pullImage: async () => {} },
      note: (kind, detail, ok) => void events.push({ kind, detail, ok: ok ?? true }),
      freeBytes: async () => (over.free ? over.free() : 1e12),
      authorizeDownload: (a, sig) => verifyArchiveDownloadApproval(a, sig, owner.publicKey),
      saved: {
        dir: join(dir, "server-backups"),
        diskBytes: async () => over.disk ?? 1e13,
        ...(over.scheduleActive ? { scheduleActive: over.scheduleActive } : {}),
      },
      ...(over.migrate ? { migrate: over.migrate } : {}),
      ...(over.keys ? { keys: over.keys } : {}),
      ...v3(restoreAuth, SRC_SID),
      exposure: { signAsBox: (m) => srcBox.signAsBox(m), authorizeRewrap: () => !over.denyRewrap, onRewrapped: async (mig, id) => { await over.rewrapCallback?.(); rewrapped.push(`${mig}:${id}`); } },
      now: () => clock.t,
    });
  const svc = make();
  await svc.init();
  return { dir, clock, src, svc, make, events, sOps, restoreAuth, rewrapped };
}
type World = Awaited<ReturnType<typeof world>>;
type Svc = World["svc"];

async function call(svc: Svc, method: string, path: string, body?: unknown | Buffer) {
  const r = await svc.handle(path.split("?")[0]!, method, req(method, path, body), { companion: false });
  return { status: r!.status, headers: r!.headers ?? {}, body: r!.body, json: () => JSON.parse(String(r!.body)) as Record<string, any> };
}

/** What a member's device sends to restore: the content key it opened, sealed to the destination box, noted as a verified command. */
async function envelopeFor(w: World, id: string, sha: string, contentKey: Uint8Array) {
  const envelope = sealRestoreEnvelope({
    accountId: ACCOUNT_ID,
    destinationServerId: DST_SID,
    archiveId: id,
    archiveDigest: sha,
    boxKemPub: hybridSealKeygen(BOX_KEM_SEED).publicKey,
    senderId: MEMBER_CRED,
    contentKey,
    issuedAt: Date.now(),
  });
  await w.restoreAuth.note({ signer: MEMBER_CRED, expiresAt: Date.now() + 60_000, payload: { archiveId: id, archiveDigest: sha, keyEnvelopeDigest: restoreEnvelopeDigest(envelope) } } as never);
  return { envelope };
}

async function fetchAll(svc: Svc, id: string, bytes: number): Promise<Buffer> {
  const parts: Buffer[] = [];
  for (let o = 0; o < bytes; ) {
    const c = await call(svc, "GET", `${SAVED_PATH}/${id}/chunk?offset=${o}`);
    expect(c.status).toBe(200);
    parts.push(c.body as Buffer);
    o += (c.body as Buffer).length;
  }
  return Buffer.concat(parts);
}

/** `server.backup-now` as the command executor calls it. */
async function backupNow(svc: { backupNow(): Promise<{ status: number; body: unknown }> }) {
  const r = await svc.backupNow();
  return { status: r.status, json: () => JSON.parse(String(r.body)) as Record<string, any> };
}

async function runNow(w: World): Promise<string> {
  const r = await backupNow(w.svc);
  expect(r.status).toBe(202);
  await w.svc.settle();
  return r.json().archiveId as string;
}

/** A verified `server.restore` command for one data file (the gate has checked it; the wait only reads the payload). */
function restoreCommand(over: { archiveId?: string; bytes: number; sha256: string }): Command {
  return {
    v: 1,
    op: "server.restore",
    accountId: ACCOUNT_ID,
    serverId: DST_SID,
    signer: "c1".repeat(32),
    authVersion: 3,
    stateHash: "ef".repeat(32),
    payload: { archiveId: over.archiveId ?? "00112233445566778899aabbccddeeff", archiveDigest: over.sha256, bytes: over.bytes, keyEnvelopeDigest: "00".repeat(32), into: "new-server", opId: "00".repeat(16) },
    nonce: "ab".repeat(16),
    issuedAt: Date.now(),
    expiresAt: Date.now() + 600_000,
  } as Command;
}

describe("saved backups", () => {
  it("starts with no keys to wait for: a saved backup needs nothing deposited", async () => {
    const w = await world();
    const v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v).toMatchObject({ nextRunAt: expect.any(Number), backups: [], lastRun: null, running: null });
    expect(v).not.toHaveProperty("keysLeft");
    expect(v).not.toHaveProperty("waitingReason");
    expect(v.schedule).toMatchObject({ frequency: "daily", keepDaily: 7, keepWeekly: 4 });
    expect((await call(w.svc, "POST", `${SAVED_PATH}/keys`, {})).status).toBe(404);
  });

  it("Back up now saves the same two files, wrapped for the account and each granted device", async () => {
    const w = await world();
        const id = await runNow(w);
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    const v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v.lastRun).toMatchObject({ ok: true, trigger: "now", archiveId: id });
    expect(v.backups).toHaveLength(1);
    const b = v.backups[0];
    expect(b).toMatchObject({ archiveId: id, trigger: "now", apps: [{ serviceId: SERVICE, name: "notes" }], left: [] });
    expect(b.backupFileName).toBe("home-2026-10-14-1200.flagship-backup");
    expect(b.dataFileName).toBe("home-2026-10-14-1200.flagship-data");
    const backupFile = await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`);
    expect(backupFile.headers["content-disposition"]).toContain(b.backupFileName);
    const file = parseBackupFileV3(String(backupFile.body));
    expect(file.slots.map((s) => s.kind)).toEqual(["account", "credential"]);
    const ids = { accountId: ACCOUNT_ID, serverId: SRC_SID };
    const opened = openBackupWithUmk(file, UMK, ids);
    expect(opened.body.data).toMatchObject({ fileName: b.dataFileName, bytes: b.bytes, sha256: b.sha256 });
    const data = await fetchAll(w.svc, id, b.bytes);
    expect(createHash("sha256").update(data).digest("hex")).toBe(b.sha256);
    // The granted member opens it with its own key, the admin phone offline.
    expect(openBackupWithCredential(file, { credId: MEMBER_CRED, kemBackupSeed: MEMBER_SEED }, ids).contentKey).toEqual(opened.contentKey);
    expect(await readdir(join(w.dir, "server-backups"))).not.toContain("keys.json");
    expect(w.events.map((e) => e.kind)).toContain("server.backup.created");
  });

  it("a saved backup restores onto a new server like any backup", async () => {
    const w = await world();
    const id = await runNow(w);
    const b = (await call(w.svc, "GET", SAVED_PATH)).json().backups[0];
    const data = await fetchAll(w.svc, id, b.bytes);
    const opened = openBackupWithUmk(parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body)), UMK, { accountId: ACCOUNT_ID, serverId: SRC_SID });

    const dst = platformFor(dstBox, "t".repeat(40));
    const tOps = fakeOps();
    const wait = buildRestoreWait({ path: join(w.dir, "wait.json"), donePath: join(w.dir, "done.json"), });
    await wait.load();
    expect(await wait.adoptCommand(restoreCommand({ archiveId: id, bytes: data.length, sha256: b.sha256 }))).toBeNull();
    const target = buildServerArchiveService({
      dir: join(w.dir, "dst-archives"),
      uploadDir: join(w.dir, "dst-upload"),
      wait,
      build: { serverFqdn: DST, apps: () => [], containerName: () => "", ops: tOps.ops, envStore: null, access: null, accessList: null },
      restore: {
        serverFqdn: DST,
        platform: dst.platform,
        dataProvisioner: dst.provisioner,
        ops: tOps.ops,
        signInstall: (r) => dstBox.signInstallService(r),
        envStore: new InMemoryAppEnvStore(),
        access: null,
        egress: null,
        sourceDir: join(w.dir, "dst-clones"),
        buildImage: async (a) => {
          await writeSourceTree(a.contextDir, a.files, { binaries: a.binaries });
          tOps.images.add(a.image);
          return { ok: true as const };
        },
        pullImage: async () => {},
      },
      freeBytes: async () => 1e12,
      ...v3(w.restoreAuth, DST_SID),
    });
    expect((await target.handle(`${RESTORE_PATH}/start`, "POST", req("POST", `${RESTORE_PATH}/start`, { archiveId: id, bytes: data.length }), { companion: false }))!.status).toBe(202);
    expect((await target.handle(`${RESTORE_PATH}/chunk`, "POST", req("POST", `${RESTORE_PATH}/chunk?offset=0`, data), { companion: false }))!.status).toBe(200);
    const envBody = await envelopeFor(w, id, b.sha256, opened.contentKey);
    expect((await target.handle(`${RESTORE_PATH}/commit`, "POST", req("POST", `${RESTORE_PATH}/commit`, envBody), { companion: false }))!.status).toBe(202);
    await target.settle();
    const view = JSON.parse(String((await target.handle(RESTORE_PATH, "GET", req("GET", RESTORE_PATH), { companion: false }))!.body));
    expect(view.restore).toMatchObject({ state: "done", apps: [{ serviceId: SERVICE, state: "done" }] });
    expect(dst.platform.byServiceId(SERVICE)).toBeDefined();
    expect(tOps.restoredDbs).toHaveLength(1);
  });

  it("runs on the schedule by itself, once per day, and keeps 7 daily + 4 weekly", async () => {
    const w = await world();
    for (let day = 0; day < 40; day++) {
      await w.svc.tick();
      await w.svc.settle();
      // A second look the same day starts nothing.
      await w.svc.tick();
      await w.svc.settle();
      w.clock.t += DAY;
    }
    const v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v.lastRun).toMatchObject({ ok: true, trigger: "schedule" });
    // Activity tells a finished scheduled backup apart from one asked for by hand.
    expect(w.events.map((e) => e.kind)).toContain("server.backup.scheduled");
    expect(w.events.map((e) => e.kind)).not.toContain("server.backup.created");
    expect(v.backups.length).toBeGreaterThanOrEqual(9);
    expect(v.backups.length).toBeLessThanOrEqual(11);
    const ages = v.backups.map((b: { createdAt: number }) => Math.round((w.clock.t - DAY - b.createdAt) / DAY));
    expect(ages.slice(0, 7)).toEqual([0, 1, 2, 3, 4, 5, 6]);
    expect(Math.max(...ages)).toBeLessThan(35);
    const dirs = (await readdir(join(w.dir, "server-backups"))).filter((n) => /^[0-9a-f]{32}$/.test(n));
    expect(dirs).toHaveLength(v.backups.length);
    expect(v.nextRunAt).toBeGreaterThan(w.clock.t - DAY);
  });

  it("the owner changes the schedule; off stops it, and fewer kept drops the rest", async () => {
    const w = await world();
    for (let i = 0; i < 3; i++) {
      await runNow(w);
      w.clock.t += DAY;
    }
    expect((await call(w.svc, "PUT", `${SAVED_PATH}/schedule`, { frequency: "daily", minuteOfDayUtc: 60, keepDaily: 0, keepWeekly: 1 })).status).toBe(200);
    expect((await call(w.svc, "GET", SAVED_PATH)).json().backups).toHaveLength(1);
    const bad = await call(w.svc, "PUT", `${SAVED_PATH}/schedule`, { frequency: "hourly", minuteOfDayUtc: 60, keepDaily: 1, keepWeekly: 1 });
    expect(bad.status).toBe(400);
    expect(bad.json().error).toMatch(/daily, weekly or off/);
    await call(w.svc, "PUT", `${SAVED_PATH}/schedule`, { frequency: "off", minuteOfDayUtc: 60, keepDaily: 1, keepWeekly: 1 });
    const before = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(before.nextRunAt).toBeNull();
    w.clock.t += 3 * DAY;
    await w.svc.tick();
    await w.svc.settle();
    expect((await call(w.svc, "GET", SAVED_PATH)).json().backups).toEqual(before.backups);
    expect(w.events.some((e) => e.kind === "server.backup.schedule" && /turned off/.test(e.detail))).toBe(true);
  });

  it("keeps its backups and schedule across a restart", async () => {
    const w = await world();
    const id = await runNow(w);
    await call(w.svc, "PUT", `${SAVED_PATH}/schedule`, { frequency: "weekly", minuteOfDayUtc: 120, weekdayUtc: 3, keepDaily: 2, keepWeekly: 2 });
    const again = w.make();
    await again.init();
    const v = (await call(again, "GET", SAVED_PATH)).json();
    expect(v.backups.map((b: { archiveId: string }) => b.archiveId)).toEqual([id]);
    expect(v.schedule).toMatchObject({ frequency: "weekly", weekdayUtc: 3 });
  });

  it("makes room by dropping the oldest saved backups, never the newest, then refuses with how much it needs", async () => {
    let freeNow = 100 * GB;
    const w = await world({ sized: 2 * GB, free: () => freeNow });
    const first = await runNow(w);
    w.clock.t += DAY;
    const second = await runNow(w);
    w.clock.t += DAY;
    // Short of space: the oldest goes, the newer one stays.
    const svc = w.make();
    await svc.init();
    freeNow = 3 * GB;
    const r = await backupNow(svc);
    expect(r.status).toBe(202);
    await svc.settle();
    const v = (await call(svc, "GET", SAVED_PATH)).json();
    expect(v.lastRun.ok).toBe(false);
    expect(v.lastRun.reason).toMatch(/needs about \d+\.\d GB free .* has 3\.0 GB/);
    expect(v.backups.map((b: { archiveId: string }) => b.archiveId)).toEqual([second]);
    expect(v.backups.map((b: { archiveId: string }) => b.archiveId)).not.toContain(first);
    expect(w.events.some((e) => e.kind === "server.backup.removed")).toBe(true);
    expect(w.events.some((e) => e.kind === "server.backup.failed" && !e.ok)).toBe(true);
    // A failed scheduled run is retried an hour later, not straight away.
    expect(v.nextRunAt).not.toBeNull();
  });

  it("keeps saved backups under their share of the disk", async () => {
    // Sized at 3 GB each on a 5 GB disk: half of it can't hold even one more,
    // so each new backup replaces all but the newest older one.
    const w = await world({ sized: 3 * GB, disk: 5 * GB });
    const ids: string[] = [];
    for (let i = 0; i < 4; i++) {
      ids.push(await runNow(w));
      w.clock.t += DAY;
    }
    const v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v.backups.map((b: { archiveId: string }) => b.archiveId)).toEqual([ids[3], ids[2]]);
  });

  it("deletes a saved backup, and serves it to a browser only with the owner's approval", async () => {
    const w = await world();
    const id = await runNow(w);
    const link = (await call(w.svc, "POST", `${SAVED_PATH}/${id}/link`)).json();
    expect(link).toMatchObject({ expiresAt: null, dataFileName: expect.stringMatching(/\.flagship-data$/) });
    const R = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const get = async (path: string) => (await w.svc.handleDownload({ method: "GET", path, headers: {}, body: Buffer.alloc(0) }))!;
    expect((await get(`${link.path}/bundle?r=${R}`)).status).toBe(403);
    const approval = { serverDomain: SRC, archiveId: id, requestId: R, issuedAt: w.clock.t };
    const signature = Buffer.from(signArchiveDownloadApproval(approval, owner)).toString("hex");
    expect((await call(w.svc, "POST", "/api/screens/server-archive/approve", { approval, signature })).status).toBe(200);
    const one = await get(`${link.path}/bundle?r=${R}`);
    expect(one.status).toBe(200);
    expect(one.headers!["content-disposition"]).toContain(link.bundleFileName);
    expect(link.bundleFileName).toBe("home-2026-10-14-1200.flagship");
    const parts: Buffer[] = [];
    for await (const c of one.stream!.open() as AsyncIterable<Buffer>) parts.push(c);
    const whole = Buffer.concat(parts);
    expect(createHash("sha256").update(whole).digest("hex")).toBe(link.bundleSha256);
    // The saved list carries the same one file's name, size and checksum.
    const listed = (await call(w.svc, "GET", SAVED_PATH)).json().backups[0];
    expect(listed).toMatchObject({ bundleFileName: link.bundleFileName, bundleBytes: whole.length, bundleSha256: link.bundleSha256 });
    // The phones' 4 MiB pieces of the same file.
    const piece = await call(w.svc, "GET", `${SAVED_PATH}/${id}/bundle?offset=0`);
    expect(Buffer.from(piece.body as Buffer)).toEqual(whole);
    const del = await call(w.svc, "DELETE", `${SAVED_PATH}/${id}`);
    expect(del.status).toBe(200);
    expect(del.json().backups).toEqual([]);
    expect((await get(`${link.path}/bundle?r=${R}`)).status).toBe(404);
    expect((await call(w.svc, "DELETE", `${SAVED_PATH}/${id}`)).status).toBe(404);
  });

  it("the schedule runs only while the backup policy is phone-side; Back up now always works", async () => {
    let phone = false;
    const w = await world({ scheduleActive: () => phone });
    await w.svc.tick();
    await w.svc.settle();
    let v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v).toMatchObject({ scheduleActive: false, nextRunAt: null, backups: [] });
    await runNow(w);
    phone = true;
    w.clock.t += 24 * 60 * 60_000;
    await w.svc.tick();
    await w.svc.settle();
    v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v.scheduleActive).toBe(true);
    expect(v.backups.map((b: { trigger: string }) => b.trigger)).toEqual(["schedule", "now"]);
  });

  it("tells the peer engine about each saved backup, and never drops one it pins", async () => {
    const w = await world();
    const saved: Array<{ id: string; dataPath: string }> = [];
    let pin = new Set<string>();
    w.svc.setSavedHooks({ onArchiveSaved: (m, f) => void saved.push({ id: m.archiveId, dataPath: f.dataPath }), pinnedArchiveIds: () => pin });
    const first = await runNow(w);
    expect(saved).toEqual([{ id: first, dataPath: join(w.dir, "server-backups", first, "data.flagship-data") }]);
    pin = new Set([first]);
    await call(w.svc, "PUT", `${SAVED_PATH}/schedule`, { frequency: "daily", minuteOfDayUtc: 180, keepDaily: 1, keepWeekly: 0 });
    for (let i = 0; i < 3; i++) {
      w.clock.t += DAY;
      await runNow(w);
    }
    const ids = (await call(w.svc, "GET", SAVED_PATH)).json().backups.map((b: { archiveId: string }) => b.archiveId);
    expect(ids).toHaveLength(2);
    expect(ids).toContain(first);
    const del = await call(w.svc, "DELETE", `${SAVED_PATH}/${first}`);
    expect(del.status).toBe(409);
    expect(del.json().error).toMatch(/kept on other servers/);
  });

  it("an import past the backup policy's limit is refused before any upload", async () => {
    const svc = buildServerArchiveService({
      dir: join(mkdtempSync(join(tmpdir(), "cap-import-")), "a"),
      wait: {
        load: async () => {},
        current: () => ({ archiveId: "00".repeat(16), bytes: 9 * GB, sha256: "00".repeat(32), signer: "cd".repeat(32), adoptedAt: 1 }),
        adoptCommand: async () => null,
        setRestoring: () => {},
        finish: async () => {},
        heartbeatView: () => null,
        restoredAny: () => false,
      },
      build: { serverFqdn: DST, apps: () => [], containerName: () => "", ops: fakeOps().ops, envStore: null, access: null, accessList: null },
      restore: { serverFqdn: DST, platform: platformFor(dstBox, "t".repeat(40)).platform, dataProvisioner: null, ops: fakeOps().ops, signInstall: (r) => dstBox.signInstallService(r), envStore: null, access: null, egress: null, buildImage: async () => ({ ok: true as const }), pullImage: async () => {} },
      freeBytes: async () => 1e12,
      admitIncoming: (bytes) => (bytes > 5 * GB ? "That needs about 9.0 GB and this server has 5.0 GB left under its backup limit" : null),
    });
    const r = await svc.handle(`${RESTORE_PATH}/start`, "POST", req("POST", `${RESTORE_PATH}/start`, { archiveId: "00".repeat(16), bytes: 9 * GB }), { companion: false });
    expect(r!.status).toBe(507);
    expect(JSON.parse(String(r!.body))).toMatchObject({ code: "over-backup-limit", error: expect.stringMatching(/backup limit/) });
  });

  it("a server over its backup limit refuses a new app with the limit's sentence", async () => {
    const { platform } = platformFor(dstBox, "u".repeat(40));
    platform.setAdmitNewApp(() => "This server holds 6.0 GB of app data, over its backup limit of 5.0 GB");
    const request = { serverId: DST, creator: "harry", slug: "notes", manifestJson: JSON.stringify(MANIFEST), addOwnerToMembership: true, issuedAt: Date.now() };
    const r = await platform.install({ request, command: { opId: "00".repeat(16) } });
    expect(r).toEqual({ ok: false, reason: expect.stringMatching(/over its backup limit/) });
    platform.setAdmitNewApp(() => null);
    const again = { ...request, issuedAt: Date.now() + 1 };
    expect((await platform.install({ request: again, command: { opId: "00".repeat(16) } })).ok).toBe(true);
  });

  it("serves a multi-GB one file from disk, piece by piece, past 4 GB offsets, without holding it", async () => {
    const w = await world();
    const id = "ab".repeat(16);
    const dir = join(w.dir, "server-backups", id);
    await mkdir(dir, { recursive: true });
    const backupText = Buffer.from('{"magic":"flagship-backup","v":2}');
    await writeFile(join(dir, "backup.flagship-backup"), backupText);
    const DATA = 5 * GB + 123;
    const fh = await open(join(dir, "data.flagship-data"), "w");
    await fh.truncate(DATA);
    await fh.write(Buffer.from("TAIL"), 0, 4, DATA - 4);
    await fh.close();
    const total = 16 + backupText.length + DATA;
    await writeFile(
      join(dir, "meta.json"),
      JSON.stringify({ archiveId: id, createdAt: w.clock.t, trigger: "now", bytes: DATA, sha256: "00".repeat(32), backupBytes: backupText.length, backupFileName: "big.flagship-backup", dataFileName: "big.flagship-data", bundleFileName: "big.flagship", bundleBytes: total, bundleSha256: "11".repeat(32), apps: [], left: [] }),
    );
    const head = await call(w.svc, "GET", `${SAVED_PATH}/${id}/bundle?offset=0`);
    expect(head.headers["x-flagship-bundle-bytes"]).toBe(String(total));
    expect((head.body as Buffer).subarray(0, 8).toString()).toBe("FLGSHBK1");
    expect((head.body as Buffer).length).toBe(4 * 1024 * 1024);
    const before = process.memoryUsage().rss;
    const tail = await call(w.svc, "GET", `${SAVED_PATH}/${id}/bundle?offset=${total - 1000}`);
    expect((tail.body as Buffer).length).toBe(1000);
    expect((tail.body as Buffer).subarray(996).toString()).toBe("TAIL");
    expect(process.memoryUsage().rss - before).toBeLessThan(256 * 1024 * 1024);
  });

  it("holds migration inventory when a saved archive cannot be read", async () => {
    const w = await world();
    const id = await runNow(w);
    expect(await w.svc.savedArchiveIds()).toEqual([id]);
    await writeFile(join(w.dir, "server-backups", id, "meta.json"), "invalid");
    await expect(w.svc.savedArchiveIds()).rejects.toThrow();
    expect((await call(w.svc, "GET", SAVED_PATH)).json().backups).toEqual([]);
  });

  it("refuses migration inventory when a directory replaces the archive data file", async () => {
    const w = await world();
    const id = await runNow(w);
    const data = join(w.dir, "server-backups", id, SAVED_DATA_FILE);
    await rm(data);
    await mkdir(data);
    await expect(w.svc.savedArchiveIds()).rejects.toThrow("saved backup inventory is invalid");
  });

  it("waits for the rewrap acknowledgement before deleting the same archive", async () => {
    const entered = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const w = await world({rewrapCallback: async () => {
      entered.resolve();
      await release.promise;
    }});
    const id = await runNow(w);
    const ids = {accountId: ACCOUNT_ID, serverId: SRC_SID};
    const file = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
    const recipient = accountBackupRecipient(new Uint8Array(32).fill(0x52));
    const wrap = rewrapAccountWrap({...ids, archiveId: id, file, oldUmk: UMK, newRecipient: {keyId: recipient.keyId, xwingPub: recipient.xwingPub}, issuedAt: w.clock.t});
    const migrationId = "ee".repeat(16);
    const rewrap = call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, {migrationId, wrap});
    await entered.promise;
    const deletion = call(w.svc, "DELETE", `${SAVED_PATH}/${id}`);
    try {
      expect(await Promise.race([deletion.then(() => "deleted"), delay(75, "waiting")])).toBe("waiting");
      expect(await w.svc.savedArchiveIds()).toEqual([id]);
    } finally {
      release.resolve();
      await Promise.all([rewrap, deletion]);
    }
    expect((await rewrap).status).toBe(200);
    expect((await deletion).status).toBe(200);
    expect(w.rewrapped).toEqual([`${migrationId}:${id}`]);
    expect(await w.svc.savedArchiveIds()).toEqual([]);
  });

  it("holds a rewrap when the active migration has not authorized its recipient", async () => {
    const w = await world({denyRewrap: true});
    const id = await runNow(w);
    const ids = {accountId: ACCOUNT_ID, serverId: SRC_SID};
    const beforeText = String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body);
    const before = parseBackupFileV3(beforeText), recipient = accountBackupRecipient(new Uint8Array(32).fill(0x52));
    const wrap = rewrapAccountWrap({...ids, archiveId: id, file: before, oldUmk: UMK, newRecipient: {keyId: recipient.keyId, xwingPub: recipient.xwingPub}, issuedAt: w.clock.t});
    const response = await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, {migrationId: "ee".repeat(16), wrap});
    expect(response.status).toBe(409); expect(response.json().code).toBe("migration-not-ready");
    expect(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body)).toBe(beforeText);
    expect(w.rewrapped).toEqual([]);
  });

  it("resumes the exact rewrap after its durable file write when the journal callback fails", async () => {
    let fail = true;
    const w = await world({rewrapCallback: () => {if (fail) throw new Error("journal unavailable");}});
    const id = await runNow(w), ids = {accountId: ACCOUNT_ID, serverId: SRC_SID};
    const before = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
    const recipient = accountBackupRecipient(new Uint8Array(32).fill(0x52));
    const wrap = rewrapAccountWrap({...ids, archiveId: id, file: before, oldUmk: UMK, newRecipient: {keyId: recipient.keyId, xwingPub: recipient.xwingPub}, issuedAt: w.clock.t});
    const body = {migrationId: "ee".repeat(16), wrap};
    await expect(call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, body)).rejects.toThrow("journal unavailable");
    expect(w.rewrapped).toEqual([]);
    fail = false;
    const retry = await call(w.make(), "POST", `${SAVED_PATH}/${id}/rewrap`, body);
    expect(retry.status).toBe(200); expect(w.rewrapped).toEqual([`${body.migrationId}:${id}`]);
    const recovered = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
    expect(openBackupWithUmk(recovered, new Uint8Array(32).fill(0x52), ids).contentKey).toHaveLength(32);
  });

  it("an admin device makes the account wrap again after a rotation: the box swaps it in, signs it, and the other wraps stay", async () => {
    const w = await world();
    const id = await runNow(w);
    const ids = { accountId: ACCOUNT_ID, serverId: SRC_SID };
    const before = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
    const UMK2 = new Uint8Array(32).fill(0x52);
    const rec2 = accountBackupRecipient(UMK2);
    const wrap = rewrapAccountWrap({ ...ids, archiveId: id, file: before, oldUmk: UMK, newRecipient: { keyId: rec2.keyId, xwingPub: rec2.xwingPub }, issuedAt: w.clock.t });
    const migrationId = "ee".repeat(16);
    const link0 = (await call(w.svc, "POST", `${SAVED_PATH}/${id}/link`)).json();
    const r = await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId, wrap });
    expect(r.status).toBe(200);
    const out = r.json();
    const statement = archiveRewrapStatement({ ...ids, migrationId, archiveId: id, newRecipientKeyId: rec2.keyId, wrapDigest: backupWrapDigest(wrap) });
    expect(out.statement).toBe(statement);
    expect(ed.verify(Buffer.from(out.signatureHex, "hex"), new TextEncoder().encode(statement), srcBox.boxPublicKey())).toBe(true);
    expect(w.rewrapped).toEqual([`${migrationId}:${id}`]);
    // The new key opens it, the old one no longer does, and the granted device's own wrap still works.
    const after = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
    const ck = openBackupWithUmk(after, UMK2, ids).contentKey;
    expect(() => openBackupWithUmk(after, UMK, ids)).toThrow();
    expect(openBackupWithCredential(after, { credId: MEMBER_CRED, kemBackupSeed: MEMBER_SEED }, ids).contentKey).toEqual(ck);
    // The one `.flagship` file's size and checksum follow the new backup file, and a link made before is gone.
    const listed = (await call(w.svc, "GET", SAVED_PATH)).json().backups[0];
    expect(listed.rewrappedAt).toBe(w.clock.t);
    const whole = await call(w.svc, "GET", `${SAVED_PATH}/${id}/bundle?offset=0`);
    expect(Number(whole.headers["x-flagship-bundle-bytes"])).toBe(listed.bundleBytes);
    expect(whole.headers["x-flagship-bundle-sha256"]).toBe(listed.bundleSha256);
    expect(listed.bundleSha256).not.toBe(link0.bundleSha256);
    // An exact retry completes safely after a lost response; a different wrap cannot replace it.
    const retry = await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId, wrap });
    expect(retry.status).toBe(200);
    expect(retry.json().statement).toBe(statement);
    const changed = rewrapAccountWrap({ ...ids, archiveId: id, file: before, oldUmk: UMK, newRecipient: { keyId: rec2.keyId, xwingPub: rec2.xwingPub }, issuedAt: w.clock.t });
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId, wrap: changed })).json().code).toBe("already-current");
    const foreign = rewrapAccountWrap({ ...ids, archiveId: id, file: after, oldUmk: UMK2, newRecipient: { keyId: accountBackupRecipient(new Uint8Array(32).fill(0x53)).keyId, xwingPub: accountBackupRecipient(new Uint8Array(32).fill(0x53)).xwingPub }, issuedAt: w.clock.t });
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId, wrap: { ...foreign, sealedHex: foreign.sealedHex.slice(0, -2) } })).status).toBe(400);
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId, wrap: after.slots[1] })).status).toBe(400);
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${"00".repeat(16)}/rewrap`, { migrationId, wrap })).status).toBe(404);
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId: "zz", wrap })).status).toBe(400);
  });

  it("retries a compromise mark after a failed durable state write", async () => {
    const w = await world();
    const id = await runNow(w);
    const statePath = join(w.dir, "server-backups", "state.json");
    const original = statePath + ".original";
    await rename(statePath, original);
    await mkdir(statePath);
    const cutoff = w.clock.t + 1;
    try {
      await expect(w.svc.markCompromise(cutoff)).rejects.toThrow();
    } finally {
      await rm(statePath, {recursive: true});
      await rename(original, statePath);
    }
    await w.svc.markCompromise(cutoff);
    const restarted = w.make();
    await restarted.init();
    const {backups} = (await call(restarted, "GET", SAVED_PATH)).json();
    expect(backups[0]).toMatchObject({archiveId: id, contentKeyExposed: true});
  });

  it("marks every backup made before a compromise rotation as content-key-exposed, and a rewrap does not clear it", async () => {
    const w = await world();
    const first = await runNow(w);
    w.clock.t += DAY;
    await w.svc.markCompromise(w.clock.t);
    w.clock.t += DAY;
    const second = await runNow(w);
    const flags = () => call(w.svc, "GET", SAVED_PATH).then((r) => Object.fromEntries(r.json().backups.map((b: { archiveId: string; contentKeyExposed: boolean }) => [b.archiveId, b.contentKeyExposed])));
    expect(await flags()).toEqual({ [first]: true, [second]: false });
    // The mark survives a restart of the daemon.
    const again = w.make();
    await again.init();
    const view = (await call(again, "GET", SAVED_PATH)).json().backups;
    expect(view.find((b: { archiveId: string }) => b.archiveId === first).contentKeyExposed).toBe(true);
    // Rewrapping the old backup leaves it marked: CK is unchanged.
    const ids = { accountId: ACCOUNT_ID, serverId: SRC_SID };
    const file = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${first}/backup-file`)).body));
    const rec2 = accountBackupRecipient(new Uint8Array(32).fill(0x52));
    const wrap = rewrapAccountWrap({ ...ids, archiveId: first, file, oldUmk: UMK, newRecipient: { keyId: rec2.keyId, xwingPub: rec2.xwingPub }, issuedAt: w.clock.t });
    expect((await call(w.svc, "POST", `${SAVED_PATH}/${first}/rewrap`, { migrationId: "ee".repeat(16), wrap })).status).toBe(200);
    expect((await flags())[first]).toBe(true);
  });

  it("without a signer the rewrap route does not exist", async () => {
    const w = await world();
    const id = await runNow(w);
    const bare = buildServerArchiveService({
      dir: join(w.dir, "bare"),
      build: { serverFqdn: SRC, apps: () => [], containerName: () => "", ops: fakeOps().ops, envStore: null, access: null, accessList: null },
      restore: { serverFqdn: SRC, platform: w.src.platform, dataProvisioner: null, ops: fakeOps().ops, signInstall: (r) => srcBox.signInstallService(r), envStore: null, access: null, egress: null, buildImage: async () => ({ ok: true as const }), pullImage: async () => {} },
      saved: { dir: join(w.dir, "server-backups") },
      ...v3(w.restoreAuth, SRC_SID),
    });
    await bare.init();
    expect((await call(bare, "POST", `${SAVED_PATH}/${id}/rewrap`, { migrationId: "ee".repeat(16), wrap: {} })).status).toBe(404);
  });

  it("companion sessions can't see or change saved backups", async () => {
    const w = await world();
    const r = await w.svc.handle(SAVED_PATH, "GET", req("GET", SAVED_PATH), { companion: true });
    expect(r!.status).toBe(403);
  });
});

// ───────────────────────────── Migrate on the archive path ─────────────────────────────

/** A fetch that reaches `svc`'s public download/probe routes, as the new box reaches the old one. */
function fetchVia(svc: Svc): typeof fetch {
  return (async (input: string | URL, init?: { headers?: Record<string, string> }) => {
    const u = new URL(String(input));
    const r = (await svc.handleDownload({ method: "GET", path: `${u.pathname}${u.search}`, headers: init?.headers ?? {}, body: Buffer.alloc(0) }))!;
    const body = r.stream ? (Readable.toWeb(Readable.from(r.stream.open() as AsyncIterable<Buffer>)) as unknown as ReadableStream) : Buffer.from(r.body as string | Buffer);
    return new Response(body as BodyInit, { status: r.status, headers: r.headers });
  }) as unknown as typeof fetch;
}

function pauseFor(dir: string, calls: string[][], containers = ["flagship-harry--notes"]) {
  return buildMigratePause({ path: join(dir, "migrate-pause.json"), containers: () => containers, run: async (a) => void calls.push(a) });
}

describe("Migrate on the archive path", () => {
  it("pauses the old server's apps, backs it up, and the new one pulls, restores and is done", async () => {
    const calls: string[][] = [];
    const dirP = mkdtempSync(join(tmpdir(), "migrate-pause-"));
    const pause = pauseFor(dirP, calls);
    await pause.load();
    const w = await world({ migrate: { pause } });
    // 1. The old server: pause + the backup for the move.
    const run = await toHttp(w.svc.startMoveBackup());
    expect(run.status).toBe(202);
    await w.svc.settle();
    const id = run.json().archiveId as string;
    expect(calls).toEqual([["pause", "flagship-harry--notes"]]);
    const v = (await call(w.svc, "GET", SAVED_PATH)).json();
    expect(v.migratePause).toMatchObject({ archiveId: id, containers: ["flagship-harry--notes"] });
    expect(movingPage().status).toBe(503);
    expect(String(movingPage().body)).toContain("This app is moving to a new server");
    // The move's backup is pinned: a keep-1 schedule doesn't drop it, nor Delete.
    expect((await call(w.svc, "DELETE", `${SAVED_PATH}/${id}`)).status).toBe(409);
    // 2. The phone opens the backup file with the account key.
    const b = v.backups[0];
    const opened = openBackupWithUmk(parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body)), UMK, { accountId: ACCOUNT_ID, serverId: SRC_SID });
    // 3. The new server: a late restore order, then a box-to-box pull from an approved link.
    const dst = platformFor(dstBox, "t".repeat(40));
    const tOps = fakeOps();
    const wait = buildRestoreWait({ path: join(w.dir, "wait.json"), donePath: join(w.dir, "done.json"), });
    await wait.load();
    const target = buildServerArchiveService({
      dir: join(w.dir, "dst-archives"),
      uploadDir: join(w.dir, "dst-upload"),
      wait,
      build: { serverFqdn: DST, apps: () => dst.platform.list(), containerName: () => "", ops: tOps.ops, envStore: null, access: null, accessList: null },
      restore: {
        serverFqdn: DST,
        platform: dst.platform,
        dataProvisioner: dst.provisioner,
        ops: tOps.ops,
        signInstall: (r) => dstBox.signInstallService(r),
        envStore: new InMemoryAppEnvStore(),
        access: null,
        egress: null,
        sourceDir: join(w.dir, "dst-clones"),
        buildImage: async (a) => {
          await writeSourceTree(a.contextDir, a.files, { binaries: a.binaries });
          tOps.images.add(a.image);
          return { ok: true as const };
        },
        pullImage: async () => {},
      },
      freeBytes: async () => 1e12,
      ...v3(w.restoreAuth, DST_SID),
      fetchImpl: fetchVia(w.svc),
    });
    const tcall = async (method: string, path: string, body?: unknown) => {
      const r = await target.handle(path.split("?")[0]!, method, req(method, path, body), { companion: false });
      return { status: r!.status, json: () => JSON.parse(String(r!.body)) as Record<string, any> };
    };
    // The new server (joined by now) takes the owner's `server.restore` command and waits for exactly that archive.
    expect(await wait.adoptCommand(restoreCommand({ archiveId: id, bytes: b.bytes, sha256: b.sha256 }))).toBeNull();
    expect((await tcall("GET", RESTORE_PATH)).json().waiting).toMatchObject({ archiveId: id, bytes: b.bytes });
    // The speed check: the new server times a probe link of the old one.
    const probeLink = (await call(w.svc, "POST", "/api/screens/server-archive/probe-link")).json();
    const sp = await tcall("POST", `${RESTORE_PATH}/probe`, { url: `https://${SRC}${probeLink.path}` });
    expect(sp.status).toBe(200);
    expect(sp.json()).toMatchObject({ bytes: 8 * 1024 * 1024, bytesPerSecond: expect.any(Number) });
    // An approved link on the old server, pulled by the new one.
    const link = (await call(w.svc, "POST", `${SAVED_PATH}/${id}/link`)).json();
    const requestId = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    const approval = { serverDomain: SRC, archiveId: id, requestId, issuedAt: w.clock.t };
    expect((await call(w.svc, "POST", "/api/screens/server-archive/approve", { approval, signature: Buffer.from(signArchiveDownloadApproval(approval, owner)).toString("hex") })).status).toBe(200);
    const pulled = await tcall("POST", `${RESTORE_PATH}/pull`, { url: `https://${SRC}${link.path}`, requestId });
    expect(pulled.status).toBe(202);
    await expect.poll(async () => (await tcall("GET", RESTORE_PATH)).json().restore.state, { timeout: 10_000 }).toBe("ready");
    expect((await tcall("GET", RESTORE_PATH)).json().restore).toMatchObject({ received: b.bytes, pulling: false });
    // 4. The phone commits the content key: the apps are restored, the server stops waiting.
    expect((await tcall("POST", `${RESTORE_PATH}/commit`, await envelopeFor(w, id, b.sha256, opened.contentKey))).status).toBe(202);
    await target.settle();
    expect((await tcall("GET", RESTORE_PATH)).json()).toMatchObject({ waiting: null, restore: { state: "done", apps: [{ serviceId: SERVICE, state: "done" }] } });
    expect(wait.restoredAny()).toBe(true);
    expect(dst.platform.byServiceId(SERVICE)).toBeDefined();
  });

  it("an aborted move resumes the old server's apps; a failed backup for the move resumes them too", async () => {
    const calls: string[][] = [];
    const pause = pauseFor(mkdtempSync(join(tmpdir(), "migrate-pause-")), calls);
    await pause.load();
    const w = await world({ migrate: { pause } });
    await w.svc.startMoveBackup();
    await w.svc.settle();
    const resumed = await call(w.svc, "POST", `${SAVED_PATH}/resume`);
    expect(resumed.json().migratePause).toBeNull();
    expect(calls).toEqual([["pause", "flagship-harry--notes"], ["unpause", "flagship-harry--notes"]]);
    // A pause outlives a daemon restart (the marker), and lifts after a day without a freeze.
    const calls2: string[][] = [];
    const dir2 = mkdtempSync(join(tmpdir(), "migrate-pause-"));
    let t = 1_000;
    const p2 = buildMigratePause({ path: join(dir2, "m.json"), containers: () => ["c1"], run: async (a) => void calls2.push(a), now: () => t });
    await p2.pause();
    const p3 = buildMigratePause({ path: join(dir2, "m.json"), containers: () => ["c1"], run: async (a) => void calls2.push(a), now: () => t });
    await p3.load();
    expect(p3.paused()).toBe(true);
    t += 25 * 60 * 60_000;
    await p3.sweep();
    expect(p3.paused()).toBe(false);
    expect(calls2).toEqual([["pause", "c1"], ["unpause", "c1"]]);
    // The backup for a move fails (too little room): the apps run again.
    const calls3: string[][] = [];
    const p4 = pauseFor(mkdtempSync(join(tmpdir(), "migrate-pause-")), calls3);
    const w2 = await world({ migrate: { pause: p4 }, sized: 50 * GB, free: () => GB });
    await w2.svc.startMoveBackup();
    await w2.svc.settle();
    expect(p4.paused()).toBe(false);
    expect(calls3.map((c) => c[0])).toEqual(["pause", "unpause"]);
    expect((await call(w2.svc, "GET", SAVED_PATH)).json().lastRun.reason).toMatch(/needs about/);
  });
});

describe("restore from peer backups", () => {
  it("a waiting server takes its backup from the peer engine, then restores it like an upload", async () => {
    const w = await world();
    const id = await runNow(w);
    const b = (await call(w.svc, "GET", SAVED_PATH)).json().backups[0];
    const data = await readFile(join(w.dir, "server-backups", id, "data.flagship-data"));
    const opened = openBackupWithUmk(parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body)), UMK, { accountId: ACCOUNT_ID, serverId: SRC_SID });
    const dst = platformFor(dstBox, "t".repeat(40));
    const tOps = fakeOps();
    const wait = buildRestoreWait({ path: join(w.dir, "pw.json"), donePath: join(w.dir, "pd.json"), });
    await wait.load();
    const target = buildServerArchiveService({
      dir: join(w.dir, "p-archives"),
      uploadDir: join(w.dir, "p-upload"),
      wait,
      build: { serverFqdn: DST, apps: () => dst.platform.list(), containerName: () => "", ops: tOps.ops, envStore: null, access: null, accessList: null },
      restore: {
        serverFqdn: DST,
        platform: dst.platform,
        dataProvisioner: dst.provisioner,
        ops: tOps.ops,
        signInstall: (r) => dstBox.signInstallService(r),
        envStore: new InMemoryAppEnvStore(),
        access: null,
        egress: null,
        sourceDir: join(w.dir, "p-clones"),
        buildImage: async (a) => {
          await writeSourceTree(a.contextDir, a.files, { binaries: a.binaries });
          tOps.images.add(a.image);
          return { ok: true as const };
        },
        pullImage: async () => {},
      },
      freeBytes: async () => 1e12,
      ...v3(w.restoreAuth, DST_SID),
    });
    const tcall = async (method: string, path: string, body?: unknown) => {
      const r = await target.handle(path.split("?")[0]!, method, req(method, path, body), { companion: false });
      return { status: r!.status, json: () => JSON.parse(String(r!.body)) as Record<string, any> };
    };
    const body = { serverId: SRC, pbkHex: "ee".repeat(32) };
    expect((await tcall("POST", `${RESTORE_PATH}/from-peers`, body)).status).toBe(404);
    const asked: Array<{ serverId: string; archiveId: string; bytes: number; sha256: string }> = [];
    target.setPeerFetcher(async (a) => {
      asked.push({ serverId: a.serverId, archiveId: a.archiveId, bytes: a.bytes, sha256: a.sha256 });
      expect(Buffer.from(a.pbk).toString("hex")).toBe("ee".repeat(32));
      const out = join(w.dir, "from-peers.bin");
      await writeFile(out, data);
      a.onProgress?.(data.length);
      return { dataPath: out };
    });
    expect((await tcall("POST", `${RESTORE_PATH}/from-peers`, body)).json().code).toBe("not-waiting");
    expect(await wait.adoptCommand(restoreCommand({ archiveId: id, bytes: b.bytes, sha256: b.sha256 }))).toBeNull();
    expect((await tcall("POST", `${RESTORE_PATH}/from-peers`, body)).status).toBe(202);
    await expect.poll(async () => (await tcall("GET", RESTORE_PATH)).json().restore.state).toBe("ready");
    expect(asked).toEqual([{ serverId: SRC, archiveId: id, bytes: b.bytes, sha256: b.sha256 }]);
    expect((await tcall("POST", `${RESTORE_PATH}/commit`, await envelopeFor(w, id, b.sha256, opened.contentKey))).status).toBe(202);
    await target.settle();
    expect((await tcall("GET", RESTORE_PATH)).json().restore).toMatchObject({ state: "done", apps: [{ serviceId: SERVICE, state: "done" }] });
  });
});

describe("backup keys in flagship-keyd (plan G6)", () => {
  async function keydFor(dir: string) {
    const service = new KeydService({ identitySeed: new Uint8Array(32).fill(9), kemSeed: BOX_KEM_SEED });
    const server = new KeydServer({ socketPath: join(dir, "k.sock"), service, rateLimits: { "*": { perSecond: 1e5, burst: 1e5 } } });
    await server.start();
    return { sock: join(dir, "k.sock"), stop: () => server.stop() };
  }

  it("every content key stays in keyd; the backup opens with the account key and the member's own key, and restores", async () => {
    const kd = mkdtempSync(join(tmpdir(), "kd-"));
    const k = await keydFor(kd);
    try {
      const custody = keydCustody(keydCallerFor(k.sock));
      const w = await world({ keys: custody });
      const id = await runNow(w);
      const v = (await call(w.svc, "GET", SAVED_PATH)).json();
      expect(v.lastRun).toMatchObject({ ok: true, archiveId: id });
      expect(v.isolation).toMatchObject({ keys: "keyd" });
      expect(v.isolation.counts.keydArchives).toBeGreaterThanOrEqual(1);
      expect(v.isolation.counts.keydFrames).toBeGreaterThanOrEqual(2);
      const file = parseBackupFileV3(String((await call(w.svc, "GET", `${SAVED_PATH}/${id}/backup-file`)).body));
      const ids = { accountId: ACCOUNT_ID, serverId: SRC_SID };
      const opened = openBackupWithUmk(file, UMK, ids);
      expect(opened.body.apps).toEqual([{ serviceId: SERVICE, name: "notes" }]);
      expect(openBackupWithCredential(file, { credId: MEMBER_CRED, kemBackupSeed: MEMBER_SEED }, ids).contentKey).toEqual(opened.contentKey);
      // keyd keeps no key file for backups: nothing in its directory carries the content key.
      for (const n of await readdir(kd)) {
        if (n === "k.sock") continue;
        expect(await readFile(join(kd, n), "utf8").catch(() => "")).not.toContain(Buffer.from(opened.contentKey).toString("hex"));
      }
    } finally {
      await k.stop();
    }
  });
});
