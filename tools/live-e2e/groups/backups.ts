// Backups saved on the server (docs/server-backup-and-clone.md "Scheduled
// backups", "The one file", "Backup policy"), the backup agent's spec, on
// account B: home sets a phone backup policy, wraps each backup
// through keyd, makes a backup now, serves it as ONE .flagship file
// (4 MiB pieces and an approved browser link with Range), which imports onto
// home2 waiting for it; a schedule makes one by itself and retention drops
// the older; and the policy's limit refuses new apps until it is lifted.
import { createHash, randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import {
  openBackupWithUmk,
  parseBackupFileV3,
  restoreEnvelopeDigest,
  signArchiveDownloadApproval,
  signBackupPolicy,
  type ArchiveDownloadApproval,
  type BackupPolicyOrder,
} from "@flagship/protocol";
import { splitBundle } from "../lib/bundle.js";
import { pair, type Account, type Box } from "../lib/fleet.js";
import { SkipError, assert, http, postJson, short, sleep, tryHttp } from "../lib/harness.js";
import { buildAndDeploy, finishAndWaitLive, mcpOpen } from "../lib/mcpBuild.js";
import { armRestore, prepareRestoreEnvelope, uploadAndRestore } from "../lib/restore.js";
import { installWhoami } from "./gating.js";
import { readHistory, sendCommand, waitJoined } from "../lib/accountHistory.js";
import { pyAppFiles } from "./runtimes.js";
import type { Group } from "./types.js";

const APP = "bkapp";

const GiB = 1024 ** 3;

function appFiles(): Record<string, string> {
  const manifest = JSON.parse(pyAppFiles["flagship.app.json"]!);
  manifest.name = APP;
  manifest.network.subdomain = APP;
  return { ...pyAppFiles, "flagship.app.json": JSON.stringify(manifest, null, 2) };
}

function setPolicy(acct: Account, b: Box, policy: "phone" | "none", limitBytes: number) {
  return sendCommand(acct, b, "server.backup-policy", { policy, limitBytes, vault: false });
}

export const backups: Group = {
  name: "backups",
  title: "backups saved on the server: phone policy + limit, box-wrapped archives, back up now, one .flagship file (pieces + approved link), import onto home2, schedule + retention",
  needs: ["B1", "B2"],
  phase: 6,
  async run({ B, rec, box }) {
    const acct = B!;
    const a: Box = box("B1");
    const b2: Box = box("B2");
    const s = { "x-flagship-session": await pair(acct, a) };
    const list = async () => (await http(`https://${a.fqdn}/api/screens/server-archive/backups`, { headers: s })).json ?? {};
    const appUrl = `https://${APP}.${a.fqdn}`;
    const marker = `bk-${randomBytes(3).toString("hex")}`;

    const policySet = await rec.check("the policy starts unset; a credential sets phone-side backups with a 10 GB reserve", async () => {
      const g = await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s });
      assert(g.status === 200 && g.json?.policy?.policy === "unset", `policy ${g.status}: ${short(g.text)}`);
      const order: BackupPolicyOrder = { serverDomain: a.fqdn, policy: "phone", phoneReserveBytes: 10 * GiB, issuedAt: Date.now() };
      const legacy = await postJson(`https://${a.fqdn}/api/screens/backup-policy`, { order, signatureHex: bytesToHex(signBackupPolicy(order, acct.keys.irk)) }, s);
      assert(legacy.status === 405, `old policy write ${legacy.status}: ${short(legacy.text)}`);
      await waitJoined(acct, a.fqdn);
      const r = await setPolicy(acct, a, "phone", 10 * GiB);
      assert(r.status === 200 && r.json?.outcome?.policy === "phone", `policy ${r.status}: ${short(r.text)}`);
      const current = await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s });
      assert(current.json?.cap?.limitBytes === 10 * GiB, `cap ${short(current.text)}`);
      return `limit ${current.json.cap.limitBytes} B, used ${current.json.cap.usedBytes}`;
    });
    if (!policySet) return;

    const keyed = await rec.check("an app with Postgres and files holds a row and a file", async () => {
      const c = await mcpOpen(a, s["x-flagship-session"], "gym-backups");
      await buildAndDeploy(c, appFiles());
      await finishAndWaitLive(c, a, `${acct.username}--${APP}`);
      for (let i = 0; i < 24; i++) {
        const w = await tryHttp(`${appUrl}/write?text=${marker}`);
        if (w.status === 200) return `wrote ${marker}`;
        await sleep(5000);
      }
      throw new Error(`${appUrl} never took the write`);
    });
    if (!keyed) return;

    let saved: { archiveId: string; bytes: number; sha256: string; bundleBytes: number; bundleSha256: string } | null = null;
    const made = await rec.check("Back up now: the backup is listed with lastRun ok, and keyd wraps it to the account", async () => {
      const run = await sendCommand(acct, a, "server.backup-now");
      const archiveId = run.json?.outcome?.archiveId;
      assert(run.status === 200 && typeof archiveId === "string", `run ${run.status}: ${short(run.text)}`);
      for (let i = 0; i < 90; i++) {
        const l = await list();
        const e = (l.backups ?? []).find((x: { archiveId: string }) => x.archiveId === archiveId);
        if (e && l.lastRun?.ok === true && !l.running) {
          assert(e.trigger === "now" && (e.apps ?? []).some((x: unknown) => JSON.stringify(x).includes(APP)), `entry ${short(e)}`);
          saved = e;
          return `${e.archiveId.slice(0, 8)}… ${e.bytes} B data, ${e.bundleBytes} B file`;
        }
        if (l.lastRun?.ok === false) throw new Error(`backup failed: ${l.lastRun.reason}`);
        await sleep(10_000);
      }
      throw new Error("the backup never finished");
    });
    if (!made || !saved) return;
    const sv = saved as { archiveId: string; bytes: number; sha256: string; bundleBytes: number; bundleSha256: string };

    let data: Buffer | null = null;
    let contentKey: Uint8Array | null = null;
    const downloaded = await rec.check("the one .flagship file downloads in 4 MiB pieces: FLGSHBK1, its SHA-256, and the metadata part opens with the account key", async () => {
      const pieces: Buffer[] = [];
      let offset = 0;
      let headerSha = "";
      while (true) {
        const r = await fetch(`https://${a.fqdn}/api/screens/server-archive/backups/${sv.archiveId}/bundle?offset=${offset}`, { headers: s });
        assert(r.status === 200, `bundle at ${offset}: ${r.status}`);
        headerSha = r.headers.get("x-flagship-bundle-sha256") ?? "";
        const buf = Buffer.from(await r.arrayBuffer());
        assert(buf.length <= 4 * 1024 * 1024, `piece of ${buf.length} B`);
        pieces.push(buf);
        offset += buf.length;
        if (buf.length === 0 || offset >= Number(r.headers.get("x-flagship-bundle-bytes"))) break;
      }
      const file = Buffer.concat(pieces);
      const sha = createHash("sha256").update(file).digest("hex");
      assert(sha === headerSha && sha === sv.bundleSha256 && file.length === sv.bundleBytes, `sha ${sha.slice(0, 12)} header ${headerSha.slice(0, 12)} len ${file.length}`);
      const parts = splitBundle(file);
      const { accountId, head } = await readHistory(acct);
      const source = head.body.servers.find((server) => server.domain === a.fqdn);
      assert(source, "home is absent from the current account head");
      const backup = parseBackupFileV3(parts.backupText);
      assert(backup.archiveId === sv.archiveId, "bundle names a different archive");
      const opened = openBackupWithUmk(backup, acct.keys.umk, { accountId, serverId: source.serverId });
      assert(opened.body.data.sha256 === sv.sha256 && opened.body.data.bytes === sv.bytes, "the encrypted metadata differs from the listing");
      assert(createHash("sha256").update(parts.data).digest("hex") === sv.sha256 && parts.data.length === sv.bytes, "the data part isn't the one the backup names");
      data = parts.data;
      contentKey = opened.contentKey;
      return `${pieces.length} piece(s), ${file.length} B, data from offset ${parts.dataOffset}`;
    });

    await rec.check("the browser link: an approved request reads bytes 100-199 of the file (206)", async () => {
      const link = await postJson(`https://${a.fqdn}/api/screens/server-archive/backups/${sv.archiveId}/link`, {}, s);
      assert(link.status === 200 && link.json?.path, `link ${link.status}: ${short(link.text)}`);
      const r = randomBytes(16).toString("hex");
      const approval: ArchiveDownloadApproval = { serverDomain: a.fqdn, archiveId: sv.archiveId, requestId: r, issuedAt: Date.now() };
      // Approving adds the request id to a set on the box, so a retry after a reset is safe.
      const ok = await postJson(`https://${a.fqdn}/api/screens/server-archive/approve`, { approval, signature: bytesToHex(signArchiveDownloadApproval(approval, acct.keys.adminRoot)) }, s, 30_000, { idempotent: true });
      assert(ok.status === 200, `approve ${ok.status}: ${short(ok.text)}`);
      const res = await fetch(`https://${a.fqdn}${link.json.path}/bundle?r=${r}`, { headers: { range: "bytes=100-199" } });
      const got = Buffer.from(await res.arrayBuffer());
      assert(res.status === 206 && got.length === 100, `range ${res.status} ${got.length}`);
      const piece = Buffer.from(await (await fetch(`https://${a.fqdn}/api/screens/server-archive/backups/${sv.archiveId}/bundle?offset=0`, { headers: s })).arrayBuffer()).subarray(100, 200);
      assert(got.equals(piece), "the link's bytes differ from the file's");
      return "206, same bytes";
    });

    let restoredSession: string | null = null;
    if (downloaded && data && contentKey) {
      const d = data as Buffer;
      const key = contentKey as Uint8Array;
      await rec.check("home2, waiting for this backup, imports the data part and runs the app with its row and file", async () => {
        const envelope = await prepareRestoreEnvelope(acct, b2, sv, key);
        const session = await armRestore(acct, b2, { ...sv, keyEnvelopeDigest: restoreEnvelopeDigest(envelope) });
        restoredSession = session;
        const done = await uploadAndRestore(b2, session, sv.archiveId, d, envelope);
        let r = await tryHttp(`https://${APP}.${b2.fqdn}/read`);
        for (let i = 0; i < 36 && r.status !== 200; i++) {
          await sleep(5000);
          r = await tryHttp(`https://${APP}.${b2.fqdn}/read`);
        }
        assert(r.status === 200 && (r.json?.rows ?? []).includes(marker) && r.json?.file === marker, `home2 /read ${r.status}: ${short(r.text)}`);
        return short(done, 160);
      });
    }

    // Plan G6: on an arch-v2 box the keys of a backup live in flagship-keyd, an app's files folder is
    // read and written by the broker, and archives are checked by the Rust extraction checker. B2 is
    // used by no later group, so it may be left waiting for the crafted backup below.
    // A crafted (path-escaping) archive is refused by both checkers in the 58 shared vectors
    // (packages/protocol/test-vectors/archive-extraction); a live box accepts one backup only, the one it was made for,
    // so here the real restore's own checks are what the gym counts (gym 21).
    await rec.check("arch-v2: the backup and the restore went through keyd and the broker, and the restore's archive passed the Rust extraction check", async () => {
      if ((process.env.GYM_BOX_STACK || "arch-v2") !== "arch-v2") throw new SkipError("classic pass: keys and files stay in the daemon there");
      const mine = (await list()).isolation;
      if (!mine) throw new SkipError("the box does not report where its backup effects ran (older than this release)");
      assert(mine.keys === "keyd" && mine.counts?.keydArchives >= 1 && mine.counts?.keydFrames >= 1, `home keys: ${short(mine)}`);
      assert(mine.files === "broker" && mine.counts?.brokerFiles >= 1, `home files: ${short(mine)}`);
      assert(restoredSession, "the restore onto home2 did not run");
      const rs = { "x-flagship-session": restoredSession as string };
      const theirs = (await http(`https://${b2.fqdn}/api/screens/server-restore`, { headers: rs })).json?.isolation;
      assert(theirs?.keys === "keyd" && theirs.counts?.keydArchives >= 1, `home2 keys: ${short(theirs)}`);
      assert(theirs.files === "broker" && theirs.counts?.brokerFiles >= 1, `home2 files: ${short(theirs)}`);
      assert(theirs.extraction === "rust" && theirs.counts?.tarChecksRust >= 1, `home2 checker: ${short(theirs)}`);
      return `home keyd ${mine.counts.keydArchives}/${mine.counts.keydFrames}, broker ${mine.counts.brokerFiles}; home2 broker ${theirs.counts.brokerFiles}, rust checks ${theirs.counts.tarChecksRust}`;
    });

    await rec.check("a daily schedule 10 minutes ahead makes a backup by itself, and keep-1-daily drops the older one", async () => {
      const at = new Date(Date.now() + 10 * 60_000);
      const minuteOfDayUtc = at.getUTCHours() * 60 + at.getUTCMinutes();
      const put = await http(`https://${a.fqdn}/api/screens/server-archive/backups/schedule`, {
        method: "PUT",
        headers: { "content-type": "application/json", ...s },
        body: JSON.stringify({ frequency: "daily", minuteOfDayUtc, weekdayUtc: 0, keepDaily: 1, keepWeekly: 0 }),
      });
      assert(put.status === 200 && put.json?.schedule?.minuteOfDayUtc === minuteOfDayUtc, `schedule ${put.status}: ${short(put.text)}`);
      const deadline = Date.now() + 22 * 60_000;
      let last = "";
      while (Date.now() < deadline) {
        const l = await list();
        const sched = (l.backups ?? []).filter((x: { trigger: string }) => x.trigger === "schedule");
        last = `${(l.backups ?? []).map((x: { trigger: string }) => x.trigger).join(",")} next=${l.nextRunAt} last=${short(l.lastRun)}`;
        if (sched.length && !l.running) {
          const older = (l.backups ?? []).find((x: { archiveId: string }) => x.archiveId === sv.archiveId);
          assert(!older, `retention kept the older backup: ${last}`);
          return `scheduled backup ${sched[0].archiveId.slice(0, 8)}…; the older one is gone`;
        }
        await sleep(30_000);
      }
      throw new Error(`no scheduled backup in 22 min (${last})`);
    });

    await rec.check("the limit: a reserve below what the server holds is refused with its reason; at it, a new app is refused; with no policy it installs", async () => {
      const used = Number((await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s })).json?.cap?.usedBytes);
      assert(used > 0, `usedBytes ${used}`);
      const below = await setPolicy(acct, a, "phone", Math.max(1, used - 1024 * 1024));
      assert(below.status >= 400 && below.json?.code === "over-backup-limit" && /Reserve at least/.test(below.json?.detail ?? ""), `below ${below.status}: ${short(below.text)}`);
      let over = false;
      for (let i = 0; i < 3 && !over; i++) {
        const now = Number((await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s })).json?.cap?.usedBytes);
        const at = await setPolicy(acct, a, "phone", now);
        const policy = await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s });
        over = at.status === 200 && policy.json?.cap?.overLimit === true;
      }
      assert(over, "couldn't set the reserve at what the server holds");
      let refused = "";
      try {
        await installWhoami(acct, a, "bkextra", { enabled: true, public_routes: ["/*"] });
      } catch (e) {
        refused = String(e);
      }
      assert(/over its backup limit/.test(refused), `install at the limit: ${short(refused || "installed", 200)}`);
      const none = await setPolicy(acct, a, "none", 0);
      assert(none.status === 200 && none.json?.outcome?.policy === "none", `none ${none.status}: ${short(none.text)}`);
      await installWhoami(acct, a, "bkextra", { enabled: true, public_routes: ["/*"] });
      return `refused at ${used} B: ${short(refused, 90)}; installs with no policy`;
    });
    // Later groups on this box must not run under a limit or a schedule.
    const g = await http(`https://${a.fqdn}/api/screens/backup-policy`, { headers: s }).catch(() => null);
    if (g?.json?.policy?.policy === "phone") await setPolicy(acct, a, "none", 0).catch(() => null);
    await http(`https://${a.fqdn}/api/screens/server-archive/backups/schedule`, {
      method: "PUT",
      headers: { "content-type": "application/json", ...s },
      body: JSON.stringify({ frequency: "off", minuteOfDayUtc: 180, weekdayUtc: 0, keepDaily: 7, keepWeekly: 4 }),
    }).catch(() => null);
  },
};
