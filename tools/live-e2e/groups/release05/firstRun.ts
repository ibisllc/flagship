// first-run (0.5 runbook §12.1, asked for by the owner): the first useful app and its recovery, end to end, on a
// disposable account no other group touches.
//
//   a new account (keys as an app makes them: IRK and AID from the account key) → a box, up and unlocked → an app with
//   one row and one attachment (the python app's Postgres row and its files folder) → opened from outside → backed up,
//   the one .flagship file kept off the box (the phone's copy) → cloud recovery written → the first device is gone:
//   a second device that knows only the account name and the passphrase recovers the account key and, after the
//   admin-key wait, the admin root → it adds a clean box → restores the backup there → reads the row and the attachment
//   from outside.
//
// The steps run in order; the first that fails is named in every later step's skip (lib/firstRunFlow.ts `Steps`), so
// the result says where a first run stops. Stand-ins, said plainly: the harness drives the routes the apps call (no
// phone UI, no passkey: the legacy passphrase release, lib/firstRunFlow.ts), and the box unlocks with the lease the
// gym's provisioning gives it (no phone approval at boot). The original box is left as it is (the second device never
// needed it).
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { deriveSWK, restoreEnvelopeDigest } from "@flagship/protocol";
import { addBox, createRealAccount, pair, rememberRealAccount, waitOnline, type Account, type Box } from "../../lib/fleet.js";
import { downloadBackupFile, openBackupFile, recoverOnSecondDevice, setUpRecovery, Steps, type SavedBackup } from "../../lib/firstRunFlow.js";
import { CONTROL, SERVICES, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { softPasskey } from "../../lib/softPasskey.js";
import { buildAndDeploy, finishAndWaitLive, mcpOpen } from "../../lib/mcpBuild.js";
import { armRestore, prepareRestoreEnvelope, uploadAndRestore } from "../../lib/restore.js";
import { readHistory, sendCommand } from "../../lib/accountHistory.js";
import { pyAppFiles } from "../runtimes.js";
import type { Group } from "../types.js";

const APP = "firstapp";

function appFiles(): Record<string, string> {
  const manifest = JSON.parse(pyAppFiles["flagship.app.json"]!);
  manifest.name = APP;
  manifest.network.subdomain = APP;
  return { ...pyAppFiles, "flagship.app.json": JSON.stringify(manifest, null, 2) };
}

/** A box for a real account the way shared-run provisions R1: its SWK from the account key, backups every minute. */
async function newBox(acct: Account, name: string): Promise<Box> {
  return addBox(acct, name, { provisionExtras: { swkHex: bytesToHex(deriveSWK({ seed: acct.keys.umk }, `${name}.${acct.username}.${SERVICES}`)), backupIntervalMs: 60_000 } });
}

async function readBack(url: string, marker: string, tries = 36): Promise<string> {
  let r = await tryHttp(url);
  for (let i = 0; i < tries && !(r.status === 200 && (r.json?.rows ?? []).includes(marker) && r.json?.file === marker); i++) {
    await sleep(5000);
    r = await tryHttp(url);
  }
  assert(r.status === 200 && (r.json?.rows ?? []).includes(marker) && r.json?.file === marker, `${url} ${r.status}: ${short(r.text)}`);
  return `row and attachment "${marker}" (${(r.json.rows as unknown[]).length} row(s))`;
}

export const firstRun: Group = {
  name: "first-run",
  title: "first run: new account → box → app with a row + attachment → opened from outside → backup → recover on a second device → restore on a clean box → row + attachment back",
  needs: [],
  phase: 4.6,
  async run({ rec, adopt }) {
    const steps = new Steps(rec);
    const passphrase = `gym first run ${randomBytes(8).toString("hex")}`;
    const marker = `first-${randomBytes(3).toString("hex")}`;
    const serviceId = (u: string) => `${u}--${APP}`;

    const acct = await steps.step("a disposable account, keys as an app makes them (IRK and AID from the account key)", () => createRealAccount({ appKeys: true }), (a) => a.username);
    if (!acct) return;
    const home = await steps.step("pair a box: a new server for the account, added by its admin device", async () => {
      const b = await newBox(acct, "home");
      adopt(acct, b);
      return b;
    }, (b) => `${b.fqdn} (${b.serverId})`);
    if (!home) return;
    await steps.step("it unlocks and comes up: registered, certificate, HTTPS 200", () => waitOnline(home, 25));
    const s = { "x-flagship-session": "" };
    await steps.step("publish an app with one sample row and one attachment", async () => {
      s["x-flagship-session"] = await pair(acct, home);
      const c = await mcpOpen(home, s["x-flagship-session"], "gym-first-run");
      await buildAndDeploy(c, appFiles());
      await finishAndWaitLive(c, home, serviceId(acct.username));
      for (let i = 0; i < 24; i++) {
        const w = await tryHttp(`https://${APP}.${home.fqdn}/write?text=${marker}`);
        if (w.status === 200) return `wrote ${marker}`;
        await sleep(5000);
      }
      throw new Error(`https://${APP}.${home.fqdn} never took the write`);
    });
    await steps.step("open it from outside: the row and the attachment are served over the internet", () => readBack(`https://${APP}.${home.fqdn}/read`, marker, 6));

    const saved = await steps.step("back it up: an admin asks the box to make and wrap the backup, then downloads the .flagship file", async () => {
      const { accountId, head } = await readHistory(acct);
      const entry = head.body.servers.find((server) => server.domain === home.fqdn);
      assert(entry, "home has not joined the account");
      const run = await sendCommand(acct, home, "server.backup-now");
      const archiveId = run.json?.outcome?.archiveId;
      assert(run.status === 200 && typeof archiveId === "string", `run ${run.status}: ${short(run.text)}`);
      for (let i = 0; i < 90; i++) {
        const l = (await http(`https://${home.fqdn}/api/screens/server-archive/backups`, { headers: s })).json ?? {};
        const e = (l.backups ?? []).find((x: { archiveId: string }) => x.archiveId === archiveId) as SavedBackup | undefined;
        if (e && l.lastRun?.ok === true && !l.running) return { meta: e, file: await downloadBackupFile(home, s, e), source: { accountId, serverId: entry.serverId } };
        if (l.lastRun?.ok === false) throw new Error(`backup failed: ${l.lastRun.reason}`);
        await sleep(10_000);
      }
      throw new Error("the backup never finished");
    }, (b) => `${b.meta.archiveId.slice(0, 8)}… ${b.file.length} B file`);
    if (!saved) return;

    // The recovery passkey: it syncs to the second device, as a platform passkey does (the gate since 0.5).
    const passkey = softPasskey(CONTROL);
    await steps.step("cloud recovery set up on the first device (account key and admin root, under the passphrase)", () => setUpRecovery(acct, passphrase, passkey));
    // From here the first device is gone: nothing below reads `acct`'s keys.
    const second = await steps.step("recover the account on a second device that knows only the name and the passphrase", async () => {
      const d = await recoverOnSecondDevice(acct.username, passphrase, passkey);
      assert(bytesToHex(d.acct.keys.umk) === bytesToHex(acct.keys.umk), "the recovered account key differs");
      assert(d.samePair, ".com holds another IRK than the one the recovered key derives: this device must re-pair");
      rememberRealAccount(d.acct);
      return d;
    }, (d) => `account key back, same IRK (no re-pair), admin root ${d.adminRoot}`);
    if (!second) return;
    const device2 = second.acct;

    const opened = await steps.step("the second device opens the saved backup with the recovered account key", async () => openBackupFile(saved.file, device2.keys.umk, saved.meta, saved.source), (o) => `${o.data.length} B of app data`);
    if (!opened) return;
    const clean = await steps.step("the second device adds a clean box", async () => {
      const b = await newBox(device2, "home2");
      adopt(device2, b);
      await waitOnline(b, 25);
      return b;
    }, (b) => b.fqdn);
    if (!clean) return;
    await steps.step("restore the backup on the clean box", async () => {
      const envelope = await prepareRestoreEnvelope(device2, clean, saved.meta, opened.contentKey);
      const session = await armRestore(device2, clean, { ...saved.meta, keyEnvelopeDigest: restoreEnvelopeDigest(envelope) });
      return short(await uploadAndRestore(clean, session, saved.meta.archiveId, opened.data, envelope), 160);
    });
    await steps.step("read the row and open the attachment on the restored box, from outside", () => readBack(`https://${APP}.${clean.fqdn}/read`, marker));
    rec.log(`first run: ${steps.summary()}`);
  },
};
