// vault-cluster: cluster backup and Flagship Vault on account A's two boxes (docs/plans-and-backup-offer.md §10).
//
// Cluster: account A is made Pro with free gym vouchers (the box sends only while its CA-signed plan attestation says
// Pro), both boxes take a signed `backup-policy/v2` order for `cluster`, home gets backup keys and saves a backup now,
// and the save starts the cluster send: home's policy view names home2 as the holder with that archive sent, home2
// lists the copy it holds, and the copy downloads from home2 in pieces byte for byte equal to what home saved (the
// `.flagship` file a restore imports; the import itself is the backups group's).
//
// Vault (only while the gym Worker has VAULT = "on" and its R2 bucket's S3 settings, docs/runbooks/gym-test-env.md
// "0.5 gym groups: one-time setup"; else a SKIP naming exactly what is missing): the
// admin device opens the account's vault, pays one block with gym vouchers, a writer key the harness holds uploads and
// downloads 64 MiB through presigned URLs (lib/vaultFlow.ts, offline twin tests/vaultCluster.test.ts); then home's own
// writer key is let write home's slot, the policy adds the vault, a new backup goes up by itself, and the copy in the
// vault reads back equal to the saved file.
//
// Clean-up: both policies back to `none`, home's vault config removed, every copy in the two slots deleted. The cluster
// copy on home2 goes with the box at teardown.
import { createHash } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { backupPolicyOrderFor, signBackupPolicy, type BackupPolicyKind } from "@flagship/protocol";
import { pair, type Account, type Box } from "../../lib/fleet.js";
import { CONTROL, SkipError, assert, http, postJson, short, sleep } from "../../lib/harness.js";
import { rawTestVouchers, redeemDirect } from "../../lib/payments.js";
import { newWriterKey, vaultFlow } from "../../lib/vaultFlow.js";
import { depositKeys } from "../migrate.js";
import type { Group } from "../types.js";

const PIECE = 4 * 1024 * 1024;

function setPolicy(acct: Account, b: Box, s: Record<string, string>, policy: BackupPolicyKind, vault: boolean) {
  const order = backupPolicyOrderFor({ serverDomain: b.fqdn, policy, phoneReserveBytes: 0, vault, issuedAt: Date.now() });
  return postJson(`https://${b.fqdn}/api/screens/backup-policy`, { order, signatureHex: bytesToHex(signBackupPolicy(order, acct.keys.adminRoot)) }, s);
}

/** Back up now on `b` and wait for it; returns the saved entry. */
async function backUpNow(b: Box, s: Record<string, string>): Promise<{ archiveId: string; bundleBytes: number; bundleSha256: string }> {
  const run = await postJson(`https://${b.fqdn}/api/screens/server-archive/backups/run`, {}, s);
  assert(run.status === 202 && run.json?.archiveId, `run ${run.status}: ${short(run.text)}`);
  for (let i = 0; i < 90; i++) {
    const l = (await http(`https://${b.fqdn}/api/screens/server-archive/backups`, { headers: s })).json ?? {};
    const e = (l.backups ?? []).find((x: { archiveId: string }) => x.archiveId === run.json.archiveId);
    if (e && !l.running && l.lastRun?.ok === true) return e;
    if (l.lastRun?.ok === false) throw new Error(`backup failed: ${l.lastRun.reason}`);
    await sleep(10_000);
  }
  throw new Error("the backup never finished");
}

export const vaultCluster: Group = {
  name: "vault-cluster",
  title: "cluster backup between two boxes of a Pro account (sent, held, read back from the sibling) and Flagship Vault (presigned upload/download, quota, the box's own upload)",
  needs: ["A1", "A2"],
  phase: 6.5,
  parallel: false,
  async run({ A, rec, box }) {
    const src = box("A1");
    const holder = box("A2");
    const s1 = { "x-flagship-session": await pair(A, src) };
    const s2 = { "x-flagship-session": await pair(A, holder) };
    try {
      const pro = await rec.check("account A is Pro (three free gym vouchers): the boxes may send cluster copies", async () => {
        const r = await redeemDirect(A.username, "pro", await rawTestVouchers(3));
        assert(r.status === 200 && r.json?.paidUntil, `pro redeem ${r.status}: ${short(r.text)}`);
        return `Pro until ${new Date(Number(r.json.paidUntil)).toISOString()}`;
      });
      if (!pro) return;
      const policies = await rec.check("both boxes take the admin-signed backup-policy/v2 order for cluster (the IRK is refused)", async () => {
        const order = backupPolicyOrderFor({ serverDomain: src.fqdn, policy: "cluster", phoneReserveBytes: 0, vault: false, issuedAt: Date.now() });
        const irk = await postJson(`https://${src.fqdn}/api/screens/backup-policy`, { order, signatureHex: bytesToHex(signBackupPolicy(order, A.keys.irk)) }, s1);
        assert(irk.status === 403, `an IRK-signed policy: ${irk.status} ${short(irk.text)}`);
        for (const [b, s] of [[src, s1], [holder, s2]] as const) {
          const r = await setPolicy(A, b, s, "cluster", false);
          assert(r.status === 200, `${b.serverName}: ${r.status} ${short(r.text)}`);
        }
        const v = (await http(`https://${src.fqdn}/api/screens/backup-policy`, { headers: s1 })).json;
        assert(v?.policy?.policy === "cluster", `home's policy view ${short(v?.policy)}`);
        return "cluster on home and home2; IRK 403";
      });
      if (!policies) return;
      const keyed = await rec.check("an admin device gives home 3 backup keys", async () => {
        const k = await depositKeys(A, src, s1, 3);
        assert(k.status === 200, `keys ${k.status}: ${short(k.text)}`);
        return `keysLeft ${k.json?.keysLeft}`;
      });
      if (!keyed) return;
      let saved: { archiveId: string; bundleBytes: number; bundleSha256: string } | null = null;
      const sent = await rec.check("Back up now on home; the save starts the cluster send, and home names home2 as the holder of that archive", async () => {
        saved = await backUpNow(src, s1);
        let last = "";
        for (let i = 0; i < 60; i++) {
          const c = (await http(`https://${src.fqdn}/api/screens/backup-policy`, { headers: s1 })).json?.cluster;
          last = short(c, 240);
          if (c?.sentArchiveId === saved.archiveId && c?.holder === holder.fqdn && c?.state === "ok") return `${saved.archiveId.slice(0, 8)}… (${saved.bundleBytes} B) held by ${holder.serverName} via ${c.path ?? "?"}`;
          if (c?.tier === "free") throw new Error(`home still reads the account as Free: ${last}`);
          await sleep(10_000);
        }
        throw new Error(`no cluster send in 10 min: ${last}`);
      });
      if (sent && saved) {
        const sv = saved as { archiveId: string; bundleBytes: number; bundleSha256: string };
        await rec.check("restore from the sibling copy: home2 lists it and serves it in pieces, byte for byte home's saved file", async () => {
          const held = (await http(`https://${holder.fqdn}/api/screens/cluster-backup/held`, { headers: s2 })).json;
          const c = (held?.copies ?? []).find((x: { source?: string; archiveId?: string }) => x.source === src.fqdn && x.archiveId === sv.archiveId);
          assert(c, `home2's held copies: ${short(held)}`);
          const h = createHash("sha256");
          let off = 0;
          let head = "";
          while (off < sv.bundleBytes) {
            const r = await fetch(`https://${holder.fqdn}/api/screens/cluster-backup/held/${src.fqdn}/${sv.archiveId}/bundle?offset=${off}`, { headers: s2, signal: AbortSignal.timeout(120_000) });
            assert(r.ok, `bundle at ${off}: ${r.status}`);
            const b = Buffer.from(await r.arrayBuffer());
            assert(b.length > 0 && b.length <= PIECE, `a piece of ${b.length} B`);
            if (off === 0) head = b.subarray(0, 8).toString("latin1");
            h.update(b);
            off += b.length;
          }
          const sha = h.digest("hex");
          assert(head === "FLGSHBK1", `the file starts ${JSON.stringify(head)}`);
          assert(sha === sv.bundleSha256, `SHA-256 ${sha.slice(0, 12)} vs home's ${sv.bundleSha256.slice(0, 12)}`);
          return `${off} B in ${Math.ceil(off / PIECE)} piece(s), FLGSHBK1, SHA-256 equal to home's saved file`;
        });
      }

      // ── the vault ──────────────────────────────────────────────────────────────────────────────────────────────
      const flow = vaultFlow({ control: `https://${CONTROL}`, umk: A.keys.umk });
      const slots = [flow.slotFor(src.fqdn), flow.slotFor(holder.fqdn)];
      const open = await rec.check("the admin device opens the account's vault (another owner key refused)", async () => {
        try {
          return await flow.open();
        } catch (e) {
          if ((e as { off?: boolean }).off) throw new SkipError(`${(e as Error).message}: the gym Worker's vault is off: VAULT = "on" with the R2 bucket flagship-vault-gym (gym-0.5 branch's wrangler.gym.toml) needs the secrets VAULT_S3_ENDPOINT, VAULT_S3_ACCESS_KEY_ID, VAULT_S3_SECRET_ACCESS_KEY and VAULT_INCLUDED_KEYS on flagship-com-gym (docs/runbooks/gym-test-env.md "0.5 gym groups: one-time setup"); presign and quota are covered offline`);
          throw e;
        }
      });
      if (!open) return;
      const writer = newWriterKey();
      const funded = await rec.check("before any space an upload is refused; one block paid with a gym voucher", async () => {
        await flow.addWriter(bytesToHex(writer.publicKey), slots[1]!);
        const before = await flow.fullBeforeSpace(writer, slots[1]!);
        const r = await http(`https://${CONTROL}/api/vouchers/redeem`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ v: 1, vault: flow.vaultId, for: "vault", blocks: 1, vouchers: await rawTestVouchers(1) }),
        });
        assert(r.status === 200, `vault redeem ${r.status}: ${short(r.text)}`);
        return `${before}; then ${Math.round(Number(r.json?.vault?.capacityBytes ?? 0) / 1e9)} GB`;
      });
      if (!funded) return;
      await rec.check("a writer uploads and the owner downloads 64 MiB straight to and from the bucket; quota counted and given back", () => flow.roundTrip(writer, slots[1]!, slots[0]!));
      await rec.check("home's own writer key is let write home's slot; the policy adds the vault; a new backup goes up by itself and reads back equal", async () => {
        const view = (await http(`https://${src.fqdn}/api/screens/vault`, { headers: s1 })).json;
        assert(/^[0-9a-f]{64}$/.test(String(view?.writerPub)), `home's vault view ${short(view)}`);
        await flow.addWriter(view.writerPub, slots[0]!);
        const cfg = await postJson(`https://${src.fqdn}/api/screens/vault/config`, { vaultId: flow.vaultId, slot: slots[0] }, s1);
        assert(cfg.status === 200, `vault config ${cfg.status}: ${short(cfg.text)}`);
        const p = await setPolicy(A, src, s1, "cluster", true);
        assert(p.status === 200, `policy with the vault ${p.status}: ${short(p.text)}`);
        const keys = await depositKeys(A, src, s1, 1);
        assert(keys.status === 200, `keys ${keys.status}`);
        const e = await backUpNow(src, s1);
        for (let i = 0; i < 60; i++) {
          const o = (await flow.objects()).find((x) => x.slot === slots[0] && x.object === e.archiveId);
          if (o) {
            const sha = await flow.downloadSha(slots[0]!, e.archiveId, e.bundleBytes);
            assert(sha === e.bundleSha256, `the vault copy reads ${sha.slice(0, 12)}, home saved ${e.bundleSha256.slice(0, 12)}`);
            return `${e.archiveId.slice(0, 8)}… in the vault (${o.bytes} B stored, padded), equal to home's ${e.bundleBytes} B file`;
          }
          await sleep(10_000);
        }
        const v = (await http(`https://${src.fqdn}/api/screens/vault`, { headers: s1 })).json;
        throw new Error(`no vault upload in 10 min: ${short(v, 240)}`);
      });
      await rec.check("clean-up: every copy in the two slots deleted; home's vault config removed", async () => {
        const n = await flow.deleteAll(slots);
        await http(`https://${src.fqdn}/api/screens/vault/config`, { method: "DELETE", headers: s1 }).catch(() => null);
        return `${n} copy(ies) deleted`;
      });
    } finally {
      for (const [b, s] of [[src, s1], [holder, s2]] as const) await setPolicy(A, b, s, "none", false).catch(() => null);
    }
  },
};
