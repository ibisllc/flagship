// strict-pq: strict by default on a gym box (docs/architecture-v2/pq-suites.md §21). The harness plays the admin phone's
// pass (lib/strictPqFlow.ts, offline twin tests/strictPq.test.ts): the readiness `.com` checks (a passkey-carrying
// recovery record from a software passkey, the admin root and account key bound to ML-DSA keys, a companion on every
// device grant, the box's own STK binding and hybrid boot key), a classical-only strict change refused, then the
// default change for home's installation scope, hybrid by the admin root. Home replays the chain itself and refuses a
// classical-only order that came no quantum-safe way (a journal read signed by the admin root); the paired browser
// session it already holds keeps working (the labelled browser exception the default acknowledges) and a signed
// backup-policy order still goes in over it.
//
// The phones' honest paths under strict (lib/pqPhone.ts, offline twin tests/pqPhone.test.ts): the account's admin
// device binds its own hybrid key and opens a `flagship/pq-session/v1` channel to home under home's STK binding; over
// it the same classical journal read is taken, a new pairing mints a session that reads the server, a share to a
// throwaway account is granted, and an update order deposited on `.com` with its `pqSignature` passes the box's
// admin gate (a classical-only one is refused there; both name a base the box does not run, so nothing is applied).
// The decommission deposit runs on home3, made strict for it: a classical-only one is refused, the hybrid one retires
// home3 (it stops answering). Leaving strict on home: a classical-only leave refused, the hybrid leave taken, and home
// takes classical orders again. Home stays strict only inside this group (phase 12.5, alone; the leave runs in
// `finally`); home3 is not used after it.
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { deriveDemoAdminRootMldsaSeed, deriveDemoPrimaryDeviceId } from "@flagship/control-plane";
import {
  backupPolicyOrderFor,
  canonicalServerDecommission,
  canonicalUpdateOrder,
  signBackupPolicy,
  signJournalRequest,
  signPhoneOrder,
  signServerDecommission,
  signUpdateOrder,
  type JournalRequest,
  type PhoneOrder,
  type ServerDecommission,
  type UpdateOrder,
} from "@flagship/protocol";
import { REAL_PRIMARY_DEVICE_ID, createRealAccount, pair, pods, type Account, type Box } from "../../lib/fleet.js";
import { CONTROL, KEK, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { PqChannelRefused, boxBinding, deviceIdentity, devicePqFetch, hybridKeyFor, jsonVia, orderPqSignature } from "../../lib/pqPhone.js";
import { shareServerWith } from "../../lib/shareWith.js";
import { strictPqFlow } from "../../lib/strictPqFlow.js";
import { mailboxAuth } from "../update.js";
import type { Group } from "../types.js";

/** A journal read signed by the admin root (refused under strict unless it came over the channel). */
function journalBody(b: Box, acct: Account) {
  const request: JournalRequest = { serverId: b.fqdn, unit: "flagship-daemon", lines: 2000, nonce: randomBytes(16).toString("hex"), issuedAt: Date.now() };
  return { request, signature: bytesToHex(signJournalRequest(request, acct.keys.adminRoot)) };
}

/** short-iso journal lines (`2026-12-01T12:00:00+0000 host unit[pid]: …`) at or after `since`. */
export function linesSince(lines: readonly string[], since: number): string[] {
  return lines.filter((l) => {
    const t = Date.parse(l.slice(0, 24).replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
    return Number.isFinite(t) ? t >= since - 5_000 : false;
  });
}

/** The account's add-paired-session order for `b`, signed with the key the box verifies phone orders with. */
function pairingOrder(acct: Account, b: Box, token: string) {
  const order: PhoneOrder = { type: "add-paired-session", serverId: b.fqdn, token, issuedAt: Date.now() };
  return { request: order, signature: bytesToHex(signPhoneOrder(order, b.ordersKey === "irk" ? acct.keys.irk : acct.keys.delegated)) };
}

export const strictPq: Group = {
  name: "strict-pq",
  title: "strict by default: readiness, a classical-only change refused, the default change hybrid by the admin root, home refuses classical orders, the browser session keeps working, the phone's PQ channel (pairing, share, update), a hybrid decommission, leaving strict",
  needs: ["A1", "A3"],
  phase: 12.5,
  parallel: false,
  async run({ A, rec, box }) {
    const b = box("A1");
    const b3 = box("A3");
    const scope = { kind: "installation" as const, id: b.fqdn.toLowerCase() };
    const scope3 = { kind: "installation" as const, id: b3.fqdn.toLowerCase() };
    const s = { "x-flagship-session": await pair(A, b) };
    const kek = KEK ? Buffer.from(KEK, "hex") : null;
    const flow = strictPqFlow({
      control: `https://${CONTROL}`,
      controlApex: CONTROL,
      username: A.username,
      irkSeed: A.keys.irk.privateKey,
      adminRootSeed: A.keys.adminRoot.privateKey,
      // A demo account's admin root was bound at provisioning under a derived ML-DSA key.
      ...(A.demo && kek ? { adminRootMldsaSeed: deriveDemoAdminRootMldsaSeed(kek, A.username) } : {}),
    });
    const deviceId = A.demo && kek ? deriveDemoPrimaryDeviceId(kek, A.username) : REAL_PRIMARY_DEVICE_ID;
    let peers: string[] = [b.fqdn];
    const stkOf = async (x: Box) => String((await pods(A.username)).find((p: { serverDomain?: string }) => p.serverDomain === x.fqdn)?.identityPubKey ?? "").toLowerCase();
    const plainJournal = async (x: Box) => (await postJson(`https://${x.fqdn}/api/journal`, journalBody(x, A))).status;
    const until = async (x: Box, want: (status: number) => boolean, what: string): Promise<number> => {
      let last = 0;
      for (let i = 0; i < 40; i++) {
        last = await plainJournal(x);
        if (want(last)) return last;
        await sleep(15_000);
      }
      throw new Error(`${what}: the classical journal read still answers ${last} after 10 min`);
    };

    const ready = await rec.check("readiness: a recovery record with a passkey, the roots bound, a companion on every device grant", async () => {
      const notes = [await flow.recoveryWithPasskey(), await flow.bindRoots(), await flow.companions()];
      peers = (await pods(A.username)).map((p: { serverDomain?: string }) => String(p.serverDomain ?? "")).filter(Boolean);
      return notes.join("; ");
    });
    if (!ready) return;
    const prepared = await rec.check("home's scope is prepared: .com holds its STK binding and hybrid boot key, and sees the recovery checked", async () => {
      const { state, evidence } = await flow.state(scope);
      assert(evidence.recoveryChecked, "recovery not checked");
      assert(state.profile === "compatibility" && state.generation === 0, `home's scope was changed before: ${short(state)}`);
      return `rollout ${state.rollout}`;
    });
    if (!prepared) return;
    await rec.check("a classical-only strict change, and one under an unbound ML-DSA half, are refused", () => flow.classicalRefused(scope, peers));

    // The admin device's own hybrid key, bound on .com; the box reads it from the device book.
    const devKey = hybridKeyFor(A.keys.primaryDevice.privateKey);
    const { identity } = deviceIdentity(deviceId, devKey);
    const stks = new Map<string, string>();
    const channel = devicePqFetch({
      identity,
      responder: async (host) => {
        const x = [b, b3].find((y) => y.fqdn.toLowerCase() === host);
        assert(x, `no box ${host}`);
        if (!stks.has(host)) stks.set(host, await stkOf(x));
        return boxBinding(`https://${CONTROL}`, host, stks.get(host)!);
      },
    });
    const viaChannel = (x: Box, path: string, init: { body?: unknown; headers?: Record<string, string> } = {}) => jsonVia(channel, `https://${x.fqdn}${path}`, init);
    /** The first call over the channel to a box, retried while the box's device book has not seen the device's binding. */
    const firstJournal = async (x: Box): Promise<number> => {
      let last = "";
      for (let i = 0; i < 40; i++) {
        try {
          const r = await viaChannel(x, "/api/journal", { body: journalBody(x, A) });
          if (r.status === 200) return Array.isArray(r.json?.lines) ? r.json.lines.length : 0;
          last = `inner ${r.status} ${short(r.text, 120)}`;
        } catch (e) {
          if (!(e instanceof PqChannelRefused) || e.step !== "hello" || e.status !== 403) throw e;
          last = "hello 403 (the box's device book has not picked up the device's binding yet)";
        }
        await sleep(15_000);
      }
      throw new Error(`no channel read in 10 min: ${last}`);
    };
    const journalVia = async (x: Box): Promise<string[]> => {
      const r = await viaChannel(x, "/api/journal", { body: journalBody(x, A) });
      assert(r.status === 200, `journal over the channel ${r.status}: ${short(r.text)}`);
      return r.json?.lines ?? [];
    };
    const waitLog = async (x: Box, re: RegExp, since: number, minutes: number, what: string): Promise<string> => {
      const deadline = Date.now() + minutes * 60_000;
      while (Date.now() < deadline) {
        const hit = linesSince(await journalVia(x), since).find((l) => re.test(l));
        if (hit) return hit.replace(/^.*?\]: /, "");
        await sleep(20_000);
      }
      throw new Error(`${what}: no ${re} in ${x.serverName}'s journal in ${minutes} min`);
    };

    let strict = false;
    try {
      strict = await rec.check("the default strict change for home, hybrid by the admin root, is taken", () => flow.goStrict(scope, peers));
      if (!strict) return;
      await rec.check("home replays the chain and refuses a classical-only order that came no quantum-safe way (a journal read signed by the admin root)", async () => {
        const st = await until(b, (x) => x >= 400, "home did not go strict");
        return `refused ${st}`;
      });
      await rec.check("honest under strict: the paired browser session reads and a signed backup-policy order goes in over it", async () => {
        const r = await http(`https://${b.fqdn}/api/screens/backup-policy`, { headers: s });
        assert(r.status === 200, `read ${r.status}: ${short(r.text)}`);
        const order = backupPolicyOrderFor({ serverDomain: b.fqdn, policy: "none", phoneReserveBytes: 0, vault: false, issuedAt: Date.now() });
        const p = await postJson(`https://${b.fqdn}/api/screens/backup-policy`, { order, signatureHex: bytesToHex(signBackupPolicy(order, A.keys.adminRoot)) }, s);
        assert(p.status === 200, `the signed order ${p.status}: ${short(p.text)}`);
        return "read 200, order 200 (the labelled browser path)";
      });

      const channelUp = await rec.check("the admin phone's PQ channel: its device key bound hybrid, a session to home under home's STK binding, the same classical journal read taken over it", async () => {
        await flow.bindDevice(deviceId, A.keys.primaryDevice.privateKey, devKey);
        const n = await firstJournal(b);
        const plain = await plainJournal(b);
        assert(plain >= 400, `the same read not over the channel answered ${plain}`);
        return `${n} journal line(s) over the channel (${channel.opened()} handshake); plain ${plain}`;
      });
      if (channelUp) {
        await rec.check("honest under strict over the channel: a new pairing by the admin phone, then its session reads the server", async () => {
          const token = bytesToHex(randomBytes(24));
          const p = await viaChannel(b, "/api/orders-from-user", { body: pairingOrder(A, b, token) });
          assert(p.status === 200 || p.status === 204, `add-paired-session ${p.status}: ${short(p.text)}`);
          const d = await viaChannel(b, "/api/screens/server-detail", { headers: { "x-flagship-session": token } });
          assert(d.status === 200, `server-detail over the channel ${d.status}: ${short(d.text)}`);
          return `paired; server-detail 200 (${String(d.json?.currentCommit ?? "").slice(0, 8) || "no commit"})`;
        });
        await rec.check("honest under strict over the channel: a share of home to another account (admin-root grant, its acceptance and admin proof)", async () => {
          const T = await createRealAccount();
          const token = bytesToHex(randomBytes(24));
          const p = await viaChannel(b, "/api/orders-from-user", { body: pairingOrder(A, b, token) });
          assert(p.status === 200 || p.status === 204, `add-paired-session ${p.status}`);
          const sh = await shareServerWith({ control: `https://${CONTROL}`, serverDomain: b.fqdn, ownerAdminRoot: A.keys.adminRoot, ownerSession: token, member: { username: T.username, umk: T.keys.umk, adminRoot: T.keys.adminRoot }, level: "view", boxFetch: channel });
          assert(sh.status === 200, `the share over the channel ${sh.status}: ${short(sh.text)}`);
          const shareId = sh.shareId;
          return `shared with ${T.username} at view (share ${shareId.slice(0, 8)}…)`;
        });
        await rec.check("honest under strict: an update order deposited with its pqSignature passes home's admin gate (classical-only refused); its base is not home's, so nothing is applied", async () => {
          const deposit = async (hybrid: boolean, fromCommit: string) => {
            const order: UpdateOrder = { serverDomain: b.fqdn, targetCommit: randomBytes(20).toString("hex"), fromCommit, nonce: randomBytes(32).toString("hex"), issuedAt: Date.now() };
            const r = await postJson(`https://${CONTROL}/api/server/${encodeURIComponent(b.fqdn)}/update`, {
              ...mailboxAuth(A),
              deposit: { serverDomain: b.fqdn, requestNonceHex: randomBytes(32).toString("hex") },
              order,
              signature: bytesToHex(signUpdateOrder(order, A.keys.adminRoot)),
              ...(hybrid ? { pqSignature: orderPqSignature(flow.adminRootHybrid, canonicalUpdateOrder(order)) } : {}),
            });
            assert(r.status === 200, `deposit ${r.status}: ${short(r.text)}`);
          };
          let t = Date.now();
          await deposit(false, randomBytes(20).toString("hex"));
          const refused = await waitLog(b, /\[self-update\] order NOT authorized/, t, 12, "the classical-only update order");
          const base = randomBytes(20).toString("hex");
          t = Date.now();
          await deposit(true, base);
          const passed = await waitLog(b, new RegExp(`\\[self-update\\] order fromCommit ${base} != current HEAD`), t, 12, "the hybrid update order");
          return `classical-only: "${short(refused, 80)}"; hybrid: "${short(passed, 90)}"`;
        });
      }
    } finally {
      if (strict) {
        const left = await rec.check("leaving strict: a classical-only leave refused, the hybrid leave taken", () => flow.leaveStrict(scope, peers));
        if (left) await rec.check("home takes classical orders again (the plain journal read)", async () => `answered ${await until(b, (x) => x === 200, "home stayed strict")}`);
      }
    }

    // ── a decommission under strict, on home3 (it ends home3) ───────────────────────────────────────────────────────
    const strict3 = await rec.check("home3 goes strict too (the default change, hybrid by the admin root) and refuses the classical journal read", async () => {
      const note = await flow.goStrict(scope3, peers);
      const st = await until(b3, (x) => x >= 400, "home3 did not go strict");
      return `${short(note, 60)}; refused ${st}`;
    });
    if (!strict3) return;
    await rec.check("honest under strict: a decommission deposit with its pqSignature retires home3 (a classical-only one is refused there first)", async () => {
      await firstJournal(b3);
      const stk = await stkOf(b3);
      assert(/^[0-9a-f]{64}$/.test(stk), "no identityPubKey for home3");
      const send = async (hybrid: boolean) => {
        const order: ServerDecommission = { podCanonical: b3.fqdn, retiredStkPubHex: stk, finalBackup: false, diskDisposition: "wipe-now", backupEpoch: 0, nonce: randomBytes(32).toString("hex"), issuedAt: Date.now() };
        const r = await postJson(`https://${CONTROL}/api/server/${encodeURIComponent(b3.fqdn)}/decommission`, {
          ...mailboxAuth(A),
          order,
          signature: bytesToHex(signServerDecommission(order, A.keys.adminRoot)),
          ...(hybrid ? { pqSignature: orderPqSignature(flow.adminRootHybrid, canonicalServerDecommission(order)) } : {}),
        });
        assert(r.status === 200, `decommission deposit ${r.status}: ${short(r.text)}`);
      };
      const t = Date.now();
      await send(false);
      const refused = await waitLog(b3, /\[decommission\] order rejected/, t, 12, "the classical-only decommission");
      assert((await tryHttp(`https://${b3.fqdn}/api/services`, {}, 15_000)).status > 0, "home3 stopped answering after a refused order");
      const sentAt = Date.now();
      await send(true);
      const deadline = sentAt + 25 * 60_000;
      let last = "";
      while (Date.now() < deadline) {
        const r = await tryHttp(`https://${b3.fqdn}/api/services`, {}, 15_000);
        last = `${r.status} ${short(r.text, 60)}`;
        if (r.status === 0 || r.status >= 500) {
          b3.online = false;
          return `classical-only: "${short(refused, 70)}"; hybrid: home3 stopped answering ${((Date.now() - sentAt) / 60_000).toFixed(1)} min after the deposit`;
        }
        await sleep(20_000);
      }
      throw new Error(`home3 still answers 25 min after the hybrid decommission (${last})`);
    });
  },
};
