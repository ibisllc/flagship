// sync-failover: live app sync between account A's two boxes (docs/app-sync-and-failover.md).
//
// The python app (Postgres rows + a files folder) is copied home → home2, account A is made Pro, and the admin-root-signed
// `app-sync/v1` order goes to both boxes (the IRK-signed one is refused on the admin-pinned boxes). home serves the app's
// main name and is the primary; home2 clones it through the box-to-box tunnel and keeps the app stopped. New rows and a
// new file are written on home, then home's plug is pulled (an UpCloud hard stop: nothing is handed over). home2 must
// take the main name, promote at a higher term, start the app and serve the newest rows and file at
// `pyapp.<user>.<apex>`. home is started again: it sees the higher term, stops the app, sets its data aside and
// re-clones as home2's standby.
//
// Clean-up: the sync order off on both boxes, the copy uninstalled from whichever box holds it as a standby. Needs the
// app's own database on both boxes (new boxes have one); a box without it answers 409 sync-needs-own-database: SKIP.
import { bytesToHex } from "@noble/hashes/utils";
import { appSyncOrderCanonicalBytes, signAppCopyGrant, signAppSyncOrder, type AppCopyGrant, type AppSyncOrder } from "@flagship/protocol";
import { deriveDemoAdminRootMldsaSeed } from "@flagship/control-plane";
import { pair, type Box } from "../../lib/fleet.js";
import { depositCgk, waitGossiping } from "../../lib/cgk.js";
import { KEK, SkipError, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { hybridKeyFor, orderPqSignature } from "../../lib/pqPhone.js";
import { rawTestVouchers, redeemDirect } from "../../lib/payments.js";
import { hardStop, startIfStopped } from "../../lib/upcloudVm.js";
import { PY_APP } from "../runtimes.js";
import type { Group } from "../types.js";

async function until<T>(what: string, minutes: number, probe: () => Promise<T | null>): Promise<T> {
  const deadline = Date.now() + minutes * 60_000;
  let last: unknown = null;
  while (Date.now() < deadline) {
    try {
      const v = await probe();
      if (v !== null) return v;
    } catch (e) {
      last = (e as Error).message;
    }
    await sleep(10_000);
  }
  throw new Error(`${what}: not within ${minutes} min (last: ${short(last, 200)})`);
}

export const syncFailover: Group = {
  name: "sync-failover",
  title: "live app sync home → home2, then home's plug pulled: home2 takes over the app with its newest data; home comes back as the standby",
  needs: ["A1", "A2"],
  phase: 3,
  async run({ A, rec, box }) {
    const home = box("A1");
    const home2 = box("A2");
    const serviceId = `${A.username}--${PY_APP}`;
    const apex = home.fqdn.split(".").slice(2).join(".");
    const mainUrl = `https://${PY_APP}.${A.username}.${apex}`;
    const gossiping = await rec.check("both boxes receive the account gossip key and restart", async () => {
      await depositCgk(A, [home, home2]);
      assert(await waitGossiping([home, home2]), "the boxes did not both enable gossip");
      return "gossip active on both boxes";
    });
    if (!gossiping) return;
    const sess = async (b: Box) => ({ "x-flagship-session": await pair(A, b) });
    const s1 = await sess(home);
    const s2 = await sess(home2);
    const order = (enabled: boolean): AppSyncOrder => ({ serviceId, enabled, issuedAt: Date.now() });
    // 0.5 boxes are strict: the order carries the admin root's hybrid half (its ML-DSA key bound at the demo's
    // provisioning), which travels with the order when home hands it to home2.
    assert(A.demo && KEK, "sync-failover needs the demo account's KEK to sign the admin root's hybrid half");
    const rootHybrid = hybridKeyFor(A.keys.adminRoot.privateKey, deriveDemoAdminRootMldsaSeed(Buffer.from(KEK, "hex"), A.username));
    const send = async (b: Box, s: Record<string, string>, o: AppSyncOrder, key = A.keys.adminRoot) =>
      postJson(
        `https://${b.fqdn}/api/screens/app-sync/order`,
        {
          order: o,
          signature: bytesToHex(signAppSyncOrder(o, key)),
          ...(key === A.keys.adminRoot ? { pqSignature: orderPqSignature(rootHybrid, appSyncOrderCanonicalBytes(o)) } : {}),
        },
        s,
      );
    const status = async (b: Box, s: Record<string, string>) => (await http(`https://${b.fqdn}/api/screens/app-sync/status/${encodeURIComponent(serviceId)}`, { headers: s })).json;

    const copied = await rec.check("the python app is on both boxes (copied home → home2)", async () => {
      const list = await http(`https://${home2.fqdn}/api/services`);
      if (list.text.includes(serviceId)) return "already on home2";
      const g: AppCopyGrant = { sourceServer: home.fqdn, targetServer: home2.fqdn, serviceId, issuedAt: Date.now() };
      const r = await postJson(`https://${home2.fqdn}/api/screens/services/copy`, { grant: g, signature: bytesToHex(signAppCopyGrant(g, A.keys.adminRoot)) }, s2);
      assert(r.status === 202 && r.json?.copyId, `copy ${r.status}: ${short(r.text)}`);
      const id = r.json.copyId;
      return until("the copy", 20, async () => {
        const c = ((await http(`https://${home2.fqdn}/api/screens/services/copies`, { headers: s2 })).json?.copies ?? []).find((x: { copyId: string }) => x.copyId === id);
        if (c?.state === "failed") throw new Error(`copy failed: ${c.reason}`);
        return c?.state === "done" ? `copied via ${c.route}` : null;
      });
    });
    if (!copied) return;
    try {
      const pro = await rec.check("account A is Pro (gym vouchers): live sync is part of Pro", async () => {
        const r = await redeemDirect(A.username, "pro", await rawTestVouchers(3));
        assert(r.status === 200 || (r.status === 409 && /paid-ahead/.test(r.text)), `pro redeem ${r.status}: ${short(r.text)}`);
        return r.status === 200 ? `Pro until ${new Date(Number(r.json.paidUntil)).toISOString()}` : "already paid ahead";
      });
      if (!pro) return;
      const ordered = await rec.check("home takes the admin-root-signed switch (the IRK-signed one is refused); home2 gets it from home", async () => {
        const irk = await send(home, s1, order(true), A.keys.irk);
        assert(irk.status === 403, `an IRK-signed order: ${irk.status} ${short(irk.text)}`);
        const a = await send(home, s1, order(true));
        assert(a.status === 200, `home ${a.status} ${short(a.text)}`);
        if (a.json?.blocked && /shared database/.test(a.json.blocked)) throw new SkipError("the app is on the shared database on this box (an older box): sync needs its own");
        return until("home2 holding the switch", 5, async () => ((await status(home2, s2))?.source === "owner" ? "home 200; home2 took it from home" : null));
      });
      if (!ordered) return;
      const paired = await rec.check("home is the primary; home2 clones it and keeps the app stopped", async () =>
        until("the clone", 15, async () => {
          const h = await status(home, s1);
          const c = await status(home2, s2);
          if (h?.role === "primary" && c?.role === "standby" && c?.cloned) {
            const app = await tryHttp(`https://${PY_APP}.${home2.fqdn}/read`);
            assert(app.status !== 200, "the app answers on the standby");
            return `term ${h.term}; home2 standby of ${c.primary}`;
          }
          return null;
        }),
      );
      if (!paired) return;
      const marker = `sync-${Date.now()}`;
      await rec.check("new rows and a new file written on home", async () => {
        const w = await http(`https://${PY_APP}.${home.fqdn}/write?text=${marker}`);
        assert(w.status === 200, `/write ${w.status}: ${short(w.text)}`);
        // The files mirror runs every minute: give it two rounds.
        await sleep(150_000);
        return marker;
      });
      const pulled = await rec.check("home's plug pulled (hard stop)", async () => {
        assert(home.serverId, "home has no UpCloud id");
        const r = await hardStop(home.serverId);
        assert(r === "stopped", r);
        return r;
      });
      if (!pulled) return;
      const took = await rec.check("home2 takes over: primary at a higher term, the app's main name serves the newest rows and file", async () => {
        const t = await until("the take-over", 12, async () => {
          const c = await status(home2, s2);
          return c?.role === "primary" ? c : null;
        });
        const r = await until("the main name", 6, async () => {
          const x = await tryHttp(`${mainUrl}/read`);
          return x.status === 200 && x.json?.rows?.includes(marker) ? x : null;
        });
        assert(r.json.file === marker, `file ${short(r.json.file)} (rows have the marker): the files mirror lagged`);
        return `term ${t.term}; ${mainUrl} serves ${marker}`;
      });
      if (!took) return;
      await rec.check("home comes back: it sees the higher term, stops the app and re-clones as home2's standby", async () => {
        await startIfStopped(home.serverId!);
        return until("home's step-down", 25, async () => {
          const h = await status(home, s1).catch(() => null);
          return h?.role === "standby" && h.cloned && h.primary === home2.fqdn ? `term ${h.term}, standby of home2` : null;
        });
      });
    } finally {
      await rec.check("clean-up: sync off on both boxes", async () => {
        const o = order(false);
        const a = await send(home, s1, o).catch((e: Error) => ({ status: 0, text: e.message }));
        const b = await send(home2, s2, o).catch((e: Error) => ({ status: 0, text: e.message }));
        return `home ${a.status}, home2 ${b.status}`;
      });
    }
  },
};
