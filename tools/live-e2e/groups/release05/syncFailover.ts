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
// The crown (docs/app-sync-and-failover.md §10): `.com` crowns the leader per app and term, hybrid-signed by the CA
// (`flagship/app-sync-crown/v2`, caKeyPq.ts; boxes refuse a classical one), and only the crowned box writes. The group
// first checks the CA signs hybrid at all (crown issuer up, A's feature-rights document verified as a gym box does),
// then checks the crown at each step (home crowned at the start; home2 crowned at the higher term after the take-over;
// the returning home learns home2's crown and never writes again) and samples both boxes through the take-over and
// the rejoin: at no sample may both say they write. A real network partition (both boxes up, each
// unable to reach the other) needs a firewall on the boxes the fleet doesn't open; it is covered by the manager's
// in-memory partition tests.
//
// The crown request is hybrid (0.5 runbook §11 B3): each box signs it with keyd's ML-DSA key, which `.com` checks
// under the box's STK binding. The group first checks both boxes bound that key at `.com` (an arch-v2 box's keyd makes
// it at its first start); a classic-stack pass (GYM_BOX_STACK=classic: no keyd) SKIPs.
//
// The direct link in a cluster (owner, 2026-12-04; docs/app-sync-and-failover.md §10): home2 is provisioned with a
// public IPv6 (shared-run gives A2 one) and turns direct access on for its /64; home doesn't. The app's direct name
// (`<app>--<user>.<direct apex>`) is ordered for home. While the crown is on home (not direct-capable) the name has
// no records (`crown-not-direct`, never the relay), and home2 holds the name's certificate ahead of the crown. After the
// take-over the name follows the crown to home2: AAAA = home2's IPv6 at the zone's name servers and `.com`'s outside
// probe reaches it over HTTPS. The standby's server-specific name answers 409 with `Link: <canonical>`. Without an
// IPv6 on home2 the direct-link checks SKIP (the rules are unit-tested in control-plane directCrown.test.ts).
//
// Clean-up: the sync order off on both boxes, the direct name off and home2's direct access off, the copy uninstalled
// from whichever box holds it as a standby. Needs the app's own database on both boxes (new boxes have one); a box
// without it answers 409 sync-needs-own-database: SKIP.
import { bytesToHex } from "@noble/hashes/utils";
import {
  appSyncOrderCanonicalBytes,
  canonicalIp,
  formatIp,
  parseIp,
  signAppCopyGrant,
  signAppSyncOrder,
  signDirectAccessOrder,
  signDirectNameOrder,
  type AppCopyGrant,
  type AppSyncOrder,
  type DirectAccessOrder,
  type DirectNameOrder,
} from "@flagship/protocol";
import { accountReadHeaders } from "../../readToken.js";
import { authoritative } from "../directAccess.js";
import { deriveDemoAdminRootMldsaSeed } from "@flagship/control-plane";
import { pair, type Box } from "../../lib/fleet.js";
import { depositCgk, waitGossiping } from "../../lib/cgk.js";
import { CONTROL, KEK, SkipError, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { hybridKeyFor, orderPqSignature } from "../../lib/pqPhone.js";
import { rawTestVouchers, redeemDirect } from "../../lib/payments.js";
import { crownIssuer, describeRights, fetchRights, gymCaMaterial } from "../../lib/rightsFlow.js";
import { hardStop, serverAddresses, startIfStopped } from "../../lib/upcloudVm.js";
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
    const hybridBoxes = await rec.check("both boxes hold keyd's ML-DSA key (their STK binding is at .com), so they can sign a hybrid crown request", async () => {
      const missing: string[] = [];
      for (const b of [home, home2]) {
        let ok = false;
        for (let i = 0; i < 20 && !ok; i++) {
          const r = await tryHttp(`https://${CONTROL}/api/server/${encodeURIComponent(b.fqdn)}/pq-key-binding`, {}, 15_000);
          ok = r.status === 200 && typeof r.json?.mldsaPubHex === "string";
          if (!ok) await sleep(15_000);
        }
        if (!ok) missing.push(b.fqdn);
      }
      if (missing.length > 0 && (process.env.GYM_BOX_STACK ?? "arch-v2") === "classic") {
        throw new SkipError(`classic stack: no keyd, so no ML-DSA key and no crown (${missing.join(", ")})`);
      }
      assert(missing.length === 0, `no STK binding at .com for ${missing.join(", ")}: keyd has no identity-mldsa.key (provision A1/A2 on arch-v2)`);
      return "both bound";
    });
    if (!hybridBoxes) return;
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
    /** One box's view for a sample: what it says, or why it didn't answer (never a bare null). */
    const look = async (b: Box, s: Record<string, string>): Promise<{ ok: true; v: Record<string, any> } | { ok: false; why: string }> => {
      const r = await tryHttp(`https://${b.fqdn}/api/screens/app-sync/status/${encodeURIComponent(serviceId)}`, { headers: s }, 15_000);
      return r.status === 200 && r.json ? { ok: true, v: r.json } : { ok: false, why: `${r.status} ${short(r.text, 120)}` };
    };
    const brief = (v: Record<string, any>) => `${v.role}@${v.term} writeLead=${v.writeLead} crown=${v.crownHolder ?? "none"}@${v.crownTerm ?? "-"}${v.lastError ? ` (${short(v.lastError, 80)})` : ""}`;
    const writers: string[] = [];
    /** Single-writer guard: both boxes sampled; refuses a sample where both say they write. */
    const sampleWriters = async (sessions: { h: Record<string, string>; c: Record<string, string> }) => {
      const [h, c] = await Promise.all([look(home, sessions.h), look(home2, sessions.c)]);
      const hw = h.ok && h.v.writeLead === true;
      const cw = c.ok && c.v.writeLead === true;
      writers.push(`${hw ? "H" : "-"}${cw ? "C" : "-"}`);
      assert(!(hw && cw), `two writers: home ${h.ok ? brief(h.v) : h.why}; home2 ${c.ok ? brief(c.v) : c.why}`);
      return { h, c };
    };

    // Since b785d1423 `.com` signs crowns only hybrid (caKeyPq.ts): without the gym CA's ML-DSA half it answers
    // crown-issuer-unavailable and no box ever writes. The boxes verify crowns strictly (appSyncCrown.ts), so every
    // crown a box reports below is a hybrid one it checked; here the issuer itself is checked from outside.
    const hybridCa = await rec.check(".com signs hybrid: it can crown, and A's feature-rights document verifies at a gym box (its classical-only copy is refused)", async () => {
      const c = await crownIssuer();
      assert(c === "available", `crown issuer ${c}`);
      const f = await fetchRights(A);
      assert(f.status === 200, `feature-rights ${f.status}: ${short(f.text)}`);
      const d = describeRights(f.doc, await gymCaMaterial(), A.username);
      assert(d.ok, d.why);
      return d.why;
    });
    if (!hybridCa) return;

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
    // The direct link (owner, 2026-12-04): only home2 is direct-capable.
    const readHeaders = () => accountReadHeaders(CONTROL, A.username, A.keys.irk);
    const directView = async (): Promise<any> => {
      const r = await http(`https://${CONTROL}/api/accounts/${A.username}/direct-access`, { headers: await readHeaders() });
      assert(r.status === 200, `direct-access view ${r.status}: ${short(r.text)}`);
      return r.json;
    };
    let direct: { name: string; label: string; v6: string; apex: string } | null = null;
    const sendAccess = async (o: DirectAccessOrder) => {
      const signed = { order: o, signatureHex: bytesToHex(signDirectAccessOrder(o, A.keys.adminRoot)) };
      const toBox = await postJson(`https://${home2.fqdn}/api/screens/direct-access`, signed, s2);
      const toCom = await postJson(`https://${CONTROL}/api/accounts/${A.username}/direct-access`, signed);
      return { toBox, toCom };
    };
    const sendName = (o: DirectNameOrder, apex: string) =>
      postJson(`https://${CONTROL}/api/accounts/${A.username}/direct-names`, { order: o, signatureHex: bytesToHex(signDirectNameOrder(o, A.keys.adminRoot, apex)) });
    const nameRow = async (name: string) => ((await directView()).names ?? []).find((n: any) => n.name === name);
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
            assert(app.status === 409, `the standby's server-specific name answered ${app.status}, not the cluster page's 409`);
            const link = app.headers.get("link") ?? "";
            assert(link === `<${mainUrl}/read>; rel="canonical"`, `Link: ${link}`);
            return `term ${h.term}; home2 standby of ${c.primary}; its own name answers 409 → ${mainUrl}`;
          }
          return null;
        }),
      );
      if (!paired) return;
      const crowned = await rec.check(".com crowned home with a hybrid crown home verified (the one writer); home2 holds a copy and doesn't write", async () => {
        const h = await status(home, s1);
        const c = await status(home2, s2);
        assert(h?.writeLead === true && h.crownHolder === home.fqdn && h.crownTerm === h.term, `home: ${brief(h ?? {})}`);
        assert(c?.writeLead === false, `home2: ${brief(c ?? {})}`);
        return `crown ${h.crownHolder}@${h.crownTerm}; home2 learnt it: ${c.crownHolder ?? "not yet"}`;
      });
      if (!crowned) return;

      const directReady = await rec.check("direct link: home2 (public IPv6) turns direct access on, the app's direct name is ordered; with the crown on home (no direct access) the name has no records, and home2 holds its certificate ahead of the crown", async () => {
        const raw = home2.ipv6 ?? (home2.serverId ? (await serverAddresses(home2.serverId)).publicV6[0] : undefined);
        if (!raw) throw new SkipError("home2 has no public IPv6 (shared-run provisions A2 with one): the direct-link failover is unit-tested instead");
        const v6 = canonicalIp(raw) ?? raw;
        const net = Uint8Array.from(parseIp(v6)!.bytes);
        net.fill(0, 8);
        const o: DirectAccessOrder = { serverDomain: home2.fqdn, enabled: true, addresses: [], prefixes: [`${formatIp({ family: 6, bytes: net })}/64`], port: 443, issuedAt: Date.now() };
        const { toBox, toCom } = await sendAccess(o);
        assert(toBox.status === 200 && toBox.json?.directAccess?.on === true, `home2 ${toBox.status}: ${short(toBox.text)}`);
        assert(toCom.status === 200 || (toCom.status === 409 && toCom.json?.code === "replayed"), `.com ${toCom.status}: ${short(toCom.text)}`);
        const apex = String((await directView()).apex ?? "");
        assert(apex && apex !== "fshp.app" && !apex.endsWith(".fshp.app"), `the gym .com names ${apex}: it would publish into production's zone`);
        const label = `${PY_APP}--${A.username}`;
        const name = `${label}.${apex}`;
        const n = await sendName({ name, serverDomain: home.fqdn, enabled: true, addresses: [], caa: "pin", issuedAt: Date.now() }, apex);
        assert(n.status === 200, `direct name ${n.status}: ${short(n.text)}`);
        direct = { name, label, v6, apex };
        const row = await until("the name withheld and home2's certificate", 25, async () => {
          const s = ((await directView()).servers ?? []).find((x: any) => x.serverDomain === home2.fqdn);
          const r = await nameRow(name);
          const held = (r?.holders ?? []).some((c: any) => c.serverDomain === home2.fqdn);
          return s?.on && (s.boxAddresses ?? []).includes(v6) && r?.state === "empty" && r.reason === "crown-not-direct" && held ? r : null;
        });
        return `${name}: no records (crown on home); home2 reported ${v6} and holds a certificate until ${new Date(row.holders.find((c: any) => c.serverDomain === home2.fqdn).notAfter).toISOString()}`;
      });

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
          await sampleWriters({ h: s1, c: s2 });
          const c = await status(home2, s2);
          return c?.role === "primary" && c.writeLead === true ? c : null;
        });
        // `.com` crowns home2 only at a higher term than home's, once home's crown went unrenewed for 90 s.
        assert(t.crownHolder === home2.fqdn && t.crownTerm === t.term && t.term > 1, `home2: ${brief(t)}`);
        const r = await until("the main name", 6, async () => {
          const x = await tryHttp(`${mainUrl}/read`);
          return x.status === 200 && x.json?.rows?.includes(marker) ? x : null;
        });
        assert(r.json.file === marker, `file ${short(r.json.file)} (rows have the marker): the files mirror lagged`);
        return `term ${t.term}; ${mainUrl} serves ${marker}`;
      });
      if (!took) return;
      if (directReady && direct) {
        const d = direct as { name: string; label: string; v6: string; apex: string };
        await rec.check("the direct name follows the crown to home2: AAAA = home2's IPv6 at the zone's name servers, and .com's outside probe reaches it over HTTPS", async () => {
          await until("the name published to home2", 10, async () => {
            const r = await nameRow(d.name);
            return r?.state === "published" && (r.published ?? []).some((x: any) => x.type === "AAAA" && x.content === d.v6) ? r : null;
          });
          const aaaa = await authoritative(d.name, "AAAA");
          assert(aaaa.length === 1 && aaaa[0] === d.v6, `AAAA ${short(aaaa)}`);
          const probe = await until("the outside probe", 5, async () => {
            const r = await http(`https://${CONTROL}/api/accounts/${A.username}/direct-names/${d.label}/probe`, { method: "POST", headers: await readHeaders() }, 60_000);
            if (r.status === 429) return null;
            assert(r.status === 200, `probe ${r.status}: ${short(r.text)}`);
            return r.json?.reachable === true ? r.json : null;
          });
          return `AAAA ${aaaa[0]}; probe ${probe.https?.status ?? "reachable"}`;
        });
      }
      await rec.check("home comes back: it learns home2's higher crown, never writes, keeps its data aside and re-clones as home2's standby", async () => {
        // The VM may still be shutting down ("already running"): press the button once it has really stopped.
        let powered = "";
        for (const end = Date.now() + 4 * 60_000; powered !== "started" && Date.now() < end; await sleep(5_000)) powered = await startIfStopped(home.serverId!, 10_000);
        rec.log(`home power: ${powered}`);
        let sh = s1;
        let last = "home never answered";
        const deadline = Date.now() + 25 * 60_000;
        while (Date.now() < deadline) {
          const { h } = await sampleWriters({ h: sh, c: s2 });
          if (!h.ok) {
            last = `home: ${h.why}`;
            // A session a restart lost: pair again (the box answers 401 once it is up).
            if (/^401\b/.test(h.why)) sh = await sess(home).catch(() => sh);
          } else {
            last = `home: ${brief(h.v)}`;
            assert(h.v.writeLead !== true || h.v.crownHolder === home.fqdn, `home writes without the crown: ${last}`);
            if (h.v.role === "standby" && h.v.cloned && h.v.primary === home2.fqdn) {
              assert(h.v.crownHolder === home2.fqdn, `home follows home2 without its crown: ${last}`);
              const app = await tryHttp(`https://${PY_APP}.${home.fqdn}/read`);
              assert(app.status === 409 && (app.headers.get("link") ?? "").startsWith(`<${mainUrl}/`), `the returned home's own name: ${app.status} ${app.headers.get("link") ?? ""}`);
              return `term ${h.v.term}, standby of home2; samples ${writers.join(" ")}`;
            }
          }
          await sleep(10_000);
        }
        throw new Error(`home's step-down: not within 25 min (last: ${last}; samples ${writers.join(" ")})`);
      });
    } finally {
      await rec.check("clean-up: sync off on both boxes; the direct name and home2's direct access off", async () => {
        const o = order(false);
        const a = await send(home, s1, o).catch((e: Error) => ({ status: 0, text: e.message }));
        const b = await send(home2, s2, o).catch((e: Error) => ({ status: 0, text: e.message }));
        let d = "no direct link";
        const dl = direct as { name: string; apex: string } | null;
        if (dl) {
          const n = await sendName({ name: dl.name, serverDomain: home.fqdn, enabled: false, addresses: [], caa: "pin", issuedAt: Date.now() }, dl.apex).catch((e: Error) => ({ status: 0, text: e.message }));
          const off = await sendAccess({ serverDomain: home2.fqdn, enabled: false, addresses: [], prefixes: [], port: 443, issuedAt: Date.now() }).catch(() => null);
          d = `name off ${n.status}, home2 direct access off ${off?.toBox.status ?? 0}`;
        }
        return `home ${a.status}, home2 ${b.status}; ${d}`;
      });
    }
  },
};
