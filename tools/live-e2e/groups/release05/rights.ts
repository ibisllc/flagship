// rights-policy: signed, configurable feature rights in the live gym (docs/payments-privacy-and-rails.md "configurable
// feature rights"; 0.5 runbook §11 B1-B5 and §11 D).
//
// The gym CA is hybrid (scripts/gym-ca-pq.mjs): `.com` crowns and issues account A a `flagship/feature-rights/v1`
// document that a gym box accepts and whose classical-only copy it refuses. Then a policy revision changes a right with
// no deploy and no new box binaries: Free's `sync.apps` goes up by one (the gym admin publish). On a gym where Free
// still syncs no app, A's box (A is Free here) first holds the python app's sync switch back; after the publish `.com`'s
// next document carries the new revision, the box picks it up at its next refresh (the heartbeat's revision hint) and
// lets the switch on, and `.com` crowns the box for the app under the new right (the crown counts `sync.apps` where a
// box can't change it). An expired document is not Free: the box's own rights holder (rightsCheck.ts) says unknown.
//
// Reductions (owner, 2026-12-04): a revision that lowers a right is published only if it activates at least
// `maxAheadDays` + 2 days after publication. So this group never "restores" by lowering: the raise is LEFT RAISED (a
// raise is never a reduction), and a later run raises again from where it is (the held-back step runs only while Free is
// at 0). The adopted rule is checked live: lowering at once is refused `reduction-too-soon` with its earliest time and
// nothing is published. The announced reduction itself (`pendingChange` on the public policy and in A's document, and
// spends that never reach past it) needs a scheduled revision that then waits days in the gym's one global policy and
// blocks every immediate revision until it activates; it runs only with GYM_RIGHTS_SCHEDULE_REDUCTION=1 (its unit tests:
// packages/control-plane/tests rights policy). A run while such a harness reduction is waiting skips the publishes.
//
// The policy is global to the gym: this group runs alone in its phase. The sync switch is turned off again, so
// sync-failover (phase 3) starts as before.
import { bytesToHex } from "@noble/hashes/utils";
import { appSyncOrderCanonicalBytes, signAppSyncOrder, type AppSyncOrder } from "@flagship/protocol";
import { deriveDemoAdminRootMldsaSeed } from "@flagship/control-plane";
import { createRealAccount, pair, type Box } from "../../lib/fleet.js";
import { depositCgk, waitGossiping } from "../../lib/cgk.js";
import { KEK, SkipError, assert, http, postJson, short, sleep, tryHttp } from "../../lib/harness.js";
import { rawTestVouchers, redeemDirect } from "../../lib/payments.js";
import { hybridKeyFor, orderPqSignature } from "../../lib/pqPhone.js";
import {
  adminPolicy,
  crownIssuer,
  describeRights,
  fetchRights,
  gymCaMaterial,
  heldAcrossExpiry,
  pendingHarnessRevision,
  publicPolicy,
  publishPolicy,
  withRight,
  type GymCaMaterial,
} from "../../lib/rightsFlow.js";
import { PY_APP } from "../runtimes.js";
import type { Group } from "../types.js";

export const rightsPolicy: Group = {
  name: "rights-policy",
  title: "signed feature rights: the gym CA is hybrid; a raised right reaches .com's documents and A's box without a deploy; an expired document is not Free; lowering at once is refused (reduction-too-soon)",
  needs: ["A1"],
  phase: 2.7,
  parallel: false,
  async run({ A, rec, box }) {
    const home: Box = box("A1");
    const serviceId = `${A.username}--${PY_APP}`;
    let m: GymCaMaterial | null = null;

    const hybrid = await rec.check("the gym CA is hybrid: .com can crown, and A's feature-rights document verifies at a gym box (its classical-only copy is refused)", async () => {
      const crown = await crownIssuer();
      assert(crown === "available", `crown issuer ${crown} (crown-issuer-unavailable: the gym Worker lacks FLAGSHIP_CA_MLDSA_SEED_HEX or the CA statement; run scripts/gym-refresh.sh)`);
      m = await gymCaMaterial();
      assert(m.pin.keyIds.length > 0, "the gym serves no ca-track holder binding for its CA authority (the gym branch has no CA PQ half)");
      const f = await fetchRights(A);
      assert(f.status === 200, `feature-rights ${f.status}: ${short(f.text)}`);
      const d = describeRights(f.doc, m, A.username);
      assert(d.ok, d.why);
      return d.why;
    });
    if (!hybrid || !m) return;
    const mat = m as GymCaMaterial;

    // A reduction this harness scheduled (GYM_RIGHTS_SCHEDULE_REDUCTION=1) waits days; until it activates no revision may
    // activate now, so the publishes are skipped.
    const waitingReduction = pendingHarnessRevision(await adminPolicy());
    if (waitingReduction !== null) {
      rec.skip("rights policy revisions", `the harness's scheduled reduction r${waitingReduction} is still waiting: no revision can activate before it`);
      return;
    }

    const installed = (await http(`https://${home.fqdn}/api/services`)).text.includes(serviceId);
    if (!installed) {
      rec.skip("rights policy revisions", `${PY_APP} is not on ${home.fqdn} (the runtimes group installs it)`);
      return;
    }
    // Only the box holding the app's main name (`<app>.<user>`) asks `.com` for the crown (appSync/manager.ts
    // `holdsRoute`), and a box claims that name only as the leadership-gossip leader, which needs the account's gossip
    // key. Gym boxes have no phone to deposit it (run 4 waited 15 min at role=off with no crown), so deposit it here.
    const gossiping = await rec.check("A's box holds the account gossip key, so it leads its apps' main names (only the name's holder asks for the crown)", async () => {
      const r = await tryHttp(`https://${home.fqdn}/api/leads`, {}, 15_000).catch(() => null);
      if (r?.json?.gossipActive === true) return "already gossiping";
      await depositCgk(A, [home]);
      assert(await waitGossiping([home]), "the box did not enable gossip");
      return "gossip key deposited; gossip active";
    });
    if (!gossiping) return;
    const s = { "x-flagship-session": await pair(A, home) };
    assert(A.demo && KEK, "rights-policy needs the demo account's KEK to sign the admin root's hybrid half");
    const rootHybrid = hybridKeyFor(A.keys.adminRoot.privateKey, deriveDemoAdminRootMldsaSeed(Buffer.from(KEK, "hex"), A.username));
    const send = (enabled: boolean) => {
      const o: AppSyncOrder = { serviceId, enabled, issuedAt: Date.now() };
      return postJson(`https://${home.fqdn}/api/screens/app-sync/order`, { order: o, signature: bytesToHex(signAppSyncOrder(o, A.keys.adminRoot)), pqSignature: orderPqSignature(rootHybrid, appSyncOrderCanonicalBytes(o)) }, s);
    };
    const status = async () => (await http(`https://${home.fqdn}/api/screens/app-sync/status/${encodeURIComponent(serviceId)}`, { headers: s })).json ?? {};

    let revised: number | null = null;
    try {
      const f0 = await fetchRights(A);
      if (f0.doc?.plan !== "free") {
        rec.skip("rights policy revisions", `account A is ${f0.doc?.plan ?? `unknown (${f0.status})`} here, not Free`);
        return;
      }
      const freeSync = (await adminPolicy()).active?.policy.plans.free["sync.apps"];
      assert(typeof freeSync === "number", `Free sync.apps on the gym: ${short(freeSync)}`);
      if (freeSync === 0) {
        const freeHeld = await rec.check("under the policy in force Free syncs no app: A (Free) asks for sync and its box holds the switch back", async () => {
          const r = await send(true);
          assert(r.status === 200, `order ${r.status}: ${short(r.text)}`);
          const v = await status();
          assert(v.on === false && /isn't part of this account's plan/.test(String(v.blocked)), `status: ${short(v)}`);
          return `blocked: ${short(v.blocked, 80)}`;
        });
        if (!freeHeld) return;
      } else {
        rec.skip("under the policy in force Free syncs no app: the box holds the switch back", `Free already syncs ${freeSync} app(s): an earlier run raised it and left it raised (lowering is a reduction with ${"`maxAheadDays`"} + 2 days' notice)`);
        const r = await send(true);
        assert(r.status === 200, `order ${r.status}: ${short(r.text)}`);
      }

      const published = await rec.check(`a policy revision raises Free's synced apps ${freeSync} → ${freeSync + 1} (the gym admin publish; nothing redeployed; left raised)`, async () => {
        const v = await adminPolicy();
        const newest = Math.max(...v.history.map((h) => h.revision));
        const r = await publishPolicy({ prevRevision: newest, policy: withRight(v.active!.policy, "free", "sync.apps", freeSync + 1), note: `gym rights group: Free sync.apps ${freeSync} -> ${freeSync + 1}` });
        assert(r.status === 200 && r.revision, `publish ${r.status}: ${short(r.text)}`);
        revised = r.revision;
        return `r${r.revision} active`;
      });
      if (!published || revised === null) return;
      const r1 = revised as number;

      const issued = await rec.check(".com's next document carries the new revision: Free, the raised sync.apps, hybrid-signed", async () => {
        const f = await fetchRights(A);
        const d = describeRights(f.doc, mat, A.username);
        assert(d.ok, d.why);
        assert(f.doc!.policyRevision === r1 && f.doc!.plan === "free" && f.doc!.rights["sync.apps"] === freeSync + 1, `document r${f.doc!.policyRevision} ${f.doc!.plan} sync.apps ${f.doc!.rights["sync.apps"]}`);
        return d.why;
      });

      await rec.check("A's box picks the new right up at its next refresh, on the binaries it runs: the switch goes on and .com crowns the box for the app", async () => {
        let last = "";
        for (const end = Date.now() + 15 * 60_000; Date.now() < end; await sleep(15_000)) {
          const v = await status();
          last = `on=${v.on} blocked=${short(v.blocked, 40)} role=${v.role}@${v.term} writeLead=${v.writeLead} crown=${v.crownHolder ?? "none"}${v.lastError ? ` (${short(v.lastError, 80)})` : ""}`;
          if (v.on === true && !v.blocked && v.writeLead === true && v.crownHolder === home.fqdn) return last;
        }
        throw new Error(`not within 15 min (last: ${last})`);
      });

      if (issued) {
        await rec.check("an expired document is not treated as Free: the box's rights holder says unknown (no limit), never 0", async () => {
          const f = await fetchRights(A);
          assert(f.doc, `feature-rights ${f.status}`);
          const h = await heldAcrossExpiry(f.doc, mat, "sync.apps");
          assert(h.before.state === "known" && h.before.limit === freeSync + 1, `in date: ${short(h.before)}`);
          assert(h.after.state === "unknown" && h.after.limit === null, `after expiry: ${short(h.after)}`);
          return `in date sync.apps ${freeSync + 1}; after ${new Date(f.doc.expiresAt).toISOString()} unknown, limit null (rightsCheck.ts over the live document; no 26 h wait)`;
        });
      }

      // Reductions (owner, 2026-12-04): published only with maxAheadDays + 2 days' notice.
      const tooSoon = await rec.check("lowering a right at once is refused reduction-too-soon, with the earliest allowed time; nothing is published", async () => {
        const before = await adminPolicy();
        const newest = Math.max(...before.history.map((h) => h.revision));
        const r = await publishPolicy({ prevRevision: newest, policy: withRight(before.active!.policy, "free", "sync.apps", freeSync), note: "gym rights group: a reduction at once (must be refused)" });
        assert(r.status === 409 && r.code === "reduction-too-soon", `publish ${r.status}: ${short(r.text)}`);
        assert(r.earliest !== null && r.earliest > Date.now() + 2 * 86_400_000, `earliest ${r.earliest}`);
        const after = await adminPolicy();
        assert(Math.max(...after.history.map((h) => h.revision)) === newest, "a revision was published");
        return `refused; earliest ${new Date(r.earliest!).toISOString()}`;
      });

      if (process.env.GYM_RIGHTS_SCHEDULE_REDUCTION !== "1") {
        rec.skip("an announced reduction: pendingChange on the public policy and in A's document, spends capped at its notice", "set GYM_RIGHTS_SCHEDULE_REDUCTION=1: it leaves a scheduled reduction in the gym's global policy for maxAheadDays + 2 days (no revision may activate before it); unit-tested in packages/control-plane");
      } else if (tooSoon) {
        let announced: { revision: number; activatesAt: number } | null = null;
        await rec.check("the same reduction scheduled at its earliest time is published, and pendingChange shows it on the public policy and in A's document", async () => {
          const v = await adminPolicy();
          const newest = Math.max(...v.history.map((h) => h.revision));
          const lower = withRight(v.active!.policy, "free", "sync.apps", freeSync);
          const probe = await publishPolicy({ prevRevision: newest, policy: lower, note: "probe" });
          assert(probe.code === "reduction-too-soon" && probe.earliest, `probe ${probe.status}: ${short(probe.text)}`);
          const r = await publishPolicy({ prevRevision: newest, policy: lower, activatesAt: probe.earliest! + 60_000, note: `gym rights group: Free sync.apps back to ${freeSync}, announced` });
          assert(r.status === 200 && r.revision, `scheduled ${r.status}: ${short(r.text)}`);
          announced = { revision: r.revision, activatesAt: probe.earliest! + 60_000 };
          const pub = await publicPolicy();
          assert(pub.status === 200 && pub.json?.pendingChange?.revision === r.revision, `public policy: ${short(pub.json)}`);
          const f = await fetchRights(A);
          assert((f.doc as Record<string, any> | null)?.pendingChange?.revision === r.revision, `A's document: ${short(f.doc)}`);
          return `r${r.revision} activates ${new Date(announced.activatesAt).toISOString()}; announced on both`;
        });
        const a = announced as { revision: number; activatesAt: number } | null;
        if (a) {
          await rec.check("spends are capped at the notice: paying Pro again and again never reaches past the announced reduction", async () => {
            const payer = await createRealAccount();
            let until = 0;
            for (let i = 0; i < 60; i++) {
              const r = await redeemDirect(payer.username, "pro", await rawTestVouchers(5));
              if (r.status === 409 && r.json?.code === "plan-paid-ahead") return `stopped at ${new Date(until).toISOString()} (reduction at ${new Date(a.activatesAt).toISOString()})`;
              assert(r.status === 200, `redeem ${r.status}: ${short(r.text)}`);
              until = Number(r.json.paidUntil);
              assert(until <= a.activatesAt, `paid until ${new Date(until).toISOString()}, past the reduction at ${new Date(a.activatesAt).toISOString()}`);
            }
            throw new Error(`never refused (paid until ${new Date(until).toISOString()})`);
          });
        }
      }
    } finally {
      await rec.check("clean-up: sync off on A's box (the raised right stays: a raise is never a reduction)", async () => {
        const off = await send(false).catch((e: Error) => ({ status: 0, text: e.message }));
        return `sync off ${off.status}`;
      });
    }
  },
};
