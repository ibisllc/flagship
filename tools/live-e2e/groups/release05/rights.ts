// rights-policy: signed, configurable feature rights in the live gym (docs/payments-privacy-and-rails.md "configurable
// feature rights"; 0.5 runbook §11 B1-B5 and §11 D).
//
// The gym CA is hybrid (scripts/gym-ca-pq.mjs): `.com` crowns and issues account A a `flagship/feature-rights/v1`
// document that a gym box accepts and whose classical-only copy it refuses. Then a policy revision changes a right with
// no deploy and no new box binaries: Free's `sync.apps` 0 → 1 (the gym admin publish). Under the old revision A's box
// (A is Free here) holds the python app's sync switch back with "part of Pro"; after the publish `.com`'s next document
// carries the new revision, the box picks it up at its next refresh (the heartbeat's revision hint) and lets the switch
// on, and `.com` crowns the box for the app under the new right (the crown counts `sync.apps` where a box can't
// change it). An expired document is not Free: the box's own rights holder (rightsCheck.ts) says unknown, with no limit.
// A reduced benefit keeps the old right for time already paid (owner decision 2026-12-04; marked expected-to-fail until
// that code lands): a fresh account pays for Pro, Pro's `co-manager.shares` is lowered, and its document must still
// grant the old number.
//
// The policy is global to the gym: this group runs alone in its phase and puts the revision it found back in force at
// the end (a crashed run's leftovers, labelled `gym-rights-harness`, are undone at the start). The sync switch is
// turned off again, so sync-failover (phase 3) starts as before.
import { bytesToHex } from "@noble/hashes/utils";
import { appSyncOrderCanonicalBytes, signAppSyncOrder, type AppSyncOrder } from "@flagship/protocol";
import { deriveDemoAdminRootMldsaSeed } from "@flagship/control-plane";
import { createRealAccount, pair, type Box } from "../../lib/fleet.js";
import { KEK, SkipError, assert, http, postJson, short, sleep } from "../../lib/harness.js";
import { rawTestVouchers, redeemDirect } from "../../lib/payments.js";
import { hybridKeyFor, orderPqSignature } from "../../lib/pqPhone.js";
import {
  adminPolicy,
  baselineRevision,
  crownIssuer,
  describeRights,
  fetchRights,
  gymCaMaterial,
  heldAcrossExpiry,
  publishPolicy,
  restorePolicy,
  withRight,
  type GymCaMaterial,
} from "../../lib/rightsFlow.js";
import { PY_APP } from "../runtimes.js";
import type { Group } from "../types.js";

/** What lands the prepaid-benefit rule (owner decision 2026-12-04, being implemented). */
const PREPAID_RULE = "the prepaid-benefit code lands (a reduction applies to new decisions; paid time keeps its rights)";

export const rightsPolicy: Group = {
  name: "rights-policy",
  title: "signed feature rights: the gym CA is hybrid; a policy revision (Free sync 0 → 1) reaches .com's documents and A's box without a deploy; an expired document is not Free; a reduced benefit keeps paid time's rights",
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

    // The revision to restore at the end; a crashed run's own revisions are undone first.
    const start = await adminPolicy();
    const base = baselineRevision(start);
    if (base === null) {
      rec.skip("rights policy revisions", `every revision on the gym was published by this harness (${short(start.history)}): nothing to restore to`);
      return;
    }
    if (start.active && start.history.find((h) => h.revision === base)?.digest !== start.active.digest) rec.log(`undoing a crashed run's policy: ${await restorePolicy(base)}`);

    const installed = (await http(`https://${home.fqdn}/api/services`)).text.includes(serviceId);
    if (!installed) {
      rec.skip("rights policy revisions", `${PY_APP} is not on ${home.fqdn} (the runtimes group installs it)`);
      return;
    }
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
      const freeHeld = await rec.check("under the policy in force Free syncs no app: A (Free) asks for sync and its box holds the switch back", async () => {
        const policy = (await adminPolicy()).active?.policy;
        assert(policy, "no active rights policy on the gym");
        if (policy.plans.free["sync.apps"] !== 0) throw new SkipError(`Free already syncs ${policy.plans.free["sync.apps"]} app(s) on the gym`);
        const f = await fetchRights(A);
        if (f.doc?.plan !== "free") throw new SkipError(`account A is ${f.doc?.plan ?? `unknown (${f.status})`} here, not Free`);
        const r = await send(true);
        assert(r.status === 200, `order ${r.status}: ${short(r.text)}`);
        const v = await status();
        assert(v.on === false && /Pro/.test(String(v.blocked)), `status: ${short(v)}`);
        return `blocked: ${short(v.blocked, 80)}`;
      });
      if (!freeHeld) return;

      const published = await rec.check("a policy revision gives Free one synced app (the gym admin publish; nothing redeployed)", async () => {
        const v = await adminPolicy();
        const newest = Math.max(...v.history.map((h) => h.revision));
        const r = await publishPolicy({ prevRevision: newest, policy: withRight(v.active!.policy, "free", "sync.apps", 1), note: "gym rights group: Free sync.apps 0 -> 1" });
        assert(r.status === 200 && r.revision, `publish ${r.status}: ${short(r.text)}`);
        revised = r.revision;
        return `r${r.revision} active`;
      });
      if (!published || revised === null) return;
      const r1 = revised as number;

      const issued = await rec.check(".com's next document carries the new revision: Free, sync.apps 1, hybrid-signed", async () => {
        const f = await fetchRights(A);
        const d = describeRights(f.doc, mat, A.username);
        assert(d.ok, d.why);
        assert(f.doc!.policyRevision === r1 && f.doc!.plan === "free" && f.doc!.rights["sync.apps"] === 1, `document r${f.doc!.policyRevision} ${f.doc!.plan} sync.apps ${f.doc!.rights["sync.apps"]}`);
        return d.why;
      });

      await rec.check("A's box picks the new right up at its next refresh, on the binaries it runs: the switch goes on and .com crowns the box for the app", async () => {
        let last = "";
        for (const end = Date.now() + 15 * 60_000; Date.now() < end; await sleep(15_000)) {
          const v = await status();
          last = `on=${v.on} blocked=${short(v.blocked, 40)} role=${v.role}@${v.term} writeLead=${v.writeLead} crown=${v.crownHolder ?? "none"}`;
          if (v.on === true && !v.blocked && v.writeLead === true && v.crownHolder === home.fqdn) return last;
        }
        throw new Error(`not within 15 min (last: ${last})`);
      });

      if (issued) {
        await rec.check("an expired document is not treated as Free: the box's rights holder says unknown (no limit), never 0", async () => {
          const f = await fetchRights(A);
          assert(f.doc, `feature-rights ${f.status}`);
          const h = await heldAcrossExpiry(f.doc, mat, "sync.apps");
          assert(h.before.state === "known" && h.before.limit === 1, `in date: ${short(h.before)}`);
          assert(h.after.state === "unknown" && h.after.limit === null, `after expiry: ${short(h.after)}`);
          return `in date sync.apps 1; after ${new Date(f.doc.expiresAt).toISOString()} unknown, limit null (rightsCheck.ts over the live document; no 26 h wait)`;
        });
      }

      // A reduced benefit (owner decision 2026-12-04): time already paid keeps the rights it was bought with.
      let payer: Awaited<ReturnType<typeof createRealAccount>> | null = null;
      let bought = 0;
      const paid = await rec.check("a fresh account pays for Pro under the current revision", async () => {
        payer = await createRealAccount();
        const r = await redeemDirect(payer.username, "pro", await rawTestVouchers(3));
        assert(r.status === 200, `pro redeem ${r.status}: ${short(r.text)}`);
        const f = await fetchRights(payer);
        assert(f.doc?.plan === "pro", `document ${f.status} ${f.doc?.plan}`);
        bought = Number(f.doc.rights["co-manager.shares"]);
        assert(Number.isInteger(bought) && bought > 1, `Pro co-manager.shares ${f.doc.rights["co-manager.shares"]}`);
        return `${payer.username}: Pro until ${new Date(f.doc.paidThrough).toISOString()}, co-manager.shares ${bought}`;
      });
      if (paid && payer) {
        const p = payer as Awaited<ReturnType<typeof createRealAccount>>;
        const reduced = await rec.check("a later revision lowers Pro's co-manager links by two", async () => {
          const v = await adminPolicy();
          const newest = Math.max(...v.history.map((h) => h.revision));
          const r = await publishPolicy({ prevRevision: newest, policy: withRight(v.active!.policy, "pro", "co-manager.shares", bought - 2), note: "gym rights group: Pro co-manager.shares reduced" });
          assert(r.status === 200 && r.revision, `publish ${r.status}: ${short(r.text)}`);
          return `r${r.revision}: Pro co-manager.shares ${bought - 2}`;
        });
        if (reduced) {
          await rec.expectFail("the reduction doesn't reach time already paid: the paying account's document still grants the old number", PREPAID_RULE, async () => {
            const f = await fetchRights(p);
            assert(f.doc, `feature-rights ${f.status}`);
            assert(f.doc.rights["co-manager.shares"] === bought, `document r${f.doc.policyRevision} grants ${f.doc.rights["co-manager.shares"]}, paid under ${bought}`);
            return `r${f.doc.policyRevision} still grants ${bought}`;
          });
        }
      }
    } finally {
      await rec.check("clean-up: sync off on A's box, and the gym's policy back to the revision this group found", async () => {
        const off = await send(false).catch((e: Error) => ({ status: 0, text: e.message }));
        return `sync off ${off.status}; ${await restorePolicy(base)}`;
      });
    }
  },
};
