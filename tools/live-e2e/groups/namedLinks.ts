// Custom voi.ci names (docs/named-links.md) on account A's two live boxes.
// .com side: the link state of a new app, an admin-root-signed set, the name
// rules and reserved words, the per-service change limit. Box side: the
// canonical address <app>.<user>.<services apex> is served by the first live
// server in the order that runs the app, and passes to the other one when that
// server stops running the app (the election reads .com's server list as well as gossip).
// voi.ci itself is a fixed host, so redirects are covered by the control-plane
// tests, not here. Needs D1 migration 0110 on the gym. `.com` sets a name only
// for an app a server of the account reports running (`runsServices` in the
// heartbeat, voiciNamesCron.appRunningCheck), so the first set waits for the
// boxes' next heartbeat after the install. Not yet run live.
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { signUninstallService, signVoiciNameOrder, type ServerOrder, type UninstallServiceRequest, type VoiciNameOrder } from "@flagship/protocol";
import { depositCgk, waitGossiping } from "../lib/cgk.js";
import { pair, pods } from "../lib/fleet.js";
import { CONTROL, SERVICES, assert, http, postJson, short, sleep, tryHttp } from "../lib/harness.js";
import { installWhoami } from "./gating.js";
import type { Group } from "./types.js";
import { hybridServerOrder } from "../lib/hybridOrders.js";

export const namedLinks: Group = {
  name: "named-links",
  title: "custom voi.ci names: set, rules, change limit; the canonical address follows the running server",
  needs: ["A1", "A2"],
  phase: 7,
  async run({ A, rec, box }) {
    const b1 = box("A1");
    const b2 = box("A2");
    const slug = "linkdemo";
    const serviceId = `${A.username}--${slug}`;
    const base = `https://${CONTROL}/api/users/${A.username}`;
    const links = async () => (await http(`${base}/apps/${serviceId}/links`)).json ?? {};
    const setName = async (name: string) => {
      const order: VoiciNameOrder = { user: A.username, serviceId, name, op: name ? "set" : "clear", issuedAt: Date.now(), nonce: randomBytes(32).toString("hex") };
      return postJson(`${base}/apps/${serviceId}/voici-name`, { order, signature: bytesToHex(signVoiciNameOrder(order, A.keys.adminRoot)) });
    };

    const installed = await rec.check("the app runs on both servers", async () => {
      await installWhoami(A, b1, slug, { enabled: true, public_routes: ["/*"] });
      await installWhoami(A, b2, slug, { enabled: true, public_routes: ["/*"] });
      return slug;
    });
    if (!installed) return;

    await rec.check("a new app has a random code and a link with all its changes left", async () => {
      let l: any = {};
      for (let i = 0; i < 24 && !l.shortCode; i++) {
        l = await links();
        if (!l.shortCode) await sleep(5_000);
      }
      assert(/^[a-z0-9]{6}$/.test(String(l.shortCode)), `shortCode ${short(l)}`);
      assert(l.link?.name === null && l.link?.changesLeft === 3, `link ${short(l.link)}`);
      return `${l.shortCode}, ${l.link.held}/${l.link.limit} names`;
    });

    await rec.check("an order signed with the owner IRK is refused (admin-pinned account)", async () => {
      const order: VoiciNameOrder = { user: A.username, serviceId, name: "gymlinkirk", op: "set", issuedAt: Date.now(), nonce: randomBytes(32).toString("hex") };
      const r = await postJson(`${base}/apps/${serviceId}/voici-name`, { order, signature: bytesToHex(signVoiciNameOrder(order, A.keys.irk)) });
      assert(r.status === 403, `expected 403, got ${r.status}: ${short(r.text)}`);
      return "403";
    });

    await rec.check("a name for an app no server runs is refused with app-not-running", async () => {
      const ghost = `${A.username}--nolinkapp`;
      const order: VoiciNameOrder = { user: A.username, serviceId: ghost, name: `gym-${randomBytes(3).toString("hex")}-ghost`, op: "set", issuedAt: Date.now(), nonce: randomBytes(32).toString("hex") };
      const r = await postJson(`${base}/apps/${ghost}/voici-name`, { order, signature: bytesToHex(signVoiciNameOrder(order, A.keys.adminRoot)) });
      assert(r.status === 409 && r.json?.code === "app-not-running", `expected 409 app-not-running, got ${r.status}: ${short(r.text)}`);
      return "409 app-not-running";
    });

    const name = `gym-${randomBytes(3).toString("hex")}-link`;
    await rec.check("an admin-root-signed order sets the custom name once a box reports the app running; the random code stays", async () => {
      const before = (await links()).shortCode;
      // A refusal for app-not-running is made before any change is counted, so retrying is free.
      let r = await setName(name);
      for (let i = 0; i < 36 && r.status === 409 && r.json?.code === "app-not-running"; i++) {
        await sleep(5_000);
        r = await setName(name);
      }
      assert(r.status === 200, `set ${r.status}: ${short(r.text)}`);
      const l = await links();
      assert(l.link?.name === name && l.link?.changesLeft === 2 && l.shortCode === before, `link ${short(l)}`);
      return `${name}, 2 changes left`;
    });
    // Names are 3 to 30 characters (voici-namespace-spec owner clarification 4), so the too-short case is 2 characters
    // ("abc" is a valid name and would be set, using a change). A reserved word answers `taken`, like any other name
    // the registry holds (docs/named-links.md, superseded note).
    await rec.check("a reserved word and a too-short name are refused, and count as no change", async () => {
      const a = await setName("admin");
      const b = await setName("ab");
      assert(a.status === 409 && a.json?.code === "taken", `reserved ${a.status}: ${short(a.text)}`);
      assert(b.status === 400 && b.json?.code === "invalid" && b.json?.problem === "too-short", `short ${b.status}: ${short(b.text)}`);
      const l = await links();
      assert(l.link?.name === name && l.link?.changesLeft === 2, `link ${short(l.link)}`);
      return `${a.json.code}, ${b.json.code} (${b.json.problem})`;
    });
    // A look-up matches the exact name (spec: voi.ci/halloweenparty does not reach halloween-party), so the name
    // without its hyphens is another name whose safety key the app's own name already holds: taken, not current.
    await rec.check("the app's own name checks as current; the name without its hyphens is a look-alike and taken", async () => {
      const own = await http(`${base}/voici-name-check?name=${encodeURIComponent(name)}&service=${serviceId}`);
      assert(own.json?.status === "current", `own name ${short(own.text)}`);
      const r = await http(`${base}/voici-name-check?name=${encodeURIComponent(name.replace(/-/g, ""))}&service=${serviceId}`);
      assert(r.json?.status === "taken", `look-alike ${short(r.text)}`);
      return `current, ${r.json?.status}`;
    });
    // A change within 15 minutes of a set is a free correction; after it the service waits out the weekly cooldown.
    await rec.check("a replace within 15 minutes is a free correction; the next change and a clear are refused with a date", async () => {
      const rep = await setName(`${name}-two`);
      assert(rep.status === 200 && rep.json?.link?.name === `${name}-two`, `correction refused ${rep.status}: ${short(rep.text)}`);
      const r = await setName(`${name}-three`);
      assert(r.status === 429, `third change got ${r.status}`);
      assert(r.json?.code === "change-limit" && Number(r.json?.nextChangeAt) > Date.now() + 6 * 86_400_000, `body ${short(r.text)}`);
      const clr = await setName("");
      assert(clr.status === 429 && clr.json?.code === "change-limit", `clear got ${clr.status}: ${short(clr.text)}`);
      return "correction, then change-limit";
    });

    // ---- the canonical address ----
    // The election runs in each box's gossip loop, which needs the cloud gossip key.
    const gossiping = await rec.check("both boxes get the cloud gossip key", async () => {
      await depositCgk(A, [b1, b2]);
      assert(await waitGossiping([b1, b2]), "a box never answered /api/leads with gossipActive:true");
      return "gossipActive on both";
    });
    if (!gossiping) return;
    const stkOf = async (fqdn: string) => String((await pods(A.username)).find((p) => p.serverDomain === fqdn)?.identityPubKey ?? "").toLowerCase();
    const [s1, s2] = [await pair(A, b1), await pair(A, b2)];
    void s1;
    void s2;
    const canonical = `https://${slug}.${A.username}.${SERVICES}/`;
    const serves = async () => (await tryHttp(canonical, { headers: { accept: "text/html" } }, 15_000)).status === 200;
    const until = async (what: string, f: () => Promise<boolean>, ms: number) => {
      const deadline = Date.now() + ms;
      while (Date.now() < deadline) {
        if (await f().catch(() => false)) return;
        await sleep(5_000);
      }
      throw new Error(`${what}: not within ${Math.round(ms / 1000)} s`);
    };
    await rec.check("home leads in the server order and the canonical address serves", async () => {
      const [k1, k2] = [await stkOf(b1.fqdn), await stkOf(b2.fqdn)];
      const draft: ServerOrder = { user: A.username, stks: [k1, k2], issuedAt: Date.now(), nonce: randomBytes(32).toString("hex") };
      // Strict from genesis (B-1): hybrid, with each sibling's PQ key id, or the boxes drop each other.
      const body = await hybridServerOrder(A, draft, [{ fqdn: b1.fqdn, stk: k1 }, { fqdn: b2.fqdn, stk: k2 }]);
      const r = await postJson(`https://${CONTROL}/api/accounts/${A.username}/server-order`, body);
      assert(r.status === 200, `order ${r.status}: ${short(r.text)}`);
      await until("canonical address", serves, 6 * 60_000);
      return "200";
    });
    await rec.check("when home stops running the app the canonical address still serves, from home2", async () => {
      const req: UninstallServiceRequest = { serverId: b1.fqdn, creator: A.username, slug, issuedAt: Date.now() };
      const r = await http(`https://${b1.fqdn}/api/services/${encodeURIComponent(serviceId)}`, {
        method: "DELETE",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ request: req, signature: bytesToHex(signUninstallService(req, A.keys.adminRoot)) }),
      }, 120_000);
      assert(r.status === 200, `uninstall on home ${r.status}: ${short(r.text)}`);
      const gone = Date.now() + 6 * 60_000;
      let held = false;
      while (Date.now() < gone && !held) {
        const lead = await tryHttp(`https://${b2.fqdn}/api/leads`, {}, 15_000);
        held = lead.json?.leads?.[slug]?.leaderFqdn === b2.fqdn;
        if (!held) await sleep(5_000);
      }
      assert(held, "home2 never became the lead for the app");
      await until("the canonical address", serves, 6 * 60_000);
      return "200 from home2";
    });
  },
};
