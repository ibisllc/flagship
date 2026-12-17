/**
 * The only things the voi.ci helpdesk Worker (apps/voici-desk) may ask `.com`: is this a live desk phone of this org,
 * what an org has published as its page, and one of the
 * texts it paid for. It is a named entrypoint, so a service binding reaches it and no public route does.
 */
import { giveBackOrgText, liveDeskDevice, liveOrgPage, orgTextsLeft, takeOrgText } from "@flagship/control-plane";
import { D1MeterStorage, D1PrepaidCounterStorage, D1Storage, type D1Database } from "@flagship/storage";

export const deskAuthority = {
  async fetch(request: Request, env: { DB?: D1Database }): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST" || !["/desk/live", "/desk/page", "/desk/text", "/desk/text-back"].includes(path)) return new Response(null, { status: 404 });
    const body = (await request.json().catch(() => null)) as { account?: unknown; desk?: unknown } | null;
    if (!env.DB || typeof body?.account !== "string") return new Response(null, { status: 400 });
    if (path === "/desk/page") {
      const storage = new D1Storage(env.DB);
      const live = await liveOrgPage({ orgs: storage.orgs, usernames: storage.usernames }, body.account);
      if (!live) return new Response(null, { status: 404 });
      const texts = (await orgTextsLeft(new D1MeterStorage(env.DB), live.page.orgId)) > 0;
      return Response.json({ orgId: live.page.orgId, settings: live.page.settings, content: live.content, texts });
    }
    if (path === "/desk/text" || path === "/desk/text-back") {
      // Charged to the company the page belongs to, never to an org id the caller names.
      const storage = new D1Storage(env.DB);
      const live = await liveOrgPage({ orgs: storage.orgs, usernames: storage.usernames }, body.account);
      if (!live) return new Response(null, { status: 404 });
      const counters = new D1PrepaidCounterStorage(env.DB);
      if (path === "/desk/text-back") await giveBackOrgText(counters, live.page.orgId, Date.now());
      else if (!(await takeOrgText(counters, live.page.orgId, Date.now()))) return new Response(null, { status: 402 });
      return Response.json({ ok: true });
    }
    if (typeof body.desk !== "string") return new Response(null, { status: 400 });
    const orgs = new D1Storage(env.DB).orgs;
    const r = await liveDeskDevice(orgs, body.account, { desk: body.desk }, Date.now());
    if (!r) return new Response(null, { status: 404 });
    const held = await orgs.getObject(r.orgId, "desk-inbox", r.desk);
    const inboxKey = held ? (JSON.parse(held.bodyJson) as { delivery: { sealed: string } }).delivery.sealed : undefined;
    return Response.json({ orgId: r.orgId, desk: r.desk, repId: r.repId, deskPub: r.deskPub, name: r.name, ...(inboxKey ? { inboxKey } : {}) });
  },
};
