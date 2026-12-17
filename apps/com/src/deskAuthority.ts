/**
 * The only things the voi.ci helpdesk Worker (apps/voici-desk) may ask `.com`: is this a live desk phone of this org,
 * and what an org has published as its page, and "ring that desk". It is a named entrypoint, so a service binding reaches it and no public route does.
 */
import { deskPushTarget, liveDeskDevice, liveOrgPage } from "@flagship/control-plane";
import type { ControlPlaneEnv } from "./controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";

/** The push category a desk phone wakes on. It carries nothing else: the phone asks the queue what is ringing. */
export const DESK_RING_CATEGORY = "desk-ring";

export const deskAuthority = {
  async fetch(request: Request, env: { DB?: D1Database } & Partial<ControlPlaneEnv>): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST" || (path !== "/desk/live" && path !== "/desk/page" && path !== "/desk/ring")) return new Response(null, { status: 404 });
    const body = (await request.json().catch(() => null)) as { account?: unknown; desk?: unknown } | null;
    if (!env.DB || typeof body?.account !== "string") return new Response(null, { status: 400 });
    if (path === "/desk/page") {
      const storage = new D1Storage(env.DB);
      const live = await liveOrgPage({ orgs: storage.orgs, usernames: storage.usernames }, body.account);
      if (!live) return new Response(null, { status: 404 });
      return Response.json({ orgId: live.page.orgId, settings: live.page.settings, content: live.content, available: live.enterprise });
    }
    if (typeof body.desk !== "string") return new Response(null, { status: 400 });
    const orgs = new D1Storage(env.DB).orgs;
    if (path === "/desk/ring") {
      const target = await deskPushTarget(orgs, body.account, body.desk, Date.now());
      if (!target) return new Response(null, { status: 404 });
      const { buildOptionalPushForwarder } = await import("./controlPlaneRoutes.js");
      const forward = buildOptionalPushForwarder(env as ControlPlaneEnv);
      if (!forward) return new Response(null, { status: 503 });
      const sent = await forward({
        targets: [{ tokenId: body.desk, platform: target.platform, providerToken: target.token }],
        category: DESK_RING_CATEGORY,
        sealedPayloadHex: "",
      });
      return new Response(null, { status: sent.ok ? 204 : 502 });
    }
    const r = await liveDeskDevice(orgs, body.account, { desk: body.desk }, Date.now());
    if (!r) return new Response(null, { status: 404 });
    const held = await orgs.getObject(r.orgId, "desk-inbox", r.desk);
    const inboxKey = held ? (JSON.parse(held.bodyJson) as { delivery: { sealed: string } }).delivery.sealed : undefined;
    return Response.json({ orgId: r.orgId, desk: r.desk, repId: r.repId, deskPub: r.deskPub, name: r.name, ...(inboxKey ? { inboxKey } : {}) });
  },
};
