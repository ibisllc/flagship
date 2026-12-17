/**
 * The only thing the voi.ci helpdesk Worker (apps/voici-desk) may ask `.com`: is this a live desk phone of this org.
 * It is a named entrypoint, so a service binding reaches it and no public route does.
 */
import { liveDeskDevice } from "@flagship/control-plane";
import { D1Storage, type D1Database } from "@flagship/storage";

export const deskAuthority = {
  async fetch(request: Request, env: { DB?: D1Database }): Promise<Response> {
    if (request.method !== "POST" || new URL(request.url).pathname !== "/desk/live") return new Response(null, { status: 404 });
    const body = (await request.json().catch(() => null)) as { account?: unknown; desk?: unknown } | null;
    if (!env.DB || typeof body?.account !== "string" || typeof body.desk !== "string") return new Response(null, { status: 400 });
    const r = await liveDeskDevice(new D1Storage(env.DB).orgs, body.account, { desk: body.desk }, Date.now());
    if (!r) return new Response(null, { status: 404 });
    return Response.json({ orgId: r.orgId, desk: r.desk, repId: r.repId, deskPub: r.deskPub, name: r.name });
  },
};
