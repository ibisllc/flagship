/**
 * The voi.ci helpdesk Worker (docs/voici-helpdesk.md "Its own Worker"): routes a request to its company's queue.
 *
 *   POST /api/desk/<company>/page | join | offer | status | alert | leave | link     callers
 *   POST /api/desk/<company>/shift | desk                             desk phones, signed
 */
import { refuse, withinBudget, type Env } from "./env.js";
import { keyedHash } from "./secrets.js";

export { DeskLimit } from "./limit.js";
export { DeskQueue } from "./queueObject.js";

const ROUTE = /^\/api\/desk\/([a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9]))\/(page|join|offer|status|alert|leave|link|shift|desk)$/;
const MAX_BODY = 24_000;

/** Per source address. Generous: a mobile carrier puts many people behind one. */
const BUDGETS: Record<string, [limit: number, windowSec: number]> = {
  page: [600, 3600],
  join: [60, 3600],
  offer: [60, 3600],
  alert: [20, 3600],
  link: [60, 3600],
  status: [600, 60],
  leave: [120, 3600],
  shift: [120, 3600],
  desk: [600, 60],
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const m = ROUTE.exec(new URL(request.url).pathname);
    if (!m) return refuse(404, "no-such-route");
    if (request.method !== "POST") return refuse(405, "post-only");
    const [, account, op] = m;
    const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
    const [limit, windowSec] = BUDGETS[op!]!;
    // Without the secret there is nothing to hide an address behind, so nothing is served.
    if (!env.SMS_HASH_KEY) return refuse(503, "not-configured");
    if (!(await withinBudget(env, `ip:${op}:${await keyedHash(env.SMS_HASH_KEY, ip)}`, limit, windowSec))) return refuse(429, "slow-down");
    const body = await request.text();
    if (body.length > MAX_BODY) return refuse(413, "too-large");
    const stub = env.QUEUE.get(env.QUEUE.idFromName(account!) as never);
    return stub.fetch(new Request(`https://queue/${account}/${op}`, { method: "POST", body }));
  },
};
