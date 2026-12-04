/**
 * `.com`'s side of the private relay (docs/outbound-proxy.md §OHTTP): the
 * published gateway keys, the gateway itself, the probe target, counting how
 * proxy boxes' setup calls arrive, the /status/ signal, and the daily probe
 * with its operator page.
 */
import {
  handleOhttpGateway,
  OHTTP_OUTER_LEAK_HEADER,
  OHTTP_GYM_LEAK_DETAILS_HEADER,
  ohttpGatewayKeysFromEnv,
  ohttpKeysResponse,
  OHTTP_GATEWAY_PATH,
  OHTTP_KEYS_PATH,
  OHTTP_PROBE_PATH,
  privateRelayStatus,
  runRelayProbe,
  utcDay,
  type PrivateRelayStatus,
} from "@flagship/control-plane";
import {
  encodeOhttpKeyConfig,
  ohttpRelayFrom,
  ohttpRelaysFromEnv,
  RELAY_FALLBACK_HEADER,
  type OhttpPublicConfig,
  type OhttpRelay,
} from "@flagship/protocol";
import { D1Storage, type D1Database } from "@flagship/storage";
import { communityListForConfig, type OhttpCommunityEnv } from "./ohttpCommunity.js";

export interface OhttpEnv extends OhttpCommunityEnv {
  DB?: D1Database;
  /** Worker secret: `<keyId>:<64 hex X25519 private key>[,…]`, current key first. */
  OHTTP_GATEWAY_KEYS?: string;
  /** The relay URL boxes use (the provider forwards it to OHTTP_GATEWAY_PATH). */
  OHTTP_RELAY_URL?: string;
  /** Who runs `OHTTP_RELAY_URL`, shown in the apps (default "Flagship (interim)"). */
  OHTTP_RELAY_OPERATOR?: string;
  /** "0" when `OHTTP_RELAY_URL` is a third party's relay; unset or anything else = interim, run by Flagship. */
  OHTTP_RELAY_INTERIM?: string;
  /** JSON `[{url, operator, interim}]`, tried in order; replaces the three above. Never a Cloudflare host. */
  OHTTP_RELAYS?: string;
  GITHUB_ISSUES_TOKEN?: string;
  GITHUB_ISSUES_REPO?: string;
}

export const OHTTP_CONFIG_PATH = "/api/ohttp/config";

type WaitUntil = { waitUntil(p: Promise<unknown>): void } | undefined;

function currentKeyConfigHex(env: OhttpEnv): string | null {
  const key = ohttpGatewayKeysFromEnv(env.OHTTP_GATEWAY_KEYS)[0];
  if (!key) return null;
  let hex = "";
  for (const b of encodeOhttpKeyConfig(key)) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/** `GET /api/ohttp/config` and `ohttp` in `/api/payments/config`: the gateway key and the relays, in order. */
export function ohttpPublicConfig(env: OhttpEnv, apex: string): OhttpPublicConfig {
  const keyConfigHex = currentKeyConfigHex(env);
  if (!keyConfigHex) return { v: 1, keyConfigHex: null, relays: [] };
  return { v: 1, keyConfigHex, relays: ohttpRelaysFromEnv(env, apex) };
}

/** The public config plus `.com`'s CA-signed community list when one is current (docs "Community relays"). */
export async function ohttpPublicConfigWithCommunity(env: OhttpEnv, apex: string): Promise<OhttpPublicConfig> {
  const base = ohttpPublicConfig(env, apex);
  if (!base.keyConfigHex) return base;
  const community = await communityListForConfig(env);
  return community ? { ...base, community } : base;
}

/** Every relay as boxes and the probe see them: URL and our current gateway key. */
export function relaysFromEnv(env: OhttpEnv, apex: string): OhttpRelay[] {
  const c = ohttpPublicConfig(env, apex);
  if (!c.keyConfigHex) return [];
  return c.relays.map((r) => ohttpRelayFrom(r.url, c.keyConfigHex)).filter((r): r is OhttpRelay => r !== null);
}

/** The first relay (the probe's and the status page's), or null. */
export function relayFromEnv(env: OhttpEnv, apex = "flagshipserver.com"): OhttpRelay | null {
  return relaysFromEnv(env, apex)[0] ?? null;
}

/** Count a direct request a proxy box sent because the relay failed it. */
export function noteRelayFallback(request: Request, env: OhttpEnv, ctx: WaitUntil): void {
  if (!request.headers.has(RELAY_FALLBACK_HEADER) || !env.DB) return;
  const p = new D1Storage(env.DB).relayHealth.bump(utcDay(Date.now()), "direct-fallback").catch(() => {});
  if (ctx) ctx.waitUntil(p);
}

/** The OHTTP endpoints, or null for any other path. */
export async function tryOhttp(
  request: Request,
  url: URL,
  env: OhttpEnv,
  hosts: { apex: string; boot: string },
  dispatch: (req: Request) => Promise<Response>,
): Promise<Response | null> {
  if (url.hostname !== hosts.apex) return null;
  if (url.pathname === OHTTP_CONFIG_PATH && request.method === "GET") {
    return new Response(JSON.stringify(await ohttpPublicConfigWithCommunity(env, hosts.apex)), {
      status: 200,
      headers: {
        "content-type": "application/json",
        "cache-control": "public, max-age=300",
        // The webapp reads it from its own origin.
        "access-control-allow-origin": "*",
      },
    });
  }
  if (url.pathname === OHTTP_KEYS_PATH && request.method === "GET") {
    return ohttpKeysResponse(ohttpGatewayKeysFromEnv(env.OHTTP_GATEWAY_KEYS));
  }
  if (url.pathname === OHTTP_PROBE_PATH && request.method === "GET") {
    // A community relay check (ohttpCommunity.ts) sends a nonce and reads whether the relay passed on caller headers.
    const n = url.searchParams.get("n");
    const details = hosts.apex === "gym.flagshipserver.com" ? request.headers.get(OHTTP_GYM_LEAK_DETAILS_HEADER) : null;
    const probe = n && /^[0-9a-f]{32}$/.test(n)
      ? { ok: true, n, leak: request.headers.get(OHTTP_OUTER_LEAK_HEADER) === "1", ...(details ? { leakDetails: details } : {}) }
      : { ok: true };
    return new Response(JSON.stringify(probe), {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  }
  if (url.pathname === OHTTP_GATEWAY_PATH) {
    const storage = env.DB ? new D1Storage(env.DB) : null;
    return handleOhttpGateway(request, {
      keys: ohttpGatewayKeysFromEnv(env.OHTTP_GATEWAY_KEYS),
      apexHost: hosts.apex,
      bootHost: hosts.boot,
      dispatch,
      ...(storage ? { recordArrival: () => storage.relayHealth.bump(utcDay(Date.now()), "ohttp") } : {}),
    });
  }
  return null;
}

/** The /status/ signal; null when there's no database to read. */
export async function privateRelayForStatus(env: OhttpEnv): Promise<PrivateRelayStatus | null> {
  if (!env.DB) return null;
  try {
    return await privateRelayStatus(new D1Storage(env.DB).relayHealth, {
      now: Date.now(),
      configured: relayFromEnv(env) !== null,
    });
  } catch {
    return null;
  }
}

export const RELAY_DOWN_ISSUE_TITLE = "Private relay down — proxy servers are reaching Flagship directly (docs/outbound-proxy.md)";

/** Daily: one request through the relay to our own probe path; page on failure. */
export async function runRelayProbeCron(
  env: OhttpEnv,
  now: Date,
  hosts: { apex: string },
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  if (!env.DB) return;
  const storage = new D1Storage(env.DB);
  const relays = relaysFromEnv(env, hosts.apex);
  // The fallback relays first (their failures page but don't overwrite the primary's record), then the primary.
  for (const extra of relays.slice(1)) {
    await runRelayProbe({
      storage: {
        bump: (d, p) => storage.relayHealth.bump(d, p),
        counts: (d) => storage.relayHealth.counts(d),
        lastProbe: () => storage.relayHealth.lastProbe(),
        recordProbe: async () => {},
      },
      relay: extra,
      apexHost: hosts.apex,
      now: () => now.getTime(),
      fetch: fetchImpl as never,
      notifyOperator: async (detail) => console.error(`[relay-probe] fallback relay ${extra.relayUrl}: ${detail}`),
    });
  }
  await runRelayProbe({
    storage: storage.relayHealth,
    relay: relays[0] ?? null,
    apexHost: hosts.apex,
    now: () => now.getTime(),
    fetch: fetchImpl as never,
    notifyOperator: async (detail) => {
      console.error(`[relay-probe] ${detail}`);
      if (!env.GITHUB_ISSUES_TOKEN) return;
      await openIssueOnce(
        { token: env.GITHUB_ISSUES_TOKEN, repo: env.GITHUB_ISSUES_REPO ?? "ibisllc/flagship", fetchImpl },
        RELAY_DOWN_ISSUE_TITLE,
        [
          `The daily probe through the private relay failed: ${detail}`,
          "",
          "Servers with an outbound proxy now send their setup and boot-unlock calls directly (by design, so unlock keeps working), and /status/ says so.",
          "Check the relay plan and `OHTTP_RELAY_URL` / `OHTTP_GATEWAY_KEYS` on the Worker.",
        ].join("\n"),
      );
    },
  });
}

async function openIssueOnce(
  deps: { token: string; repo: string; fetchImpl: typeof fetch },
  title: string,
  body: string,
): Promise<void> {
  const headers = {
    Authorization: `Bearer ${deps.token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "flagship-com-worker",
    "Content-Type": "application/json",
  };
  const q = `repo:${deps.repo} is:issue is:open in:title "${title}"`;
  const search = await deps.fetchImpl(`https://api.github.com/search/issues?q=${encodeURIComponent(q)}`, { headers });
  if (!search.ok) throw new Error(`relay-probe github search failed: ${search.status}`);
  if (((await search.json()) as { total_count: number }).total_count > 0) return;
  const created = await deps.fetchImpl(`https://api.github.com/repos/${deps.repo}/issues`, {
    method: "POST",
    headers,
    body: JSON.stringify({ title, body }),
  });
  if (!created.ok) throw new Error(`relay-probe github issue create failed: ${created.status}`);
}
