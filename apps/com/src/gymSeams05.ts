/**
 * GYM BRANCH ONLY (gym-0.5): seams the 0.5 live gym groups use (docs/runbooks/gym-test-env.md "0.5 gym groups:
 * one-time setup"). Each is inert unless CONTROL_APEX is the gym's (`gym.` prefix), like the other gym routes.
 *
 *   GYM_ADMIN_ROOT_RECOVERY_WAIT_MS            the admin key's recovery wait (key-rotation), instead of 3 days
 *   GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS    "1": the signed list takes a relay after one passed check (ohttp-community)
 *   POST /api/gym/ohttp-community/check        (x-admin-secret) the ohttp-community cron job now, not at an odd hour
 */
import { authorizeAdmin, LIST_AFTER_HEALTHY_MS, type CommunityRelayRow } from "@flagship/control-plane";

export interface GymSeamEnv {
  CONTROL_APEX?: string;
  GYM_ADMIN_ROOT_RECOVERY_WAIT_MS?: string;
  GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS?: string;
  FLAGSHIP_ADMIN_SECRET?: string;
}

export const GYM_OHTTP_COMMUNITY_CHECK_PATH = "/api/gym/ohttp-community/check";

function isGym(env: GymSeamEnv): boolean {
  return (env.CONTROL_APEX ?? "flagshipserver.com").startsWith("gym.");
}

/** The admin-key recovery wait on the gym Worker, or undefined (the protocol's 3 days). */
export function gymAdminRootRecoveryWaitMs(env: GymSeamEnv): number | undefined {
  if (!isGym(env)) return undefined;
  const ms = Number(env.GYM_ADMIN_ROOT_RECOVERY_WAIT_MS ?? "");
  return Number.isSafeInteger(ms) && ms > 0 ? ms : undefined;
}

/** On the gym Worker with the seam on: every healthy streak counts as a day old for the list (one pass lists it). */
export function gymCommunityListRows<T extends Pick<CommunityRelayRow, "healthySince">>(env: GymSeamEnv, rows: T[]): T[] {
  if (!isGym(env) || env.GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS !== "1") return rows;
  return rows.map((r) => (r.healthySince === null ? r : { ...r, healthySince: r.healthySince - LIST_AFTER_HEALTHY_MS }));
}

/** `POST /api/gym/ohttp-community/check`: 404 off the gym; the admin secret; then the cron job's result. */
export async function tryGymOhttpCommunityCheck(
  request: Request,
  url: URL,
  env: GymSeamEnv,
  run: () => Promise<{ checked: number; listed: number | null } | null>,
): Promise<Response | null> {
  if (url.pathname !== GYM_OHTTP_COMMUNITY_CHECK_PATH) return null;
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  if (!isGym(env)) return json({ error: "not found" }, 404);
  if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
  const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
  if (auth) return json(auth.body, auth.status);
  const out = await run();
  if (!out) return json({ error: "community relays are off (OHTTP_COMMUNITY)", code: "community-relays-off" }, 409);
  return json(out);
}
