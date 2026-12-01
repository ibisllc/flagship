// GYM BRANCH ONLY (gym-0.5): the seams the 0.5 live gym groups use (src/gymSeams05.ts). Each is inert off the gym apex.
import { describe, expect, it } from "vitest";
import { ed, verifyCommunityList } from "@flagship/protocol";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { publishCommunityList } from "../src/ohttpCommunity.js";
import { GYM_OHTTP_COMMUNITY_CHECK_PATH, gymAdminRootRecoveryWaitMs, gymCommunityListRows, tryGymOhttpCommunityCheck } from "../src/gymSeams05.js";

const CA_PRIV = "33".repeat(32);
const CA_PUB = Buffer.from(ed.getPublicKey(Buffer.from(CA_PRIV, "hex"))).toString("hex");
const GYM = "gym.flagshipserver.com";

async function oneFreshRelay(apex: string, seam: string | undefined) {
  const db = createSqliteD1() as never as { prepare(q: string): { bind(...a: unknown[]): { run(): Promise<unknown> } } };
  const now = Date.now();
  await db
    .prepare(
      `INSERT INTO ohttp_community_relays (relay_id, url, operator_key, policy, registered_at, state, last_check_at, last_check_ok, healthy_since, ip_prefix, asn, checks_ok)
       VALUES (?1, ?2, ?3, 'p', ?4, 'active', ?4, 1, ?4, '198.51.100.0/24', '40509', 1)`,
    )
    .bind("ab".repeat(16), "https://flagship-services-gym-ohttp-community.fly.dev/", "cd".repeat(32), now - 60_000)
    .run();
  const env = { DB: db as never, OHTTP_COMMUNITY: "on", FLAGSHIP_CA_PRIV_HEX: CA_PRIV, CONTROL_APEX: apex, ...(seam ? { GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS: seam } : {}) };
  const list = await publishCommunityList(env, now);
  return verifyCommunityList(list, { caKeys: [CA_PUB], now, controlApex: apex }) ?? [];
}

describe("gym-0.5 seams", () => {
  it("the admin key's recovery wait is shortened only on the gym apex", () => {
    expect(gymAdminRootRecoveryWaitMs({ CONTROL_APEX: GYM, GYM_ADMIN_ROOT_RECOVERY_WAIT_MS: "60000" })).toBe(60_000);
    expect(gymAdminRootRecoveryWaitMs({ CONTROL_APEX: "flagshipserver.com", GYM_ADMIN_ROOT_RECOVERY_WAIT_MS: "60000" })).toBeUndefined();
    expect(gymAdminRootRecoveryWaitMs({ CONTROL_APEX: GYM })).toBeUndefined();
    expect(gymAdminRootRecoveryWaitMs({ CONTROL_APEX: GYM, GYM_ADMIN_ROOT_RECOVERY_WAIT_MS: "soon" })).toBeUndefined();
  });

  it("the signed list takes a relay after one passed check on the gym apex with the seam on, else after a day", async () => {
    expect((await oneFreshRelay(GYM, "1")).map((r) => r.weight)).toEqual([1]);
    expect(await oneFreshRelay(GYM, undefined)).toEqual([]);
    expect(await oneFreshRelay("flagshipserver.com", "1")).toEqual([]);
    const rows = [{ healthySince: 5 * 86_400_000 }, { healthySince: null }];
    expect(gymCommunityListRows({ CONTROL_APEX: GYM, GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS: "1" }, rows)).toEqual([{ healthySince: 4 * 86_400_000 }, { healthySince: null }]);
  });

  it("the on-demand check: 404 off the gym, the admin secret, then the cron job's answer", async () => {
    const url = new URL(`https://${GYM}${GYM_OHTTP_COMMUNITY_CHECK_PATH}`);
    const req = (secret?: string) => new Request(url, { method: "POST", headers: secret ? { "x-admin-secret": secret } : {} });
    let ran = 0;
    const run = async () => (ran++, { checked: 1, listed: 1 });
    expect(await tryGymOhttpCommunityCheck(req("s"), new URL("https://x/api/other"), { CONTROL_APEX: GYM }, run)).toBeNull();
    expect((await tryGymOhttpCommunityCheck(req("s"), url, { CONTROL_APEX: "flagshipserver.com", FLAGSHIP_ADMIN_SECRET: "s" }, run))!.status).toBe(404);
    expect((await tryGymOhttpCommunityCheck(req(), url, { CONTROL_APEX: GYM, FLAGSHIP_ADMIN_SECRET: "s" }, run))!.status).toBe(401);
    expect(ran).toBe(0);
    const ok = await tryGymOhttpCommunityCheck(req("s"), url, { CONTROL_APEX: GYM, FLAGSHIP_ADMIN_SECRET: "s" }, run);
    expect(ok!.status).toBe(200);
    expect(await ok!.json()).toEqual({ checked: 1, listed: 1 });
    expect((await tryGymOhttpCommunityCheck(req("s"), url, { CONTROL_APEX: GYM, FLAGSHIP_ADMIN_SECRET: "s" }, async () => null))!.status).toBe(409);
  });
});
