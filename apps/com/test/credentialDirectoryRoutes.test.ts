/**
 * Route wiring for the display name and device labels (pq-suites.md §29.5 `com.profile-write`, `com.device-label`;
 * Q01 P15) over a real D1-over-sqlite binding: reads need a credential read token and take the account's name or its
 * accountId (a joined device knows only the accountId).
 */
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { FIXTURE_ACCOUNT_ID, fixtureCommand } from "../../../packages/control-plane/tests/support/credentialAccount.js";
import { credentialToken } from "./support/credentialToken.js";

const ORIGIN = "https://flagshipserver.com";

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  await storage.usernames.put({ username: "alice", irkPubHex: "11".repeat(32), claimedAt: 1 });
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database, ACCOUNT_READ_TOKEN_SECRET: "route-secret" };
  return { env, close: () => sqlite.close() };
}

const get = (env: ControlPlaneEnv, path: string, token?: string) =>
  tryControlPlane(new Request(`${ORIGIN}${path}`, token ? { headers: { authorization: `Bearer ${token}` } } : {}), env);

describe("credential directory routes", () => {
  it("serves the profile and labels behind the read token, by name or accountId", async () => {
    const { env, close } = await setup();
    try {
      const token = await credentialToken(env, "alice");
      expect((await get(env, "/api/accounts/alice/profile"))!.status).toBe(401);
      const byName = await get(env, "/api/accounts/alice/profile", token);
      expect(byName!.status).toBe(200);
      expect(await byName!.json()).toEqual({ profile: null });
      const byId = await get(env, `/api/accounts/${FIXTURE_ACCOUNT_ID}/device-labels`, token);
      expect(byId!.status).toBe(200);
      expect(await byId!.json()).toEqual({ labels: {} });
    } finally {
      close();
    }
  });

  it("a joined device mints its read token by accountId", async () => {
    const { env, close } = await setup();
    try {
      await credentialToken(env, "alice");
      const r = await tryControlPlane(
        new Request(`${ORIGIN}/api/accounts/${FIXTURE_ACCOUNT_ID}/read-token`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ command: fixtureCommand("com.read-token", { scope: "account" }) }),
        }),
        env,
      );
      expect(r!.status).toBe(200);
    } finally {
      close();
    }
  });
});
