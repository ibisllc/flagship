/**
 * A credential read token over the real route (pq-suites.md §29.5): seeds the fixture account's genesis under
 * `username` on the D1 binding (once per database) and mints with a signed `com.read-token` command.
 */
import { tryControlPlane, type ControlPlaneEnv } from "../../src/controlPlaneRoutes.js";
import { D1AuthStateStorage, type D1Database } from "@flagship/storage";
import {
  fixtureCommand,
  seedCredentialAccount,
  type FixtureCredential,
} from "../../../../packages/control-plane/tests/support/credentialAccount.js";

const ORIGIN = "https://flagshipserver.com";

export async function seedCredential(db: D1Database, username: string): Promise<void> {
  const store = new D1AuthStateStorage(db);
  if ((await store.accountIdFor(username.toLowerCase())) === undefined) await seedCredentialAccount(store, username);
}

export async function credentialToken(
  env: ControlPlaneEnv,
  username: string,
  opts: { cred?: FixtureCredential; origin?: string } = {},
): Promise<string> {
  await seedCredential(env.DB as D1Database, username);
  const command = fixtureCommand("com.read-token", { scope: "account" }, opts.cred ? { cred: opts.cred } : {});
  const r = await tryControlPlane(
    new Request(`${opts.origin ?? ORIGIN}/api/accounts/${encodeURIComponent(username)}/read-token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ command }),
    }),
    env,
  );
  if (!r || r.status !== 200) throw new Error(`credential read token refused: ${r?.status} ${r ? await r.text() : ""}`);
  return ((await r.json()) as { token: string }).token;
}
