/**
 * Account creation from the recovery surface through the Worker's routes and the real D1 schema (migrations 0185,
 * 0188; pq-suites.md §32.5, Q01 P12), and the `/api/recovery/accounts/…` aliases the surface's CSP needs.
 */
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { recoveryAccountAlias } from "../src/route.js";
import { D1RecoveryRecordV4Storage, D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { signupBody } from "../../../packages/control-plane/tests/support/signupBody.js";

const ORIGIN = "https://flagshipserver.com";

describe("POST /api/recovery/signup (routes, D1)", () => {
  it("creates the account from the surface's hops and escrow, and the head is public", async () => {
    const sqlite = createSqliteD1();
    try {
      const storage = new D1Storage(sqlite as unknown as D1Database);
      await storage.usernameOffers.record("calm-river", "browser-key", Date.now() - 1000);
      const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database };
      const s = signupBody("calm-river", Date.now());
      const call = async (method: string, path: string, body?: unknown) => {
        const r = await tryControlPlane(new Request(`${ORIGIN}${path}`, { method, headers: { "content-type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}) }), env);
        return { status: r!.status, body: (await r!.json()) as Record<string, unknown> };
      };
      const r = await call("POST", "/api/recovery/signup", s.body);
      expect(r).toMatchObject({ status: 200, body: { ok: true, accountId: s.accountId, version: 2, credId: s.browserCredId } });
      expect((await call("GET", `/api/accounts/${s.accountId}/auth-state/head`)).body).toMatchObject({ version: 2 });
      expect((await call("GET", "/api/accounts/calm-river/auth-state")).status).toBe(401);
      expect(await new D1RecoveryRecordV4Storage(sqlite as unknown as D1Database).active(s.accountId, s.personId)).toMatchObject({ state: "active", umkEpoch: 1, umkSeal: s.body.recovery.umkSeal });
      // The person's gated download answers under the surface's CSP prefix (P12R); without an assertion it refuses.
      const ch = await call("POST", `/api/recovery/accounts/${s.accountId}/people/${s.personId}/challenge`);
      expect([200, 503]).toContain(ch.status);
      const f = await call("POST", `/api/recovery/accounts/${s.accountId}/people/${s.personId}/fetch`, { passkey: { challenge: "AAAA", assertion: {} } });
      expect([403, 503]).toContain(f.status);
    } finally {
      sqlite.close();
    }
  });
});

describe("the recovery surface's account aliases", () => {
  it("maps exactly the auth-state, read-token and profile routes", () => {
    const id = "ab".repeat(16);
    expect(recoveryAccountAlias(`/api/recovery/accounts/${id}/auth-state`)).toBe(`/api/accounts/${id}/auth-state`);
    expect(recoveryAccountAlias(`/api/recovery/accounts/${id}/auth-state/head`)).toBe(`/api/accounts/${id}/auth-state/head`);
    expect(recoveryAccountAlias(`/api/recovery/accounts/${id}/read-token`)).toBe(`/api/accounts/${id}/read-token`);
    expect(recoveryAccountAlias(`/api/recovery/accounts/${id}/profile`)).toBe(`/api/accounts/${id}/profile`);
    for (const p of [`/api/recovery/accounts/${id}/recovery-cancel`, `/api/recovery/accounts/${id}/checkpoint`, `/api/recovery/accounts/${id}/delete`, `/api/recovery/accounts/${id}/auth-state/x`, `/api/recovery/accounts/${id}/device-label`, "/api/recovery/signup"]) {
      expect(recoveryAccountAlias(p)).toBeNull();
    }
  });
});
