import { describe, expect, it } from "vitest";
import { cronPlan, TEN_MINUTE_CRON } from "../src/cronPlan.js";
import { handleVaultRoute, isVaultPath, vaultOn, vaultRedeemDeps } from "../src/vaultRoutes.js";
import { DEFAULT_PAYMENTS_CONFIG } from "@flagship/protocol";

const bucket = {
  VAULT_S3_ENDPOINT: "https://s3.example",
  VAULT_S3_BUCKET: "vault",
  VAULT_S3_ACCESS_KEY_ID: "a",
  VAULT_S3_SECRET_ACCESS_KEY: "s",
};

describe("vault routes", () => {
  it("knows its paths", () => {
    for (const p of ["/api/vault/open", "/api/vault/writers", "/api/vault/request", "/api/accounts/alice/vault-included"]) expect(isVaultPath(p)).toBe(true);
    expect(isVaultPath("/api/vault/other")).toBe(false);
  });

  it("answers vault-off unless switched on with a bucket", async () => {
    const req = () => new Request("https://flagshipserver.com/api/vault/request", { method: "POST", body: "{}" });
    for (const env of [{}, { VAULT: "on" }, { ...bucket }, { ...bucket, VAULT: "yes" }]) {
      const r = await handleVaultRoute(env, {} as never, DEFAULT_PAYMENTS_CONFIG, "POST", "/api/vault/request", req(), {} as never);
      expect(r?.status).toBe(404);
      expect(r?.body).toMatchObject({ code: "vault-off" });
      expect(vaultRedeemDeps(env, {} as never, DEFAULT_PAYMENTS_CONFIG, [])).toBeNull();
    }
    expect(vaultOn({ ...bucket, VAULT: "on" })).toBe(true);
    expect(await handleVaultRoute({ ...bucket, VAULT: "on" }, undefined, DEFAULT_PAYMENTS_CONFIG, "POST", "/api/vault/request", req(), {} as never)).toMatchObject({ status: 404 });
  });

  it("sweeps once a day at 00:50 UTC, alone", () => {
    expect(cronPlan(TEN_MINUTE_CRON, Date.UTC(2026, 11, 1, 0, 50)).jobs).toEqual(["vault-sweep"]);
    expect(cronPlan(TEN_MINUTE_CRON, Date.UTC(2026, 11, 1, 1, 50)).jobs).not.toContain("vault-sweep");
  });
});
