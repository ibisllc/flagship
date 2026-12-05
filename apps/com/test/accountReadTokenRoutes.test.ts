/**
 * Route wiring for account read tokens (docs/account-read-token.md) over a
 * real D1-over-sqlite binding: the private reads refuse without a token,
 * a credential's `com.read-token` command mints one at /api/accounts/<u>/read-token, and it opens /pods.
 * The owner's server order (docs/server-order.md; Q01 P29: a `server.order` command kept from the box command lane)
 * comes back on /pods; the old signed-order route is gone.
 */
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { deriveIRK, ed, type Command } from "@flagship/protocol";
import { recordServerOrderCommand } from "@flagship/control-plane";
import { credentialToken } from "./support/credentialToken.js";

const ORIGIN = "https://flagshipserver.com";
const irk = deriveIRK({ seed: new Uint8Array(32).fill(5) });
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const stk = hex(ed.getPublicKey(new Uint8Array(32).fill(9)));

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  await storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1 });
  await storage.servers.put({ serverDomain: "home.alice.flagship.services", username: "alice", identityPubKeyHex: stk, registeredAt: 1 });
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database, ACCOUNT_READ_TOKEN_SECRET: "route-secret" };
  return { env, close: () => sqlite.close() };
}

describe("account read token routes", () => {
  it("refuses /pods without a token, mints with a credential, then reads", async () => {
    const { env, close } = await setup();
    try {
      const bare = await tryControlPlane(new Request(`${ORIGIN}/api/users/alice/pods`), env);
      expect(bare!.status).toBe(401);
      const token = await credentialToken(env, "alice");
      const pods = await tryControlPlane(
        new Request(`${ORIGIN}/api/users/alice/pods`, { headers: { authorization: `Bearer ${token}` } }),
        env,
      );
      expect(pods!.status).toBe(200);
      expect(pods!.headers.get("cache-control")).toBe("private, no-store");
      expect(((await pods!.json()) as { pods: unknown[] }).pods).toHaveLength(1);
    } finally {
      close();
    }
  });

  it("gates overlay discovery like /pods (docs/overlay-network.md §5)", async () => {
    const { env, close } = await setup();
    try {
      const bare = await tryControlPlane(new Request(`${ORIGIN}/api/users/alice/overlay`), env);
      expect(bare!.status).toBe(401);
      const token = await credentialToken(env, "alice");
      const res = await tryControlPlane(
        new Request(`${ORIGIN}/api/users/alice/overlay`, { headers: { authorization: `Bearer ${token}` } }),
        env,
      );
      expect(res!.status).toBe(200);
      expect(res!.headers.get("cache-control")).toBe("private, no-store");
      const body = (await res!.json()) as { prefix: string; nodes: { serverDomain: string; publicKeyHex: string; address: string }[] };
      expect(body.prefix).toBe("fd21:4e7e:dae4::/48");
      expect(body.nodes).toEqual([
        expect.objectContaining({ serverDomain: "home.alice.flagship.services", publicKeyHex: stk, address: expect.stringMatching(/^fd21:4e7e:dae4:/) }),
      ]);
    } finally {
      close();
    }
  });

  it("returns the account's kept server order command on /pods; the old order route is gone", async () => {
    const { env, close } = await setup();
    try {
      const old = await tryControlPlane(
        new Request(`${ORIGIN}/api/accounts/alice/server-order`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }),
        env,
      );
      expect(old === null || old.status === 404).toBe(true);
      const command = { v: 1, op: "server.order", accountId: "ac".repeat(16), serverId: "*", payload: { order: ["11".repeat(32)], opId: "00".repeat(16) }, nonce: "ab".repeat(16), issuedAt: Date.now(), expiresAt: Date.now() + 60_000 } as unknown as Command;
      await recordServerOrderCommand(new D1Storage(env.DB as D1Database).serverOrders, "alice", command);
      const token = await credentialToken(env, "alice");
      const pods = await tryControlPlane(
        new Request(`${ORIGIN}/api/users/alice/pods`, { headers: { authorization: `Bearer ${token}` } }),
        env,
      );
      const body = (await pods!.json()) as { serverOrder: { command: Command } | null };
      expect(body.serverOrder?.command.nonce).toBe(command.nonce);
    } finally {
      close();
    }
  });
});
