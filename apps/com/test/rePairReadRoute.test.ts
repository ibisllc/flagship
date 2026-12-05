/**
 * Security report F3: GET /api/users/<u>/re-pair answers only the account's own
 * credentials and servers (a read token, as /pods), and a demo account reads without one.
 * The pending row carries the initiate's signatures, which a stranger could otherwise
 * replay; anonymous callers get the same 401 /pods gives.
 */
import { describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database, type DemoUserRecord } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { deriveIRK, ed, signBoxReadTokenRequest } from "@flagship/protocol";
import { fixtureCredential } from "../../../packages/control-plane/tests/support/credentialAccount.js";
import { credentialToken } from "./support/credentialToken.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));

const ORIGIN = "https://flagshipserver.com";
const HOST = "home.alice.flagship.services";
const irk = deriveIRK({ seed: new Uint8Array(32).fill(5) });
const stkSeed = new Uint8Array(32).fill(9);
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const stk = hex(ed.getPublicKey(stkSeed));
const PROOF = { issuedAt: 1_000, newIrkSignature: "cd".repeat(64), oldIrkSignature: "ef".repeat(64) };

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  for (const u of ["alice", "bob", "demo-ann"]) {
    await storage.usernames.put({ username: u, irkPubHex: hex(irk.publicKey), claimedAt: 1, ...(u === "demo-ann" ? { isDemo: true } : {}) });
    await storage.pendingRePairs.initiate({
      username: u, newIrkPubHex: "aa".repeat(32), oldIrkPubHex: hex(irk.publicKey),
      initiatedAt: 10, completesAt: 20, proof: PROOF,
    });
  }
  const demo: DemoUserRecord = {
    username: "demo-ann", idempotencyKey: "k", snapshotId: null, isoR2Key: null, ttlIdleMinutes: 30, region: "r", size: "s",
    activeServerId: null, activeServerIp: null, image: null, activeServerFqdn: null, lastActivityAt: 1, state: "ready",
    createdAt: 1, provisionPhase: null, provisionPhaseAt: null, provisionLastError: null,
  };
  await storage.demoUsers.insert(demo);
  await storage.servers.put({ serverDomain: HOST, username: "alice", identityPubKeyHex: stk, registeredAt: 1 });
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database, ACCOUNT_READ_TOKEN_SECRET: "route-secret" };
  return { env, close: () => sqlite.close() };
}

async function mint(env: ControlPlaneEnv, init: { body: unknown }): Promise<string> {
  const r = await tryControlPlane(
    new Request(`${ORIGIN}/api/accounts/alice/read-token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(init.body),
    }),
    env,
  );
  expect(r!.status).toBe(200);
  return ((await r!.json()) as { token: string }).token;
}

function boxMint() {
  const box = { username: "alice", serverDomain: HOST, stkPubHex: stk, issuedAt: Date.now(), nonceHex: hex(crypto.getRandomValues(new Uint8Array(16))) };
  return { body: { box, signature: signBoxReadTokenRequest(box, (m) => ed.sign(m, stkSeed)) } };
}

const get = (env: ControlPlaneEnv, user: string, token?: string) =>
  tryControlPlane(new Request(`${ORIGIN}/api/users/${user}/re-pair`, token ? { headers: { authorization: `Bearer ${token}` } } : {}), env);

describe("GET /api/users/<u>/re-pair is an account read (security report F3)", () => {
  it("refuses an anonymous caller with /pods's 401 and none of the row", async () => {
    const { env, close } = await setup();
    try {
      const anon = await get(env, "alice");
      expect(anon!.status).toBe(401);
      expect(anon!.headers.get("cache-control")).toBe("private, no-store");
      const text = await anon!.text();
      expect(text).not.toContain("aa".repeat(32));
      expect(text).not.toContain(PROOF.newIrkSignature);
      const pods = await tryControlPlane(new Request(`${ORIGIN}/api/users/alice/pods`), env);
      expect(pods!.status).toBe(401);
      expect(JSON.parse(text)).toEqual(await pods!.json());
    } finally {
      close();
    }
  });

  it("refuses a token for another account and a garbage token", async () => {
    const { env, close } = await setup();
    try {
      expect((await get(env, "alice", "not-a-token"))!.status).toBe(401);
      const token = await credentialToken(env, "alice");
      expect((await get(env, "alice", token))!.status).toBe(200);
      expect((await get(env, "bob", token))!.status).toBe(401);
    } finally {
      close();
    }
  });

  it("answers the box's own STK token with the proof the box verifies", async () => {
    const { env, close } = await setup();
    try {
      const r = await get(env, "alice", await mint(env, boxMint()));
      expect(r!.status).toBe(200);
      expect(r!.headers.get("cache-control")).toBe("private, no-store");
      const { pending } = (await r!.json()) as { pending: Record<string, unknown> };
      expect(pending.newIrkPub).toBe("aa".repeat(32));
      expect(pending.proof).toEqual(PROOF);
    } finally {
      close();
    }
  });

  it("answers a credential token with what the clients read", async () => {
    const { env, close } = await setup();
    try {
      const r = await get(env, "alice", await credentialToken(env, "alice"));
      expect(r!.status).toBe(200);
      const { pending } = (await r!.json()) as { pending: Record<string, unknown> };
      for (const k of ["newIrkPub", "oldIrkPub", "initiatedAt", "completesAt", "objectedAt", "vetoedBy"]) expect(pending).toHaveProperty(k);
    } finally {
      close();
    }
  });

  it("refuses a credential's token once the credential leaves the account's state", async () => {
    // `.com` takes a hop only within ±SKEW of its clock (§28.3 step 3): run on the vectors' dates.
    vi.useFakeTimers({ toFake: ["Date"], now: V.fixtures.hops.g2.body.issuedAt });
    const { env, close } = await setup();
    try {
      const token = await credentialToken(env, "alice", { cred: fixtureCredential("admin-phone-2") });
      expect((await get(env, "alice", token))!.status).toBe(200);
      for (const hop of [V.fixtures.hops.g2, V.fixtures.hops.g3]) {
        vi.setSystemTime(hop.body.issuedAt);
        const r = await tryControlPlane(
          new Request(`${ORIGIN}/api/accounts/alice/auth-state`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ hops: [hop] }) }),
          env,
        );
        expect(r!.status).toBe(200);
      }
      expect((await get(env, "alice", token))!.status).toBe(401);
    } finally {
      vi.useRealTimers();
      close();
    }
  });

  it("answers a demo account without a token, as /pods does", async () => {
    const { env, close } = await setup();
    try {
      const r = await get(env, "demo-ann");
      expect(r!.status).toBe(200);
      expect(((await r!.json()) as { pending: { newIrkPub: string } }).pending.newIrkPub).toBe("aa".repeat(32));
    } finally {
      close();
    }
  });
});
