/**
 * The authorization-state routes (pq-suites.md §28, §29.5; Q01 P04) over a real D1-over-sqlite binding: the head is
 * public, the chain needs a credential read token, hops are verified on intake (a forged state, a withheld signature
 * and an account-key-signed hop are refused), and the account key (IRK) can no longer mint a read token.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1AuthStateStorage, D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { ACCOUNT_READ_TOKEN_LABEL, InMemoryCommandReplayStore, deriveIRK, signDeviceEndpointClaim } from "@flagship/protocol";
import { FIXTURE_ACCOUNT_ID, fixtureCommand, seedCredentialAccount } from "../../../packages/control-plane/tests/support/credentialAccount.js";
import { handlePostAuthState, storeGenesis } from "../../../packages/control-plane/src/authStateService.js";
import { HttpAuthStateSource } from "../../../packages/server-daemon/src/authState/source.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const ORIGIN = "https://flagshipserver.com";
const irk = deriveIRK({ seed: new Uint8Array(32).fill(5) });
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

async function setup(initialChain?: Array<{body: {issuedAt: number; accountId: string}}>) {
  const sqlite = createSqliteD1();
  const db = sqlite as unknown as D1Database;
  await new D1Storage(db).usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1 });
  if (initialChain?.length) {
    let now = initialChain[0]!.body.issuedAt;
    const deps = {store: new D1AuthStateStorage(db), replay: () => new InMemoryCommandReplayStore(), now: () => now};
    const initialized = await storeGenesis(deps, "alice", initialChain[0]);
    if (!initialized.ok) throw new Error(initialized.code);
    // Arrange the verified history from the migration fixture; recovery enrollment is tested separately.
    for (const hop of initialChain.slice(1)) {
      now = hop.body.issuedAt;
      const result = await handlePostAuthState(deps, hop.body.accountId, {hops: [hop]});
      if (result.status !== 200) throw new Error(JSON.stringify(result.body));
    }
  } else await seedCredentialAccount(new D1AuthStateStorage(db), "alice");
  const env: ControlPlaneEnv = { DB: db, ACCOUNT_READ_TOKEN_SECRET: "route-secret" };
  const call = (path: string, init?: { method?: string; body?: unknown; token?: string }) =>
    tryControlPlane(
      new Request(`${ORIGIN}${path}`, {
        method: init?.method ?? (init?.body === undefined ? "GET" : "POST"),
        headers: { "content-type": "application/json", ...(init?.token ? { authorization: `Bearer ${init.token}` } : {}) },
        ...(init?.body === undefined ? {} : { body: JSON.stringify(init.body) }),
      }),
      env,
    );
  return { call, env, close: () => sqlite.close() };
}

/** `.com` takes a hop only within ±SKEW of its clock (§28.3 step 3): run at the vectors' g2 time. */
const atG2 = () => vi.useFakeTimers({ toFake: ["Date"], now: V.fixtures.hops.g2.body.issuedAt });

describe("authorization-state routes", () => {
  afterEach(() => vi.useRealTimers());
  it("serves the head publicly, the chain only with a credential's read token", async () => {
    const { call, close } = await setup();
    try {
      const head = (await call(`/api/accounts/alice/auth-state/head`))!;
      expect(head.status).toBe(200);
      expect(await head.json()).toMatchObject({ accountId: FIXTURE_ACCOUNT_ID, version: 1 });
      expect((await call(`/api/accounts/alice/auth-state`))!.status).toBe(401);
      const minted = (await call(`/api/accounts/alice/read-token`, { body: { command: fixtureCommand("com.read-token", { scope: "account" }) } }))!;
      expect(minted.status).toBe(200);
      const { token } = (await minted.json()) as { token: string };
      const chain = (await call(`/api/accounts/${FIXTURE_ACCOUNT_ID}/auth-state`, { token }))!;
      expect(chain.status).toBe(200);
      expect(((await chain.json()) as { hops: unknown[] }).hops).toHaveLength(1);
      expect((await call(`/api/accounts/nobody/auth-state/head`))!.status).toBe(404);
    } finally {
      close();
    }
  });

  it("refuses a forged state, a withheld signature and an account-key-signed request", async () => {
    atG2();
    const { call, close } = await setup();
    try {
      const forged = clone(V.fixtures.hops.g2);
      forged.body.recoveryDelaySec = 60;
      expect((await call(`/api/accounts/alice/auth-state`, { body: { hops: [forged] } }))!.status).toBeGreaterThanOrEqual(400);
      const withheld = clone(V.fixtures.hops.g2);
      withheld.sigs = withheld.sigs.map((s: Record<string, string>) => ({ ...s, mldsa: "" }));
      expect((await call(`/api/accounts/alice/auth-state`, { body: { hops: [withheld] } }))!.status).toBeGreaterThanOrEqual(400);

      const now = Date.now();
      const claim = { username: "alice", endpointLabel: ACCOUNT_READ_TOKEN_LABEL, phoneIrkPub: irk.publicKey, issuedAt: now, expiresAt: now + 60_000, nonce: new Uint8Array(32).fill(3) };
      const irkMint = (await call(`/api/accounts/alice/read-token`, {
        body: { auth: { ...claim, phoneIrkPub: hex(claim.phoneIrkPub), nonce: hex(claim.nonce) }, authSignature: hex(signDeviceEndpointClaim(claim, irk)) },
      }))!;
      expect(irkMint.status).toBe(403);
      expect((await call(`/api/secret-requests`, { body: { auth: { username: "alice" }, authSignature: "00".repeat(64) } }))!.status).toBe(401);

      expect((await call(`/api/accounts/alice/auth-state`, { body: { hops: [V.fixtures.hops.g2] } }))!.status).toBe(200);
      expect(await (await call(`/api/accounts/alice/auth-state/head`))!.json()).toMatchObject({ version: 2 });
    } finally {
      close();
    }
  });

  it("routes credential UMK staging independently of device delivery reads", async () => {
    const vectors = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/umk-migration/vectors.json", import.meta.url), "utf8"));
    const stage = vectors.cases.find((c: {name: string}) => c.name === "stage-compromise");
    const [g1, g2] = stage.input.chain;
    const {call, close} = await setup([g1, g2]);
    try {
      vi.useFakeTimers({toFake: ["Date"], now: stage.output.hop.body.issuedAt});
      const body = {hop: stage.output.hop, umkSeals: stage.output.umkSeals, deliveries: stage.output.deliveries, compromise: true};
      const response = await call(`/api/accounts/${vectors.fixtures.accountId}/umk-rotation`, {body});
      expect(response?.status).toBe(200);
      expect(await response!.json()).toMatchObject({migrationId: expect.any(String), stateHash: expect.any(String)});
      expect((await call(`/api/accounts/${vectors.fixtures.accountId}/devices/${"ab".repeat(32)}/umk-rotation`))?.status).toBe(403);
    } finally { close(); }
  });

  it("no longer serves the device-grant, device-admit or account pq-key-binding writes", async () => {
    const { call, close } = await setup();
    try {
      for (const path of ["/api/users/alice/device-grants", "/api/users/alice/device-grants/revoke", "/api/users/alice/devices/admit", "/api/accounts/alice/pq-key-bindings"]) {
        const r = await call(path, { body: {} });
        expect(r === null || r.status >= 400, path).toBe(true);
      }
    } finally {
      close();
    }
  });

  it("answers the box's auth-state source (P05) in the shapes it reads", async () => {
    atG2();
    const { call, env, close } = await setup();
    try {
      expect((await call(`/api/accounts/alice/auth-state`, { body: { hops: [V.fixtures.hops.g2] } }))!.status).toBe(200);
      const minted = (await call(`/api/accounts/alice/read-token`, {
        body: { command: fixtureCommand("com.read-token", { scope: "account" }, { authVersion: 2, stateHash: V.fixtures.stateHashes.g2 }) },
      }))!;
      const { token } = (await minted.json()) as { token: string };
      const source = new HttpAuthStateSource({
        controlOrigin: ORIGIN,
        authorization: async () => token,
        fetchImpl: (async (input: RequestInfo | URL, init?: RequestInit) =>
          (await tryControlPlane(new Request(input, init), env)) ?? new Response(null, { status: 404 })) as typeof fetch,
      });
      expect(await source.head(FIXTURE_ACCOUNT_ID)).toMatchObject({ version: 2, stateHash: V.fixtures.stateHashes.g2 });
      const from1 = await source.chain(FIXTURE_ACCOUNT_ID, 1);
      expect(from1.head).toMatchObject({ version: 2, stateHash: V.fixtures.stateHashes.g2 });
      expect((from1.entries as Array<{ body: { version: number } }>).map((h) => h.body.version)).toEqual([1, 2]);
      const from2 = await source.chain(FIXTURE_ACCOUNT_ID, 2);
      expect((from2.entries as Array<{ body: { version: number } }>).map((h) => h.body.version)).toEqual([2]);
      expect(from2.recovery ?? null).toBeNull();
      expect((await call(`/api/accounts/alice/checkpoint`))?.status ?? 404).toBe(404);
      expect((await call(`/api/accounts/alice/recovery-pending`))!.status).toBe(401);
    } finally {
      close();
    }
  });
});
