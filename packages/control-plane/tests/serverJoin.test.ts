/**
 * The reserved server slot at `.com` (pq-suites.md §28.12): two machines presenting one recipe yield exactly one
 * accepted enrolment, even when both post at once; only the registered box may fill; a revoked slot cannot be filled.
 * The state rules refuse the second fill by themselves, `.com`'s compare-and-set only decides which one lands.
 */
import { afterAll, describe, expect, it } from "vitest";
import {
  applyServerJoin,
  buildServerJoinHop,
  deriveJoinKey,
  founderGenesis,
  generateCredentialSecrets,
  hybridSealKeygen,
  hybridSign,
  hybridSigKeygen,
  pqKeyId,
  reserveJoinSlots,
  signAuthStateBody,
  slotsChange,
  unlockModeChange,
  verifyHop,
  withoutJoinSlot,
  type AuthHop,
  type AuthServerEntry,
  type AuthState,
  type CredentialSecrets,
} from "@flagship/protocol";
import { D1AuthStateStorage, InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handlePostAuthState, loadAuthHead, storeGenesis, type AuthStateServiceDeps } from "../src/authStateService.js";

const NOW = Date.UTC(2026, 11, 6);
const handles: SqliteD1[] = [];
afterAll(() => handles.splice(0).forEach((h) => h.close?.()));

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

interface Box {
  entry: AuthServerEntry;
  sign: (m: Uint8Array) => Uint8Array;
}

function box(domain: string, unlockMode: "approve" | "lease" = "approve"): Box {
  const stk = hybridSigKeygen(rand(32), rand(32));
  const bootKey = hybridSigKeygen(rand(32), rand(32));
  return {
    sign: (m) => hybridSign(stk.secretKey, "flagship/server-join/v1", m),
    entry: {
      serverId: hex(pqKeyId(0x0002, stk.publicKey)),
      domain,
      stkEd: hex(stk.publicKey.subarray(0, 32)),
      stkMldsa: hex(stk.publicKey.subarray(32)),
      bootKeyId: hex(pqKeyId(0x0002, bootKey.publicKey)),
      boxKemId: hex(pqKeyId(0x0001, hybridSealKeygen(rand(32)).publicKey)),
      custody: "software",
      unlockMode,
    },
  };
}

const DOMAIN = "home.harry.flagship.services";

async function account(store: AuthStateStorage, registered: Map<string, string>) {
  const accountId = hex(rand(16));
  const founder = generateCredentialSecrets("phone") as Required<CredentialSecrets>;
  const g = founderGenesis({ accountId, personId: hex(rand(16)), umk: rand(32), founder, issuedAt: NOW });
  const deps: AuthStateServiceDeps = {
    store,
    replay: () => {
      throw new Error("no commands here");
    },
    now: () => NOW + 60_000,
    registeredServer: async (domain) => {
      const stk = registered.get(domain);
      return stk ? { username: "harry", identityPubKeyHex: stk } : undefined;
    },
  };
  expect((await storeGenesis(deps, "harry", g.hop)).ok).toBe(true);
  const head = async (): Promise<AuthState> => (await loadAuthHead(store, accountId))!;
  const post = (hop: AuthHop) => handlePostAuthState(deps, accountId, { hops: [hop] });
  const signer = { credId: g.credId, secrets: founder };
  const secret = rand(32);
  const reserve = async (unlockMode: "approve" | "lease" = "approve") => {
    const h = await head();
    const slots = reserveJoinSlots(h.body, { domain: DOMAIN, enrolKey: deriveJoinKey(secret).pub, expiresAt: NOW + 3_600_000, unlockMode, signer: g.credId }, NOW + 1000);
    expect((await post(slotsChange(h, slots, signer, NOW + 1000))).status).toBe(200);
  };
  return { accountId, deps, head, post, signer, secret, reserve, credId: g.credId };
}

const fill = async (h: AuthState, b: Box, secret: Uint8Array) => buildServerJoinHop(h.body, b.entry, secret, b.sign, NOW + 2000);

const adapters: Array<[string, () => AuthStateStorage]> = [
  ["InMemory", () => new InMemoryAuthStateStorage()],
  [
    "D1",
    () => {
      const s = createSqliteD1();
      handles.push(s);
      return new D1AuthStateStorage(s);
    },
  ],
];

describe.each(adapters)("the server join at .com (%s)", (_name, make) => {
  it("takes the registered box's join and commits its exact keys, with the unattended lease grant", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve("lease");
    const b = box(DOMAIN, "lease");
    registered.set(DOMAIN, b.entry.stkEd);
    expect((await a.post(await fill(await a.head(), b, a.secret))).status).toBe(200);
    const h = await a.head();
    expect(h.body.servers).toEqual([b.entry]);
    expect(h.body.slots).toBeUndefined();
    expect(h.body.credentials[0]!.permissions).toContain(`lease:${b.entry.serverId}`);
  });

  it("lets exactly one of two machines with the same recipe in, posting at once, and never the other later", async () => {
    for (let round = 0; round < 5; round++) {
      const registered = new Map<string, string>();
      const a = await account(make(), registered);
      await a.reserve();
      const one = box(DOMAIN);
      const two = box(DOMAIN);
      const h = await a.head();
      const hops = [await fill(h, one, a.secret), await fill(h, two, a.secret)];
      // A registry that would admit both: only the state rules and the compare-and-set stand between them.
      const both = new Map([[one.entry.stkEd, one], [two.entry.stkEd, two]]);
      let turn = 0;
      a.deps.registeredServer = async () => ({ username: "harry", identityPubKeyHex: [...both.keys()][turn++ % 2]! });
      const res = await Promise.all(hops.map((hop) => a.post(hop)));
      expect(res.map((r) => r.status).sort()).toEqual([200, 409]);
      const after = await a.head();
      expect(after.body.servers).toHaveLength(1);
      expect(after.body.slots).toBeUndefined();
      const loser = after.body.servers[0]!.serverId === one.entry.serverId ? two : one;
      // Rebuilt on the new head, the second machine has nothing to fill: the box's builder and the verifier both say so.
      await expect(fill(after, loser, a.secret)).rejects.toThrow("slot-unavailable");
      const forged = (() => {
        const prev = { ...after.body, slots: h.body.slots };
        const body = applyServerJoin(prev, loser.entry, NOW + 3000);
        return { ...body, version: after.body.version + 1, prevHash: after.stateHash };
      })();
      const stale = { body: forged, sigs: hops[0]!.sigs, records: [] } as AuthHop;
      const v = verifyHop(after, stale, undefined, NOW + 4000);
      expect(v.ok ? "ok" : v.code).toBe("slot-unavailable");
      expect((await a.post(stale)).status).toBe(409);
      expect((await a.head()).stateHash).toBe(after.stateHash);
    }
  });

  it("refuses a box that did not register the name with that key", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve();
    const mine = box(DOMAIN);
    const thief = box(DOMAIN);
    registered.set(DOMAIN, mine.entry.stkEd);
    const r = await a.post(await fill(await a.head(), thief, a.secret));
    expect([r.status, (r.body as { code: string }).code]).toEqual([403, "server-not-registered"]);
    a.deps.registeredServer = undefined;
    expect((await a.post(await fill(await a.head(), mine, a.secret))).status).toBe(403);
    expect((await a.head()).body.servers).toEqual([]);
  });

  it("refuses a fill after the admin revoked the slot", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve();
    const b = box(DOMAIN);
    registered.set(DOMAIN, b.entry.stkEd);
    const early = await fill(await a.head(), b, a.secret);
    const h = await a.head();
    expect((await a.post(slotsChange(h, withoutJoinSlot(h.body, DOMAIN)!.slots, a.signer, NOW + 5000))).status).toBe(200);
    expect((await a.post(early)).status).toBe(409);
    await expect(fill(await a.head(), b, a.secret)).rejects.toThrow("slot-unavailable");
  });

  it("refuses another recipe's key for the slot", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve();
    await expect(fill(await a.head(), box(DOMAIN), rand(32))).rejects.toThrow("slot-unavailable");
  });
  it("the kill switch is a change: the server goes to approve, no credential keeps its lease, and .com drops its stored leases", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve("lease");
    const b = box(DOMAIN, "lease");
    registered.set(DOMAIN, b.entry.stkEd);
    expect((await a.post(await fill(await a.head(), b, a.secret))).status).toBe(200);
    const dropped: string[][] = [];
    a.deps.dropLeases = async (_acct, ids) => void dropped.push([...ids]);
    const h = await a.head();
    expect((await a.post(unlockModeChange(h, b.entry.serverId, "approve", a.signer, NOW + 6000))).status).toBe(200);
    const after = await a.head();
    expect(after.body.servers[0]!.unlockMode).toBe("approve");
    expect(after.body.credentials[0]!.permissions).not.toContain(`lease:${b.entry.serverId}`);
    expect(dropped).toEqual([[b.entry.serverId]]);
    // Back on: an admin's consent, and only then.
    expect((await a.post(unlockModeChange(after, b.entry.serverId, "lease", a.signer, NOW + 7000))).status).toBe(200);
    expect(dropped).toEqual([[b.entry.serverId]]);
  });

  it("a change cannot add a server or touch a server's keys", async () => {
    const registered = new Map<string, string>();
    const a = await account(make(), registered);
    await a.reserve();
    const b = box(DOMAIN);
    registered.set(DOMAIN, b.entry.stkEd);
    expect((await a.post(await fill(await a.head(), b, a.secret))).status).toBe(200);
    const h = await a.head();
    const stranger = box("other.harry.flagship.services");
    const change = (servers: AuthServerEntry[]): AuthHop => {
      const hop = unlockModeChange(h, b.entry.serverId, "lease", a.signer, NOW + 8000);
      // Re-sign a body with the doctored server list.
      const body = { ...hop.body, servers };
      const secret = new Uint8Array([...a.signer.secrets.edSeed, ...a.signer.secrets.mldsaSeed]);
      return { body, sigs: [signAuthStateBody(body, "credential", secret, { cred: a.signer.credId })], records: [] };
    };
    const added = change([...h.body.servers, stranger.entry].map((s) => ({ ...s, unlockMode: "lease" as const })).sort((x, y) => (x.serverId < y.serverId ? -1 : 1)));
    expect((await a.post(added)).status).toBeGreaterThanOrEqual(400);
    expect((await a.head()).stateHash).toBe(h.stateHash);
  });
});
