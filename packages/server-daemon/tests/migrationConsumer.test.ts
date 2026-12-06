/**
 * New-box migration consumer (docs/server-migration.md) against a REAL
 * in-memory `.com` — the fake fetch routes straight into the actual
 * control-plane handlers, so the consumer's drive-through exercises the same
 * state machine production hits (attach → pre-seed → freeze wait → final
 * delta → take-over), including the server-side invariant rejections.
 */
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { AuthorityHub, GrantIndex, OperationLedger } from "../src/authority/index.js";
import {
  commandOpId,
  commandVerdict,
  ed,
  recordHash,
  signCommand,
  InMemoryCommandReplayStore,
  type Command,
  type Keypair,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleGetMigration,
  handleGetMigrationAssignment,
  handlePostEpochComplete,
  handlePostMigrationAbort,
  handlePostMigrationAttach,
  handlePostMigrationConfirmReady,
  handlePostMigrationFreeze,
  handlePostMigrationPreSeeded,
  handlePostMigrationStart,
  handlePostMigrationTakeOver,
  type ServerMigrationDeps,
} from "@flagship/control-plane";
import {
  buildMigrationPoller,
  memoryMigrationMarkerStore,
  pollMigrationAwareHandoffConfirm,
  runMigrationConsumer,
  type MigrationRestoreResult,
  type RunMigrationConsumerOptions,
} from "../src/migrationConsumer.js";
import { lifecycleAccount, type LifecycleAccount, type LifecycleCredential } from "../../control-plane/tests/support/lifecycleAccount.js";

const HOST = "home.alice.flagship.services";
const NEW_POD = "attic.alice.flagship.services";
const USERNAME = "alice";
const BASE = "https://com.test";

function makeKey(): Keypair {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
function rand(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

const OLD_SID = "01".repeat(32);
const NEW_SID = "02".repeat(32);

interface World {
  storage: InMemoryStorage;
  oldStk: Keypair;
  newStk: Keypair;
  acct: LifecycleAccount;
  deps: ServerMigrationDeps;
  fetchImpl: typeof fetch;
  /** What the account's state says of its servers (the box's `verifyOrder` and `.com` both read it). */
  head: () => Parameters<typeof commandVerdict>[1]["head"];
  records: Parameters<typeof commandVerdict>[1]["records"];
}

async function setup(): Promise<World> {
  const storage = new InMemoryStorage();
  const oldStk = makeKey();
  const newStk = makeKey();
  await storage.usernames.put({ username: USERNAME, irkPubHex: hex(makeKey().publicKey), claimedAt: 1 });
  await storage.servers.put({ serverDomain: HOST, username: USERNAME, identityPubKeyHex: hex(oldStk.publicKey), registeredAt: 2 });
  await storage.servers.put({ serverDomain: NEW_POD, username: USERNAME, identityPubKeyHex: hex(newStk.publicKey), registeredAt: 3 });
  const acct = lifecycleAccount(Date.now());
  const genesis = acct.genesis as { body: object; records: Array<{ edPub: string; mldsaPub: string }> };
  const servers = [
    { serverId: OLD_SID, domain: HOST, stkEd: hex(oldStk.publicKey) },
    { serverId: NEW_SID, domain: NEW_POD, stkEd: hex(newStk.publicKey) },
  ];
  const head = () => ({ body: { ...genesis.body, servers } as never, stateHash: acct.stateHash });
  const records = Object.fromEntries(genesis.records.map((r) => [recordHash(r as never), { edPub: r.edPub, mldsaPub: r.mldsaPub }]));
  const replay = new InMemoryCommandReplayStore();
  const deps: ServerMigrationDeps = {
    servers: storage.servers,
    usernames: storage.usernames,
    serverMigrations: storage.serverMigrations,
    serverEvictions: storage.serverEvictions,
    account: {
      accountIdOf: async () => acct.accountId,
      state: async () => ({ head: head(), records, freshness: () => "fresh" as const }),
      replay: () => replay,
      deposit: async (body: unknown) => {
        const command = (body as { command: Command }).command;
        const v = commandVerdict(command, { head: head(), records, serverId: command.serverId, now: Date.now(), freshness: () => "fresh" });
        return v.ok ? { status: 200, body: { ok: true } } : { status: 403, body: { ok: false, code: v.code } };
      },
    },
  };

  // A tiny in-proc `.com`: route the consumer's fetches into the REAL handlers.
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const path = url.pathname;
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? (JSON.parse(String(init.body)) as unknown) : undefined;
    const respond = (r: { status: number; body: unknown }) =>
      new Response(JSON.stringify(r.body), { status: r.status });

    let m: RegExpMatchArray | null;
    if ((m = path.match(/^\/api\/server\/([^/]+)\/migration-assignment$/)) && method === "GET") {
      return respond(await handleGetMigrationAssignment(deps, decodeURIComponent(m[1]!)));
    }
    if ((m = path.match(/^\/api\/server\/([^/]+)\/migration$/)) && method === "GET") {
      return respond(await handleGetMigration(deps, decodeURIComponent(m[1]!)));
    }
    if ((m = path.match(/^\/api\/server\/([^/]+)\/migration\/attach$/)) && method === "POST") {
      return respond(await handlePostMigrationAttach(deps, decodeURIComponent(m[1]!), body));
    }
    if ((m = path.match(/^\/api\/server\/([^/]+)\/migration\/pre-seeded$/)) && method === "POST") {
      return respond(await handlePostMigrationPreSeeded(deps, decodeURIComponent(m[1]!), body));
    }
    if ((m = path.match(/^\/api\/server\/([^/]+)\/migration\/take-over$/)) && method === "POST") {
      return respond(await handlePostMigrationTakeOver(deps, decodeURIComponent(m[1]!), body));
    }
    throw new Error(`unrouted ${method} ${path}`);
  }) as typeof fetch;

  return { storage, oldStk, newStk, acct, deps, fetchImpl, head, records };
}

function signed(w: World, op: string, serverId: string, payload: Record<string, unknown>, cred: LifecycleCredential = w.acct.lifecycle): Command {
  const now = Date.now();
  return signCommand(
    {
      v: 1, op, accountId: w.acct.accountId, serverId, signer: cred.id, authVersion: 1, stateHash: w.acct.stateHash,
      payload: { ...payload, opId: commandOpId(now) }, nonce: hex(rand(16)), issuedAt: now, expiresAt: now + 240_000,
    } as Parameters<typeof signCommand>[0],
    cred.edSeed,
    cred.mldsaSeed,
  );
}

/** Phone-side actions driven directly against the handlers. */
async function phoneInitiate(w: World): Promise<void> {
  const res = await handlePostMigrationStart(w.deps, HOST, { command: signed(w, "server.migrate", OLD_SID, { target: NEW_SID }) });
  expect(res.status).toBe(200);
}

async function phoneConfirmReady(w: World): Promise<void> {
  const res = await handlePostMigrationConfirmReady(w.deps, HOST, { command: signed(w, "com.migration-control", "*", { server: OLD_SID, action: "confirm-ready" }) });
  expect(res.status).toBe(200);
}

async function phoneFreeze(w: World): Promise<void> {
  // Q01 P29: the freeze carries the owner's `server.decommission` command; the box lane records the eviction.
  const { recordDecommissionCommand } = await import("@flagship/control-plane");
  const command = { op: "server.decommission", serverId: OLD_SID, issuedAt: Date.now(), payload: { mode: "after-migrate", opId: hex(rand(16)) } };
  const res = await handlePostMigrationFreeze(
    {
      ...w.deps,
      account: {
        ...w.deps.account,
        deposit: async (body: unknown) => {
          await recordDecommissionCommand(w.deps.serverEvictions, (body as { command: never }).command, { domain: HOST, stkEd: hex(w.oldStk.publicKey) });
          return { status: 200, body: { ok: true } };
        },
      },
    },
    HOST,
    { command },
  );
  expect(res.status).toBe(200);
}

async function phoneAbort(w: World): Promise<void> {
  const res = await handlePostMigrationAbort(w.deps, HOST, { command: signed(w, "com.migration-control", "*", { server: OLD_SID, action: "abort" }) });
  expect(res.status).toBe(200);
}

async function oldBoxFlushFinalDelta(w: World): Promise<void> {
  const res = await handlePostEpochComplete(w.deps, HOST, { stk: hex(w.oldStk.publicKey) });
  expect(res.status).toBe(200);
}

function consumerOpts(
  w: World,
  over: Partial<RunMigrationConsumerOptions> & {
    restoreResults?: MigrationRestoreResult[];
    restoreCalls?: Array<{ serverId: string }>;
  } = {},
): RunMigrationConsumerOptions & { restoreCalls: Array<{ serverId: string }> } {
  const restoreCalls = over.restoreCalls ?? [];
  const results = over.restoreResults ?? [];
  return {
    myServerDomain: NEW_POD,
    myStk: w.newStk,
    // What the box's gate does as the named target: judge the command as the old server, and require itself as the target.
    verifyOrder: async (command) => {
      const c = command as Command;
      const v = commandVerdict(command, { head: w.head(), records: w.records, serverId: c.serverId, now: Date.now(), freshness: () => "fresh" });
      if (!v.ok) return { ok: false, reason: v.code };
      if (c.op !== "server.migrate" || (c.payload as { target?: string }).target !== NEW_SID) return { ok: false, reason: "wrong-server" };
      const src = (w.head().body.servers as unknown as Array<{ serverId: string; domain: string }>).find((x) => x.serverId === c.serverId);
      return src ? { ok: true, sourceDomain: src.domain } : { ok: false, reason: "unknown server" };
    },
    controlPlaneBaseUrl: BASE,
    restore: async (args) => {
      restoreCalls.push(args);
      return results.shift() ?? { complete: true };
    },
    markerStore: memoryMigrationMarkerStore(),
    fetchImpl: w.fetchImpl,
    ...over,
    restoreCalls,
  };
}

describe("migration consumer — fresh-box drive-through", () => {
  it("attaches, pre-seeds, waits for the phone, restores the final delta, and takes over", async () => {
    const w = await setup();
    const takeOvers: string[] = [];
    const opts = consumerOpts(w, {
      onTakeOver: ({ serverDomain }) => {
        takeOvers.push(serverDomain);
      },
    });

    // Nothing yet.
    expect((await runMigrationConsumer(opts)).status).toBe("no-assignment");

    await phoneInitiate(w);
    expect((await runMigrationConsumer(opts)).status).toBe("attached");
    // Pre-seed restore runs against the MIGRATING serverId (the old name).
    expect((await runMigrationConsumer(opts)).status).toBe("pre-seeded");
    expect(opts.restoreCalls).toEqual([{ serverId: HOST }]);

    // Phone hasn't confirmed — the consumer just waits, never skips ahead.
    expect(await runMigrationConsumer(opts)).toEqual({ status: "waiting", phase: "pre-seeded" });

    await phoneConfirmReady(w);
    expect(await runMigrationConsumer(opts)).toEqual({ status: "waiting", phase: "ready" });

    await phoneFreeze(w);
    // Frozen but the final delta hasn't landed — still waiting (invariant:
    // never take over on stale data).
    expect(await runMigrationConsumer(opts)).toEqual({ status: "waiting", phase: "freezing" });

    await oldBoxFlushFinalDelta(w);
    expect((await runMigrationConsumer(opts)).status).toBe("taken-over");
    expect(opts.restoreCalls).toHaveLength(2); // pre-seed + final delta
    expect(takeOvers).toEqual([HOST]);

    // Directory rebound to THIS box; the old box's wipe gate is open.
    expect((await w.storage.servers.get(HOST))?.identityPubKeyHex).toBe(hex(w.newStk.publicKey));
    expect(
      (await w.storage.serverEvictions.getEviction(HOST, hex(w.oldStk.publicKey)))?.newAckedAt,
    ).not.toBeNull();

    // Subsequent polls are done, and onTakeOver does not re-fire.
    expect((await runMigrationConsumer(opts)).status).toBe("done");
    expect(takeOvers).toEqual([HOST]);
  });

  async function hubFor() {
    const dir = await mkdtemp(join(tmpdir(), "mig-op-"));
    const idx = new GrantIndex(join(dir, "grants.json"));
    await idx.load();
    await idx.issue({ id: "root", kind: "owner-session", issuer: "account", subject: "account", accountGeneration: 1, audience: "box", capability: "owner", policyRevision: 1, issuedAt: Date.now() });
    const ledger = new OperationLedger(join(dir, "ops.json"), {
      grantsLive: (ids, at) => ids.every((i) => idx.isLive(i, at)),
      currentRevision: () => 0,
      verifyApproval: () => false,
    });
    await ledger.load();
    return new AuthorityHub(idx, ledger);
  }

  it("records the take-over as an applied operation", async () => {
    const w = await setup();
    const hub = await hubFor();
    const opts = consumerOpts(w, { operations: { hub, grantDeps: ["root"] } });
    await phoneInitiate(w);
    await runMigrationConsumer(opts);
    await runMigrationConsumer(opts);
    await phoneConfirmReady(w);
    await phoneFreeze(w);
    await oldBoxFlushFinalDelta(w);
    expect((await runMigrationConsumer(opts)).status).toBe("taken-over");
    const ops = hub.ops.list({ kind: "server-migration" });
    expect(ops).toHaveLength(1);
    expect(ops[0]?.state).toBe("applied");
  });

  it("does not take over once the owner's grant is revoked", async () => {
    const w = await setup();
    const hub = await hubFor();
    const takeOvers: string[] = [];
    const opts = consumerOpts(w, { operations: { hub, grantDeps: ["root"] }, onTakeOver: ({ serverDomain }) => void takeOvers.push(serverDomain) });
    await phoneInitiate(w);
    await runMigrationConsumer(opts);
    await runMigrationConsumer(opts);
    await phoneConfirmReady(w);
    await phoneFreeze(w);
    await oldBoxFlushFinalDelta(w);
    await hub.revoke("root", "signed out");
    expect((await runMigrationConsumer(opts)).status).toBe("error");
    expect(takeOvers).toEqual([]);
    expect((await w.storage.servers.get(HOST))?.identityPubKeyHex).not.toBe(hex(w.newStk.publicKey));
  });

  it("an incomplete restore reports 'restoring' and never acks pre-seeded", async () => {
    const w = await setup();
    const opts = consumerOpts(w, {
      restoreResults: [{ complete: false, detail: "2 of 9 chunks missing" }, { complete: true }],
    });
    await phoneInitiate(w);
    expect((await runMigrationConsumer(opts)).status).toBe("attached");
    expect(await runMigrationConsumer(opts)).toMatchObject({ status: "restoring" });
    // .com still shows provisioned — no ack went out.
    expect((await handleGetMigration(w.deps, HOST)).body).toMatchObject({ phase: "provisioned" });
    expect((await runMigrationConsumer(opts)).status).toBe("pre-seeded");
  });

  it("resumes idempotently after a crash mid-phase (fresh marker store, same .com state)", async () => {
    const w = await setup();
    const opts1 = consumerOpts(w);
    await phoneInitiate(w);
    expect((await runMigrationConsumer(opts1)).status).toBe("attached");
    expect((await runMigrationConsumer(opts1)).status).toBe("pre-seeded");

    // "Crash": a brand-new consumer with an EMPTY marker store. The .com phase
    // is authoritative — it re-discovers via the assignment read and continues
    // without re-attaching or double-acking.
    const opts2 = consumerOpts(w);
    expect(await runMigrationConsumer(opts2)).toEqual({ status: "waiting", phase: "pre-seeded" });

    await phoneConfirmReady(w);
    await phoneFreeze(w);
    await oldBoxFlushFinalDelta(w);
    expect((await runMigrationConsumer(opts2)).status).toBe("taken-over");

    // Crash AFTER the take-over ack: another fresh consumer discovers the
    // taken-over session and fires its own re-home hook exactly once.
    const takeOvers: string[] = [];
    const opts3 = consumerOpts(w, { onTakeOver: ({ serverDomain }) => void takeOvers.push(serverDomain) });
    expect((await runMigrationConsumer(opts3)).status).toBe("done");
    expect(takeOvers).toEqual([HOST]);
    expect((await runMigrationConsumer(opts3)).status).toBe("done");
    expect(takeOvers).toEqual([HOST]);
  });

  it("stands down on an aborted session and never takes over after it", async () => {
    const w = await setup();
    const opts = consumerOpts(w);
    await phoneInitiate(w);
    expect((await runMigrationConsumer(opts)).status).toBe("attached");
    await phoneAbort(w);
    expect((await runMigrationConsumer(opts)).status).toBe("aborted");
    // Old box still authoritative.
    expect((await w.storage.servers.get(HOST))?.identityPubKeyHex).toBe(hex(w.oldStk.publicKey));
  });

  it("REJECTS a session whose order is not a valid owner command (.com is not a trust anchor)", async () => {
    const w = await setup();
    // Forge: a session row .com could have invented, its command signed by a credential the account never listed.
    const forged = signed(w, "server.migrate", OLD_SID, { target: NEW_SID }, w.acct.stranger);
    await w.storage.serverMigrations.putSession({
      serverDomain: HOST,
      username: USERNAME,
      oldStkPubHex: hex(w.oldStk.publicKey),
      orderJson: JSON.stringify(forged),
      orderSignatureHex: forged.sig?.ed ?? "",
      disposition: "wipe-after-handoff",
      phase: "initiated",
      initiatedAt: Date.now(),
      newServerDomain: NEW_POD,
      newStkPubHex: null,
      attachedAt: null,
      preSeededAt: null,
      readyAt: null,
      freezeAt: null,
      takenOverAt: null,
      abortedAt: null,
    });
    const opts = consumerOpts(w);
    const out = await runMigrationConsumer(opts);
    expect(out.status).toBe("rejected");
    expect(opts.restoreCalls).toHaveLength(0);
  });

  it("REJECTS a command that names another target, and later polls compare the verified digest, not the moving head", async () => {
    const w = await setup();
    const other = signed(w, "server.migrate", OLD_SID, { target: OLD_SID });
    await w.storage.serverMigrations.putSession({
      serverDomain: HOST, username: USERNAME, oldStkPubHex: hex(w.oldStk.publicKey), orderJson: JSON.stringify(other), orderSignatureHex: other.sig?.ed ?? "",
      disposition: "wipe-after-handoff", phase: "initiated", initiatedAt: Date.now(), newServerDomain: NEW_POD, newStkPubHex: null,
      attachedAt: null, preSeededAt: null, readyAt: null, freezeAt: null, takenOverAt: null, abortedAt: null,
    });
    expect((await runMigrationConsumer(consumerOpts(w))).status).toBe("rejected");
    // Once attached, the marker holds the digest of what was verified; a swapped order is refused without a new judgement.
    const w2 = await setup();
    await phoneInitiate(w2);
    const marker = memoryMigrationMarkerStore();
    const opts = consumerOpts(w2, { markerStore: marker });
    expect((await runMigrationConsumer(opts)).status).toBe("attached");
    const saved = await marker.load();
    expect(saved?.orderDigest).toMatch(/^[0-9a-f]{64}$/);
    await marker.save({ ...saved!, orderDigest: "00".repeat(32) });
    expect((await runMigrationConsumer(opts)).status).toBe("rejected");
  });

  it("stands down when ANOTHER box is attached (not-mine)", async () => {
    const w = await setup();
    await phoneInitiate(w);
    // The session names this pod as its target; only a stale attach by another key could say otherwise.
    await w.storage.serverMigrations.attachNewBox(HOST, NEW_POD, hex(makeKey().publicKey), Date.now());
    const out = await runMigrationConsumer(consumerOpts(w));
    expect(out.status).toBe("not-mine");
  });

  it("a pod the session does not name never sees it", async () => {
    const w = await setup();
    await phoneInitiate(w);
    const second = makeKey();
    await w.storage.servers.put({ serverDomain: "shed.alice.flagship.services", username: USERNAME, identityPubKeyHex: hex(second.publicKey), registeredAt: 4 });
    const out = await runMigrationConsumer(consumerOpts(w, { myServerDomain: "shed.alice.flagship.services", myStk: second }));
    expect(out.status).toBe("no-assignment");
  });

  it("the poller stops itself on a terminal outcome", async () => {
    const w = await setup();
    await phoneInitiate(w);
    const opts = consumerOpts(w);
    expect((await runMigrationConsumer(opts)).status).toBe("attached");
    await phoneAbort(w);
    const poller = buildMigrationPoller(opts);
    const out = await poller.pollOnce();
    expect(out.status).toBe("aborted");
    poller.start(); // must be inert after the terminal outcome
    poller.stop();
  });
});

describe("old-box migration-aware handoff confirm", () => {
  function confirmArgs(w: World, over: Partial<Parameters<typeof pollMigrationAwareHandoffConfirm>[0]> = {}) {
    return {
      serverDomain: HOST,
      myStkHex: hex(w.oldStk.publicKey),
      controlPlaneBaseUrl: BASE,
      maxAttempts: 3,
      intervalMs: 1,
      fallback: async () => false,
      fetchImpl: w.fetchImpl,
      sleep: async () => {},
      ...over,
    };
  }

  it("confirms ONLY on taken-over", async () => {
    const w = await setup();
    await phoneInitiate(w);
    // Session exists but is nowhere near take-over → budget exhausts → false.
    expect(await pollMigrationAwareHandoffConfirm(confirmArgs(w))).toBe(false);

    // Drive to taken-over via the consumer.
    const opts = consumerOpts(w);
    await runMigrationConsumer(opts); // attach
    await runMigrationConsumer(opts); // pre-seed
    await phoneConfirmReady(w);
    await phoneFreeze(w);
    await oldBoxFlushFinalDelta(w);
    await runMigrationConsumer(opts); // take-over
    expect(await pollMigrationAwareHandoffConfirm(confirmArgs(w))).toBe(true);
  });

  it("denies immediately on an aborted migration (data preserved)", async () => {
    const w = await setup();
    await phoneInitiate(w);
    await phoneAbort(w);
    expect(await pollMigrationAwareHandoffConfirm(confirmArgs(w, { maxAttempts: 100 }))).toBe(false);
  });

  it("falls back to the replacement heuristic when no migration session exists", async () => {
    const w = await setup();
    let fellBack = false;
    expect(
      await pollMigrationAwareHandoffConfirm(
        confirmArgs(w, {
          fallback: async () => {
            fellBack = true;
            return true;
          },
        }),
      ),
    ).toBe(true);
    expect(fellBack).toBe(true);
  });
});
