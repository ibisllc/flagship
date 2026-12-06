/**
 * Server-migration orchestration handlers (docs/server-migration.md).
 *
 * Covers: the full happy-path phase walk; the server-side invariants (take-over
 * rejected before freeze / before the final-delta barrier; wipe-confirm —
 * markNewAcked — set ONLY by take-over; abort allowed at every pre-take-over
 * phase and REJECTED after; abort keeps the old box authoritative, deleting an
 * unconsumed eviction); the auth model (the owner's `server.migrate` and
 * `com.migration-control` commands: forged / non-lifecycle / wrong-account /
 * foreign-target / stale-instance commands rejected); and the new-box attach
 * checks (same account, directory-bound STK, named target, single box).
 */
import { describe, expect, it } from "vitest";
import {
  commandOpId,
  commandVerdict,
  ed,
  recordHash,
  InMemoryCommandReplayStore,
  signCommand,
  signServerMigrationAck,
  signServerMigrationAttach,
  type Command,
  type CommandReplayStore,
  type Keypair,
  type ServerMigrationAck,
  type ServerMigrationAttach,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handlePostEpochComplete, handlePostAckOld, recordDecommissionCommand } from "../src/serverDecommission.js";
import {
  handleGetMigration,
  handleGetMigrationAssignment,
  handlePostMigrationAbort,
  handlePostMigrationAttach,
  handlePostMigrationConfirmReady,
  handlePostMigrationFreeze,
  handlePostMigrationPreSeeded,
  handlePostMigrationStart,
  handlePostMigrationTakeOver,
  type ServerMigrationDeps,
} from "../src/serverMigration.js";
import { lifecycleAccount, type LifecycleAccount, type LifecycleCredential } from "./support/lifecycleAccount.js";

const HOST = "home.alice.flagship.services";
const NEW_POD = "attic.alice.flagship.services";
const USERNAME = "alice";
const OLD_SID = "01".repeat(32);
const NEW_SID = "02".repeat(32);
const SID = OLD_SID;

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

interface World {
  storage: InMemoryStorage;
  oldStk: Keypair;    // the migrating (old) box's registered identity
  newStk: Keypair;    // the new box's registered identity
  acct: LifecycleAccount;
  replay: CommandReplayStore;
  /** The servers the account's state lists. */
  servers: Array<{ serverId: string; domain: string; stkEd: string }>;
  deposited: Command[];
}

async function setup(opts?: { skipNewPod?: boolean; staleHeadKey?: boolean }): Promise<World> {
  const storage = new InMemoryStorage();
  const oldStk = makeKey();
  const newStk = makeKey();
  await storage.usernames.put({ username: USERNAME, irkPubHex: hex(makeKey().publicKey), claimedAt: 1 });
  await storage.servers.put({ serverDomain: HOST, username: USERNAME, identityPubKeyHex: hex(oldStk.publicKey), registeredAt: 2 });
  if (!opts?.skipNewPod) {
    await storage.servers.put({ serverDomain: NEW_POD, username: USERNAME, identityPubKeyHex: hex(newStk.publicKey), registeredAt: 3 });
  }
  const acct = lifecycleAccount(Date.now());
  const servers = [
    { serverId: OLD_SID, domain: HOST, stkEd: opts?.staleHeadKey ? hex(makeKey().publicKey) : hex(oldStk.publicKey) },
    { serverId: NEW_SID, domain: NEW_POD, stkEd: hex(newStk.publicKey) },
  ];
  return { storage, oldStk, newStk, acct, replay: new InMemoryCommandReplayStore(), servers, deposited: [] };
}

function deps(w: World): ServerMigrationDeps {
  const genesis = w.acct.genesis as { body: { servers: unknown[] }; records: Array<{ edPub: string; mldsaPub: string }> };
  const records = Object.fromEntries(genesis.records.map((r) => [recordHash(r as never), { edPub: r.edPub, mldsaPub: r.mldsaPub }]));
  return {
    servers: w.storage.servers,
    usernames: w.storage.usernames,
    serverMigrations: w.storage.serverMigrations,
    serverEvictions: w.storage.serverEvictions,
    account: {
      accountIdOf: async () => w.acct.accountId,
      state: async () => ({
        head: { body: { ...(genesis.body as object), servers: w.servers } as never, stateHash: w.acct.stateHash },
        records,
        freshness: () => "fresh" as const,
      }),
      replay: () => w.replay,
      // The lane checks the signer on `.com`'s head (steps 1-7 and 9), as handlePostBoxCommand does.
      deposit: async (body: unknown) => {
        const command = (body as { command: Command }).command;
        const v = commandVerdict(command, {
          head: { body: { ...(genesis.body as object), servers: w.servers } as never, stateHash: w.acct.stateHash },
          records,
          serverId: command.serverId,
          now: Date.now(),
          freshness: () => "fresh",
        });
        if (!v.ok) return { status: 403, body: { ok: false, code: v.code } };
        w.deposited.push(command);
        return { status: 200, body: { ok: true } };
      },
    },
  };
}

/** Q01 P29: the freeze hands its `server.decommission` command to the box lane (here: records the eviction). */
function freezeDeps(w: World): ServerMigrationDeps {
  const d = deps(w);
  return {
    ...d,
    account: {
      ...d.account,
      deposit: async (body: unknown) => {
        await recordDecommissionCommand(w.storage.serverEvictions, (body as { command: Command }).command, { domain: HOST, stkEd: hex(w.oldStk.publicKey) });
        return { status: 200, body: { ok: true } };
      },
    },
  };
}

function commandOf(w: World, op: string, serverId: string, payload: Record<string, unknown>, over: { cred?: LifecycleCredential; accountId?: string; stateHash?: string; nonce?: string } = {}): Command {
  const now = Date.now();
  const cred = over.cred ?? w.acct.lifecycle;
  return signCommand(
    {
      v: 1,
      op,
      accountId: over.accountId ?? w.acct.accountId,
      serverId,
      signer: cred.id,
      authVersion: 1,
      stateHash: over.stateHash ?? w.acct.stateHash,
      payload: { ...payload, opId: commandOpId(now) },
      nonce: over.nonce ?? hex(rand(16)),
      issuedAt: now,
      expiresAt: now + 240_000,
    } as Parameters<typeof signCommand>[0],
    cred.edSeed,
    cred.mldsaSeed,
  );
}

function startBody(w: World, over: { target?: string; cred?: LifecycleCredential; accountId?: string; serverId?: string } = {}) {
  return { command: commandOf(w, "server.migrate", over.serverId ?? OLD_SID, { target: over.target ?? NEW_SID }, { ...(over.cred ? { cred: over.cred } : {}), ...(over.accountId ? { accountId: over.accountId } : {}) }) };
}

function attachBody(w: World, over?: Partial<ServerMigrationAttach> & { signWith?: Keypair }) {
  const attach: ServerMigrationAttach = {
    serverDomain: over?.serverDomain ?? HOST,
    newServerDomain: over?.newServerDomain ?? NEW_POD,
    newStkPubHex: over?.newStkPubHex ?? hex(w.newStk.publicKey),
    issuedAt: over?.issuedAt ?? Date.now(),
  };
  const sig = signServerMigrationAttach(attach, over?.signWith ?? w.newStk);
  return { attach, signatureHex: hex(sig) };
}

function ackBody(w: World, phase: ServerMigrationAck["phase"], over?: Partial<ServerMigrationAck> & { signWith?: Keypair }) {
  const ack: ServerMigrationAck = {
    serverDomain: over?.serverDomain ?? HOST,
    stkPubHex: over?.stkPubHex ?? hex(w.newStk.publicKey),
    phase,
    issuedAt: over?.issuedAt ?? Date.now(),
  };
  const sig = signServerMigrationAck(ack, over?.signWith ?? w.newStk);
  return { ack, signatureHex: hex(sig) };
}

function controlBody(w: World, action: "confirm-ready" | "abort", over: { cred?: LifecycleCredential; server?: string } = {}) {
  return { command: commandOf(w, "com.migration-control", "*", { server: over.server ?? OLD_SID, action }, over.cred ? { cred: over.cred } : {}) };
}

function freezeBody(_w: World, over?: { serverId?: string; mode?: string }) {
  return { command: { op: "server.decommission", serverId: over?.serverId ?? SID, issuedAt: Date.now(), payload: { mode: over?.mode ?? "after-migrate", opId: hex(rand(16)) } } };
}

/** Drive a world to the given phase along the happy path. */
async function advanceTo(
  w: World,
  phase: "initiated" | "provisioned" | "pre-seeded" | "ready" | "freezing" | "final-delta" | "taken-over",
): Promise<void> {
  const d = deps(w);
  expect((await handlePostMigrationStart(d, HOST, startBody(w))).status).toBe(200);
  if (phase === "initiated") return;
  expect((await handlePostMigrationAttach(d, HOST, attachBody(w))).status).toBe(200);
  if (phase === "provisioned") return;
  expect((await handlePostMigrationPreSeeded(d, HOST, ackBody(w, "pre-seeded"))).status).toBe(200);
  if (phase === "pre-seeded") return;
  expect((await handlePostMigrationConfirmReady(d, HOST, controlBody(w, "confirm-ready"))).status).toBe(200);
  if (phase === "ready") return;
  expect((await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w))).status).toBe(200);
  if (phase === "freezing") return;
  expect(
    (await handlePostEpochComplete(deps(w), HOST, { stk: hex(w.oldStk.publicKey) })).status,
  ).toBe(200);
  if (phase === "final-delta") return;
  expect((await handlePostMigrationTakeOver(d, HOST, ackBody(w, "take-over"))).status).toBe(200);
}

describe("server-migration happy path", () => {
  it("walks initiate → attach → pre-seed → ready → freeze → final delta → take-over → done", async () => {
    const w = await setup();
    const d = deps(w);

    // 1. initiate: the owner's server.migrate command names the target the account already lists
    const start = await handlePostMigrationStart(d, HOST, startBody(w));
    expect(start.status).toBe(200);
    expect(w.deposited.map((c) => c.op)).toEqual(["server.migrate"]);
    let s = await handleGetMigration(d, HOST);
    expect((s.body as { phase: string }).phase).toBe("initiated");
    expect((s.body as { newServerDomain: string }).newServerDomain).toBe(NEW_POD);

    // 2. the new box discovers its assignment by its OWN pod name
    const assign = await handleGetMigrationAssignment(d, NEW_POD);
    expect(assign.status).toBe(200);
    expect((assign.body as { serverDomain: string }).serverDomain).toBe(HOST);

    // ...and attaches
    expect((await handlePostMigrationAttach(d, HOST, attachBody(w))).status).toBe(200);
    s = await handleGetMigration(d, HOST);
    expect((s.body as { phase: string; newServerDomain: string }).phase).toBe("provisioned");
    expect((s.body as { newServerDomain: string }).newServerDomain).toBe(NEW_POD);

    // 3. pre-seed complete
    expect((await handlePostMigrationPreSeeded(d, HOST, ackBody(w, "pre-seeded"))).status).toBe(200);

    // 4. phone confirms ready
    expect(
      (await handlePostMigrationConfirmReady(d, HOST, controlBody(w, "confirm-ready"))).status,
    ).toBe(200);

    // 5. freeze — the decommission deposit rides the eviction lane
    expect((await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w))).status).toBe(200);
    const ev = await w.storage.serverEvictions.getEviction(HOST, hex(w.oldStk.publicKey));
    expect(ev).toBeDefined();
    expect(ev?.newAckedAt).toBeNull();

    // ...old box flushes the final delta (§9 barrier)
    expect(
      (await handlePostEpochComplete(deps(w), HOST, { stk: hex(w.oldStk.publicKey) })).status,
    ).toBe(200);
    s = await handleGetMigration(d, HOST);
    expect((s.body as { finalDeltaAt: number | null }).finalDeltaAt).not.toBeNull();

    // 6. take-over — rebinds the directory + opens the old box's wipe gate
    expect((await handlePostMigrationTakeOver(d, HOST, ackBody(w, "take-over"))).status).toBe(200);
    const reg = await w.storage.servers.get(HOST);
    expect(reg?.identityPubKeyHex).toBe(hex(w.newStk.publicKey));
    const ev2 = await w.storage.serverEvictions.getEviction(HOST, hex(w.oldStk.publicKey));
    expect(ev2?.newAckedAt).not.toBeNull();

    // 7. old box closes out (wipe + ack-old) → derived done
    expect(
      (await handlePostAckOld(deps(w), HOST, { stk: hex(w.oldStk.publicKey) })).status,
    ).toBe(200);
    s = await handleGetMigration(d, HOST);
    expect((s.body as { phase: string; done: boolean }).phase).toBe("taken-over");
    expect((s.body as { done: boolean }).done).toBe(true);
  });

  it("re-depositing the SAME command while active is idempotent; a DIFFERENT one conflicts", async () => {
    const w = await setup();
    const d = deps(w);
    const body = startBody(w);
    expect((await handlePostMigrationStart(d, HOST, body)).status).toBe(200);
    expect((await handlePostMigrationStart(d, HOST, body)).status).toBe(200);
    expect((await handlePostMigrationStart(d, HOST, startBody(w))).status).toBe(409);
  });

  it("phase acks are idempotent and never downgrade the phase", async () => {
    const w = await setup();
    const d = deps(w);
    await advanceTo(w, "ready");
    // a re-polled pre-seeded ack after the phone confirmed ready
    const res = await handlePostMigrationPreSeeded(d, HOST, ackBody(w, "pre-seeded"));
    expect(res.status).toBe(200);
    expect((await handleGetMigration(d, HOST)).body).toMatchObject({ phase: "ready" });
    // a re-attach by the same box
    expect((await handlePostMigrationAttach(d, HOST, attachBody(w))).status).toBe(200);
    expect((await handleGetMigration(d, HOST)).body).toMatchObject({ phase: "ready" });
  });
});

describe("server-migration retires the old box", () => {
  it("take-over tears down the old box's unlock leases and writes the account feed rows", async () => {
    const w = await setup();
    await w.storage.autoUnlockLeases.put({
      serverDomain: HOST,
      leaseId: "lease-1",
      unlockKeyHex: "ab".repeat(32),
      multiUse: true,
      depositedAt: 1,
      expiresAt: Date.now() + 86_400_000,
    });
    const withFeed = (): ServerMigrationDeps => ({
      ...deps(w),
      autoUnlockLeases: w.storage.autoUnlockLeases,
      boxSealedLeases: w.storage.boxSealedLeases,
      auditEvents: w.storage.auditEvents,
    });
    const d = withFeed();
    expect((await handlePostMigrationStart(d, HOST, startBody(w))).status).toBe(200);
    expect((await handlePostMigrationAttach(d, HOST, attachBody(w))).status).toBe(200);
    expect((await handlePostMigrationPreSeeded(d, HOST, ackBody(w, "pre-seeded"))).status).toBe(200);
    expect((await handlePostMigrationConfirmReady(d, HOST, controlBody(w, "confirm-ready"))).status).toBe(200);
    expect((await handlePostMigrationFreeze({ ...d, account: freezeDeps(w).account }, HOST, freezeBody(w))).status).toBe(200);
    expect((await handlePostEpochComplete(deps(w), HOST, { stk: hex(w.oldStk.publicKey) })).status).toBe(200);
    expect(await w.storage.autoUnlockLeases.list(HOST, Date.now())).toHaveLength(1);

    expect((await handlePostMigrationTakeOver(d, HOST, ackBody(w, "take-over"))).status).toBe(200);

    expect(await w.storage.autoUnlockLeases.list(HOST, Date.now())).toHaveLength(0);
    const rows = await w.storage.auditEvents.list(USERNAME, 0, 50);
    expect(rows.map((r) => r.eventKind).sort()).toEqual(["server-migration-started", "server-migration-taken-over"]);
  });
});

describe("server-migration invariants (server-side enforcement)", () => {
  it("take-over is rejected in every phase before freezing (release-before-claim)", async () => {
    for (const phase of ["provisioned", "pre-seeded", "ready"] as const) {
      const w = await setup();
      await advanceTo(w, phase);
      const res = await handlePostMigrationTakeOver(deps(w), HOST, ackBody(w, "take-over"));
      expect(res.status).toBe(409);
      // the wipe gate never opened
      const ev = await w.storage.serverEvictions.getEviction(HOST, hex(w.oldStk.publicKey));
      expect(ev?.newAckedAt ?? null).toBeNull();
      // the directory identity is untouched
      expect((await w.storage.servers.get(HOST))?.identityPubKeyHex).toBe(hex(w.oldStk.publicKey));
    }
  });

  it("take-over is rejected while frozen until the final delta is flushed (no data loss)", async () => {
    const w = await setup();
    await advanceTo(w, "freezing");
    const res = await handlePostMigrationTakeOver(deps(w), HOST, ackBody(w, "take-over"));
    expect(res.status).toBe(409);
    expect((res.body as { error: string }).error).toMatch(/final delta/);
    // flush the delta → take-over now succeeds
    await handlePostEpochComplete(deps(w), HOST, { stk: hex(w.oldStk.publicKey) });
    expect((await handlePostMigrationTakeOver(deps(w), HOST, ackBody(w, "take-over"))).status).toBe(200);
  });

  it("freeze is rejected before confirm-ready", async () => {
    const w = await setup();
    await advanceTo(w, "pre-seeded");
    const res = await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w));
    expect(res.status).toBe(409);
  });

  it("freeze rejects a decommission that mismatches the session (another server / not after-migrate)", async () => {
    const w = await setup();
    await advanceTo(w, "ready");
    expect((await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w, { serverId: "ab".repeat(32) }))).status).toBe(409);
    expect((await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w, { mode: "wipe-now" }))).status).toBe(409);
  });

  it("abort at each pre-take-over phase leaves the old box authoritative", async () => {
    for (const phase of ["initiated", "provisioned", "pre-seeded", "ready", "freezing"] as const) {
      const w = await setup();
      await advanceTo(w, phase);
      const res = await handlePostMigrationAbort(deps(w), HOST, controlBody(w, "abort"));
      expect(res.status).toBe(200);
      // directory identity unchanged — the old box still IS the server
      expect((await w.storage.servers.get(HOST))?.identityPubKeyHex).toBe(hex(w.oldStk.publicKey));
      // a frozen migration's unconsumed eviction order is withdrawn
      expect(
        await w.storage.serverEvictions.getEviction(HOST, hex(w.oldStk.publicKey)),
      ).toBeUndefined();
      // no post-abort progress: attach + take-over + freeze all refuse
      expect((await handlePostMigrationAttach(deps(w), HOST, attachBody(w))).status).toBe(409);
      expect((await handlePostMigrationTakeOver(deps(w), HOST, ackBody(w, "take-over"))).status).toBe(409);
      expect((await handlePostMigrationFreeze(freezeDeps(w), HOST, freezeBody(w))).status).toBe(409);
    }
  });

  it("abort after take-over is rejected — the point of no return", async () => {
    const w = await setup();
    await advanceTo(w, "taken-over");
    const res = await handlePostMigrationAbort(deps(w), HOST, controlBody(w, "abort"));
    expect(res.status).toBe(409);
    expect((res.body as { error: string }).error).toMatch(/point of no return/);
  });

  it("a new initiate can start over a terminal (aborted) session", async () => {
    const w = await setup();
    await advanceTo(w, "initiated");
    expect((await handlePostMigrationAbort(deps(w), HOST, controlBody(w, "abort"))).status).toBe(200);
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w))).status).toBe(200);
    expect((await handleGetMigration(deps(w), HOST)).body).toMatchObject({ phase: "initiated" });
  });
});

describe("server-migration auth", () => {
  it("rejects a command signed by a credential the account does not list, and one without the lifecycle permission", async () => {
    const w = await setup();
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { cred: w.acct.stranger }))).status).toBe(403);
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { cred: w.acct.browser }))).status).toBe(403);
    expect(w.deposited).toEqual([]);
    expect((await handleGetMigration(deps(w), HOST)).status).toBe(404);
  });

  it("rejects a command for another account, another server, a foreign target or itself as the target", async () => {
    const w = await setup();
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { accountId: "ab".repeat(16) }))).status).toBe(403);
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { serverId: NEW_SID, target: OLD_SID }))).status).toBe(403);
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { target: "ef".repeat(32) }))).status).toBe(403);
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w, { target: OLD_SID }))).status).toBe(403);
    expect((await handlePostMigrationStart(deps(w), HOST, { command: { op: "server.power" } })).status).toBe(400);
  });

  it("rejects a command when the account state names another key for the server than the registered one (replay against a new tenant)", async () => {
    const w = await setup({ staleHeadKey: true });
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w))).status).toBe(409);
  });

  it("rejects a target that is not a running server of the account", async () => {
    const w = await setup({ skipNewPod: true });
    expect((await handlePostMigrationStart(deps(w), HOST, startBody(w))).status).toBe(403);
  });

  it("the controls need the lifecycle permission, the migrating server and the right step", async () => {
    const w = await setup();
    await advanceTo(w, "pre-seeded");
    expect((await handlePostMigrationConfirmReady(deps(w), HOST, controlBody(w, "confirm-ready", { cred: w.acct.browser }))).status).toBe(403);
    expect((await handlePostMigrationConfirmReady(deps(w), HOST, controlBody(w, "confirm-ready", { cred: w.acct.stranger }))).status).toBe(403);
    expect((await handlePostMigrationConfirmReady(deps(w), HOST, controlBody(w, "abort"))).status).toBe(403);
    expect((await handlePostMigrationConfirmReady(deps(w), HOST, controlBody(w, "confirm-ready", { server: NEW_SID }))).status).toBe(403);
    expect((await handleGetMigration(deps(w), HOST)).body).toMatchObject({ phase: "pre-seeded" });
    expect((await handlePostMigrationAbort(deps(w), HOST, controlBody(w, "abort", { cred: w.acct.browser }))).status).toBe(403);
    expect((await handleGetMigration(deps(w), HOST)).body).toMatchObject({ phase: "pre-seeded" });
  });

  it("a control runs once: the same signed command sent again answers where the session stands", async () => {
    const w = await setup();
    await advanceTo(w, "pre-seeded");
    const body = controlBody(w, "confirm-ready");
    expect((await handlePostMigrationConfirmReady(deps(w), HOST, body)).status).toBe(200);
    const again = await handlePostMigrationConfirmReady(deps(w), HOST, body);
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ phase: "ready", alreadyRecorded: true });
  });

  it("attach: a box from another account is rejected", async () => {
    const w = await setup();
    await advanceTo(w, "initiated");
    const foreignStk = makeKey();
    await w.storage.usernames.put({ username: "bob", irkPubHex: hex(makeKey().publicKey), claimedAt: 1 });
    await w.storage.servers.put({
      serverDomain: "den.bob.flagship.services",
      username: "bob",
      identityPubKeyHex: hex(foreignStk.publicKey),
      registeredAt: 4,
    });
    const res = await handlePostMigrationAttach(
      deps(w),
      HOST,
      attachBody(w, { newServerDomain: "den.bob.flagship.services", newStkPubHex: hex(foreignStk.publicKey), signWith: foreignStk }),
    );
    expect(res.status).toBe(403);
  });

  it("attach: the claimed STK must be the directory-bound identity of the new pod", async () => {
    const w = await setup();
    await advanceTo(w, "initiated");
    const impostor = makeKey();
    const res = await handlePostMigrationAttach(
      deps(w),
      HOST,
      attachBody(w, { newStkPubHex: hex(impostor.publicKey), signWith: impostor }),
    );
    expect(res.status).toBe(403);
  });

  it("attach: a second box cannot displace the attached one", async () => {
    const w = await setup();
    await advanceTo(w, "provisioned");
    const second = makeKey();
    await w.storage.servers.put({
      serverDomain: "shed.alice.flagship.services",
      username: USERNAME,
      identityPubKeyHex: hex(second.publicKey),
      registeredAt: 5,
    });
    const res = await handlePostMigrationAttach(
      deps(w),
      HOST,
      attachBody(w, { newServerDomain: "shed.alice.flagship.services", newStkPubHex: hex(second.publicKey), signWith: second }),
    );
    // The session names its one target, so no other box can attach, attached or not.
    expect(res.status).toBe(403);
  });

  it("attach: the migrating server itself cannot attach as its own successor", async () => {
    const w = await setup();
    await advanceTo(w, "initiated");
    const res = await handlePostMigrationAttach(
      deps(w),
      HOST,
      attachBody(w, { newServerDomain: HOST, newStkPubHex: hex(w.oldStk.publicKey), signWith: w.oldStk }),
    );
    expect(res.status).toBe(403);
  });

  it("acks: only the attached box's STK verifies; a forged ack is rejected", async () => {
    const w = await setup();
    await advanceTo(w, "provisioned");
    const stranger = makeKey();
    expect(
      (await handlePostMigrationPreSeeded(deps(w), HOST, ackBody(w, "pre-seeded", { signWith: stranger }))).status,
    ).toBe(403);
    expect(
      (
        await handlePostMigrationPreSeeded(
          deps(w),
          HOST,
          ackBody(w, "pre-seeded", { stkPubHex: hex(stranger.publicKey), signWith: stranger }),
        )
      ).status,
    ).toBe(403);
    // a stale ack is refused
    expect(
      (
        await handlePostMigrationPreSeeded(
          deps(w),
          HOST,
          ackBody(w, "pre-seeded", { issuedAt: Date.now() - 60 * 60_000 }),
        )
      ).status,
    ).toBe(403);
  });
});

describe("server-migration assignment lookup", () => {
  it("finds the unattached session for a fresh same-account pod; 404 otherwise", async () => {
    const w = await setup();
    expect((await handleGetMigrationAssignment(deps(w), NEW_POD)).status).toBe(404);
    await advanceTo(w, "initiated");
    expect((await handleGetMigrationAssignment(deps(w), NEW_POD)).status).toBe(200);
    // the migrating box itself never sees the session as ITS assignment
    expect((await handleGetMigrationAssignment(deps(w), HOST)).status).toBe(404);
    // an unknown pod gets nothing
    expect((await handleGetMigrationAssignment(deps(w), "ghost.alice.flagship.services")).status).toBe(404);
  });

  it("after attach, only the attached pod sees the session; an aborted session is invisible", async () => {
    const w = await setup();
    await advanceTo(w, "provisioned");
    const second = makeKey();
    await w.storage.servers.put({
      serverDomain: "shed.alice.flagship.services",
      username: USERNAME,
      identityPubKeyHex: hex(second.publicKey),
      registeredAt: 5,
    });
    expect((await handleGetMigrationAssignment(deps(w), NEW_POD)).status).toBe(200);
    expect((await handleGetMigrationAssignment(deps(w), "shed.alice.flagship.services")).status).toBe(404);
    await handlePostMigrationAbort(deps(w), HOST, controlBody(w, "abort"));
    expect((await handleGetMigrationAssignment(deps(w), NEW_POD)).status).toBe(404);
  });
});
