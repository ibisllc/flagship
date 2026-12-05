// `.com`'s authorization-state service (pq-suites.md §28, §29.5, §32; Q01 P04) over the auth-state vectors' fixture
// chain, against the in-memory store and the D1 adapter on a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed, InMemoryCommandReplayStore, RECOVERY_RETRY_DELAY_MS, signAuthStateBody, signCheckpoint, type CommandReplayStore } from "@flagship/protocol";
import { D1AuthStateStorage, D1CommandReplayStore, InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import {
  handleGetAuthState,
  handleGetAuthStateHead,
  handleGetCheckpoints,
  handleGetRecoveryPending,
  handlePostAuthState,
  handlePostCheckpoint,
  handleRecoveryCancel,
  resolveAccountId,
  runRecoveryTick,
  type AuthStateEvent,
  type AuthStateServiceDeps,
} from "../src/authStateService.js";
import { mintRecoveryProof } from "../src/recoveryProofV3.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { FIXTURE_ACCOUNT_ID, fixtureCommand, fixtureCredential, seedCredentialAccount } from "./support/credentialAccount.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const H = V.fixtures.hops;
const SH = V.fixtures.stateHashes;
const A = FIXTURE_ACCOUNT_ID;
const NOW: number = V.now;
const DAY = 86_400_000;
const MIN = 60_000;
/** `.com` applies a proposal at `cancelBy + R + SKEW` (§32.3). */
const COM_GRACE = 10 * MIN + 5 * MIN;
const SECRET = "rp3-test-secret";
const RECIPIENT = { recipientKeyId: "ab".repeat(32), totpRequired: false };
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => { store: AuthStateStorage; replay: (id: string) => CommandReplayStore }]> = [
  ["InMemory", () => {
    const r = new InMemoryCommandReplayStore();
    return { store: new InMemoryAuthStateStorage(), replay: () => r };
  }],
  ["D1", () => {
    const db = createSqliteD1();
    handles.push(db);
    return { store: new D1AuthStateStorage(db), replay: (id) => new D1CommandReplayStore(db, id) };
  }],
];

describe.each(adapters)("auth-state service (%s)", (_name, make) => {
  async function world(opts: { now?: number } = {}) {
    let now = opts.now ?? NOW;
    const events: AuthStateEvent[] = [];
    const { store, replay } = make();
    const deps: AuthStateServiceDeps = {
      store,
      replay,
      now: () => now,
      recoveryProofSecret: SECRET,
      recoveryRecipients: async () => [RECIPIENT],
      notify: async (_id, e) => {
        events.push(e);
      },
    };
    await seedCredentialAccount(store, "harbour");
    return { deps, store, events, advance: (ms: number) => (now += ms), at: () => now };
  }
  const post = (deps: AuthStateServiceDeps, ...hops: unknown[]) => handlePostAuthState(deps, A, { hops });
  const code = (r: { body: unknown }) => (r.body as { code?: string }).code;
  const rr = async (deps: AuthStateServiceDeps, now: number, hop = H.rr) =>
    ({ ...clone(hop), rp3: await mintRecoveryProof(SECRET, A, SH.rr, RECIPIENT, now) });

  it("serves the head publicly and resolves the account by id or name", async () => {
    const w = await world();
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 1, stateHash: SH.g1 });
    expect(await resolveAccountId(w.store, "Harbour")).toBe(A);
    expect(await resolveAccountId(w.store, A)).toBe(A);
    expect(await resolveAccountId(w.store, "nobody")).toBeNull();
    expect(code(await handleGetAuthStateHead(w.deps, "0".repeat(32)))).toBe("auth-state-unknown");
  });

  it("takes the next hops, ignores one it already holds, and serves the chain above a version", async () => {
    const w = await world();
    expect((await post(w.deps, H.g2, H.g3)).status).toBe(200);
    expect((await post(w.deps, H.g3)).status).toBe(200);
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.g3 });
    const chain = (await handleGetAuthState(w.deps, A, "1")).body as { hops: Array<{ body: { version: number } }> };
    expect(chain.hops.map((h) => h.body.version)).toEqual([2, 3]);
  });

  it("refuses a forged state, a withheld signature, a skipped version, a fork and a rollback", async () => {
    const w = await world();
    const forged = clone(H.g2);
    forged.body.recoveryDelaySec = 60;
    expect((await post(w.deps, forged)).status).toBeGreaterThanOrEqual(400);
    const withheld = clone(H.g2);
    withheld.sigs = withheld.sigs.map((s: { ed: string; mldsa: string }) => ({ ...s, mldsa: "" }));
    expect((await post(w.deps, withheld)).status).toBeGreaterThanOrEqual(400);
    const noSigs = clone(H.g2);
    noSigs.sigs = [];
    expect((await post(w.deps, noSigs)).status).toBeGreaterThanOrEqual(400);
    expect(code(await post(w.deps, H.g3))).toBe("auth-state-chain");
    expect((await post(w.deps, H.g2)).status).toBe(200);
    expect(code(await post(w.deps, H.g2e))).toBe("auth-state-fork");
    expect(w.events).toContainEqual({ kind: "auth-state-fork", version: 2 });
    expect((await post(w.deps, H.g3)).status).toBe(200);
    const g1Again = clone(H.g1);
    g1Again.body.issuedAt += 1;
    expect((await post(w.deps, g1Again)).status).toBeGreaterThanOrEqual(400);
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.g3 });
  });

  it("refuses a request signed by the account key (IRK): only a credential of the state signs", async () => {
    const w = await world();
    const irk = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const hop = clone(H.g2);
    const msg = new TextEncoder().encode(JSON.stringify(hop.body));
    hop.sigs = [{ role: "credential", cred: "ff".repeat(16), ed: Buffer.from(ed.sign(msg, irk)).toString("hex"), mldsa: "00".repeat(3309) }];
    expect((await post(w.deps, hop)).status).toBeGreaterThanOrEqual(400);
    const cancel = fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: NOW, cred: fixtureCredential("stranger") });
    expect(code(await handleRecoveryCancel(w.deps, A, cancel))).toBe("signer-unknown");
  });

  // The fixture's recovery-replace (`rr`) is issued 1 min before NOW, so its one deadline is fixed by the hop.
  const RR_ISSUED = NOW - MIN;

  it("keeps a recovery pending until cancelBy + R + SKEW, then makes it the head on the tick", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    const r = await post(w.deps, await rr(w.deps, w.at()));
    expect(r.status).toBe(202);
    const cancelBy = RR_ISSUED + 259_200_000;
    expect((r.body as { recovery: unknown }).recovery).toMatchObject({ state: "pending", cancelBy, effectAt: cancelBy + COM_GRACE, retry: false });
    expect(w.events).toContainEqual(expect.objectContaining({ kind: "recovery-started", retry: false }));
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    w.advance(cancelBy + COM_GRACE - w.at() - 1);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    w.advance(1);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 1, voided: 0 });
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.rr });
    expect(w.events).toContainEqual({ kind: "recovery-effective", proposalHash: SH.rr, version: 3 });
  });

  it("refuses a recovery without rp3, with a bad rp3, or when the service has no rp3 secret", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    expect(code(await post(w.deps, H.rr))).toBe("signature-missing");
    const bad = { ...clone(H.rr), rp3: await mintRecoveryProof("other-secret", A, SH.rr, RECIPIENT, NOW) };
    expect(code(await post(w.deps, bad))).toBe("bad-signature");
    const off = { ...w.deps, recoveryProofSecret: undefined } as AuthStateServiceDeps;
    expect(code(await post(off, await rr(w.deps, NOW)))).toBe("signature-missing");
  });

  it("refuses a proposal whose issuedAt is more than 5 min off .com's clock", async () => {
    const w = await world({ now: NOW + 10 * MIN });
    await post(w.deps, H.g2);
    expect(code(await post(w.deps, await rr(w.deps, w.at())))).toBe("expired");
  });

  it("voids a pending recovery when a surviving qualified admin moves the state", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    expect((await post(w.deps, H.g3)).status).toBe(200);
    expect(w.events).toContainEqual({ kind: "recovery-void", proposalHash: SH.rr });
    w.advance(4 * DAY);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.g3 });
  });

  it("refuses an unqualified admin's change while a recovery is pending (the state is frozen)", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    // admin-phone-2 holds admin with hardware-wrapped custody but uv "none": it cannot cancel, so it cannot move the state.
    const p2 = fixtureCredential("admin-phone-2");
    const hop = clone(H.g3);
    hop.sigs = [signAuthStateBody(hop.body, "credential", new Uint8Array([...p2.edSeed, ...p2.mldsaSeed]), { cred: p2.id })];
    expect(code(await post(w.deps, hop))).toBe("recovery-pending");
    expect(((await handleGetRecoveryPending(w.deps, A)).body as { state: string }).state).toBe("pending");
  });

  it("cancels only by a qualified admin (admin, hardware custody, uv per-use), once, before cancelBy", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    const at2 = { authVersion: 2, stateHash: SH.g2 };
    const cancelOf = (cred?: string) =>
      fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), ...(cred ? { cred: fixtureCredential(cred) } : {}), ...at2 });
    expect(code(await handleRecoveryCancel(w.deps, A, cancelOf("browser")))).toBe("permission-denied");
    expect(code(await handleRecoveryCancel(w.deps, A, cancelOf("admin-phone-2")))).toBe("permission-denied");
    const cancel = cancelOf();
    const first = await handleRecoveryCancel(w.deps, A, cancel);
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ alreadyDone: false, outcome: { state: "cancelled" } });
    expect((await handleRecoveryCancel(w.deps, A, cancel)).body).toMatchObject({ alreadyDone: true });
    expect(w.events).toContainEqual({ kind: "recovery-cancelled", proposalHash: SH.rr });
    const rec = (await handleGetRecoveryPending(w.deps, A)).body as { state: string; cancelledAt: number; cancel: unknown };
    expect(rec).toMatchObject({ state: "cancelled", cancelledAt: w.at(), proposalHash: SH.rr });
    expect(rec.cancel).toEqual(JSON.parse(JSON.stringify(cancel)));
    const chain = (await handleGetAuthState(w.deps, A, "0")).body as { recovery: { state: string; cancel: unknown } };
    expect(chain.recovery.state).toBe("cancelled");
  });

  it("refuses a cancel signed at or after cancelBy, and applies the proposal after the cancel window", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    const cancelBy = RR_ISSUED + 259_200_000;
    w.advance(cancelBy - w.at());
    const late = fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), authVersion: 2, stateHash: SH.g2 });
    expect(code(await handleRecoveryCancel(w.deps, A, late))).toBe("recovery-effective");
    w.advance(COM_GRACE);
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
  });

  it("a retry within 30 days of a cancel waits 7 days from its issuedAt and cannot be cancelled", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    const at2 = { authVersion: 2, stateHash: SH.g2 };
    expect((await handleRecoveryCancel(w.deps, A, fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), ...at2 }))).status).toBe(200);
    // The retry is a new recovery-replace hop; its issuedAt must be within SKEW of .com's clock, so the fixture `rr2`
    // (the same issuedAt as `rr`) is offered at once.
    const rr2 = { ...clone(H.rr2), rp3: await mintRecoveryProof(SECRET, A, SH.rr2, RECIPIENT, w.at()) };
    const retry = await post(w.deps, rr2);
    expect(retry.status).toBe(202);
    const cancelBy = RR_ISSUED + RECOVERY_RETRY_DELAY_MS;
    expect((retry.body as { recovery: unknown }).recovery).toMatchObject({ retry: true, cancelBy, effectAt: cancelBy + COM_GRACE });
    expect(w.events).toContainEqual(expect.objectContaining({ kind: "recovery-started", retry: true }));
    const again = fixtureCommand("recovery.cancel", { proposalHash: SH.rr2 }, { now: w.at(), ...at2 });
    expect(code(await handleRecoveryCancel(w.deps, A, again))).toBe("recovery-not-cancellable");
    // Even a qualified admin's change is refused during a retry.
    expect(code(await post(w.deps, H.g3))).toBe("recovery-pending");
    w.advance(3 * DAY);
    expect((await runRecoveryTick(w.deps)).applied).toBe(0);
    w.advance(cancelBy + COM_GRACE - w.at());
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.rr2 });
  });

  it("keeps a checkpoint that names the head, and answers auth-state-unknown for one naming a newer state", async () => {
    const w = await world();
    const admin = fixtureCredential("admin-phone");
    const sk = new Uint8Array([...admin.edSeed, ...admin.mldsaSeed]);
    const byOtherKey = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW }, admin.id, new Uint8Array([...fixtureCredential("stranger").edSeed, ...fixtureCredential("stranger").mldsaSeed]));
    expect(code(await handlePostCheckpoint(w.deps, A, byOtherKey))).toBe("bad-signature");
    const cp = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW }, admin.id, sk);
    expect((await handlePostCheckpoint(w.deps, A, cp)).status).toBe(200);
    expect(((await handleGetAuthState(w.deps, A, "0")).body as { checkpoints: unknown[] }).checkpoints).toHaveLength(1);
    expect(((await handleGetCheckpoints(w.deps, A)).body as { checkpoints: unknown[] }).checkpoints).toEqual([JSON.parse(JSON.stringify(cp))]);
    const ahead = signCheckpoint({ accountId: A, version: 2, stateHash: SH.g2, issuedAt: NOW }, admin.id, sk);
    expect(code(await handlePostCheckpoint(w.deps, A, ahead))).toBe("auth-state-unknown");
    const stale = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW - 2 * DAY }, admin.id, sk);
    expect((await handlePostCheckpoint(w.deps, A, stale)).status).toBeGreaterThanOrEqual(400);
    const browser = fixtureCredential("browser");
    const byBrowser = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW }, browser.id, new Uint8Array([...browser.edSeed, ...browser.mldsaSeed]));
    expect((await handlePostCheckpoint(w.deps, A, byBrowser)).status).toBeGreaterThanOrEqual(400);
  });
});
