// `.com`'s authorization-state service (pq-suites.md §28, §29.5, §32; Q01 P04) over the auth-state vectors' fixture
// chain, against the in-memory store and the D1 adapter on a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed, InMemoryCommandReplayStore, RECOVERY_RETRY_DELAY_MS, signCheckpoint, type CommandReplayStore } from "@flagship/protocol";
import { D1AuthStateStorage, D1CommandReplayStore, InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import {
  handleGetAuthState,
  handleGetAuthStateHead,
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

  it("keeps a recovery pending for 72 h, then makes it the head on the tick", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    const r = await post(w.deps, await rr(w.deps, w.at()));
    expect(r.status).toBe(202);
    expect((r.body as { recovery: { state: string; effectAt: number; cancellable: boolean } }).recovery).toMatchObject({
      state: "pending",
      effectAt: NOW + 259_200_000,
      cancellable: true,
    });
    expect(w.events).toContainEqual(expect.objectContaining({ kind: "recovery-started" }));
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    w.advance(259_200_000);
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

  it("voids a pending recovery when a surviving admin moves the state", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    expect((await post(w.deps, H.g3)).status).toBe(200);
    expect(w.events).toContainEqual({ kind: "recovery-void", proposalHash: SH.rr });
    w.advance(4 * DAY);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.g3 });
  });

  it("cancels only by a hardware admin credential, once; a retry within 30 days waits 7 days and is final", async () => {
    const w = await world();
    await post(w.deps, H.g2);
    await post(w.deps, await rr(w.deps, w.at()));
    const at2 = { authVersion: 2, stateHash: SH.g2 };
    const byBrowser = fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), cred: fixtureCredential("browser"), ...at2 });
    expect((await handleRecoveryCancel(w.deps, A, byBrowser)).status).toBeGreaterThanOrEqual(400);
    const cancel = fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), ...at2 });
    const first = await handleRecoveryCancel(w.deps, A, cancel);
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ alreadyDone: false, outcome: { state: "cancelled" } });
    expect((await handleRecoveryCancel(w.deps, A, cancel)).body).toMatchObject({ alreadyDone: true });
    expect(w.events).toContainEqual({ kind: "recovery-cancelled", proposalHash: SH.rr });
    const chain = (await handleGetAuthState(w.deps, A, "0")).body as { recovery: { state: string; cancel: unknown } };
    expect(chain.recovery.state).toBe("cancelled");
    expect(chain.recovery.cancel).toMatchObject({ op: "recovery.cancel" });

    w.advance(10 * DAY);
    const retry = await post(w.deps, await rr(w.deps, w.at()));
    expect(retry.status).toBe(202);
    expect((retry.body as { recovery: { effectAt: number; cancellable: boolean } }).recovery).toMatchObject({
      effectAt: w.at() + RECOVERY_RETRY_DELAY_MS,
      cancellable: false,
    });
    const again = fixtureCommand("recovery.cancel", { proposalHash: SH.rr }, { now: w.at(), ...at2 });
    expect(code(await handleRecoveryCancel(w.deps, A, again))).toBe("recovery-final");
    w.advance(3 * DAY);
    expect((await runRecoveryTick(w.deps)).applied).toBe(0);
    w.advance(4 * DAY);
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
  });

  it("keeps a checkpoint that names the head, and answers auth-state-unknown for one naming a newer state", async () => {
    const w = await world();
    const admin = fixtureCredential("admin-phone");
    const sk = new Uint8Array([...admin.edSeed, ...admin.mldsaSeed]);
    const cp = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW }, admin.id, sk);
    expect((await handlePostCheckpoint(w.deps, A, cp)).status).toBe(200);
    expect(((await handleGetAuthState(w.deps, A, "0")).body as { checkpoints: unknown[] }).checkpoints).toHaveLength(1);
    const ahead = signCheckpoint({ accountId: A, version: 2, stateHash: SH.g2, issuedAt: NOW }, admin.id, sk);
    expect(code(await handlePostCheckpoint(w.deps, A, ahead))).toBe("auth-state-unknown");
    const stale = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW - 2 * DAY }, admin.id, sk);
    expect((await handlePostCheckpoint(w.deps, A, stale)).status).toBeGreaterThanOrEqual(400);
    const browser = fixtureCredential("browser");
    const byBrowser = signCheckpoint({ accountId: A, version: 1, stateHash: SH.g1, issuedAt: NOW }, browser.id, new Uint8Array([...browser.edSeed, ...browser.mldsaSeed]));
    expect((await handlePostCheckpoint(w.deps, A, byBrowser)).status).toBeGreaterThanOrEqual(400);
  });
});
