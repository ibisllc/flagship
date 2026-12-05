// `.com`'s authorization-state service (pq-suites.md §28, §29.5, §32; Q01 P04) over the auth-state vectors' fixture
// chain, against the in-memory store and the D1 adapter on a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed, InMemoryCommandReplayStore, type CommandReplayStore } from "@flagship/protocol";
import { D1AuthStateStorage, D1CommandReplayStore, InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import {
  handleGetAuthState,
  handleGetAuthStateHead,
  handleGetRecoveryPending,
  handlePostAuthState,
  handleRecoveryCancel,
  resolveAccountId,
  runRecoveryTick,
  type AuthStateEvent,
  type AuthStateServiceDeps,
} from "../src/authStateService.js";
import { mintRecoveryProof } from "../src/recoveryProofV3.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { FIXTURE_ACCOUNT_ID, seedCredentialAccount } from "./support/credentialAccount.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const H = V.fixtures.hops;
const SH = V.fixtures.stateHashes;
const A = FIXTURE_ACCOUNT_ID;
const NOW: number = V.now;
const DAY = 86_400_000;
const MIN = 60_000;
const PH = V.fixtures.proposalHashes;
/** The vectors' cancel of `rrNow` by person B's factors, with its retire hop on g2b (§32.6). */
const CANCEL_BY_B = V.cases.find((c: { name: string }) => c.name === "cancel-by-another-admin-person").input.cancel;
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
  const rr = async (now: number) => ({ ...clone(H.rrNow), rp3: await mintRecoveryProof(SECRET, A, PH.rrNow, RECIPIENT, now) });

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
  });

  // R2 (§32.3): the fixture's `rrNow` restores person A's access on g2b; it is issued 1 min before NOW.
  const CANCEL_BY = NOW - MIN + 259_200_000;
  async function pending(w: Awaited<ReturnType<typeof world>>) {
    expect((await post(w.deps, H.g2, H.g2b)).status).toBe(200);
    return post(w.deps, await rr(w.at()));
  }

  it("keeps a recovery pending until cancelBy, then appends its effect entry on the tick", async () => {
    const w = await world();
    const r = await pending(w);
    expect(r.status).toBe(202);
    expect((r.body as { recovery: unknown }).recovery).toMatchObject({ state: "pending", cancelBy: CANCEL_BY, effectAt: CANCEL_BY + 1 });
    expect(w.events).toContainEqual(expect.objectContaining({ kind: "recovery-started", proposalHash: PH.rrNow }));
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    w.advance(CANCEL_BY - w.at());
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
    w.advance(1);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 1, voided: 0 });
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 4, issuedAt: CANCEL_BY });
    const chain = (await handleGetAuthState(w.deps, A, "3")).body as { hops: Array<Record<string, unknown>> };
    expect(Object.keys(chain.hops[0]!).sort()).toEqual(["decision", "delta", "effect"]);
    expect(w.events).toContainEqual({ kind: "recovery-effective", proposalHash: PH.rrNow, version: 4 });
  });

  it("refuses a recovery without the factor grant, with a bad one, or when the service has no rp3 secret", async () => {
    const w = await world();
    await post(w.deps, H.g2, H.g2b);
    expect(code(await post(w.deps, H.rrNow))).toBe("factors-required");
    const bad = { ...clone(H.rrNow), rp3: await mintRecoveryProof("other-secret", A, PH.rrNow, RECIPIENT, NOW) };
    expect(code(await post(w.deps, bad))).toBe("factors-required");
    const off = { ...w.deps, recoveryProofSecret: undefined } as AuthStateServiceDeps;
    expect(code(await post(off, await rr(NOW)))).toBe("factors-required");
  });

  it("refuses a proposal whose issuedAt is more than 5 min off .com's clock", async () => {
    const w = await world({ now: NOW + 10 * MIN });
    await post(w.deps, H.g2, H.g2b);
    expect(code(await post(w.deps, await rr(w.at())))).toBe("expired");
  });

  it("refuses a hop touching the person being recovered while it waits; other admins keep working", async () => {
    const w = await world();
    await pending(w);
    expect(code(await post(w.deps, H.g4x))).toBe("recovery-pending");
    expect((await post(w.deps, H.g4)).status).toBe(200);
    expect(((await handleGetRecoveryPending(w.deps, A)).body as { state: string }).state).toBe("pending");
  });

  it("cancels with another admin person's factors before cancelBy: the retire hop becomes the head", async () => {
    const w = await world();
    await pending(w);
    expect(code(await handleRecoveryCancel(w.deps, A, CANCEL_BY_B))).toBe("factors-required");
    const cancel = { ...clone(CANCEL_BY_B), rp3: await mintRecoveryProof(SECRET, A, PH.rrNow, RECIPIENT, w.at()) };
    const r = await handleRecoveryCancel(w.deps, A, cancel);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ state: "cancelled", proposalHash: PH.rrNow, head: { version: 4 } });
    expect(w.events).toContainEqual({ kind: "recovery-cancelled", proposalHash: PH.rrNow });
    const rec = (await handleGetRecoveryPending(w.deps, A)).body as { state: string; cancel: Record<string, unknown> };
    expect(rec.state).toBe("cancelled");
    expect(rec.cancel.rp3).toBeUndefined();
    expect(code(await handleRecoveryCancel(w.deps, A, cancel))).toBe("auth-state-chain");
    w.advance(4 * DAY);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0 });
  });

  it("refuses a cancel received after cancelBy, and applies the proposal", async () => {
    const w = await world();
    await pending(w);
    w.advance(CANCEL_BY + 1 - w.at());
    const cancel = { ...clone(CANCEL_BY_B), rp3: await mintRecoveryProof(SECRET, A, PH.rrNow, RECIPIENT, w.at()) };
    expect(code(await handleRecoveryCancel(w.deps, A, cancel))).toBe("recovery-late");
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
  });
});
