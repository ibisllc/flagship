// `.com`'s authorization-state service R2 (pq-suites.md §28.3, §28.11, §32.2, §32.3, §32.6; Q01 P04R) over the
// auth-state vectors' fixture chain, against the in-memory store and the D1 adapter on a fully migrated node:sqlite.
// The vectors' hops are dated days apart, so each is posted with `.com`'s clock at its own issuedAt (the ±SKEW intake
// rule); cancels and retires are signed fresh at the clock (support/authFixture.ts).
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed, InMemoryCommandReplayStore, type CommandReplayStore } from "@flagship/protocol";
import {
  D1AuthStateStorage,
  D1CommandReplayStore,
  D1RecoveryRecordV4Storage,
  InMemoryAuthStateStorage,
  InMemoryRecoveryRecordV4Storage,
  type AuthStateStorage,
  type RecoveryRecordV4Storage,
} from "@flagship/storage";
import {
  handleGetAuthState,
  handleGetAuthStateHead,
  handleGetRecoveryHistory,
  handleGetRecoveryPending,
  handlePostAuthState,
  handleRecoveryCancel,
  resolveAccountId,
  runRecoveryTick,
  type AuthStateEvent,
  type AuthStateServiceDeps,
} from "../src/authStateService.js";
import { recoveryPasskeyPolicy } from "../src/passkeyAssertion.js";
import { mintRecoveryProof } from "../src/recoveryProofV3.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { freshCancel, freshChange, freshRetire, PEOPLE } from "./support/authFixture.js";
import { FIXTURE_ACCOUNT_ID, fixtureCredential, seedCredentialAccount } from "./support/credentialAccount.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const H = V.fixtures.hops;
const SH = V.fixtures.stateHashes;
const A = FIXTURE_ACCOUNT_ID;
const NOW: number = V.now;
const DAY = 86_400_000;
const MIN = 60_000;
const PH = V.fixtures.proposalHashes;
const SECRET = "rp3-test-secret";
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const ADMIN = fixtureCredential("admin-phone").id;

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => { store: AuthStateStorage; esc: RecoveryRecordV4Storage; replay: (id: string) => CommandReplayStore }]> = [
  ["InMemory", () => {
    const r = new InMemoryCommandReplayStore();
    const esc = new InMemoryRecoveryRecordV4Storage();
    return { store: new InMemoryAuthStateStorage(esc), esc, replay: () => r };
  }],
  ["D1", () => {
    const db = createSqliteD1();
    handles.push(db);
    return { store: new D1AuthStateStorage(db), esc: new D1RecoveryRecordV4Storage(db), replay: (id) => new D1CommandReplayStore(db, id) };
  }],
];

describe.each(adapters)("auth-state service R2 (%s)", (_name, make) => {
  async function world() {
    let now = NOW;
    const events: AuthStateEvent[] = [];
    const { store, esc, replay } = make();
    // Both admin persons' records v4 held, so the fixture's factor sets are downloadable (§32.1).
    for (const p of H.g2b.body.people as Array<{ id: string; recovery?: { escrowDigest: string } }>) {
      if (!p.recovery) continue;
      await esc.stage({
        accountId: A, personId: p.id, escrowDigest: p.recovery.escrowDigest, state: "staged", recipientKeyId: p.id, passkeyCredentialId: "ab".repeat(16),
        passkeyCoseHex: "a1", passkeyAlg: -7, blob: "blob", umkSeal: "seal", umkEpoch: 1, previousUmkSeals: [], createdAt: 1, updatedAt: 1,
      });
      await esc.activate(A, p.id, p.recovery.escrowDigest, 1);
    }
    const deps: AuthStateServiceDeps = {
      store,
      replay,
      now: () => now,
      recoveryProofSecret: SECRET,
      grantRecipient: async (id, person) => {
        const row = await esc.active(id, person);
        return row ? { recipientKeyId: row.recipientKeyId, totpRequired: false } : undefined;
      },
      escrow: { records: esc, passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com") },
      notify: async (_id, e) => {
        events.push(e);
      },
    };
    await seedCredentialAccount(store, "harbour");
    const grant = (person: keyof typeof PEOPLE) => mintRecoveryProof(SECRET, A, PEOPLE[person], { recipientKeyId: PEOPLE[person], totpRequired: false }, now);
    return { deps, store, esc, events, grant, set: (t: number) => (now = t), advance: (ms: number) => (now += ms), at: () => now };
  }
  type W = Awaited<ReturnType<typeof world>>;
  /** Posts each hop with `.com`'s clock at its issuedAt (then leaves the clock there). */
  async function postAt(w: W, ...hops: Array<{ body: { issuedAt: number } }>) {
    let r!: Awaited<ReturnType<typeof handlePostAuthState>>;
    for (const h of hops) {
      w.set(h.body.issuedAt);
      r = await handlePostAuthState(w.deps, A, { hops: [h] });
      if (r.status >= 300) return r;
    }
    return r;
  }
  const post = (w: W, ...hops: unknown[]) => handlePostAuthState(w.deps, A, { hops });
  const code = (r: { body: unknown }) => (r.body as { code?: string }).code;
  const rr = async (w: W) => ({ ...clone(H.rrNow), rp3: await w.grant("a") });
  const g2b = () => H.g2b.body;
  const proposal = { proposalHash: PH.rrNow, baseHash: SH.g2b, accountId: A };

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
    expect((await postAt(w, H.g2, H.g3)).status).toBe(200);
    expect((await post(w, H.g3)).status).toBe(200);
    expect((await post(w, H.g2)).status).toBe(200);
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3, stateHash: SH.g3 });
    const chain = (await handleGetAuthState(w.deps, A, "1")).body as { hops: Array<{ body: { version: number } }> };
    expect(chain.hops.map((h) => h.body.version)).toEqual([2, 3]);
  });

  it("refuses a hop issued more than SKEW from .com's clock, ahead or behind (§28.3 step 3)", async () => {
    const w = await world();
    w.set(H.g2.body.issuedAt + 6 * MIN);
    expect(code(await post(w, H.g2))).toBe("expired");
    w.set(H.g2.body.issuedAt - 6 * MIN);
    expect(code(await post(w, H.g2))).toBe("not-yet-valid");
    w.set(H.g2.body.issuedAt + 5 * MIN);
    expect((await post(w, H.g2)).status).toBe(200);
  });

  it("compare-and-set: a sibling or a hop on an older head is 409 auth-state-conflict with .com's head (§28.11)", async () => {
    const w = await world();
    await postAt(w, H.g2);
    const sibling = await postAt(w, H.g2e);
    expect(sibling.status).toBe(409);
    expect(sibling.body).toMatchObject({ code: "auth-state-conflict", head: { version: 2, stateHash: SH.g2 } });
    await postAt(w, H.g3);
    // A hop built on g2 after g3 took version 3: rebuilt on g3 it goes through.
    const stale = freshChange(H.g2.body, ADMIN, w.at() + MIN);
    w.set(stale.body.issuedAt);
    expect(code(await post(w, stale))).toBe("auth-state-conflict");
    const rebased = freshChange(H.g3.body, ADMIN, w.at());
    expect((await post(w, rebased)).status).toBe(200);
  });

  it("refuses a forged state, a withheld signature, a skipped version and an older genesis", async () => {
    const w = await world();
    w.set(H.g2.body.issuedAt);
    const forged = clone(H.g2);
    forged.body.recoveryDelaySec = 60;
    expect((await post(w, forged)).status).toBeGreaterThanOrEqual(400);
    const withheld = clone(H.g2);
    withheld.sigs = withheld.sigs.map((s: { ed: string; mldsa: string }) => ({ ...s, mldsa: "" }));
    expect((await post(w, withheld)).status).toBeGreaterThanOrEqual(400);
    const noSigs = clone(H.g2);
    noSigs.sigs = [];
    expect((await post(w, noSigs)).status).toBeGreaterThanOrEqual(400);
    expect(code(await postAt(w, H.g3))).toBe("auth-state-chain");
    const g1Again = clone(H.g1);
    g1Again.body.issuedAt += 1;
    expect(code(await post(w, g1Again))).toBe("auth-state-conflict");
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 1, stateHash: SH.g1 });
  });

  it("refuses a request signed by the account key (IRK): only a credential of the state signs", async () => {
    const w = await world();
    w.set(H.g2.body.issuedAt);
    const irk = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const hop = clone(H.g2);
    const msg = new TextEncoder().encode(JSON.stringify(hop.body));
    hop.sigs = [{ role: "credential", cred: "ff".repeat(16), ed: Buffer.from(ed.sign(msg, irk)).toString("hex"), mldsa: "00".repeat(3309) }];
    expect((await post(w, hop)).status).toBeGreaterThanOrEqual(400);
  });

  // R2 (§32.3): the fixture's `rrNow` restores person A's access on g2b; it is issued 1 min before NOW.
  const CANCEL_BY = NOW - MIN + 259_200_000;
  async function pending(w: W) {
    expect((await postAt(w, H.g2, H.g2b)).status).toBe(200);
    w.set(NOW);
    return post(w, await rr(w));
  }

  it("keeps a recovery pending until cancelBy, then appends its effect entry on the tick, with history", async () => {
    const w = await world();
    const r = await pending(w);
    expect(r.status).toBe(202);
    expect((r.body as { recovery: Record<string, unknown> }).recovery).toMatchObject({ state: "pending", cancelBy: CANCEL_BY, effectAt: CANCEL_BY + 1 });
    expect((r.body as { recovery: Record<string, unknown> }).recovery.retry).toBeUndefined();
    expect(w.events).toContainEqual({ kind: "recovery-started", proposalHash: PH.rrNow, effectAt: CANCEL_BY + 1 });
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0, reminded: 0 });
    // §32.3: every admin device is told again every 24 h while it waits, once per day however often the tick runs.
    for (const day of [1, 2]) {
      w.set(NOW + day * DAY - 1);
      expect((await runRecoveryTick(w.deps)).reminded).toBe(0);
      w.advance(1);
      expect((await runRecoveryTick(w.deps)).reminded).toBe(1);
      expect((await runRecoveryTick(w.deps)).reminded).toBe(0);
    }
    expect(w.events.filter((e) => e.kind === "recovery-reminder")).toEqual([
      { kind: "recovery-reminder", proposalHash: PH.rrNow, effectAt: CANCEL_BY + 1 },
      { kind: "recovery-reminder", proposalHash: PH.rrNow, effectAt: CANCEL_BY + 1 },
    ]);
    w.set(CANCEL_BY);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0, reminded: 0 });
    w.advance(1);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 1, voided: 0, reminded: 0 });
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 4, issuedAt: CANCEL_BY });
    const chain = (await handleGetAuthState(w.deps, A, "3")).body as { hops: Array<Record<string, unknown>> };
    expect(Object.keys(chain.hops[0]!).sort()).toEqual(["decision", "delta", "effect"]);
    expect(w.events).toContainEqual({ kind: "recovery-effective", proposalHash: PH.rrNow, version: 4 });
    const hist = (await handleGetRecoveryHistory(w.deps, A)).body as { entries: Array<{ kind: string; proposalHash: string }> };
    expect(hist.entries.map((e) => e.kind)).toEqual(["proposal", "decision"]);
    expect(JSON.stringify(hist.entries)).not.toContain("rp3.");
  });

  it("runs a due effect before taking a hop after cancelBy", async () => {
    const w = await world();
    await pending(w);
    w.set(CANCEL_BY + 2 * MIN);
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 3 });
    const late = freshChange(g2b(), ADMIN, w.at());
    expect(code(await post(w, late))).toBe("auth-state-conflict");
    expect((await handleGetAuthStateHead(w.deps, A)).body).toMatchObject({ version: 4, issuedAt: CANCEL_BY });
  });

  it("factor grants: missing, forged, of another person, or spent once already are factors-required", async () => {
    const w = await world();
    await postAt(w, H.g2, H.g2b);
    w.set(NOW);
    expect(code(await post(w, H.rrNow))).toBe("factors-required");
    const forged = { ...clone(H.rrNow), rp3: await mintRecoveryProof("other-secret", A, PEOPLE.a, { recipientKeyId: PEOPLE.a, totpRequired: false }, NOW) };
    expect(code(await post(w, forged))).toBe("factors-required");
    expect(code(await post(w, { ...clone(H.rrNow), rp3: await w.grant("b") }))).toBe("factors-required");
    const off = { ...w.deps, recoveryProofSecret: undefined } as AuthStateServiceDeps;
    expect(code(await handlePostAuthState(off, A, { hops: [await rr(w)] }))).toBe("factors-required");
    // A grant proves one action: the same rp3 cannot start the recovery and then cancel it.
    const start = await rr(w);
    expect((await post(w, start)).status).toBe(202);
    const cancel = freshCancel(proposal, g2b(), "a", "a", w.at(), start.rp3);
    expect(code(await handleRecoveryCancel(w.deps, cancel))).toBe("factors-required");
  });

  it("refuses a proposal whose issuedAt is more than 5 min off .com's clock", async () => {
    const w = await world();
    await postAt(w, H.g2, H.g2b);
    w.set(NOW + 10 * MIN);
    expect(code(await post(w, await rr(w)))).toBe("expired");
  });

  it("refuses a hop touching the person being recovered while it waits; other admins keep working", async () => {
    const w = await world();
    await pending(w);
    w.set(H.g4x.body.issuedAt);
    expect(code(await post(w, H.g4x))).toBe("recovery-pending");
    expect((await postAt(w, H.g4)).status).toBe(200);
    expect(((await handleGetRecoveryPending(w.deps, A)).body as { state: string }).state).toBe("pending");
  });

  it("cancel by another admin person's factors: retire hop, decision, history and the initiator's passkey deleted together", async () => {
    const w = await world();
    await pending(w);
    expect(await w.esc.active(A, PEOPLE.a)).toBeDefined();
    expect(code(await handleRecoveryCancel(w.deps, freshCancel(proposal, g2b(), "a", "b", w.at())))).toBe("factors-required");
    const cancel = freshCancel(proposal, g2b(), "a", "b", w.at(), await w.grant("b"));
    const r = await handleRecoveryCancel(w.deps, cancel);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ state: "cancelled", proposalHash: PH.rrNow, head: { version: 4 }, decision: { outcome: "cancelled" } });
    expect(w.events).toContainEqual({ kind: "recovery-cancelled", proposalHash: PH.rrNow });
    const rec = (await handleGetRecoveryPending(w.deps, A)).body as { state: string; cancel: Record<string, unknown> };
    expect(rec.state).toBe("cancelled");
    expect(rec.cancel.rp3).toBeUndefined();
    // §32.3: P's records v4 (passkey, blob, seals) went with the cancel; a grant of P no longer verifies.
    expect(await w.esc.active(A, PEOPLE.a)).toBeUndefined();
    expect(await w.esc.active(A, PEOPLE.b)).toBeDefined();
    const hist = (await handleGetRecoveryHistory(w.deps, A)).body as { entries: Array<{ kind: string }> };
    expect(hist.entries.map((e) => e.kind)).toEqual(["proposal", "cancel", "decision"]);
    expect(code(await handleRecoveryCancel(w.deps, cancel))).toBe("recovery-not-pending");
    w.advance(4 * DAY);
    expect(await runRecoveryTick(w.deps)).toEqual({ applied: 0, voided: 0, reminded: 0 });
    // Nobody starts again with A's factors: the retire hop moved the head past the proposal's base, and A's grant has
    // no active record left to verify under.
    expect((await post(w, await rr(w))).status).toBeGreaterThanOrEqual(400);
    expect(((await handleGetRecoveryPending(w.deps, A)).body as { state: string }).state).toBe("cancelled");
  });

  it("cancel by the recovered person themselves", async () => {
    const w = await world();
    await pending(w);
    const r = await handleRecoveryCancel(w.deps, freshCancel(proposal, g2b(), "a", "a", w.at(), await w.grant("a")));
    expect(r.status).toBe(200);
  });

  it("refuses a cancel received after cancelBy, and applies the proposal", async () => {
    const w = await world();
    await pending(w);
    w.set(CANCEL_BY + 1);
    const cancel = freshCancel(proposal, g2b(), "a", "b", CANCEL_BY - MIN, await w.grant("b"));
    expect(code(await handleRecoveryCancel(w.deps, cancel))).toBe("recovery-late");
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
  });

  it("refuses a cancel whose retire hop is not on .com's head or not within SKEW", async () => {
    const w = await world();
    await pending(w);
    const stale = freshCancel(proposal, g2b(), "a", "b", w.at() - 10 * MIN, await w.grant("b"));
    expect(code(await handleRecoveryCancel(w.deps, stale))).toBe("expired");
    await postAt(w, H.g4);
    w.set(NOW);
    const onOld = freshCancel(proposal, g2b(), "a", "b", w.at(), await w.grant("b"));
    expect((await handleRecoveryCancel(w.deps, onOld)).status).toBeGreaterThanOrEqual(400);
    const onHead = freshCancel(proposal, H.g4.body, "a", "b", w.at(), await w.grant("b"));
    expect((await handleRecoveryCancel(w.deps, onHead)).status).toBe(200);
  });

  it("refuses a malformed cancel body", async () => {
    const w = await world();
    expect(code(await handleRecoveryCancel(w.deps, { accountId: "nope" }))).toBe("bad-encoding");
    expect(code(await handleRecoveryCancel(w.deps, null))).toBe("bad-encoding");
  });

  it("standalone retire needs the retiring person's own grant and deletes their records v4", async () => {
    const w = await world();
    await postAt(w, H.g2, H.g2b);
    w.set(NOW);
    const own = freshRetire(g2b(), "b", "b", w.at());
    expect(code(await post(w, own))).toBe("factors-required");
    expect(code(await post(w, { ...own, rp3: await w.grant("a") }))).toBe("factors-required");
    const other = freshRetire(g2b(), "a", "b", w.at());
    expect(code(await post(w, { ...other, rp3: await w.grant("b") }))).toBe("auth-state-scope");
    const done = await post(w, { ...own, rp3: await w.grant("b") });
    expect(done.status).toBe(200);
    expect(await w.esc.active(A, PEOPLE.b)).toBeUndefined();
    expect(w.events).toContainEqual({ kind: "recovery-factors-changed", version: 4, persons: [PEOPLE.b] });
    const chain = (await handleGetAuthState(w.deps, A, "3")).body as { hops: Array<Record<string, unknown>> };
    expect(chain.hops[0]!.rp3).toBeUndefined();
  });
});
