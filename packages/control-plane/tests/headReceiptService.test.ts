/** `.com`'s head receipts, signed recovery decisions and transparency inbox (pq-suites.md §26.7, §32.3; Q01 P46). */
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  cancelDigest,
  crossCheck,
  hybridSigKeygen,
  InMemoryCommandReplayStore,
  receiptKeysFrom,
  signHeadReceipt,
  verifyHeadReceipt,
  verifyRecoveryDecision,
  type CommandReplayStore,
} from "@flagship/protocol";
import { D1AuthStateStorage, D1CommandReplayStore, InMemoryAuthStateStorage, InMemoryEquivocationProofStorage, type AuthStateStorage } from "@flagship/storage";
import {
  clearReceiptCache,
  consumeBoxHeadReceipt,
  handleGetAuthState,
  handleGetAuthStateHead,
  handleGetHeadReceipt,
  handleGetRecoveryPending,
  handleListEquivocation,
  handlePostAuthState,
  handlePostEquivocation,
  handleRecoveryCancel,
  runRecoveryTick,
  RECEIPT_REISSUE_MS,
  type AuthStateServiceDeps,
} from "../src/index.js";
import { mintRecoveryProof } from "../src/recoveryProofV3.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { freshCancel, PEOPLE } from "./support/authFixture.js";
import { FIXTURE_ACCOUNT_ID, seedCredentialAccount } from "./support/credentialAccount.js";

const AV = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const RV = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/head-receipt/vectors.json"), "utf8"));
const H = AV.fixtures.hops;
const SH = AV.fixtures.stateHashes;
const PH = AV.fixtures.proposalHashes;
const A = FIXTURE_ACCOUNT_ID;
const NOW: number = AV.now;
const MIN = 60_000;
const CANCEL_BY = NOW - MIN + 259_200_000;
const SECRET = "rp3-test-secret";
const RECIPIENT = { recipientKeyId: "ab".repeat(32), totpRequired: false };
const proposal = { proposalHash: PH.rrNow, baseHash: SH.g2b, accountId: A };
const RECEIPT_SECRET = new Uint8Array([...Buffer.from(RV.fixtures.receiptKey.edSeed, "hex"), ...Buffer.from(RV.fixtures.receiptKey.mldsaXi, "hex")]);
const PIN = RV.fixtures.caPin;
const CERTS = RV.fixtures.certs;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const keysAt = (t: number) => receiptKeysFrom(CERTS, PIN, t);

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});
beforeEach(() => clearReceiptCache());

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

describe.each(adapters)("head receipts on .com (%s)", (_name, make) => {
  async function world(withKey = true) {
    let now = NOW;
    const { store, replay } = make();
    const deps: AuthStateServiceDeps = {
      store,
      replay,
      now: () => now,
      recoveryProofSecret: SECRET,
      grantRecipient: async () => RECIPIENT,
      ...(withKey ? { receiptSecret: RECEIPT_SECRET } : {}),
    };
    await seedCredentialAccount(store, "harbour");
    return { deps, advance: (ms: number) => (now += ms), set: (t: number) => (now = t), at: () => now };
  }
  const post = (deps: AuthStateServiceDeps, ...hops: unknown[]) => handlePostAuthState(deps, A, { hops });
  const receiptOf = (r: { body: unknown }) => (r.body as { receipt?: unknown }).receipt;
  const fieldsOf = (r: unknown, t = NOW) => {
    const v = verifyHeadReceipt(r, keysAt(t));
    if (!v.ok) throw new Error(v.code);
    return v.receipt;
  };
  async function pending(w: Awaited<ReturnType<typeof world>>) {
    for (const h of [H.g2, H.g2b]) {
      w.set(h.body.issuedAt);
      expect((await post(w.deps, h)).status).toBe(200);
    }
    w.set(NOW);
    return post(w.deps, { ...clone(H.rrNow), rp3: await mintRecoveryProof(SECRET, A, PEOPLE.a, RECIPIENT, w.at()) });
  }

  it("serves a receipt for the effective head with the head, the chain and every accepted write", async () => {
    const w = await world();
    expect(fieldsOf(receiptOf(await handleGetAuthStateHead(w.deps, A)))).toEqual({ accountId: A, version: 1, stateHash: SH.g1, pending: "none", issuedAt: NOW });
    w.set(H.g2.body.issuedAt);
    const t = w.at();
    expect(fieldsOf(receiptOf(await post(w.deps, H.g2)), t)).toMatchObject({ version: 2, stateHash: SH.g2 });
    expect(fieldsOf(receiptOf(await handleGetAuthState(w.deps, A, "0")), t)).toMatchObject({ version: 2 });
    expect(fieldsOf(receiptOf(await handleGetHeadReceipt(w.deps, A)), t)).toMatchObject({ version: 2 });
  });

  it("reissues at most once a minute while nothing changes", async () => {
    const w = await world();
    const a = receiptOf(await handleGetHeadReceipt(w.deps, A));
    w.advance(RECEIPT_REISSUE_MS - 1);
    expect(receiptOf(await handleGetHeadReceipt(w.deps, A))).toEqual(a);
    w.advance(1);
    expect(fieldsOf(receiptOf(await handleGetHeadReceipt(w.deps, A)), w.at()).issuedAt).toBe(w.at());
  });

  it("names a waiting recovery in `pending`, never as the head", async () => {
    const w = await world();
    const r = await pending(w);
    expect(r.status).toBe(202);
    expect(fieldsOf(receiptOf(r))).toMatchObject({ version: 3, stateHash: SH.g2b, pending: `${PH.rrNow}:${CANCEL_BY}` });
  });

  it("signs the effect entry's decision with the receipt key", async () => {
    const w = await world();
    await pending(w);
    w.advance(CANCEL_BY + 1 - w.at());
    expect((await runRecoveryTick(w.deps)).applied).toBe(1);
    const chain = (await handleGetAuthState(w.deps, A, "3")).body as { hops: Array<{ decision: unknown }>; receipt: unknown };
    const d = verifyRecoveryDecision(chain.hops[0]!.decision, keysAt(w.at()));
    expect(d).toMatchObject({ accountId: A, proposalHash: PH.rrNow, outcome: "effective", cancelDigest: "none", cancelBy: CANCEL_BY, decidedAt: w.at() });
    expect(fieldsOf(chain.receipt, w.at())).toMatchObject({ version: 4, pending: "none" });
  });

  it("returns and keeps a signed `cancelled` decision over the cancel as kept", async () => {
    const w = await world();
    await pending(w);
    const cancel = freshCancel(proposal, H.g2b.body, "a", "b", w.at(), await mintRecoveryProof(SECRET, A, PEOPLE.b, RECIPIENT, w.at()));
    const r = await handleRecoveryCancel(w.deps, cancel);
    expect(r.status).toBe(200);
    const body = r.body as { decision: unknown; receipt: unknown };
    const { rp3: _rp3, ...kept } = cancel;
    expect(verifyRecoveryDecision(body.decision, keysAt(NOW))).toMatchObject({ outcome: "cancelled", cancelDigest: cancelDigest(kept) });
    expect(fieldsOf(body.receipt)).toMatchObject({ version: 4, pending: "none" });
    expect(((await handleGetRecoveryPending(w.deps, A)).body as { decision: unknown }).decision).toEqual(body.decision);
  });

  it("reads a box's heartbeat receipt: its own is fine, a conflicting one becomes a proof in the inbox", async () => {
    const w = await world();
    const proofs = new InMemoryEquivocationProofStorage();
    const deps = { ...w.deps, proofs, certs: CERTS, caPin: PIN };
    const own = receiptOf(await handleGetHeadReceipt(w.deps, A));
    expect(await consumeBoxHeadReceipt(deps, A, own)).toBe("ok");
    expect(await consumeBoxHeadReceipt(deps, A, undefined)).toBe("ignored");
    expect(await consumeBoxHeadReceipt(deps, "cd".repeat(16), own)).toBe("ignored");
    expect(await consumeBoxHeadReceipt(deps, A, { ...(own as object), stateHash: "ee".repeat(32) })).toBe("ignored");
    // Signed by the receipt key, version 1 but another state: `.com` showed the box a different head.
    const forged = signHeadReceipt({ accountId: A, version: 1, stateHash: "ee".repeat(32), pending: "none", issuedAt: NOW - MIN }, RECEIPT_SECRET);
    const err = console.error;
    console.error = () => {};
    try {
      expect(await consumeBoxHeadReceipt(deps, A, forged)).toBe("equivocation");
    } finally {
      console.error = err;
    }
    const listed = (await handleListEquivocation({ proofs }, A)).body as { proofs: Array<{ reason: string }> };
    expect(listed.proofs.map((p) => p.reason)).toEqual(["same-version"]);
  });

  it("issues nothing without a receipt key", async () => {
    const w = await world(false);
    expect(receiptOf(await handleGetAuthStateHead(w.deps, A))).toBeUndefined();
    expect((await handleGetHeadReceipt(w.deps, A)).status).toBe(503);
  });
});

describe("transparency inbox", () => {
  const rk = hybridSigKeygen(Buffer.from(RV.fixtures.receiptKey.edSeed, "hex"), Buffer.from(RV.fixtures.receiptKey.mldsaXi, "hex"));
  const r = (stateHash: string, issuedAt: number) => signHeadReceipt({ accountId: A, version: 5, stateHash, pending: "none", issuedAt }, rk.secretKey);
  const fork = crossCheck(r("aa".repeat(32), NOW - MIN), r("bb".repeat(32), NOW - 2 * MIN), keysAt(NOW));
  if (fork.ok || fork.code !== "equivocation") throw new Error("fixture: no fork");

  it("keeps a verified proof once and serves it", async () => {
    const proofs = new InMemoryEquivocationProofStorage();
    const deps = { proofs, certs: CERTS, caPin: PIN, now: () => NOW };
    const first = await handlePostEquivocation(deps, { proof: fork.proof });
    expect(first.status).toBe(201);
    expect((await handlePostEquivocation(deps, { proof: fork.proof })).status).toBe(200);
    const list = (await handleListEquivocation({ proofs }, A)).body as { proofs: Array<{ id: string; reason: string; proof: unknown }> };
    expect(list.proofs).toEqual([{ id: (first.body as { id: string }).id, reason: "same-version", receivedAt: NOW, proof: fork.proof }]);
  });

  it("refuses a pair that does not conflict, a proof under an uncertified CA and a bad account id", async () => {
    const proofs = new InMemoryEquivocationProofStorage();
    const deps = { proofs, certs: CERTS, caPin: PIN, now: () => NOW };
    const same = r("aa".repeat(32), NOW - MIN);
    expect((await handlePostEquivocation(deps, { proof: { v: 1, accountId: A, reason: "same-version", a: same, b: same } })).status).toBe(400);
    expect((await handlePostEquivocation({ ...deps, caPin: { keyIds: [] } }, { proof: fork.proof })).status).toBe(400);
    expect((await handleListEquivocation({ proofs }, "nope")).status).toBe(400);
  });
});
