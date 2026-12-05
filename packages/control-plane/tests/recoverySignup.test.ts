// Account creation from the recovery surface (pq-suites.md §28.3, §32.1, §32.5; owner decision D1; Q01 P12).
import { afterAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  InMemoryCommandReplayStore,
  compareRecoveryWithState,
  escrowAnchor,
  openEscrowUmk,
  openRecoveryRecordV4,
  recoveryEscrowDigest,
  signAuthStateBody,
  stateHash,
  verifyHop,
} from "@flagship/protocol";
import {
  D1AuthStateStorage,
  D1RecoveryRecordV4Storage,
  InMemoryAuthStateStorage,
  InMemoryRecoveryRecordV4Storage,
  InMemoryStorage,
  type AuthStateStorage,
  type RecoveryRecordV4Storage,
} from "@flagship/storage";
import { receiptKeysFrom, verifyHeadReceipt } from "@flagship/protocol";
import { handleGetAuthStateHead } from "../src/authStateService.js";
import { clearReceiptCache } from "../src/headReceiptService.js";
import { recoveryPasskeyPolicy } from "../src/passkeyAssertion.js";
import { handleRecoverySignup, noAccountKeyMarker, grantRecipientV4, type RecoverySignupDeps } from "../src/recoverySignup.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { SIGNUP_PASSKEY, signupBody } from "./support/signupBody.js";

const NOW = 1_790_000_000_000;
const RV = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/head-receipt/vectors.json"), "utf8"));
const RECEIPT_SECRET = new Uint8Array([...Buffer.from(RV.fixtures.receiptKey.edSeed, "hex"), ...Buffer.from(RV.fixtures.receiptKey.mldsaXi, "hex")]);
const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

const adapters: Array<[string, () => { store: AuthStateStorage; records: RecoveryRecordV4Storage }]> = [
  ["InMemory", () => {
    const records = new InMemoryRecoveryRecordV4Storage();
    return { store: new InMemoryAuthStateStorage(records), records };
  }],
  ["D1", () => {
    const db = createSqliteD1();
    handles.push(db);
    return { store: new D1AuthStateStorage(db), records: new D1RecoveryRecordV4Storage(db) };
  }],
];

describe.each(adapters)("recovery-surface signup (%s)", (_name, make) => {
  async function world(name = "quiet-harbour") {
    const storage = new InMemoryStorage();
    const { store, records } = make();
    await storage.usernameOffers.record(name, "browser-key", NOW - 60_000);
    const deps: RecoverySignupDeps = {
      usernames: storage.usernames,
      offers: storage.usernameOffers,
      authState: { store, replay: () => new InMemoryCommandReplayStore(), now: () => NOW },
      records,
      passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com"),
    };
    return { storage, deps, store, records };
  }

  it("answers with the head receipt when .com holds the receipt key", async () => {
    clearReceiptCache();
    const w = await world();
    w.deps.authState.receiptSecret = RECEIPT_SECRET;
    const s = signupBody("quiet-harbour", NOW);
    const r = await handleRecoverySignup(w.deps, s.body);
    expect(r.status).toBe(200);
    const v = verifyHeadReceipt((r.body as { receipt?: unknown }).receipt, receiptKeysFrom(RV.fixtures.certs, RV.fixtures.caPin, NOW));
    expect(v.ok && v.receipt).toMatchObject({ accountId: s.accountId, version: 2, stateHash: stateHash(s.change), pending: "none" });
  });

  it("creates the account: name, chain to the enrolled browser and the founder's record and UMK seal", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const r = await handleRecoverySignup(w.deps, s.body);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, username: "quiet-harbour", accountId: s.accountId, version: 2, stateHash: stateHash(s.change), credId: s.browserCredId });
    expect((await handleGetAuthStateHead(w.deps.authState, s.accountId)).body).toMatchObject({ version: 2, stateHash: stateHash(s.change) });
    expect(await w.store.accountIdFor("quiet-harbour")).toBe(s.accountId);
    const name = await w.storage.usernames.get("quiet-harbour");
    expect(name?.irkPubHex).toBe(noAccountKeyMarker(s.accountId));
    const rec = await w.records.active(s.accountId, s.personId);
    expect(rec).toMatchObject({
      passkeyCredentialId: SIGNUP_PASSKEY.credentialIdHex, blob: s.body.recovery.blob, umkSeal: s.body.recovery.umkSeal, umkEpoch: 1,
      state: "active", escrowDigest: recoveryEscrowDigest(s.body.recovery.blob),
    });
    expect(r.body).toMatchObject({ personId: s.personId });
    expect((r.body as { receipt?: unknown }).receipt).toBeUndefined();
    expect(await grantRecipientV4(w.records, async () => false, s.accountId, s.personId)).toEqual({ recipientKeyId: rec!.recipientKeyId, totpRequired: false });
    expect(await grantRecipientV4(w.records, async () => false, s.accountId, "0".repeat(32))).toBeUndefined();
    expect(await w.storage.usernameOffers.isOffered("quiet-harbour", 0)).toBe(false);
  });

  it("finishes a retried signup and refuses another account taking the same name", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    expect((await handleRecoverySignup(w.deps, s.body)).status).toBe(200);
    expect((await handleRecoverySignup(w.deps, s.body)).status).toBe(200);
    const other = signupBody("quiet-harbour", NOW);
    expect(code(await handleRecoverySignup(w.deps, other.body))).toBe("taken");
  });

  it("refuses a name nobody was offered", async () => {
    const w = await world();
    expect((await handleRecoverySignup(w.deps, signupBody("loud-harbour", NOW).body)).status).toBe(403);
  });

  it("refuses a genesis without the recovery authority, a change not signed by the key surface and an R1 checkpoint", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const noRa = clone(s.body);
    (noRa.hops[0] as { sigs: Array<{ role: string }> }).sigs = (noRa.hops[0] as { sigs: Array<{ role: string }> }).sigs.filter((x) => x.role !== "recovery-authority");
    expect(code(await handleRecoverySignup(w.deps, noRa))).toBe("auth-state-signers");
    expect((await handleRecoverySignup(w.deps, noRa)).status).toBe(403);
    const forged = clone(s.body);
    (forged.hops[1] as { sigs: unknown[] }).sigs = [signAuthStateBody(s.change, "credential", crypto.getRandomValues(new Uint8Array(64)), { cred: s.browserCredId })];
    expect((await handleRecoverySignup(w.deps, forged)).status).toBe(403);
    const withCp = { ...(clone(s.body) as Record<string, unknown>), checkpoint: {} };
    expect(code(await handleRecoverySignup(w.deps, withCp))).toBe("bad-encoding");
    expect(await w.store.accountIdFor("quiet-harbour")).toBeUndefined();
  });

  it("enrols only a browser credential, never another admin", async () => {
    const w = await world();
    const phone = signupBody("quiet-harbour", NOW, { browserKind: "phone", browserPermissions: ["admin"] });
    expect(code(await handleRecoverySignup(w.deps, phone.body))).toBe("signup-shape");
    const admin = signupBody("quiet-harbour", NOW, { browserPermissions: ["admin"] });
    expect(code(await handleRecoverySignup(w.deps, admin.body))).toBe("auth-state-scope");
  });

  it("refuses an escrow sealed to a passkey of another site or a malformed blob", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const otherPasskey = clone(s.body);
    otherPasskey.recovery.passkeyCredentialId = "ab".repeat(16);
    expect((await handleRecoverySignup(w.deps, otherPasskey)).status).toBe(403);
    const apex = { ...w.deps, passkeyPolicy: { ...w.deps.passkeyPolicy, rpIds: ["flagshipserver.com"] } };
    expect((await handleRecoverySignup(apex, s.body)).status).toBe(403);
    const shortBlob = clone(s.body);
    shortBlob.recovery.blob = "00".repeat(20);
    expect(code(await handleRecoverySignup(w.deps, shortBlob))).toBe("bad-encoding");
    expect(await w.records.activeFor(s.accountId)).toEqual([]);
  });

  it("refuses a record whose digest the genesis does not name, or a UMK seal to another key", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const other = signupBody("quiet-harbour", NOW);
    const swapped = clone(s.body);
    swapped.recovery.blob = other.body.recovery.blob;
    expect(code(await handleRecoverySignup(w.deps, swapped))).toBe("recovery-mismatch");
    const wrongSeal = clone(s.body);
    wrongSeal.recovery.umkSeal = other.body.recovery.umkSeal;
    expect(code(await handleRecoverySignup(w.deps, wrongSeal))).toBe("recovery-mismatch");
    const noSeal = clone(s.body) as { recovery: Record<string, unknown> };
    delete noSeal.recovery.umkSeal;
    expect(code(await handleRecoverySignup(w.deps, noSeal))).toBe("bad-encoding");
    expect(await w.records.activeFor(s.accountId)).toEqual([]);
  });

  it("the founder's record opens, anchors on the genesis and derives to the head (the §32.1 anchor fix)", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    expect((await handleRecoverySignup(w.deps, s.body)).status).toBe(200);
    const rec = (await w.records.active(s.accountId, s.personId))!;
    const plain = openRecoveryRecordV4(rec.blob, s.prfOut, s.accountId, s.personId, rec.recipientKeyId);
    expect(plain.head).toEqual({ version: 0, stateHash: "0".repeat(64) });
    const { umk, srk } = openEscrowUmk(unhex(plain.escrowKemSeed), s.accountId, s.personId, rec.umkEpoch, rec.umkSeal);
    expect(Buffer.from(umk).equals(Buffer.from(s.umk))).toBe(true);
    expect(Buffer.from(srk).equals(Buffer.from(s.srk))).toBe(true);
    const g = verifyHop(null, s.body.hops[0], undefined, NOW);
    if (!g.ok) throw new Error(g.code);
    const h = verifyHop(g.state, s.body.hops[1], new Map(g.state.records), NOW);
    if (!h.ok) throw new Error(h.code);
    expect(escrowAnchor([g.state, h.state], plain, rec.blob)).toEqual({ ok: true, version: 1 });
    expect(compareRecoveryWithState({ plaintext: plain, blobHex: rec.blob, umk, state: h.state.body })).toBe("ok");
    // Another record (or a head that no longer names this digest) does not anchor.
    const other = signupBody("quiet-harbour", NOW);
    expect(escrowAnchor([g.state, h.state], plain, other.body.recovery.blob).ok).toBe(false);
    expect(compareRecoveryWithState({ plaintext: plain, blobHex: rec.blob, umk: other.umk, state: h.state.body })).toBe("recovery-mismatch");
  });
});
