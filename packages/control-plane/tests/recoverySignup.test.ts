// Account creation from the recovery surface (pq-suites.md §28.3, §32.1, §32.5; owner decision D1; Q01 P12).
import { afterAll, describe, expect, it } from "vitest";
import { InMemoryCommandReplayStore, signAuthStateBody, stateHash } from "@flagship/protocol";
import {
  D1AuthStateStorage,
  D1RecoveryRecordV4Storage,
  InMemoryAuthStateStorage,
  InMemoryRecoveryRecordV4Storage,
  InMemoryStorage,
  type AuthStateStorage,
  type RecoveryRecordV4Storage,
} from "@flagship/storage";
import { handleGetAuthStateHead } from "../src/authStateService.js";
import { recoveryPasskeyPolicy } from "../src/passkeyAssertion.js";
import { handleRecoverySignup, noAccountKeyMarker, recoveryRecipientsV4, type RecoverySignupDeps } from "../src/recoverySignup.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { SIGNUP_PASSKEY, signupBody } from "./support/signupBody.js";

const NOW = 1_790_000_000_000;
const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

const adapters: Array<[string, () => { store: AuthStateStorage; records: RecoveryRecordV4Storage }]> = [
  ["InMemory", () => ({ store: new InMemoryAuthStateStorage(), records: new InMemoryRecoveryRecordV4Storage() })],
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

  it("creates the account: name, chain to the enrolled browser, checkpoint and the escrow", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const r = await handleRecoverySignup(w.deps, s.body);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, username: "quiet-harbour", accountId: s.accountId, version: 2, stateHash: stateHash(s.change), credId: s.browserCredId });
    expect((await handleGetAuthStateHead(w.deps.authState, s.accountId)).body).toMatchObject({ version: 2, stateHash: stateHash(s.change) });
    expect(await w.store.accountIdFor("quiet-harbour")).toBe(s.accountId);
    const name = await w.storage.usernames.get("quiet-harbour");
    expect(name?.irkPubHex).toBe(noAccountKeyMarker(s.accountId));
    const rec = await w.records.get(s.accountId);
    expect(rec).toMatchObject({ passkeyCredentialId: SIGNUP_PASSKEY.credentialIdHex, blob: s.body.recovery.blob, headVersion: 2, headHash: stateHash(s.change) });
    expect(await recoveryRecipientsV4(w.records, async () => false, s.accountId)).toEqual([{ recipientKeyId: rec!.recipientKeyId, totpRequired: false }]);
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

  it("refuses a genesis without the recovery authority, a change not signed by the key surface and a missing checkpoint", async () => {
    const w = await world();
    const s = signupBody("quiet-harbour", NOW);
    const noRa = clone(s.body);
    (noRa.hops[0] as { sigs: Array<{ role: string }> }).sigs = (noRa.hops[0] as { sigs: Array<{ role: string }> }).sigs.filter((x) => x.role !== "recovery-authority");
    expect(code(await handleRecoverySignup(w.deps, noRa))).toBe("auth-state-signers");
    expect((await handleRecoverySignup(w.deps, noRa)).status).toBe(403);
    const forged = clone(s.body);
    (forged.hops[1] as { sigs: unknown[] }).sigs = [signAuthStateBody(s.change, "credential", crypto.getRandomValues(new Uint8Array(64)), { cred: s.browserCredId })];
    expect((await handleRecoverySignup(w.deps, forged)).status).toBe(403);
    const noCp = clone(s.body) as Record<string, unknown>;
    delete noCp.checkpoint;
    expect(code(await handleRecoverySignup(w.deps, noCp))).toBe("bad-encoding");
    expect(await w.store.accountIdFor("quiet-harbour")).toBeUndefined();
  });

  it("enrols only a browser credential, never another admin", async () => {
    const w = await world();
    const phone = signupBody("quiet-harbour", NOW, { browserKind: "phone", browserPermissions: ["admin", "checkpoint"] });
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
    expect(await w.records.get(s.accountId)).toBeUndefined();
  });
});
