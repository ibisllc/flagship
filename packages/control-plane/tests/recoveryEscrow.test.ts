// Per-person recovery records on `.com` (pq-suites.md §32.1 R2; Q01 P12R): staged beside the hop naming their digest,
// activated with it, dropped with a retired factor set; the gated download refuses without the person's passkey.
import { describe, expect, it } from "vitest";
import {
  InMemoryCommandReplayStore,
  credentialId,
  hybridSealKeygen,
  hybridSigKeygen,
  pqKeyId,
  recoveryEscrowDigest,
  recoveryRecipientKeyId,
  sealEscrowUmk,
  sealRecoveryRecordV4,
  signAuthStateBody,
  sortHopSigs,
  stateHash,
  type AuthStateBody,
} from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryRecoveryRecordV4Storage, InMemoryStorage } from "@flagship/storage";
import { handlePostAuthState } from "../src/authStateService.js";
import { recoveryPasskeyPolicy } from "../src/passkeyAssertion.js";
import { handleEscrowChallenge, handleEscrowFetch } from "../src/recoveryEscrow.js";
import { handleRecoverySignup } from "../src/recoverySignup.js";
import { SIGNUP_PASSKEY, signupBody } from "./support/signupBody.js";

const NOW = 1_790_000_000_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const rnd = (n = 32) => crypto.getRandomValues(new Uint8Array(n));
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

async function signedUp() {
  const storage = new InMemoryStorage();
  const records = new InMemoryRecoveryRecordV4Storage();
  const store = new InMemoryAuthStateStorage(records);
  const passkeyPolicy = recoveryPasskeyPolicy("flagshipserver.com");
  await storage.usernameOffers.record("quiet-harbour", "k", NOW - 60_000);
  const authState = { store, replay: () => new InMemoryCommandReplayStore(), now: () => NOW, escrow: { records, passkeyPolicy } };
  const s = signupBody("quiet-harbour", NOW);
  const r = await handleRecoverySignup({ usernames: storage.usernames, offers: storage.usernameOffers, authState, records, passkeyPolicy }, s.body);
  expect(r.status).toBe(200);
  return { s, store, records, authState };
}

/** A `change` on the signup head in which the key surface sets its own person's new factors (or retires them). */
function factorChange(s: ReturnType<typeof signupBody>, retire = false) {
  const raEd = rnd();
  const raMl = rnd();
  const pk = hybridSigKeygen(raEd, raMl).publicKey;
  const edPub = hex(pk.subarray(0, 32));
  const mldsaPub = hex(pk.subarray(32));
  const escrowKemSeed = rnd();
  const kem = hybridSealKeygen(escrowKemSeed).publicKey;
  const recipientKeyId = recoveryRecipientKeyId(Buffer.from(SIGNUP_PASSKEY.credentialIdHex, "hex"));
  const blob = sealRecoveryRecordV4(
    { v: 4, accountId: s.accountId, personId: s.personId, raEdSeed: hex(raEd), raMldsaXi: hex(raMl), escrowKemSeed: hex(escrowKemSeed), genesisHash: stateHash(s.genesis), head: { version: 2, stateHash: stateHash(s.change) } },
    rnd(),
    recipientKeyId,
  );
  const umkSeal = sealEscrowUmk({ escrowKemPub: kem, accountId: s.accountId, personId: s.personId, umkEpoch: 1, umk: s.umk, srk: s.srk, issuedAt: NOW });
  const person = s.change.people[0]!;
  const body: AuthStateBody = {
    ...s.change,
    version: 3,
    prevHash: stateHash(s.change),
    issuedAt: NOW - 100,
    people: [retire
      ? { id: person.id, level: person.level }
      : { ...person, recovery: { id: credentialId(edPub, mldsaPub), edPub, mldsaPub, escrowKemPub: hex(kem), escrowKemKeyId: hex(pqKeyId(0x0001, kem)), escrowDigest: recoveryEscrowDigest(blob) } }],
  };
  const sigs = [signAuthStateBody(body, "credential", s.ks.secret, { cred: s.ks.credId })];
  if (!retire) sigs.push(signAuthStateBody(body, "recovery-authority-new", new Uint8Array([...raEd, ...raMl]), { person: s.personId }));
  const item = { personId: s.personId, passkeyCredentialId: SIGNUP_PASSKEY.credentialIdHex, passkeyAttestationObject: SIGNUP_PASSKEY.attestationObject, blob, umkSeal };
  return { hop: { body, sigs: sortHopSigs(sigs), records: [] }, item, digest: recoveryEscrowDigest(blob) };
}

describe("recovery records v4 per person on .com", () => {
  it("a factor change needs its record beside it; the record becomes active with the hop", async () => {
    const w = await signedUp();
    const old = (await w.records.active(w.s.accountId, w.s.personId))!;
    const c = factorChange(w.s);
    const bare = await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop] });
    expect(code(bare)).toBe("recovery-record-missing");
    expect(bare.status).toBe(409);
    const otherItem = { ...c.item, blob: factorChange(w.s).item.blob };
    expect(code(await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop], recovery: [otherItem] }))).toBe("recovery-record-missing");
    const r = await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop], recovery: [c.item] });
    expect(r.status).toBe(200);
    const now = (await w.records.active(w.s.accountId, w.s.personId))!;
    expect(now.escrowDigest).toBe(c.digest);
    expect(await w.records.get(w.s.accountId, w.s.personId, old.escrowDigest)).toBeUndefined();
  });

  it("retiring a person's factors drops every record of that person", async () => {
    const w = await signedUp();
    const c = factorChange(w.s, true);
    expect((await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop] })).status).toBe(200);
    expect(await w.records.activeFor(w.s.accountId)).toEqual([]);
  });

  it("refuses a malformed recovery item", async () => {
    const w = await signedUp();
    const c = factorChange(w.s);
    expect(code(await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop], recovery: [{ ...c.item, extra: 1 }] }))).toBe("bad-encoding");
    expect(code(await handlePostAuthState(w.authState, w.s.accountId, { hops: [c.hop], recovery: [{ ...c.item, umkSeal: "00" }] }))).toBe("bad-encoding");
  });

  it("the gated download needs a fresh challenge and the person's passkey", async () => {
    const w = await signedUp();
    const deps = { records: w.records, passkeyPolicy: recoveryPasskeyPolicy("flagshipserver.com"), challengeSecret: "s".repeat(64), challenges: { consumeChallenge: async () => true }, now: () => NOW };
    const ch = await handleEscrowChallenge(deps, w.s.accountId, w.s.personId);
    expect(ch.status).toBe(200);
    const challenge = (ch.body as { challenge: string }).challenge;
    expect(code(await handleEscrowFetch(deps, w.s.accountId, w.s.personId, { passkey: { challenge, assertion: {} } }))).toBe("passkey-invalid");
    expect(code(await handleEscrowFetch(deps, w.s.accountId, w.s.personId, { passkey: { challenge: "AAAA", assertion: {} } }))).toBe("passkey-challenge");
    const otherPerson = hex(rnd(16));
    expect(code(await handleEscrowFetch(deps, w.s.accountId, otherPerson, { passkey: { challenge, assertion: {} } }))).toBe("recovery-retired");
    // A challenge for one person is no good for another.
    const ch2 = (await handleEscrowChallenge(deps, w.s.accountId, otherPerson)).body as { challenge: string };
    expect(code(await handleEscrowFetch(deps, w.s.accountId, w.s.personId, { passkey: { challenge: ch2.challenge, assertion: {} } }))).toBe("passkey-challenge");
    expect(code(await handleEscrowChallenge({}, w.s.accountId, w.s.personId))).toBe("passkey-unavailable");
  });
});
