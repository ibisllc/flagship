// Generator of packages/protocol/test-vectors/recovery-record-v4 (pq-suites.md §32.1 R2; P12, P12R).
// Run: npx tsx scripts/q01-vectors.mjs --write recovery-record-v4   (tsx: it imports the TypeScript sources)
import { gcm } from "@noble/ciphers/aes";
import {
  RECOVERY_ANCHOR_EMPTY,
  recoveryEscrowDigest,
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  recoverySetFromRecord,
  recoveryWrapKey,
  sealEscrowUmk,
  sealRecoveryRecordV4,
  umkPublicKeys,
} from "../../packages/protocol/src/recoveryRecordV4.ts";
import { fx, caseRandom } from "../q01-vectors.mjs";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const te = new TextEncoder();

export async function generate({ fixtures: F, now }) {
  const accountId = F.accountId;
  const personId = F.people.a;
  const otherPersonId = F.people.b;
  const otherAccountId = hex(fx("recovery-record-v4/other-account").subarray(0, 16));
  const passphrase = "correct horse battery staple";
  const passkeyCredentialId = hex(fx("recovery-record-v4/passkey").subarray(0, 20));
  const recipientKeyId = recoveryRecipientKeyId(unhex(passkeyCredentialId));
  const otherRecipientKeyId = recoveryRecipientKeyId(unhex(hex(fx("recovery-record-v4/other-passkey").subarray(0, 20))));
  const prfOut = hex(fx("recovery-record-v4/prf"));
  const wrongPrfOut = hex(fx("recovery-record-v4/wrong-prf"));
  const ra = F.recoveryAuthorities.ra;
  const srk = hex(fx("recovery-record-v4/srk"));
  // A record written against a later state (a factor change at version 3), and one written at signup (§32.1 anchor fix).
  const plaintext = {
    v: 4,
    accountId,
    personId,
    raEdSeed: ra.edSeed,
    raMldsaXi: ra.mldsaXi,
    escrowKemSeed: ra.escrowKemSeed,
    genesisHash: hex(fx("recovery-record-v4/genesis")),
    head: { version: 2, stateHash: hex(fx("recovery-record-v4/head")) },
  };
  const signupPlaintext = { ...plaintext, genesisHash: RECOVERY_ANCHOR_EMPTY.genesisHash, head: { ...RECOVERY_ANCHOR_EMPTY.head } };
  const nonceOf = (c) => fx(`${c}/nonce`).subarray(0, 12);
  const cases = [];

  const master = recoveryMaster(passphrase, accountId, personId);
  cases.push({
    name: "derive-master-and-prf-salt",
    kind: "derive",
    input: { passphrase, accountId, personId },
    expect: "ok",
    output: { master: hex(master), prfSalt: hex(recoveryPrfSalt(master)) },
  });
  const master2 = recoveryMaster(passphrase, accountId, otherPersonId);
  cases.push({
    name: "derive-other-person-other-salt",
    kind: "derive",
    input: { passphrase, accountId, personId: otherPersonId },
    expect: "ok",
    output: { master: hex(master2), prfSalt: hex(recoveryPrfSalt(master2)) },
  });
  cases.push({ name: "derive-passphrase-too-short", kind: "derive", input: { passphrase: "seven77", accountId, personId }, expect: "bad-encoding" });
  cases.push({ name: "derive-account-id-uppercase", kind: "derive", input: { passphrase, accountId: accountId.toUpperCase(), personId }, expect: "bad-encoding" });
  cases.push({ name: "derive-person-id-short", kind: "derive", input: { passphrase, accountId, personId: personId.slice(2) }, expect: "bad-encoding" });

  cases.push({ name: "recipient-key-id", kind: "recipient", input: { passkeyCredentialId }, expect: "ok", output: { recipientKeyId } });

  const seal = (name, pt) => {
    const blob = sealRecoveryRecordV4(pt, unhex(prfOut), recipientKeyId, nonceOf(name));
    cases.push({
      name,
      kind: "seal",
      input: { plaintext: pt, prfOut, recipientKeyId, nonce: hex(nonceOf(name)) },
      expect: "ok",
      output: { wrapKey: hex(recoveryWrapKey(unhex(prfOut), accountId, pt.personId, recipientKeyId)), blob, escrowDigest: recoveryEscrowDigest(blob) },
    });
    return blob;
  };
  const blob = seal("seal-ok", plaintext);
  const signupBlob = seal("seal-signup-anchor", signupPlaintext);
  const badSeal = (name, pt, expect) => cases.push({ name, kind: "seal", input: { plaintext: pt, prfOut, recipientKeyId, nonce: hex(nonceOf(name)) }, expect });
  badSeal("seal-v3-plaintext", { ...plaintext, v: 3 }, "unsupported-version");
  badSeal("seal-with-umk-field", { ...plaintext, umk: F.umk }, "bad-encoding");
  badSeal("seal-version-zero-real-hash", { ...plaintext, head: { version: 0, stateHash: plaintext.head.stateHash } }, "bad-encoding");
  badSeal("seal-version-zero-real-genesis", { ...signupPlaintext, genesisHash: plaintext.genesisHash }, "bad-encoding");
  badSeal("seal-zero-hash-at-version-two", { ...plaintext, head: { version: 2, stateHash: "0".repeat(64) } }, "bad-encoding");

  const open = (name, input, expect, output) =>
    cases.push({ name, kind: "open", input: { prfOut, accountId, personId, recipientKeyId, ...input }, expect, ...(output ? { output } : {}) });
  open("open-ok", { blob }, "ok", { plaintext });
  open("open-signup-anchor", { blob: signupBlob }, "ok", { plaintext: signupPlaintext });
  open("open-wrong-passphrase", { blob, prfOut: wrongPrfOut }, "decrypt-failed");
  open("open-other-account", { blob, accountId: otherAccountId }, "decrypt-failed");
  open("open-other-person", { blob, personId: otherPersonId }, "decrypt-failed");
  open("open-other-passkey", { blob, recipientKeyId: otherRecipientKeyId }, "decrypt-failed");
  open("open-tampered", { blob: blob.slice(0, -2) + (blob.endsWith("00") ? "01" : "00") }, "decrypt-failed");
  open("open-too-short", { blob: blob.slice(0, 56) }, "bad-encoding");
  open("open-uppercase-hex", { blob: blob.toUpperCase() }, "bad-encoding");

  // Plaintexts no writer makes, sealed under the right key (the reader must still refuse them).
  const raw = (c, bytes) => {
    const n = nonceOf(c);
    const key = recoveryWrapKey(unhex(prfOut), accountId, personId, recipientKeyId);
    const ct = gcm(key, n, te.encode(`flagship/recovery-record/v4|${accountId}|${personId}|${recipientKeyId}`)).encrypt(bytes);
    return hex(n) + hex(ct);
  };
  const canon = (o) => JSON.stringify(Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]])));
  open("open-v3-plaintext", { blob: raw("open-v3", te.encode(canon({ ...plaintext, v: 3 }))) }, "unsupported-version");
  open("open-extra-field", { blob: raw("open-extra", te.encode(canon({ ...plaintext, email: "x" }))) }, "bad-encoding");
  open("open-names-another-account", { blob: raw("open-other", te.encode(canon({ ...plaintext, accountId: otherAccountId }))) }, "bad-encoding");
  open("open-names-another-person", { blob: raw("open-other-person", te.encode(canon({ ...plaintext, personId: otherPersonId }))) }, "bad-encoding");
  open("open-not-canonical", { blob: raw("open-ws", te.encode(JSON.stringify(plaintext, null, 1))) }, "bad-encoding");

  // The UMK seal (§32.1 R2): UMK ‖ SRK to the person's escrow KEM key.
  const set = recoverySetFromRecord(plaintext);
  const umkSeal = (name) => sealEscrowUmk({
    escrowKemPub: unhex(set.escrowKemPub), accountId, personId, umkEpoch: 1, umk: unhex(F.umk), srk: unhex(srk), issuedAt: now,
    eseed: unhex(caseRandom(name).eseed),
  });
  const sealed = umkSeal("umk-seal-ok");
  cases.push({
    name: "umk-seal-ok",
    kind: "umk-seal",
    input: { escrowKemSeed: ra.escrowKemSeed, accountId, personId, umkEpoch: 1, umk: F.umk, srk, issuedAt: now, eseed: caseRandom("umk-seal-ok").eseed },
    expect: "ok",
    output: { escrowKemPub: set.escrowKemPub, escrowKemKeyId: set.escrowKemKeyId, seal: sealed },
  });
  const openSeal = (name, input, expect) =>
    cases.push({ name, kind: "umk-open", input: { escrowKemSeed: ra.escrowKemSeed, accountId, personId, umkEpoch: 1, seal: sealed, ...input }, expect, ...(expect === "ok" ? { output: { umk: F.umk, srk } } : {}) });
  openSeal("umk-open-ok", {}, "ok");
  openSeal("umk-open-other-person", { personId: otherPersonId }, "decrypt-failed");
  openSeal("umk-open-other-epoch", { umkEpoch: 2 }, "decrypt-failed");
  openSeal("umk-open-other-escrow-key", { escrowKemSeed: F.recoveryAuthorities.ra2.escrowKemSeed }, "decrypt-failed");
  openSeal("umk-open-tampered", { seal: sealed.slice(0, -2) + (sealed.endsWith("00") ? "01" : "00") }, "decrypt-failed");
  openSeal("umk-open-epoch-zero", { umkEpoch: 0 }, "bad-encoding");

  // §33.5 (finding 7): mid-migration the download carries earlier epochs' seals; the device opens the current one
  // first, then each previous one newest first, skipping a seal that does not open.
  const umk3 = "33".repeat(32);
  const sealAt = (name, umkEpoch, umk, kemPub = set.escrowKemPub) => sealEscrowUmk({
    escrowKemPub: unhex(kemPub), accountId, personId, umkEpoch, umk: unhex(umk), srk: unhex(srk), issuedAt: now, eseed: unhex(caseRandom(name).eseed),
  });
  const s1 = sealAt("umk-any-e1", 1, F.umk);
  const s2 = sealAt("umk-any-e2", 2, F.umk2);
  const s3 = sealAt("umk-any-e3", 3, umk3);
  const ra2Set = recoverySetFromRecord({ ...plaintext, escrowKemSeed: F.recoveryAuthorities.ra2.escrowKemSeed });
  const foreign1 = sealAt("umk-any-foreign", 1, F.umk, ra2Set.escrowKemPub);
  const damaged = (x) => x.slice(0, -2) + (x.endsWith("00") ? "01" : "00");
  const any = (name, umkEpoch, umkSeal, previousUmkSeals, expect, opened) =>
    cases.push({
      name,
      kind: "umk-open-any",
      input: { escrowKemSeed: ra.escrowKemSeed, accountId, personId, umkEpoch, umkSeal, previousUmkSeals },
      expect,
      ...(expect === "ok" ? { output: { opened: opened.map(([e, u]) => ({ umkEpoch: e, umk: u, srk })) } } : {}),
    });
  any("umk-any-current-only", 2, s2, [], "ok", [[2, F.umk2]]);
  any("umk-any-mid-migration", 2, s2, [{ umkEpoch: 1, umkSeal: s1 }], "ok", [[2, F.umk2], [1, F.umk]]);
  any("umk-any-previous-newest-first", 3, s3, [{ umkEpoch: 1, umkSeal: s1 }, { umkEpoch: 2, umkSeal: s2 }], "ok", [[3, umk3], [2, F.umk2], [1, F.umk]]);
  any("umk-any-current-damaged", 2, damaged(s2), [{ umkEpoch: 1, umkSeal: s1 }], "ok", [[1, F.umk]]);
  any("umk-any-previous-foreign-skipped", 2, s2, [{ umkEpoch: 1, umkSeal: foreign1 }], "ok", [[2, F.umk2]]);
  any("umk-any-previous-wrong-epoch-skipped", 2, s2, [{ umkEpoch: 3, umkSeal: s1 }], "ok", [[2, F.umk2]]);
  any("umk-any-duplicate-epoch-once", 2, s2, [{ umkEpoch: 2, umkSeal: s2 }, { umkEpoch: 1, umkSeal: s1 }], "ok", [[2, F.umk2], [1, F.umk]]);
  any("umk-any-none-opens", 2, damaged(s2), [{ umkEpoch: 1, umkSeal: foreign1 }], "decrypt-failed");

  // Derive and compare (§32.1, §32.7 step 5) against the public parts of an effective head.
  const u = umkPublicKeys(unhex(F.umk));
  const state = {
    accountId,
    umkProofKey: u.umkProofKey,
    accountBackupRecipient: u.accountBackupRecipient,
    people: [
      { id: personId, level: "admin", recovery: { ...set, escrowDigest: recoveryEscrowDigest(blob) } },
      { id: F.people.m, level: "member" },
    ],
  };
  const cmp = (name, input, expect) => cases.push({ name, kind: "compare", input: { plaintext, blob, umk: F.umk, state, ...input }, expect, ...(expect === "ok" ? { output: { result: "ok" } } : {}) });
  cmp("compare-ok", {}, "ok");
  cmp("compare-without-umk", { umk: null }, "ok");
  cmp("compare-other-blob", { blob: signupBlob }, "recovery-mismatch");
  cmp("compare-other-umk", { umk: F.umk2 }, "recovery-mismatch");
  cmp("compare-other-authority", { plaintext: { ...plaintext, raEdSeed: F.recoveryAuthorities.ra2.edSeed } }, "recovery-mismatch");
  cmp("compare-other-escrow-key", { plaintext: { ...plaintext, escrowKemSeed: F.recoveryAuthorities.ra2.escrowKemSeed } }, "recovery-mismatch");
  cmp("compare-person-is-member", { plaintext: { ...plaintext, personId: F.people.m } }, "recovery-mismatch");
  cmp("compare-person-missing", { plaintext: { ...plaintext, personId: otherPersonId } }, "recovery-mismatch");
  cmp("compare-other-account", { plaintext: { ...plaintext, accountId: otherAccountId } }, "recovery-mismatch");

  return {
    set: "recovery-record-v4",
    spec: "pq-suites.md §32.1",
    generator: "scripts/q01-vectors/recovery-record-v4.mjs",
    about:
      "Cloud recovery record v4, one per admin person (R2), and the UMK seal. Kind derive: Argon2id(passphrase, " +
      "'flagship/recovery-argon2/v4|' + accountId + '|' + personId; m 46 MiB, t 3, p 1) then the PRF salt. Kind " +
      "recipient: SHA-256(passkey credential id)[0..16]. Kind seal: the wrap key (info accountId ‖ personId ‖ " +
      "recipientKeyId), the blob (hex: nonce 12 B ‖ AES-256-GCM, AAD names account, person and passkey) and its " +
      "escrowDigest = SHA-256(blob bytes); head version 0 (with zero hashes) is the signup anchor. Kind open: a wrong " +
      "PRF output (wrong passphrase), another account, person or passkey is decrypt-failed; a decrypted plaintext that " +
      "is not exactly a canonical v4 object for this account and person is refused. Kind umk-seal: " +
      "hybridSeal(escrowKemPub, 'flagship/escrow-umk/v1', sender 32 zero bytes, context [accountId, personId, " +
      "u64be(umkEpoch)], UMK ‖ SRK) with the given eseed; kind umk-open opens it. Kind umk-open-any (§33.5): open the current seal, then each previous seal newest " +
      "first (an epoch once), skipping any that does not open; output the opened list in that order, none is " +
      "decrypt-failed. Kind compare: derive and compare the " +
      "record (and the UMK, when given) with an effective head's public parts.",
    now,
    fixtures: { accountId, personId, passphrase, passkeyCredentialId, prfOut, srk },
    cases,
  };
}
