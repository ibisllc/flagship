// Generator of packages/protocol/test-vectors/recovery-record-v4 (pq-suites.md §32.1; P12).
// Run: npx tsx scripts/q01-vectors.mjs --write recovery-record-v4   (tsx: it imports the TypeScript sources)
import { gcm } from "@noble/ciphers/aes";
import {
  recoveryMaster,
  recoveryPrfSalt,
  recoveryRecipientKeyId,
  recoveryWrapKey,
  sealRecoveryRecordV4,
} from "../../packages/protocol/src/recoveryRecordV4.ts";
import { fx } from "../q01-vectors.mjs";

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (h) => Uint8Array.from(Buffer.from(h, "hex"));
const te = new TextEncoder();

export async function generate({ fixtures: F, now }) {
  const accountId = F.accountId;
  const otherAccountId = hex(fx("recovery-record-v4/other-account").subarray(0, 16));
  const passphrase = "correct horse battery staple";
  const passkeyCredentialId = hex(fx("recovery-record-v4/passkey").subarray(0, 20));
  const recipientKeyId = recoveryRecipientKeyId(unhex(passkeyCredentialId));
  const otherRecipientKeyId = recoveryRecipientKeyId(unhex(hex(fx("recovery-record-v4/other-passkey").subarray(0, 20))));
  const prfOut = hex(fx("recovery-record-v4/prf"));
  const wrongPrfOut = hex(fx("recovery-record-v4/wrong-prf"));
  const plaintext = {
    v: 4,
    accountId,
    umk: F.umk,
    umkEpoch: 1,
    raEdSeed: F.recoveryAuthorities.ra.edSeed,
    raMldsaXi: F.recoveryAuthorities.ra.mldsaXi,
    genesisHash: hex(fx("recovery-record-v4/genesis")),
    head: { version: 2, stateHash: hex(fx("recovery-record-v4/head")) },
  };
  const nonceOf = (c) => fx(`${c}/nonce`).subarray(0, 12);
  const cases = [];

  const master = recoveryMaster(passphrase, accountId);
  cases.push({
    name: "derive-master-and-prf-salt",
    kind: "derive",
    input: { passphrase, accountId },
    expect: "ok",
    output: { master: hex(master), prfSalt: hex(recoveryPrfSalt(master)) },
  });
  cases.push({ name: "derive-passphrase-too-short", kind: "derive", input: { passphrase: "seven77", accountId }, expect: "bad-encoding" });
  cases.push({ name: "derive-account-id-uppercase", kind: "derive", input: { passphrase, accountId: accountId.toUpperCase() }, expect: "bad-encoding" });

  cases.push({ name: "recipient-key-id", kind: "recipient", input: { passkeyCredentialId }, expect: "ok", output: { recipientKeyId } });

  const blob = sealRecoveryRecordV4(plaintext, unhex(prfOut), recipientKeyId, nonceOf("seal-ok"));
  cases.push({
    name: "seal-ok",
    kind: "seal",
    input: { plaintext, prfOut, recipientKeyId, nonce: hex(nonceOf("seal-ok")) },
    expect: "ok",
    output: { wrapKey: hex(recoveryWrapKey(unhex(prfOut), accountId, recipientKeyId)), blob },
  });
  cases.push({ name: "seal-v3-plaintext", kind: "seal", input: { plaintext: { ...plaintext, v: 3 }, prfOut, recipientKeyId, nonce: hex(nonceOf("seal-v3")) }, expect: "unsupported-version" });
  cases.push({ name: "seal-epoch-zero", kind: "seal", input: { plaintext: { ...plaintext, umkEpoch: 0 }, prfOut, recipientKeyId, nonce: hex(nonceOf("seal-e0")) }, expect: "bad-encoding" });

  const open = (name, input, expect, output) => cases.push({ name, kind: "open", input: { prfOut, accountId, recipientKeyId, ...input }, expect, ...(output ? { output } : {}) });
  open("open-ok", { blob }, "ok", { plaintext });
  open("open-wrong-passphrase", { blob, prfOut: wrongPrfOut }, "decrypt-failed");
  open("open-other-account", { blob, accountId: otherAccountId }, "decrypt-failed");
  open("open-other-passkey", { blob, recipientKeyId: otherRecipientKeyId }, "decrypt-failed");
  open("open-tampered", { blob: blob.slice(0, -2) + (blob.endsWith("00") ? "01" : "00") }, "decrypt-failed");
  open("open-too-short", { blob: blob.slice(0, 56) }, "bad-encoding");
  open("open-uppercase-hex", { blob: blob.toUpperCase() }, "bad-encoding");

  // Plaintexts no writer makes, sealed under the right key (the reader must still refuse them).
  const raw = (c, bytes) => {
    const n = nonceOf(c);
    const key = recoveryWrapKey(unhex(prfOut), accountId, recipientKeyId);
    const ct = gcm(key, n, te.encode(`flagship/recovery-record/v4|${accountId}|${recipientKeyId}`)).encrypt(bytes);
    return hex(n) + hex(ct);
  };
  const canon = (o) => JSON.stringify(Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]])));
  open("open-v3-plaintext", { blob: raw("open-v3", te.encode(canon({ ...plaintext, v: 3 }))) }, "unsupported-version");
  open("open-extra-field", { blob: raw("open-extra", te.encode(canon({ ...plaintext, email: "x" }))) }, "bad-encoding");
  open("open-names-another-account", { blob: raw("open-other", te.encode(canon({ ...plaintext, accountId: otherAccountId }))) }, "bad-encoding");
  open("open-not-canonical", { blob: raw("open-ws", te.encode(JSON.stringify(plaintext, null, 1))) }, "bad-encoding");

  return {
    set: "recovery-record-v4",
    spec: "pq-suites.md §32.1",
    generator: "scripts/q01-vectors/recovery-record-v4.mjs",
    about:
      "Cloud recovery record v4 (the escrow). Kind derive: Argon2id(passphrase, 'flagship/recovery-argon2/v4|' + " +
      "accountId; m 46 MiB, t 3, p 1) then the PRF salt. Kind recipient: SHA-256(passkey credential id)[0..16]. Kind " +
      "seal: the wrap key from the PRF output and the blob (hex: nonce 12 B ‖ AES-256-GCM) with the given nonce. Kind " +
      "open: opening a blob; a wrong PRF output (wrong passphrase), another account or another passkey is " +
      "decrypt-failed; a decrypted plaintext that is not exactly a canonical v4 object for this account is refused.",
    now,
    fixtures: { accountId, passphrase, passkeyCredentialId, prfOut },
    cases,
  };
}
