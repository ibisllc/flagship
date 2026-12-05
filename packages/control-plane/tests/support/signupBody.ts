/**
 * What the recovery surface sends to `POST /api/recovery/signup` (pq-suites.md §28.3, §32.1; Q01 P12), built in TS
 * for the `.com` tests: a fresh UMK, recovery authority and key-surface admin credential; the genesis; the change hop
 * enrolling one browser credential (R2: people, no checkpoint); record v4 sealed under a stand-in PRF output and the
 * recovery-passkey vector's attestation (RP ID recovery.flagshipserver.com).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  credentialFromSecrets,
  credentialId,
  generateCredentialSecrets,
  hybridSealKeygen,
  hybridSigKeygen,
  pqKeyId,
  RECOVERY_ANCHOR_EMPTY,
  recoveryEscrowDigest,
  recoveryRecipientKeyId,
  sealEscrowUmk,
  sealRecoveryRecordV4,
  type RecoveryPlaintextV4,
  signAuthStateBody,
  sortHopSigs,
  stateHash,
  type AuthStateBody,
} from "@flagship/protocol";

const PV = JSON.parse(readFileSync(resolve(__dirname, "../../../protocol/test-vectors/recovery-passkey/vectors.json"), "utf8"));
export const SIGNUP_PASSKEY = PV.entries[0] as { credentialIdHex: string; attestationObject: string };

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const rnd = (n = 32) => crypto.getRandomValues(new Uint8Array(n));
const umkDerive = (umk: Uint8Array, info: string) => hkdf(sha256, umk, new Uint8Array(32), new TextEncoder().encode(info), 32);
const cat = (a: Uint8Array, b: Uint8Array) => new Uint8Array([...a, ...b]);

function signer(edSeed: Uint8Array, mldsaXi: Uint8Array) {
  const pk = hybridSigKeygen(edSeed, mldsaXi).publicKey;
  const edPub = hex(pk.subarray(0, 32));
  const mldsaPub = hex(pk.subarray(32));
  return { key: { id: credentialId(edPub, mldsaPub), edPub, mldsaPub }, secret: cat(edSeed, mldsaXi) };
}

export interface SignupWorld {
  body: { username: string; hops: unknown[]; recovery: { passkeyCredentialId: string; passkeyAttestationObject: string; blob: string; umkSeal: string } };
  accountId: string;
  personId: string;
  umk: Uint8Array;
  srk: Uint8Array;
  prfOut: Uint8Array;
  plaintext: RecoveryPlaintextV4;
  /** The key-surface admin credential (id, Ed25519 seed ‖ ML-DSA seed), for tests that sign later hops. */
  ks: { credId: string; secret: Uint8Array };
  browserCredId: string;
  genesis: AuthStateBody;
  change: AuthStateBody;
}

export function signupBody(username: string, now: number, opts: { browserPermissions?: string[]; browserKind?: "browser" | "phone" } = {}): SignupWorld {
  const accountId = hex(rnd(16));
  const umk = rnd();
  const proof = signer(umkDerive(umk, "flagship/umk-proof/ed25519/v1"), umkDerive(umk, "flagship/umk-proof/mldsa65/v1"));
  const xwingPub = hybridSealKeygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  const raEd = rnd();
  const raMl = rnd();
  const ra = signer(raEd, raMl);
  const ksSecrets = generateCredentialSecrets("key-surface");
  const ks = credentialFromSecrets(ksSecrets, "key-surface", "software", now - 2000);
  const kind = opts.browserKind ?? "browser";
  const brSecrets = generateCredentialSecrets(kind);
  const br = credentialFromSecrets(brSecrets, kind, "software", now - 2000);
  const person = hex(rnd(16));
  const ksEntry = { id: ks.credId, kind: "key-surface" as const, recordHash: ks.recordHash, custody: "software" as const, permissions: ["admin", "restore-unlock"], person };
  const escrowKemSeed = rnd();
  const escrowKem = hybridSealKeygen(escrowKemSeed).publicKey;
  const srk = rnd();
  const prfOut = rnd();
  const recipientKeyId = recoveryRecipientKeyId(Buffer.from(SIGNUP_PASSKEY.credentialIdHex, "hex"));
  // §32.1 anchor fix: the founder's record names the empty state it was written against; genesis names its digest.
  const plaintext: RecoveryPlaintextV4 = {
    v: 4, accountId, personId: person, raEdSeed: hex(raEd), raMldsaXi: hex(raMl), escrowKemSeed: hex(escrowKemSeed),
    genesisHash: RECOVERY_ANCHOR_EMPTY.genesisHash, head: { ...RECOVERY_ANCHOR_EMPTY.head },
  };
  const blob = sealRecoveryRecordV4(plaintext, prfOut, recipientKeyId);
  const umkSeal = sealEscrowUmk({ escrowKemPub: escrowKem, accountId, personId: person, umkEpoch: 1, umk, srk, issuedAt: now - 1000 });
  const genesis: AuthStateBody = {
    v: 1,
    accountId,
    version: 1,
    prevHash: "0".repeat(64),
    transition: "genesis",
    issuedAt: now - 1000,
    umkEpoch: 1,
    umkProofKey: proof.key,
    accountBackupRecipient: { keyId: hex(pqKeyId(0x0001, xwingPub)), xwingPub: hex(xwingPub) },
    people: [{ id: person, level: "admin", recovery: { ...ra.key, escrowKemPub: hex(escrowKem), escrowKemKeyId: hex(pqKeyId(0x0001, escrowKem)), escrowDigest: recoveryEscrowDigest(blob) } }],
    recoveryDelaySec: 259_200,
    servers: [],
    credentials: [ksEntry],
  };
  const ksSecret = cat(ksSecrets.edSeed, ksSecrets.mldsaSeed);
  const g = {
    body: genesis,
    sigs: sortHopSigs([
      signAuthStateBody(genesis, "credential", ksSecret, { cred: ks.credId }),
      signAuthStateBody(genesis, "recovery-authority", ra.secret, { person }),
    ]),
    records: [ks.record],
  };
  const brEntry = { id: br.credId, kind, recordHash: br.recordHash, custody: "software" as const, permissions: (opts.browserPermissions ?? ["order:apps", "unlock:*"]).sort(), person };
  const change: AuthStateBody = {
    ...genesis,
    version: 2,
    prevHash: stateHash(genesis),
    transition: "change",
    issuedAt: now - 500,
    credentials: [ksEntry, brEntry].sort((a, b) => (a.id < b.id ? -1 : 1)),
  };
  const c = { body: change, sigs: [signAuthStateBody(change, "credential", ksSecret, { cred: ks.credId })], records: [br.record] };
  return {
    body: {
      username,
      hops: [g, c],
      recovery: { passkeyCredentialId: SIGNUP_PASSKEY.credentialIdHex, passkeyAttestationObject: SIGNUP_PASSKEY.attestationObject, blob, umkSeal },
    },
    accountId,
    personId: person,
    ks: { credId: ks.credId, secret: ksSecret },
    umk,
    srk,
    prfOut,
    plaintext,
    browserCredId: br.credId,
    genesis,
    change,
  };
}
