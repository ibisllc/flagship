/**
 * What the recovery surface sends to `POST /api/recovery/signup` (pq-suites.md §28.3, §32.1; Q01 P12), built in TS
 * for the `.com` tests: a fresh UMK, recovery authority and key-surface admin credential; the genesis; the change hop
 * enrolling one browser credential; the checkpoint of that head; record v4 sealed under a stand-in PRF output and the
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
  recoveryRecipientKeyId,
  sealRecoveryRecordV4,
  signAuthStateBody,
  signCheckpoint,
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
  body: { username: string; hops: unknown[]; checkpoint: unknown; recovery: { passkeyCredentialId: string; passkeyAttestationObject: string; blob: string } };
  accountId: string;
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
  const ks = credentialFromSecrets(ksSecrets, "key-surface", "software", now - 2000, "none");
  const kind = opts.browserKind ?? "browser";
  const brSecrets = generateCredentialSecrets(kind);
  const br = credentialFromSecrets(brSecrets, kind, "software", now - 2000, "none");
  const ksEntry = { id: ks.credId, kind: "key-surface" as const, recordHash: ks.recordHash, custody: "software" as const, permissions: ["admin", "checkpoint", "restore-unlock"] };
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
    recoveryAuthority: ra.key,
    recoveryDelaySec: 259_200,
    servers: [],
    credentials: [ksEntry],
  };
  const ksSecret = cat(ksSecrets.edSeed, ksSecrets.mldsaSeed);
  const g = {
    body: genesis,
    sigs: sortHopSigs([
      signAuthStateBody(genesis, "credential", ksSecret, { cred: ks.credId }),
      signAuthStateBody(genesis, "recovery-authority", ra.secret),
    ]),
    records: [ks.record],
  };
  const brEntry = { id: br.credId, kind, recordHash: br.recordHash, custody: "software" as const, permissions: (opts.browserPermissions ?? ["order:apps", "unlock:*"]).sort() };
  const change: AuthStateBody = {
    ...genesis,
    version: 2,
    prevHash: stateHash(genesis),
    transition: "change",
    issuedAt: now - 500,
    credentials: [ksEntry, brEntry].sort((a, b) => (a.id < b.id ? -1 : 1)),
  };
  const c = { body: change, sigs: [signAuthStateBody(change, "credential", ksSecret, { cred: ks.credId })], records: [br.record] };
  const checkpoint = signCheckpoint(
    { accountId, version: 2, stateHash: stateHash(change), issuedAt: now - 400 },
    ks.credId,
    cat(ksSecrets.ckptEdSeed!, ksSecrets.ckptMldsaSeed!),
  );
  const recipientKeyId = recoveryRecipientKeyId(Buffer.from(SIGNUP_PASSKEY.credentialIdHex, "hex"));
  const blob = sealRecoveryRecordV4(
    { v: 4, accountId, umk: hex(umk), umkEpoch: 1, raEdSeed: hex(raEd), raMldsaXi: hex(raMl), genesisHash: stateHash(genesis), head: { version: 2, stateHash: stateHash(change) } },
    rnd(),
    recipientKeyId,
  );
  return {
    body: {
      username,
      hops: [g, c],
      checkpoint,
      recovery: { passkeyCredentialId: SIGNUP_PASSKEY.credentialIdHex, passkeyAttestationObject: SIGNUP_PASSKEY.attestationObject, blob },
    },
    accountId,
    browserCredId: br.credId,
    genesis,
    change,
  };
}
