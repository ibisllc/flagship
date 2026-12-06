/**
 * The genesis of an account made by a machine that plays a phone: the demo provisioner and the gym harness (the apps
 * have their own ports, e.g. AccountGenesis.swift). One admin "phone" credential founds it, with no recovery factors
 * (pq-suites.md §28.3 [P48]), signed by that credential alone.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { hybridSealKeygen, hybridSigKeygen } from "./pqHybrid.js";
import { accountBackupRecipient } from "./accountBackupRecipient.js";
import {
  credentialId,
  recordHash,
  type CredentialRecord,
  type CredentialSecrets,
} from "./credential.js";
import { RECOVERY_DELAY_SEC, signAuthStateBody, ZERO_HASH, type AuthHop, type AuthStateBody } from "./authState.js";
import { unlockModeEdit } from "./unlockMode.js";
import type { Bytes } from "./types.js";

const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

const umkDerive = (umk: Bytes, info: string): Bytes => hkdf(sha256, umk, new Uint8Array(32), new TextEncoder().encode(info), 32);

/** What a phone with admin control holds (§28.4); AccountGenesis.swift keeps the same list. */
export const ADMIN_PHONE_PERMISSIONS = [
  "admin", "order:apps", "order:debug", "order:lifecycle", "order:members", "restore-unlock", "unlock:*",
  "use:apps", "use:calls", "use:directory", "use:household", "use:vault", "wallet",
] as const;

export function phoneCredentialRecord(secrets: Required<CredentialSecrets>, createdAt: number): CredentialRecord {
  const pk = hybridSigKeygen(secrets.edSeed, secrets.mldsaSeed).publicKey;
  return {
    v: 1,
    kind: "phone",
    edPub: hex(pk.subarray(0, 32)),
    mldsaPub: hex(pk.subarray(32)),
    kemUnlockPub: hex(hybridSealKeygen(secrets.kemUnlockSeed).publicKey),
    kemBackupPub: hex(hybridSealKeygen(secrets.kemBackupSeed).publicKey),
    custody: "software",
    createdAt,
  };
}

export interface FounderGenesisArgs {
  accountId: string;
  personId: string;
  umk: Bytes;
  founder: Required<CredentialSecrets>;
  issuedAt: number;
  opts?: { deterministic?: boolean };
}

export function founderGenesis(a: FounderGenesisArgs): { hop: AuthHop; credId: string; record: CredentialRecord } {
  const record = phoneCredentialRecord(a.founder, a.issuedAt);
  const credId = credentialId(record.edPub, record.mldsaPub);
  const proofEd = umkDerive(a.umk, "flagship/umk-proof/ed25519/v1");
  const proofMl = umkDerive(a.umk, "flagship/umk-proof/mldsa65/v1");
  const proof = hybridSigKeygen(proofEd, proofMl).publicKey;
  const recipient = accountBackupRecipient(a.umk);
  const body: AuthStateBody = {
    v: 1,
    accountId: a.accountId,
    version: 1,
    prevHash: ZERO_HASH,
    transition: "genesis",
    issuedAt: a.issuedAt,
    umkEpoch: 1,
    umkProofKey: { id: credentialId(proof.subarray(0, 32), proof.subarray(32)), edPub: hex(proof.subarray(0, 32)), mldsaPub: hex(proof.subarray(32)) },
    accountBackupRecipient: recipient,
    people: [{ id: a.personId, level: "admin" }],
    recoveryDelaySec: RECOVERY_DELAY_SEC,
    servers: [],
    credentials: [{ id: credId, kind: "phone", recordHash: recordHash(record), custody: "software", permissions: [...ADMIN_PHONE_PERMISSIONS], person: a.personId }],
  };
  const secret = new Uint8Array([...a.founder.edSeed, ...a.founder.mldsaSeed]);
  const sig = signAuthStateBody(body, "credential", secret, { cred: credId, ...(a.opts?.deterministic ? { deterministic: true } : {}) });
  secret.fill(0);
  return { hop: { body, sigs: [sig], records: [record] }, credId, record };
}

/** A `change` on `prev` (the signer's admin credential) that only replaces `slots`: reserving or revoking (§28.12). */
export function slotsChange(
  prev: { body: AuthStateBody; stateHash: string },
  slots: AuthStateBody["slots"],
  signer: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> },
  now: number,
  opts: { deterministic?: boolean } = {},
): AuthHop {
  const { slots: _s, ...rest } = prev.body;
  const body: AuthStateBody = {
    ...rest,
    version: prev.body.version + 1,
    prevHash: prev.stateHash,
    transition: "change",
    issuedAt: Math.max(now, prev.body.issuedAt + 1),
    ...(slots?.length ? { slots } : {}),
  };
  const secret = new Uint8Array([...signer.secrets.edSeed, ...signer.secrets.mldsaSeed]);
  const sig = signAuthStateBody(body, "credential", secret, { cred: signer.credId, ...(opts.deterministic ? { deterministic: true } : {}) });
  secret.fill(0);
  return { body, sigs: [sig], records: [] };
}

/** A `change` on `prev` (the signer's admin credential) that sets one server's `unlockMode` (§28.13, `unlockModeEdit`). */
export function unlockModeChange(
  prev: { body: AuthStateBody; stateHash: string },
  serverId: string,
  mode: "approve" | "lease",
  signer: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> },
  now: number,
  opts: { deterministic?: boolean } = {},
): AuthHop {
  const edit = unlockModeEdit(prev.body, serverId, mode, signer.credId);
  const body: AuthStateBody = {
    ...prev.body,
    version: prev.body.version + 1,
    prevHash: prev.stateHash,
    transition: "change",
    issuedAt: Math.max(now, prev.body.issuedAt + 1),
    servers: edit.servers,
    credentials: edit.credentials,
  };
  const secret = new Uint8Array([...signer.secrets.edSeed, ...signer.secrets.mldsaSeed]);
  const sig = signAuthStateBody(body, "credential", secret, { cred: signer.credId, ...(opts.deterministic ? { deterministic: true } : {}) });
  secret.fill(0);
  return { body, sigs: [sig], records: [] };
}
