/**
 * A 0.5 account whose state holds `order:lifecycle` (pq-suites.md §28.3, §28.4), for `.com` routes judged on it such as
 * the paid rename (`com.account-rename`, §29.5). The auth-state vectors' fixture genesis has no such credential, so
 * this builds a genesis like the recovery surface does: a key-surface admin, a phone holding `admin` and
 * `order:lifecycle`, and a browser holding only `order:apps`.
 */
import { createHash } from "node:crypto";
import {
  commandOpId,
  credentialFromSecrets,
  credentialId,
  generateCredentialSecrets,
  hybridSealKeygen,
  hybridSigKeygen,
  pqKeyId,
  signAuthStateBody,
  signCommand,
  sortHopSigs,
  stateHash,
  InMemoryCommandReplayStore,
  type AuthStateBody,
  type Command,
  type CredentialKind,
} from "@flagship/protocol";
import type { AuthStateStorage } from "@flagship/storage";
import { storeGenesis } from "../../src/authStateService.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const rnd = (n = 32) => crypto.getRandomValues(new Uint8Array(n));
const cat = (a: Uint8Array, b: Uint8Array) => new Uint8Array([...a, ...b]);
const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : 1);

export interface LifecycleCredential {
  id: string;
  edSeed: Uint8Array;
  mldsaSeed: Uint8Array;
}

export interface LifecycleAccount {
  accountId: string;
  stateHash: string;
  genesis: unknown;
  /** Holds `admin` and `order:lifecycle`. */
  lifecycle: LifecycleCredential;
  /** Holds `admin` (and `restore-unlock`) only: signs the genesis. */
  keySurface: LifecycleCredential;
  /** Holds `order:apps` and `use:directory`. */
  browser: LifecycleCredential;
  /** Never in the state. */
  stranger: LifecycleCredential;
}

export function lifecycleAccount(now: number): LifecycleAccount {
  const accountId = hex(rnd(16));
  const person = hex(rnd(16));
  const made = (kind: CredentialKind, permissions: string[]) => {
    const s = generateCredentialSecrets(kind);
    const c = credentialFromSecrets(s, kind, "software", now - 2000);
    return { cred: { id: c.credId, edSeed: s.edSeed, mldsaSeed: s.mldsaSeed }, record: c.record, entry: { id: c.credId, kind, recordHash: c.recordHash, custody: "software" as const, permissions: [...permissions].sort(), person } };
  };
  const ks = made("key-surface", ["admin", "restore-unlock"]);
  const phone = made("phone", ["admin", "order:lifecycle"]);
  const browser = made("browser", ["order:apps", "use:directory"]);
  const stranger = made("phone", ["admin", "order:lifecycle"]);
  const raSecret = cat(rnd(), rnd());
  const raPk = hybridSigKeygen(raSecret.subarray(0, 32), raSecret.subarray(32)).publicKey;
  const ra = { edPub: hex(raPk.subarray(0, 32)), mldsaPub: hex(raPk.subarray(32)) };
  const proofPk = hybridSigKeygen(rnd(), rnd()).publicKey;
  const proof = { edPub: hex(proofPk.subarray(0, 32)), mldsaPub: hex(proofPk.subarray(32)) };
  const xwingPub = hybridSealKeygen(rnd()).publicKey;
  const escrowKem = hybridSealKeygen(rnd()).publicKey;
  const body: AuthStateBody = {
    v: 1,
    accountId,
    version: 1,
    prevHash: "0".repeat(64),
    transition: "genesis",
    issuedAt: now - 1000,
    umkEpoch: 1,
    umkProofKey: { id: credentialId(proof.edPub, proof.mldsaPub), ...proof },
    accountBackupRecipient: { keyId: hex(pqKeyId(0x0001, xwingPub)), xwingPub: hex(xwingPub) },
    people: [
      {
        id: person,
        level: "admin",
        recovery: {
          id: credentialId(ra.edPub, ra.mldsaPub),
          ...ra,
          escrowKemPub: hex(escrowKem),
          escrowKemKeyId: hex(pqKeyId(0x0001, escrowKem)),
          escrowDigest: createHash("sha256").update(accountId).digest("hex"),
        },
      },
    ],
    recoveryDelaySec: 259_200,
    servers: [],
    credentials: [ks, phone, browser].map((c) => c.entry).sort(byId),
  };
  const genesis = {
    body,
    sigs: sortHopSigs([
      signAuthStateBody(body, "credential", cat(ks.cred.edSeed, ks.cred.mldsaSeed), { cred: ks.cred.id }),
      signAuthStateBody(body, "recovery-authority", raSecret, { person }),
    ]),
    records: [ks, phone, browser].sort((x, y) => byId(x.entry, y.entry)).map((c) => c.record),
  };
  return { accountId, stateHash: stateHash(body), genesis, lifecycle: phone.cred, keySurface: ks.cred, browser: browser.cred, stranger: stranger.cred };
}

/** Binds `username` to the account and stores its genesis as the head. */
export async function seedLifecycleAccount(store: AuthStateStorage, username: string, account: LifecycleAccount, now: number): Promise<void> {
  const r = await storeGenesis({ store, replay: () => new InMemoryCommandReplayStore(), now: () => now }, username.toLowerCase(), account.genesis);
  if (!r.ok) throw new Error(`seed failed: ${r.code}${r.got ? ` (${r.got})` : ""}`);
}

/** A `com.account-rename` command of the account at its genesis head, by the lifecycle phone unless told otherwise. */
export function accountRenameCommand(
  account: LifecycleAccount,
  x: { from: string; to: string; now: number; cred?: LifecycleCredential; accountId?: string },
): Command {
  const cred = x.cred ?? account.lifecycle;
  return signCommand(
    {
      v: 1,
      op: "com.account-rename",
      accountId: x.accountId ?? account.accountId,
      serverId: "*",
      signer: cred.id,
      authVersion: 1,
      stateHash: account.stateHash,
      payload: { from: x.from, to: x.to, opId: commandOpId(x.now) },
      nonce: hex(rnd(16)),
      issuedAt: x.now,
      expiresAt: x.now + 240_000,
    } as Parameters<typeof signCommand>[0],
    cred.edSeed,
    cred.mldsaSeed,
  );
}

/** Any command of the account at its genesis head (`com.profile-write`, `com.push-token`, …), by `cred`. */
export function accountCommand(
  account: LifecycleAccount,
  x: { op: string; payload: Record<string, unknown>; now: number; cred: LifecycleCredential },
): Command {
  return signCommand(
    {
      v: 1,
      op: x.op,
      accountId: account.accountId,
      serverId: "*",
      signer: x.cred.id,
      authVersion: 1,
      stateHash: account.stateHash,
      payload: { ...x.payload, opId: commandOpId(x.now) },
      nonce: hex(rnd(16)),
      issuedAt: x.now,
      expiresAt: x.now + 240_000,
    } as Parameters<typeof signCommand>[0],
    x.cred.edSeed,
    x.cred.mldsaSeed,
  );
}
