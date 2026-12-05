/**
 * Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4-§34.5 R2) over a QR pipe v3 channel (`qrPipeV3.ts`, channel
 * `enrol`): the new device S sends its credential record and the permissions it asks for; the admin device D
 * challenges it (§27.4 proof of possession and KEM confirmation, transcript = the channel's T; the challenge is single
 * use), shows the fingerprint, custody, SAS and permissions, signs a `change` hop adding it (holding a fresh head
 * receipt), and returns the chain, the receipt for the new head and exactly the secrets the confirmed permissions allow
 * (the secret-by-permission matrix, §34.5), each in its own `flagship/enrol-secret/v1` seal to the new credential's
 * `kemBackup` key, with D's signed delivery statement over the seals' digests, so a stored or forwarded copy stays
 * bound to this authenticated result (§31.5, finding 4).
 * Vectors: test-vectors/enrolment-v3/ (scripts/q01-vectors/enrolment-v3.mjs).
 */
import { expand, extract } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";
import {
  kemConfirmChallenge,
  kemConfirmRespond,
  parseCredentialRecord,
  popStatement,
  recordHash,
  signCredential,
  signPop,
  verifyCredentialSignature,
  verifyEnrolmentProof,
  type CredentialRecord,
  type CredentialRefusal,
  type CredentialSecrets,
  type CredentialSig,
} from "./credential.js";
import {
  credentialIn,
  effectiveHead,
  isEffectEntry,
  parsePermission,
  receiptFreshness,
  stateHash,
  type AuthHop,
  type AuthState,
  type AuthStateCode,
  type RecoveryDecisionVerifier,
  type VerifiedHeadReceipt,
} from "./authState.js";
import { hybridOpen, hybridSeal, hybridSealWithRandomness } from "./pqHybrid.js";
import { hexToBytes, isLowerHex } from "./webEnvelope.js";

export const TAG_ENROL_SECRET = "flagship/enrol-secret/v1";
export const TAG_ENROL_DELIVERY = "flagship/enrol-delivery/v1";
/** §26.8: an `enrol-result` carries at most this many chain entries; a longer chain is fetched by the new device. */
export const ENROL_MAX_HOPS = 256;

/** §34.4 step 5 secret names, sorted (the order of `secrets`). */
export const ENROL_SECRET_NAMES = [
  "directory-key", "household-key", "srk", "thread-seed-root", "umk", "vault-root", "visitor-root", "wallet",
] as const;
export type EnrolSecretName = (typeof ENROL_SECRET_NAMES)[number];

/** §26.3.1: the purpose sub-roots, each `HKDF-Expand(HKDF-Extract(32 zero bytes, SRK), info, 32)`. */
export const SUB_ROOT_INFO = {
  "directory-key": "flagship/directory-key/v1",
  "household-key": "flagship/household-key/v2",
  "thread-seed-root": "flagship/thread-seed-root/v1",
  "vault-root": "flagship/vault-root/v1",
  "visitor-root": "flagship/visitor-root/v1",
} as const;
export type SubRootName = keyof typeof SUB_ROOT_INFO;

/** §34.5: the permission that allows each sub-root, and the wallet key. */
const USE_PERMISSION: Record<SubRootName | "wallet", string> = {
  "directory-key": "use:directory",
  "household-key": "use:household",
  "thread-seed-root": "use:calls",
  "vault-root": "use:vault",
  "visitor-root": "use:apps",
  wallet: "wallet",
};
const USE_KINDS = new Set(["phone", "browser", "key-surface"]);

export type EnrolCode =
  | CredentialRefusal
  | AuthStateCode
  | "auth-state-unknown"
  | "auth-state-stale"
  | "receipt-bad"
  | "enrol-mismatch"
  | "decrypt-failed"
  | "replayed";
export class EnrolError extends Error {
  constructor(readonly code: EnrolCode) {
    super(`enrolment-v3: ${code}`);
  }
}

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
/** The delivery's channel: the QR transcript T or the recovery transaction id (lowercase hex), or `none`. */
const isChannel = (c: unknown): c is string => c === "none" || isLowerHex(c);

function exactKeys(o: Record<string, unknown>, required: string[], optional: string[] = []): void {
  for (const k of required) if (!(k in o)) throw new EnrolError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new EnrolError("bad-encoding");
}

function sortedUnique(a: readonly string[]): boolean {
  for (let i = 1; i < a.length; i++) if (!(a[i - 1]! < a[i]!)) return false;
  return true;
}

function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function lp8(s: string): Bytes {
  const b = enc.encode(s);
  return concat(Uint8Array.of(b.length), b);
}

/** §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits. */
export function credentialFingerprint(credId: string): string {
  if (!isLowerHex(credId, 32)) throw new EnrolError("bad-encoding");
  return [0, 4, 8, 12].map((i) => credId.slice(i, i + 4)).join(" ");
}

// ── §26.3.1 and §34.5: sub-roots and the secret-by-permission matrix ───────

/** One purpose sub-root from the SRK (§26.3.1). */
export function deriveSubRoot(srk: Bytes, name: SubRootName): Bytes {
  if (srk.length !== 32) throw new EnrolError("bad-encoding");
  const prk = extract(sha256, srk, new Uint8Array(32));
  try {
    return expand(sha256, prk, enc.encode(SUB_ROOT_INFO[name]), 32);
  } finally {
    prk.fill(0);
  }
}

/** Every purpose sub-root from the SRK, by name. */
export function deriveSubRoots(srk: Bytes): Record<SubRootName, Bytes> {
  return Object.fromEntries((Object.keys(SUB_ROOT_INFO) as SubRootName[]).map((n) => [n, deriveSubRoot(srk, n)])) as Record<SubRootName, Bytes>;
}

/**
 * §34.5: the secrets an entry of `kind` holding `permissions` receives, sorted. The UMK and the SRK only for `admin`
 * on a phone; a sub-root for its `use:*` permission and the wallet key for `wallet`, on a phone, browser or key
 * surface; nothing for a watch or a share. An unlock-only credential gets nothing here: it fetches its own boot-share
 * wraps (§30.2).
 */
export function enrolSecretsAllowed(kind: string, permissions: readonly string[]): EnrolSecretName[] {
  const out: EnrolSecretName[] = [];
  if (kind === "phone" && permissions.includes("admin")) out.push("umk", "srk");
  if (USE_KINDS.has(kind)) {
    for (const [name, perm] of Object.entries(USE_PERMISSION)) if (permissions.includes(perm)) out.push(name as EnrolSecretName);
  }
  return out.sort();
}

// ── step 1: the request ────────────────────────────────────────────────────

export interface EnrolRequest {
  t: "enrol-request";
  record: CredentialRecord;
  requested: string[];
  label: string;
}

/** Validates an `enrol-request` (record by §27.1, permissions by the §28.4 grammar, sorted and unique; label 1-64 B). */
export function parseEnrolRequest(x: unknown): { request: EnrolRequest; credId: string; recordHash: string } {
  if (!isObj(x)) throw new EnrolError("bad-encoding");
  if (x.t !== "enrol-request") throw new EnrolError(typeof x.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(x, ["t", "record", "requested", "label"]);
  const p = parseCredentialRecord(x.record);
  if (!p.ok) throw new EnrolError(p.code);
  const req = x.requested;
  if (!Array.isArray(req) || req.length === 0 || !req.every((r) => typeof r === "string" && parsePermission(r)) || !sortedUnique(req as string[])) {
    throw new EnrolError("bad-encoding");
  }
  const label = x.label;
  if (typeof label !== "string" || label.length === 0 || enc.encode(label).length > 64) throw new EnrolError("bad-encoding");
  return { request: x as unknown as EnrolRequest, credId: p.credId, recordHash: p.recordHash };
}

// ── steps 2-3: challenge and proof ─────────────────────────────────────────

export interface EnrolChallenge {
  t: "enrol-challenge";
  accountId: string;
  challenge: string;
  ctUnlock: string;
  ctBackup?: string;
}

/**
 * What D keeps between the challenge and the result (never sent). Single use (§27.4 step 4): the first proof checked
 * against it consumes it (its KEM secrets are erased); `verified` is set when that proof was `ok`, and `enrolResult`
 * needs it, so D sends one result, and only after a good proof.
 */
export interface EnrolChallengeSecret {
  accountId: string;
  challenge: string;
  credId: string;
  ssU: Bytes;
  ctU: Bytes;
  ssB?: Bytes;
  ctB?: Bytes;
  used: boolean;
  verified: boolean;
  resultIssued: boolean;
}

/** D, step 2, for the request it received. `challenge`/`eseeds` are for vectors only. */
export function enrolChallenge(
  accountId: string,
  record: CredentialRecord,
  opts: { challenge?: string; eseeds?: { unlock: Bytes; backup?: Bytes } } = {},
): { message: EnrolChallenge; secret: EnrolChallengeSecret } {
  if (!isLowerHex(accountId, 16)) throw new EnrolError("bad-encoding");
  const parsed = parseCredentialRecord(record);
  if (!parsed.ok) throw new EnrolError(parsed.code);
  const challenge = opts.challenge ?? hex(crypto.getRandomValues(new Uint8Array(32)));
  const ch = kemConfirmChallenge(record, opts.eseeds);
  const message: EnrolChallenge = { t: "enrol-challenge", accountId, challenge, ctUnlock: hex(ch.ctU), ...(ch.ctB ? { ctBackup: hex(ch.ctB) } : {}) };
  return {
    message,
    secret: {
      accountId, challenge, credId: parsed.credId, ssU: ch.ssU, ctU: ch.ctU, ...(ch.ssB && ch.ctB ? { ssB: ch.ssB, ctB: ch.ctB } : {}),
      used: false, verified: false, resultIssued: false,
    },
  };
}

export interface EnrolProof {
  t: "enrol-proof";
  pop: CredentialSig;
  kemConfirm: string;
}

/** S, step 3, with software-held seeds (vectors, the browser). `transcript` = the channel's T (hex), or null. */
export function enrolProve(
  secrets: CredentialSecrets,
  request: { record: CredentialRecord; credId: string; recordHash: string },
  challengeMsg: unknown,
  transcript: string | null,
  opts: { deterministic?: boolean } = {},
): EnrolProof {
  if (!isObj(challengeMsg) || challengeMsg.t !== "enrol-challenge") throw new EnrolError("bad-encoding");
  const hasB = request.record.kemBackupPub !== undefined;
  exactKeys(challengeMsg, ["t", "accountId", "challenge", "ctUnlock", ...(hasB ? ["ctBackup"] : [])]);
  const m = challengeMsg as unknown as EnrolChallenge;
  if (!isLowerHex(m.accountId, 16) || !isLowerHex(m.challenge, 32) || !isLowerHex(m.ctUnlock, 1120) || (hasB && !isLowerHex(m.ctBackup, 1120))) {
    throw new EnrolError("bad-encoding");
  }
  const statement = popStatement(m.accountId, request.credId, request.recordHash, m.challenge, transcript);
  let confirm: Bytes;
  try {
    confirm = kemConfirmRespond(secrets, {
      accountId: m.accountId,
      credId: request.credId,
      challenge: m.challenge,
      recordHash: request.recordHash,
      ctU: hexToBytes(m.ctUnlock),
      ...(hasB ? { ctB: hexToBytes(m.ctBackup!) } : {}),
    });
  } catch {
    throw new EnrolError("decrypt-failed");
  }
  return { t: "enrol-proof", pop: signPop(secrets, statement, opts), kemConfirm: hex(confirm) };
}

/**
 * D, after step 3: §27.4's checks against the challenge it sent for this record. The secret is single use: a second
 * proof against it is `replayed` whatever its content, and its KEM secrets are erased after the first.
 */
export function verifyEnrolProof(record: CredentialRecord, secret: EnrolChallengeSecret, transcript: string | null, proofMsg: unknown): "ok" | EnrolCode {
  if (secret.used) return "replayed";
  secret.used = true;
  try {
    if (!isObj(proofMsg)) return "bad-encoding";
    if (proofMsg.t !== "enrol-proof") return typeof proofMsg.t === "string" ? "unsupported-version" : "bad-encoding";
    try {
      exactKeys(proofMsg, ["t", "pop", "kemConfirm"]);
    } catch (e) {
      return (e as EnrolError).code;
    }
    const parsed = parseCredentialRecord(record);
    if (!parsed.ok) return parsed.code;
    if (parsed.credId !== secret.credId) return "enrol-mismatch";
    const r = verifyEnrolmentProof({
      record,
      accountId: secret.accountId,
      challenge: secret.challenge,
      transcript,
      ssU: secret.ssU,
      ctU: secret.ctU,
      ...(secret.ssB && secret.ctB ? { ssB: secret.ssB, ctB: secret.ctB } : {}),
      pop: proofMsg.pop,
      kemConfirm: typeof proofMsg.kemConfirm === "string" ? proofMsg.kemConfirm : "",
    });
    if (r === "ok") secret.verified = true;
    return r;
  } finally {
    secret.ssU.fill(0);
    secret.ssB?.fill(0);
  }
}

// ── step 5: the result ─────────────────────────────────────────────────────

export interface EnrolSecretSeal {
  name: EnrolSecretName;
  seal: string;
}

export interface EnrolResult {
  t: "enrol-result";
  genesisHash: string;
  hops: unknown[];
  receipt: unknown;
  secrets: EnrolSecretSeal[];
  delivery: CredentialSig;
}

function sealContext(accountId: string, credId: string, umkEpoch: number, name: string): Bytes[] {
  const e = new Uint8Array(8);
  new DataView(e.buffer).setBigUint64(0, BigInt(umkEpoch));
  return [hexToBytes(accountId), hexToBytes(credId), e, enc.encode(name)];
}

/**
 * `secretsDigest = SHA-256(for each secret in order: lp8(name) ‖ SHA-256(seal))` (no secrets: SHA-256 of the empty
 * string): what D's delivery statement binds.
 */
export function enrolSecretsDigest(secrets: readonly { name: string; seal: string }[]): string {
  return hex(sha256(concat(...secrets.flatMap((s) => [lp8(s.name), sha256(hexToBytes(s.seal))]))));
}

/**
 * §34.4 step 5 R2: D's statement over what it delivered, signed with D's credential (purpose
 * `flagship/enrol-delivery/v1`): `flagship/enrol-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<channel>|<secretsDigest>`,
 * where version and stateHash name the state that added the credential and `channel` is the QR transcript T (hex), the
 * recovery transaction id, or `none` on the recovery surface's postMessage path.
 */
export function enrolDeliveryStatement(p: { accountId: string; credId: string; version: number; stateHash: string; channel: string; secretsDigest: string }): string {
  return [TAG_ENROL_DELIVERY, p.accountId, p.credId, String(p.version), p.stateHash, p.channel, p.secretsDigest].join("|");
}

/**
 * D, step 5. `hops` are the chain entries from genesis to the new head D just signed and published (its last hop adds
 * the credential; only the newest `ENROL_MAX_HOPS` are sent). D must hold a fresh receipt for that head
 * (`freshness === "fresh"`, §26.7.5; `auth-state-stale` otherwise) and passes it on. `challenge` is the secret whose
 * proof verified (`enrol-mismatch` before that, `replayed` for a second result). Exactly the secrets §34.5 allows the
 * new entry are sealed; an allowed secret the caller did not pass is `enrol-mismatch`. `eseeds`, `issuedAt` and
 * `deterministic` are for vectors only.
 */
export function enrolResult(p: {
  hops: AuthHop[];
  challenge: EnrolChallengeSecret;
  approver: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> };
  credId: string;
  record: CredentialRecord;
  secrets: Partial<Record<EnrolSecretName, Bytes>>;
  receipt: unknown;
  freshness: "fresh" | "needs-fetch" | "auth-state-stale";
  channel: string;
  issuedAt?: number;
  eseeds?: Partial<Record<EnrolSecretName, Bytes>>;
  deterministic?: boolean;
}): EnrolResult {
  if (!p.challenge.verified || p.challenge.credId !== p.credId) throw new EnrolError("enrol-mismatch");
  if (p.challenge.resultIssued) throw new EnrolError("replayed");
  if (p.freshness !== "fresh") throw new EnrolError("auth-state-stale");
  if (!isLowerHex(p.approver.credId, 32) || !isChannel(p.channel)) throw new EnrolError("bad-encoding");
  const head = p.hops[p.hops.length - 1]!.body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry) throw new EnrolError("enrol-mismatch");
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (p.record.kemBackupPub === undefined && allowed.length > 0) throw new EnrolError("enrol-mismatch");
  const opts = { purpose: TAG_ENROL_SECRET, senderKeyId: hexToBytes(p.approver.credId), issuedAt: p.issuedAt ?? Date.now() };
  const secrets: EnrolSecretSeal[] = allowed.map((name) => {
    const pt = p.secrets[name];
    if (!pt || pt.length !== 32) throw new EnrolError("enrol-mismatch");
    const ctx = sealContext(head.accountId, p.credId, head.umkEpoch, name);
    const recipient = hexToBytes(p.record.kemBackupPub!);
    const eseed = p.eseeds?.[name];
    return { name, seal: hex(eseed ? hybridSealWithRandomness(recipient, opts, ctx, pt, eseed) : hybridSeal(recipient, opts, ctx, pt)) };
  });
  const statement = enrolDeliveryStatement({
    accountId: head.accountId, credId: p.credId, version: head.version, stateHash: stateHash(head), channel: p.channel, secretsDigest: enrolSecretsDigest(secrets),
  });
  const delivery = signCredential(p.approver.secrets, TAG_ENROL_DELIVERY, enc.encode(statement), { deterministic: p.deterministic === true });
  if (delivery.cred !== p.approver.credId) throw new EnrolError("enrol-mismatch");
  p.challenge.resultIssued = true;
  return {
    t: "enrol-result",
    genesisHash: stateHash(p.hops[0]!.body),
    hops: p.hops.slice(-ENROL_MAX_HOPS),
    receipt: p.receipt,
    secrets,
    delivery,
  };
}

/**
 * S: when a result's chain does not start at genesis (it is longer than `ENROL_MAX_HOPS`), the versions S fetches over
 * the authenticated chain route before accepting it (§34.4 step 5); `null` when the result starts at genesis.
 */
export function enrolResultMissingPrefix(message: unknown): { fromVersion: number; toVersion: number } | null {
  if (!isObj(message) || !Array.isArray(message.hops) || message.hops.length === 0) throw new EnrolError("bad-encoding");
  const first = message.hops[0];
  if (isEffectEntry(first) || !isObj(first) || !isObj(first.body) || !Number.isSafeInteger(first.body.version)) throw new EnrolError("bad-encoding");
  const v = first.body.version as number;
  if (v < 1) throw new EnrolError("bad-encoding");
  return v === 1 ? null : { fromVersion: 1, toVersion: v - 1 };
}

/**
 * §31.5: sealed enrolment secrets kept outside the channel, with the authenticated result they came from. A reader
 * re-verifies D's delivery signature, the state it names and each seal's digest before opening any
 * (`openStoredEnrolSecrets`).
 */
export interface StoredEnrolSecrets {
  v: 1;
  accountId: string;
  credId: string;
  version: number;
  stateHash: string;
  channel: string;
  /** The approver (the signer of the hop that added the credential). */
  approver: string;
  secrets: EnrolSecretSeal[];
  delivery: CredentialSig;
}

/** The opened secrets and what a stored copy must keep. */
export interface EnrolAccepted {
  /** The effective head (§28.10); it holds this credential. */
  state: AuthState;
  permissions: string[];
  secrets: Partial<Record<EnrolSecretName, Bytes>>;
  stored: StoredEnrolSecrets;
}

function checkSecretsShape(x: unknown): EnrolSecretSeal[] {
  if (!Array.isArray(x)) throw new EnrolError("bad-encoding");
  for (const s of x) {
    if (!isObj(s)) throw new EnrolError("bad-encoding");
    exactKeys(s, ["name", "seal"]);
    if (typeof s.name !== "string" || !(ENROL_SECRET_NAMES as readonly string[]).includes(s.name) || !isLowerHex(s.seal)) throw new EnrolError("bad-encoding");
  }
  if (!sortedUnique(x.map((s) => (s as EnrolSecretSeal).name))) throw new EnrolError("bad-encoding");
  return x as EnrolSecretSeal[];
}

interface DeliveryBinding {
  accountId: string;
  credId: string;
  version: number;
  stateHash: string;
  umkEpoch: number;
  channel: string;
}

/**
 * Verifies D's delivery statement under the approver's keys and opens each seal with the context the opener expects
 * (§26.3 R-1: account, credId, epoch and name come from the verified state, never from the wire object).
 */
function openDelivered(
  b: DeliveryBinding,
  secrets: EnrolSecretSeal[],
  delivery: unknown,
  approver: { credId: string; edPub: string; mldsaPub: string },
  kemBackupSeed: Bytes | undefined,
): Partial<Record<EnrolSecretName, Bytes>> {
  const statement = enrolDeliveryStatement({ ...b, secretsDigest: enrolSecretsDigest(secrets) });
  if (!isObj(delivery) || delivery.cred !== approver.credId) throw new EnrolError("enrol-mismatch");
  if (verifyCredentialSignature(approver, TAG_ENROL_DELIVERY, enc.encode(statement), delivery) !== "ok") throw new EnrolError("enrol-mismatch");
  if (secrets.length > 0 && !kemBackupSeed) throw new EnrolError("enrol-mismatch");
  const out: Partial<Record<EnrolSecretName, Bytes>> = {};
  try {
    for (const s of secrets) {
      let r: ReturnType<typeof hybridOpen>;
      try {
        r = hybridOpen(kemBackupSeed!, TAG_ENROL_SECRET, sealContext(b.accountId, b.credId, b.umkEpoch, s.name), hexToBytes(s.seal));
      } catch {
        throw new EnrolError("decrypt-failed");
      }
      if (hex(r.header.senderKeyId) !== approver.credId) throw new EnrolError("enrol-mismatch");
      if (r.plaintext.length !== 32) throw new EnrolError("bad-encoding");
      out[s.name] = r.plaintext;
    }
  } catch (e) {
    for (const v of Object.values(out)) v?.fill(0);
    throw e;
  }
  return out;
}

/** The keys of credential `credId` in `state` (§28.2 record store), or null. */
function recordOf(state: AuthState, credId: string): { credId: string; edPub: string; mldsaPub: string } | null {
  const e = state.body.credentials.find((c) => c.id === credId);
  const r = e ? state.records.get(e.recordHash) : undefined;
  return r ? { credId, edPub: r.edPub, mldsaPub: r.mldsaPub } : null;
}

/**
 * S, after step 5: verifies the chain from `genesisHash` (`prefix` = the earlier entries S fetched when the result does
 * not start at genesis; §28.3 codes), computes the effective head, verifies the receipt through `verifyReceipt` (P46:
 * receipt-key signature and certificate) and requires it to make that head fresh (`auth-state-unknown` when it names a
 * newer head, `auth-state-stale` otherwise), then refuses `enrol-mismatch` when the head lacks this credential with its
 * record, grants a permission S did not ask for, the secret names differ from §34.5's set, the signer of the hop that
 * produced the head did not sign the delivery statement over these seals and this channel, or a seal's sender id is
 * not that signer; opening a seal: `decrypt-failed`.
 */
export function acceptEnrolResult(p: {
  message: unknown;
  credId: string;
  recordHash: string;
  requested: readonly string[];
  /** The channel's transcript T (hex), the recovery transaction id, or `none` (recovery surface, postMessage). */
  channel: string;
  kemBackupSeed?: Bytes;
  now: number;
  verifyReceipt: (receipt: unknown) => VerifiedHeadReceipt | "receipt-bad";
  verifyDecision?: RecoveryDecisionVerifier;
  prefix?: unknown[];
}): EnrolAccepted {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "enrol-result") throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["t", "genesisHash", "hops", "receipt", "secrets", "delivery"]);
  if (!isLowerHex(m.genesisHash, 32) || !Array.isArray(m.hops) || m.hops.length === 0 || m.hops.length > ENROL_MAX_HOPS) throw new EnrolError("bad-encoding");
  if (!isChannel(p.channel)) throw new EnrolError("bad-encoding");
  const secrets = checkSecretsShape(m.secrets);
  const missing = enrolResultMissingPrefix(m);
  if (missing && m.hops.length < ENROL_MAX_HOPS) throw new EnrolError("bad-encoding");
  if (missing && (!p.prefix || p.prefix.length === 0)) throw new EnrolError("auth-state-unknown");
  const entries = missing ? [...p.prefix!, ...m.hops] : m.hops;
  const states: AuthState[] = [];
  const eff = effectiveHead(entries, {
    now: p.now,
    holder: "client",
    onState: (s) => void states.push(s),
    ...(p.verifyDecision ? { verifyDecision: p.verifyDecision } : {}),
  });
  if (!eff.ok) throw new EnrolError(eff.code as EnrolCode);
  if (stateHash((entries[0] as AuthHop).body) !== m.genesisHash) throw new EnrolError("auth-state-chain");
  const state = eff.result.head;
  const vr = p.verifyReceipt(m.receipt);
  if (vr === "receipt-bad") throw new EnrolError("receipt-bad");
  const fresh = receiptFreshness({ accountId: state.body.accountId, version: state.body.version, stateHash: state.stateHash }, [vr]);
  if (fresh === "needs-fetch") throw new EnrolError("auth-state-unknown");
  if (fresh !== "fresh") throw new EnrolError("auth-state-stale");
  const entry = credentialIn(state.body, p.credId, p.now);
  if (!entry || entry.recordHash !== p.recordHash) throw new EnrolError("enrol-mismatch");
  if (!entry.permissions.every((x) => p.requested.includes(x))) throw new EnrolError("enrol-mismatch");
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (secrets.map((s) => s.name).join() !== allowed.join()) throw new EnrolError("enrol-mismatch");
  // The head was produced by a hop (not an effect entry) whose credential signer is the approver.
  const last = entries[eff.result.at];
  if (isEffectEntry(last) || states.length < 2) throw new EnrolError("enrol-mismatch");
  const signer = (last as AuthHop).sigs.find((s) => s.role === "credential")?.cred;
  const approver = signer ? recordOf(states[states.length - 2]!, signer) : null;
  if (!approver) throw new EnrolError("enrol-mismatch");
  const b: DeliveryBinding = {
    accountId: state.body.accountId, credId: p.credId, version: state.body.version, stateHash: state.stateHash, umkEpoch: state.body.umkEpoch, channel: p.channel,
  };
  const opened = openDelivered(b, secrets, m.delivery, approver, p.kemBackupSeed);
  return {
    state,
    permissions: [...entry.permissions],
    secrets: opened,
    stored: {
      v: 1, accountId: b.accountId, credId: b.credId, version: b.version, stateHash: b.stateHash, channel: b.channel, approver: approver.credId,
      secrets, delivery: m.delivery as CredentialSig,
    },
  };
}

/**
 * §31.5: opens stored enrolment secrets after re-verifying their binding. The reader supplies what it trusts from its
 * own verified chain: the state at `stored.version` (account, hash and epoch) and the keys of the credential that
 * signed the hop adding `credId`. `names` limits what is opened (default: every stored secret).
 */
export function openStoredEnrolSecrets(
  stored: unknown,
  trusted: { accountId: string; credId: string; version: number; stateHash: string; umkEpoch: number; approver: { credId: string; edPub: string; mldsaPub: string } },
  kemBackupSeed: Bytes,
  names?: readonly EnrolSecretName[],
): Partial<Record<EnrolSecretName, Bytes>> {
  if (!isObj(stored)) throw new EnrolError("bad-encoding");
  if (stored.v !== 1) throw new EnrolError("unsupported-version");
  exactKeys(stored, ["v", "accountId", "credId", "version", "stateHash", "channel", "approver", "secrets", "delivery"]);
  const all = checkSecretsShape(stored.secrets);
  if (
    stored.accountId !== trusted.accountId || stored.credId !== trusted.credId || stored.version !== trusted.version ||
    stored.stateHash !== trusted.stateHash || stored.approver !== trusted.approver.credId || !isChannel(stored.channel)
  ) {
    throw new EnrolError("enrol-mismatch");
  }
  const { approver, ...rest } = trusted;
  const opened = openDelivered({ ...rest, channel: stored.channel }, all, stored.delivery, approver, kemBackupSeed);
  if (!names) return opened;
  const out: Partial<Record<EnrolSecretName, Bytes>> = {};
  for (const [k, v] of Object.entries(opened) as [EnrolSecretName, Bytes][]) {
    if (names.includes(k)) out[k] = v;
    else v.fill(0);
  }
  return out;
}

// ── a later delivery: widening and rotation (P28 follow-up, §33.2 step 6, §34.5) ─────

export const TAG_GRANT_DELIVERY = "flagship/grant-delivery/v1";

/**
 * Secrets delivered to an enrolled credential outside an enrolment, deposited at `.com` for it to fetch: after an
 * admin widened its permissions (`change`), or after a UMK rotation re-derived its sub-roots (`umk-rotate`, §33.2 step
 * 6). The seals are enrolment seals (purpose `flagship/enrol-secret/v1`, context [accountId, credId, u64be(umkEpoch),
 * name], sender key id = the approver's credId) to the credential's `kemBackupPub`; the approver signs
 * `flagship/grant-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<secretsDigest>`, where version and stateHash
 * name the state its own hop produced.
 */
export interface GrantDelivery {
  v: 1;
  t: "grant-delivery";
  accountId: string;
  credId: string;
  version: number;
  stateHash: string;
  approver: string;
  secrets: EnrolSecretSeal[];
  delivery: CredentialSig;
}

export function grantDeliveryStatement(p: { accountId: string; credId: string; version: number; stateHash: string; secretsDigest: string }): string {
  return [TAG_GRANT_DELIVERY, p.accountId, p.credId, String(p.version), p.stateHash, p.secretsDigest].join("|");
}

/**
 * The approver, after publishing the hop that produced `state`: seals `names` (each allowed to `credId` by §34.5 in
 * `state`; `enrol-mismatch` otherwise, or for an empty list) to the credential's backup KEM key. `eseeds`, `issuedAt`
 * and `deterministic` are for vectors only.
 */
export function grantDelivery(p: {
  state: AuthState;
  approver: { credId: string; secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed"> };
  credId: string;
  record: CredentialRecord;
  names: readonly EnrolSecretName[];
  secrets: Partial<Record<EnrolSecretName, Bytes>>;
  issuedAt?: number;
  eseeds?: Partial<Record<EnrolSecretName, Bytes>>;
  deterministic?: boolean;
}): GrantDelivery {
  const head = p.state.body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry || entry.recordHash !== recordHash(p.record) || p.record.kemBackupPub === undefined) throw new EnrolError("enrol-mismatch");
  const names = [...new Set(p.names)].sort();
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (names.length === 0 || names.some((n) => !allowed.includes(n))) throw new EnrolError("enrol-mismatch");
  if (!isLowerHex(p.approver.credId, 32)) throw new EnrolError("bad-encoding");
  const opts = { purpose: TAG_ENROL_SECRET, senderKeyId: hexToBytes(p.approver.credId), issuedAt: p.issuedAt ?? Date.now() };
  const recipient = hexToBytes(p.record.kemBackupPub);
  const secrets: EnrolSecretSeal[] = names.map((name) => {
    const pt = p.secrets[name];
    if (!pt || pt.length !== 32) throw new EnrolError("enrol-mismatch");
    const ctx = sealContext(head.accountId, p.credId, head.umkEpoch, name);
    const eseed = p.eseeds?.[name];
    return { name, seal: hex(eseed ? hybridSealWithRandomness(recipient, opts, ctx, pt, eseed) : hybridSeal(recipient, opts, ctx, pt)) };
  });
  const statement = grantDeliveryStatement({ accountId: head.accountId, credId: p.credId, version: head.version, stateHash: p.state.stateHash, secretsDigest: enrolSecretsDigest(secrets) });
  const delivery = signCredential(p.approver.secrets, TAG_GRANT_DELIVERY, enc.encode(statement), { deterministic: p.deterministic === true });
  if (delivery.cred !== p.approver.credId) throw new EnrolError("enrol-mismatch");
  return { v: 1, t: "grant-delivery", accountId: head.accountId, credId: p.credId, version: head.version, stateHash: p.state.stateHash, approver: p.approver.credId, secrets, delivery };
}

/**
 * The credential, fetching a delivery: `states[i]` is the verified state of `entries[i]` (from genesis; `head` is the
 * effective head). Refuses `enrol-mismatch` unless the delivery names a state of this chain, that state's entry was
 * produced by a hop (not an effect entry) whose credential signer is the approver, the approver held `admin` in the
 * state before it, every secret is allowed to this credential by §34.5 in the named state, and the effective head
 * still names this credential with the same record; then verifies the statement and opens each seal with the context
 * this credential expects (`decrypt-failed` when a seal does not open).
 */
export function acceptGrantDelivery(p: {
  message: unknown;
  states: readonly AuthState[];
  entries: readonly unknown[];
  head: AuthState;
  credId: string;
  kemBackupSeed: Bytes;
  now: number;
}): { version: number; secrets: Partial<Record<EnrolSecretName, Bytes>> } {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "grant-delivery" || m.v !== 1) throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["v", "t", "accountId", "credId", "version", "stateHash", "approver", "secrets", "delivery"]);
  if (!isLowerHex(m.accountId, 16) || !isLowerHex(m.credId, 32) || !isLowerHex(m.stateHash, 32) || !isLowerHex(m.approver, 32) || !Number.isSafeInteger(m.version)) {
    throw new EnrolError("bad-encoding");
  }
  const secrets = checkSecretsShape(m.secrets);
  if (secrets.length === 0) throw new EnrolError("bad-encoding");
  if (p.states.length !== p.entries.length) throw new EnrolError("bad-encoding");
  const v = m.version as number;
  if (m.credId !== p.credId || m.accountId !== p.head.body.accountId || v < 2 || v > p.states.length) throw new EnrolError("enrol-mismatch");
  const at = p.states[v - 1]!;
  if (at.stateHash !== m.stateHash || at.body.version !== v) throw new EnrolError("enrol-mismatch");
  const hop = p.entries[v - 1];
  if (isEffectEntry(hop) || !isObj(hop) || !Array.isArray(hop.sigs)) throw new EnrolError("enrol-mismatch");
  const signer = (hop.sigs as { role?: string; cred?: string }[]).find((s) => s.role === "credential")?.cred;
  const before = p.states[v - 2]!;
  const approverEntry = signer === m.approver ? before.body.credentials.find((c) => c.id === signer) : undefined;
  if (!approverEntry || !approverEntry.permissions.includes("admin")) throw new EnrolError("enrol-mismatch");
  const approver = recordOf(before, signer!);
  const entry = at.body.credentials.find((c) => c.id === p.credId);
  if (!approver || !entry) throw new EnrolError("enrol-mismatch");
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (secrets.some((s) => !allowed.includes(s.name))) throw new EnrolError("enrol-mismatch");
  const now = credentialIn(p.head.body, p.credId, p.now);
  if (!now || now.recordHash !== entry.recordHash) throw new EnrolError("enrol-mismatch");
  const statement = grantDeliveryStatement({ accountId: at.body.accountId, credId: p.credId, version: v, stateHash: at.stateHash, secretsDigest: enrolSecretsDigest(secrets) });
  if (!isObj(m.delivery) || m.delivery.cred !== approver.credId) throw new EnrolError("enrol-mismatch");
  if (verifyCredentialSignature(approver, TAG_GRANT_DELIVERY, enc.encode(statement), m.delivery) !== "ok") throw new EnrolError("enrol-mismatch");
  const out: Partial<Record<EnrolSecretName, Bytes>> = {};
  try {
    for (const s of secrets) {
      let r: ReturnType<typeof hybridOpen>;
      try {
        r = hybridOpen(p.kemBackupSeed, TAG_ENROL_SECRET, sealContext(at.body.accountId, p.credId, at.body.umkEpoch, s.name), hexToBytes(s.seal));
      } catch {
        throw new EnrolError("decrypt-failed");
      }
      if (hex(r.header.senderKeyId) !== approver.credId) throw new EnrolError("enrol-mismatch");
      if (r.plaintext.length !== 32) throw new EnrolError("bad-encoding");
      out[s.name] = r.plaintext;
    }
  } catch (e) {
    for (const x of Object.values(out)) x?.fill(0);
    throw e;
  }
  return { version: v, secrets: out };
}
