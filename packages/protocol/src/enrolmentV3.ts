/**
 * Enrolment v3 (docs/architecture-v2/pq-suites.md §34.4) over a QR pipe v3 channel (`qrPipeV3.ts`, channel
 * `enrol`): the new device S sends its credential record and the permissions it asks for; the admin device D
 * challenges it (§27.4 proof of possession and KEM confirmation, transcript = the channel's T), shows the
 * fingerprint, custody, SAS and permissions, signs a `change` hop adding it, and returns the chain, a checkpoint and
 * the secrets the confirmed permissions allow, each sealed to the new credential's `kemBackup` key: the purpose
 * sub-roots (not for watch or share), the wallet key (`wallet`, O-9) and, for an admin phone only, the UMK.
 * Vectors: test-vectors/enrolment-v3/ (scripts/q01-vectors/enrolment-v3.mjs).
 */
import type { Bytes } from "./types.js";
import {
  CHECKPOINT_KEY_KINDS,
  kemConfirmChallenge,
  kemConfirmRespond,
  parseCredentialRecord,
  popStatement,
  signPop,
  signWithCheckpointKey,
  verifyEnrolmentProof,
  TAG_ENROL_POP,
  type CredentialRecord,
  type CredentialRefusal,
  type CredentialSecrets,
  type CredentialSig,
  type HybridHalves,
} from "./credential.js";
import { credentialIn, parsePermission, stateHash, verifyChain, verifyCheckpoint, type AuthHop, type AuthState, type AuthStateCode } from "./authState.js";
import { hybridOpen, hybridSeal, hybridSealWithRandomness } from "./pqHybrid.js";
import { canonicalJson, hexToBytes, isLowerHex } from "./webEnvelope.js";

export const TAG_ENROL_SUBROOTS = "flagship/enrol-subroots/v1";
export const TAG_ENROL_UMK = "flagship/enrol-umk/v1";
export const TAG_ENROL_WALLET = "flagship/enrol-wallet/v1";
export const SUB_ROOT_NAMES = ["directoryKey", "householdKey", "threadSeedRoot", "vaultRoot", "visitorRoot"] as const;
export type SubRoots = Record<(typeof SUB_ROOT_NAMES)[number], string>;

export type EnrolCode = CredentialRefusal | AuthStateCode | "auth-state-unknown" | "enrol-mismatch" | "decrypt-failed";
export class EnrolError extends Error {
  constructor(readonly code: EnrolCode) {
    super(`enrolment-v3: ${code}`);
  }
}

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

function exactKeys(o: Record<string, unknown>, required: string[], optional: string[] = []): void {
  for (const k of required) if (!(k in o)) throw new EnrolError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new EnrolError("bad-encoding");
}

function sortedUnique(a: readonly string[]): boolean {
  for (let i = 1; i < a.length; i++) if (!(a[i - 1]! < a[i]!)) return false;
  return true;
}

/** §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits. */
export function credentialFingerprint(credId: string): string {
  if (!isLowerHex(credId, 16)) throw new EnrolError("bad-encoding");
  return [0, 4, 8, 12].map((i) => credId.slice(i, i + 4)).join(" ");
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

/** What D keeps between the challenge and the proof (never sent). */
export interface EnrolChallengeSecret {
  accountId: string;
  challenge: string;
  ssU: Bytes;
  ssB?: Bytes;
}

/** D, step 2. `challenge`/`eseeds` are for vectors only. */
export function enrolChallenge(
  accountId: string,
  record: CredentialRecord,
  opts: { challenge?: string; eseeds?: { unlock: Bytes; backup?: Bytes } } = {},
): { message: EnrolChallenge; secret: EnrolChallengeSecret } {
  if (!isLowerHex(accountId, 16)) throw new EnrolError("bad-encoding");
  const challenge = opts.challenge ?? hex(crypto.getRandomValues(new Uint8Array(32)));
  const ch = kemConfirmChallenge(record, opts.eseeds);
  const message: EnrolChallenge = { t: "enrol-challenge", accountId, challenge, ctUnlock: hex(ch.ctU), ...(ch.ctB ? { ctBackup: hex(ch.ctB) } : {}) };
  return { message, secret: { accountId, challenge, ssU: ch.ssU, ...(ch.ssB ? { ssB: ch.ssB } : {}) } };
}

export interface EnrolProof {
  t: "enrol-proof";
  pop: CredentialSig;
  popCheckpoint?: HybridHalves;
  kemConfirm: string;
}

/** S, step 3, with software-held seeds (vectors, the browser). `transcript` = the channel's T (hex). */
export function enrolProve(
  secrets: CredentialSecrets,
  request: { record: CredentialRecord; credId: string; recordHash: string },
  challengeMsg: unknown,
  transcript: string,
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
  const proof: EnrolProof = { t: "enrol-proof", pop: signPop(secrets, statement, opts), kemConfirm: hex(confirm) };
  if (CHECKPOINT_KEY_KINDS.includes(request.record.kind)) {
    proof.popCheckpoint = signWithCheckpointKey(secrets, TAG_ENROL_POP, enc.encode(statement), opts);
  }
  return proof;
}

/** D, after step 3: §27.4's checks against the challenge it sent. */
export function verifyEnrolProof(record: CredentialRecord, secret: EnrolChallengeSecret, transcript: string, proofMsg: unknown): "ok" | EnrolCode {
  if (!isObj(proofMsg)) return "bad-encoding";
  if (proofMsg.t !== "enrol-proof") return typeof proofMsg.t === "string" ? "unsupported-version" : "bad-encoding";
  try {
    exactKeys(proofMsg, ["t", "pop", "kemConfirm"], ["popCheckpoint"]);
  } catch (e) {
    return (e as EnrolError).code;
  }
  return verifyEnrolmentProof({
    record,
    accountId: secret.accountId,
    challenge: secret.challenge,
    transcript,
    ssU: secret.ssU,
    ...(secret.ssB ? { ssB: secret.ssB } : {}),
    pop: proofMsg.pop,
    ...(proofMsg.popCheckpoint !== undefined ? { popCheckpoint: proofMsg.popCheckpoint } : {}),
    kemConfirm: typeof proofMsg.kemConfirm === "string" ? proofMsg.kemConfirm : "",
  });
}

// ── step 5: the result ─────────────────────────────────────────────────────

export interface EnrolResult {
  t: "enrol-result";
  genesisHash: string;
  hops: AuthHop[];
  checkpoint: unknown;
  subRoots?: string;
  wallet?: string;
  umk?: string;
}

/** Which secrets an entry of `kind` with `permissions` receives (§34.4 step 5). */
export function enrolSecretsAllowed(kind: string, permissions: readonly string[]): { subRoots: boolean; wallet: boolean; umk: boolean } {
  return {
    subRoots: kind !== "watch" && kind !== "share",
    wallet: permissions.includes("wallet"),
    umk: kind === "phone" && permissions.includes("admin"),
  };
}

function sealContext(accountId: string, credId: string, umkEpoch: number): Bytes[] {
  const e = new Uint8Array(8);
  new DataView(e.buffer).setBigUint64(0, BigInt(umkEpoch));
  return [hexToBytes(accountId), hexToBytes(credId), e];
}

function senderOf(approverCredId: string): Bytes {
  const s = new Uint8Array(32);
  s.set(hexToBytes(approverCredId), 0);
  return s;
}

/**
 * D, step 5. `state` is the new head D just signed (its last hop adds the credential); `approverCredId` is D's own
 * credential (the hop's signer). The secrets passed are sealed only when the entry allows them; a secret the entry
 * allows but the caller did not pass throws. `eseeds` and `issuedAt` are for vectors only.
 */
export function enrolResult(p: {
  hops: AuthHop[];
  checkpoint: unknown;
  approverCredId: string;
  credId: string;
  record: CredentialRecord;
  subRoots?: SubRoots;
  walletKey?: Bytes;
  umk?: Bytes;
  issuedAt?: number;
  eseeds?: { subRoots?: Bytes; wallet?: Bytes; umk?: Bytes };
}): EnrolResult {
  const head = p.hops[p.hops.length - 1]!.body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry) throw new EnrolError("enrol-mismatch");
  const allow = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (p.record.kemBackupPub === undefined && (allow.subRoots || allow.wallet || allow.umk)) throw new EnrolError("enrol-mismatch");
  const ctx = sealContext(head.accountId, p.credId, head.umkEpoch);
  const opts = (purpose: string) => ({ purpose, senderKeyId: senderOf(p.approverCredId), issuedAt: p.issuedAt ?? Date.now() });
  const seal = (purpose: string, pt: Bytes, eseed?: Bytes): string =>
    hex(eseed ? hybridSealWithRandomness(hexToBytes(p.record.kemBackupPub!), opts(purpose), ctx, pt, eseed) : hybridSeal(hexToBytes(p.record.kemBackupPub!), opts(purpose), ctx, pt));
  const out: EnrolResult = { t: "enrol-result", genesisHash: stateHash(p.hops[0]!.body), hops: p.hops, checkpoint: p.checkpoint };
  if (allow.subRoots) {
    if (!p.subRoots) throw new EnrolError("enrol-mismatch");
    const obj = Object.fromEntries(SUB_ROOT_NAMES.map((n) => [n, p.subRoots![n]]));
    out.subRoots = seal(TAG_ENROL_SUBROOTS, enc.encode(canonicalJson(obj)), p.eseeds?.subRoots);
  }
  if (allow.wallet) {
    if (!p.walletKey) throw new EnrolError("enrol-mismatch");
    out.wallet = seal(TAG_ENROL_WALLET, p.walletKey, p.eseeds?.wallet);
  }
  if (allow.umk) {
    if (!p.umk) throw new EnrolError("enrol-mismatch");
    out.umk = seal(TAG_ENROL_UMK, p.umk, p.eseeds?.umk);
  }
  return out;
}

export interface EnrolAccepted {
  state: AuthState;
  permissions: string[];
  subRoots?: SubRoots;
  walletKey?: Bytes;
  umk?: Bytes;
}

/**
 * S, after step 5: verifies the chain from `genesisHash` (§28.3 codes), the checkpoint of the head (§28.7), that the
 * head holds this credential with its record and at most the requested permissions, that exactly the allowed secrets
 * are present and were sealed by the hop's signer (`enrol-mismatch`), then opens them (`decrypt-failed`).
 */
export function acceptEnrolResult(p: {
  message: unknown;
  credId: string;
  recordHash: string;
  requested: readonly string[];
  kemBackupSeed?: Bytes;
  now: number;
}): EnrolAccepted {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "enrol-result") throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["t", "genesisHash", "hops", "checkpoint"], ["subRoots", "wallet", "umk"]);
  if (!isLowerHex(m.genesisHash, 32) || !Array.isArray(m.hops) || m.hops.length === 0) throw new EnrolError("bad-encoding");
  for (const k of ["subRoots", "wallet", "umk"] as const) if (m[k] !== undefined && !isLowerHex(m[k])) throw new EnrolError("bad-encoding");
  const chain = verifyChain(m.hops, p.now);
  if (!chain.ok) throw new EnrolError(chain.code);
  const first = m.hops[0] as AuthHop;
  if (stateHash(first.body) !== m.genesisHash) throw new EnrolError("auth-state-chain");
  const state = chain.state;
  const cp = verifyCheckpoint(state, m.checkpoint, p.now);
  if (cp !== "ok") throw new EnrolError(cp === "needs-fetch" ? "auth-state-unknown" : cp);
  const entry = credentialIn(state.body, p.credId, p.now);
  if (!entry || entry.recordHash !== p.recordHash) throw new EnrolError("enrol-mismatch");
  if (!entry.permissions.every((x) => p.requested.includes(x))) throw new EnrolError("enrol-mismatch");
  const allow = enrolSecretsAllowed(entry.kind, entry.permissions);
  if ((m.subRoots !== undefined) !== allow.subRoots || (m.wallet !== undefined) !== allow.wallet || (m.umk !== undefined) !== allow.umk) {
    throw new EnrolError("enrol-mismatch");
  }
  const last = m.hops[m.hops.length - 1] as AuthHop;
  const signer = last.sigs.find((s) => s.role === "credential")?.cred;
  const ctx = sealContext(state.body.accountId, p.credId, state.body.umkEpoch);
  const open = (purpose: string, sealed: string): Bytes => {
    if (!p.kemBackupSeed || !signer) throw new EnrolError("enrol-mismatch");
    let r: ReturnType<typeof hybridOpen>;
    try {
      r = hybridOpen(p.kemBackupSeed, purpose, ctx, hexToBytes(sealed));
    } catch {
      throw new EnrolError("decrypt-failed");
    }
    if (hex(r.header.senderKeyId) !== hex(senderOf(signer))) throw new EnrolError("enrol-mismatch");
    return r.plaintext;
  };
  const out: EnrolAccepted = { state, permissions: [...entry.permissions] };
  if (m.subRoots !== undefined) {
    const pt = open(TAG_ENROL_SUBROOTS, m.subRoots as string);
    let o: unknown;
    try {
      o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt));
    } catch {
      throw new EnrolError("bad-encoding");
    }
    if (!isObj(o)) throw new EnrolError("bad-encoding");
    exactKeys(o, [...SUB_ROOT_NAMES]);
    for (const n of SUB_ROOT_NAMES) if (!isLowerHex(o[n], 32)) throw new EnrolError("bad-encoding");
    out.subRoots = o as SubRoots;
  }
  if (m.wallet !== undefined) {
    out.walletKey = open(TAG_ENROL_WALLET, m.wallet as string);
    if (out.walletKey.length !== 32) throw new EnrolError("bad-encoding");
  }
  if (m.umk !== undefined) {
    out.umk = open(TAG_ENROL_UMK, m.umk as string);
    if (out.umk.length !== 32) throw new EnrolError("bad-encoding");
  }
  return out;
}
