// Enrolment v3 in the browser (docs/architecture-v2/pq-suites.md §34.4) over a QR pipe v3 channel (qrPipeV3.js,
// channel `enrol`). Port of packages/protocol/src/enrolmentV3.ts: the request, the §27.4 challenge and proof
// (transcript = the channel's T), the result D builds and the new device's acceptance of it, with the secrets the
// confirmed permissions allow sealed to the credential's `kemBackup` key.
// Vectors: packages/protocol/test-vectors/enrolment-v3/ (apps/web/tests/webappEnrolmentV3.test.ts).

import {
  CHECKPOINT_KEY_KINDS,
  TAG_ENROL_POP,
  kemConfirmChallenge,
  kemConfirmRespond,
  parseCredentialRecord,
  popStatement,
  signCredential,
  signWithCheckpointKey,
  verifyEnrolmentProof,
} from "./credential.js";
import { credentialIn, parsePermission, stateHash, verifyCheckpoint, verifyHop } from "./authState.js";
import { canonicalJson, hex, hexToBytes, hybridOpen, hybridSeal, hybridSealWithRandomness, isLowerHex } from "./voiciCore.js";

export const TAG_ENROL_SUBROOTS = "flagship/enrol-subroots/v1";
export const TAG_ENROL_UMK = "flagship/enrol-umk/v1";
export const TAG_ENROL_WALLET = "flagship/enrol-wallet/v1";
export const SUB_ROOT_NAMES = ["directoryKey", "householdKey", "threadSeedRoot", "vaultRoot", "visitorRoot"];

export class EnrolError extends Error {
  constructor(code) {
    super(`enrolment-v3: ${code}`);
    this.code = code;
  }
}

const enc = new TextEncoder();
const isObj = (x) => typeof x === "object" && x !== null && !Array.isArray(x);

function exactKeys(o, required, optional = []) {
  for (const k of required) if (!(k in o)) throw new EnrolError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new EnrolError("bad-encoding");
}

function sortedUnique(a) {
  for (let i = 1; i < a.length; i++) if (!(a[i - 1] < a[i])) return false;
  return true;
}

/** §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits. */
export function credentialFingerprint(credId) {
  if (!isLowerHex(credId, 16)) throw new EnrolError("bad-encoding");
  return [0, 4, 8, 12].map((i) => credId.slice(i, i + 4)).join(" ");
}

// ── step 1: the request ────────────────────────────────────────────────────

/** Validates an `enrol-request`: `{ request, credId, recordHash }`. */
export function parseEnrolRequest(x) {
  if (!isObj(x)) throw new EnrolError("bad-encoding");
  if (x.t !== "enrol-request") throw new EnrolError(typeof x.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(x, ["t", "record", "requested", "label"]);
  const p = parseCredentialRecord(x.record);
  if (!p.ok) throw new EnrolError(p.code);
  const req = x.requested;
  if (!Array.isArray(req) || req.length === 0 || !req.every((r) => typeof r === "string" && parsePermission(r)) || !sortedUnique(req)) {
    throw new EnrolError("bad-encoding");
  }
  const label = x.label;
  if (typeof label !== "string" || label.length === 0 || enc.encode(label).length > 64) throw new EnrolError("bad-encoding");
  return { request: x, credId: p.credId, recordHash: p.recordHash };
}

// ── steps 2-3: challenge and proof ─────────────────────────────────────────

/** D, step 2: `{ message, secret }`; the secret stays on D. `challenge`/`eseeds` are for vectors only. */
export function enrolChallenge(accountId, record, opts = {}) {
  if (!isLowerHex(accountId, 16)) throw new EnrolError("bad-encoding");
  const challenge = opts.challenge ?? hex(crypto.getRandomValues(new Uint8Array(32)));
  const ch = kemConfirmChallenge(record, opts.eseeds);
  const message = { t: "enrol-challenge", accountId, challenge, ctUnlock: hex(ch.ctU), ...(ch.ctB ? { ctBackup: hex(ch.ctB) } : {}) };
  return { message, secret: { accountId, challenge, ssU: ch.ssU, ...(ch.ssB ? { ssB: ch.ssB } : {}) } };
}

/** S, step 3, with software-held seeds. `transcript` = the channel's T (hex). */
export async function enrolProve(secrets, request, challengeMsg, transcript, opts = {}) {
  if (!isObj(challengeMsg) || challengeMsg.t !== "enrol-challenge") throw new EnrolError("bad-encoding");
  const hasB = request.record.kemBackupPub !== undefined;
  exactKeys(challengeMsg, ["t", "accountId", "challenge", "ctUnlock", ...(hasB ? ["ctBackup"] : [])]);
  const m = challengeMsg;
  if (!isLowerHex(m.accountId, 16) || !isLowerHex(m.challenge, 32) || !isLowerHex(m.ctUnlock, 1120) || (hasB && !isLowerHex(m.ctBackup, 1120))) {
    throw new EnrolError("bad-encoding");
  }
  const statement = popStatement(m.accountId, request.credId, request.recordHash, m.challenge, transcript);
  let confirm;
  try {
    confirm = kemConfirmRespond(secrets, {
      accountId: m.accountId,
      credId: request.credId,
      challenge: m.challenge,
      recordHash: request.recordHash,
      ctU: hexToBytes(m.ctUnlock),
      ...(hasB ? { ctB: hexToBytes(m.ctBackup) } : {}),
    });
  } catch {
    throw new EnrolError("decrypt-failed");
  }
  const proof = { t: "enrol-proof", pop: await signCredential(secrets, TAG_ENROL_POP, enc.encode(statement), opts), kemConfirm: hex(confirm) };
  if (CHECKPOINT_KEY_KINDS.includes(request.record.kind)) {
    proof.popCheckpoint = await signWithCheckpointKey(secrets, TAG_ENROL_POP, enc.encode(statement), opts);
  }
  return proof;
}

/** D, after step 3: §27.4's checks against the challenge it sent ("ok" or a refusal code). */
export function verifyEnrolProof(record, secret, transcript, proofMsg) {
  if (!isObj(proofMsg)) return "bad-encoding";
  if (proofMsg.t !== "enrol-proof") return typeof proofMsg.t === "string" ? "unsupported-version" : "bad-encoding";
  try {
    exactKeys(proofMsg, ["t", "pop", "kemConfirm"], ["popCheckpoint"]);
  } catch (e) {
    return e.code;
  }
  return verifyEnrolmentProof({
    record,
    accountId: secret.accountId,
    challenge: secret.challenge,
    transcript,
    ssU: secret.ssU,
    ssB: secret.ssB,
    pop: proofMsg.pop,
    popCheckpoint: proofMsg.popCheckpoint,
    kemConfirm: typeof proofMsg.kemConfirm === "string" ? proofMsg.kemConfirm : "",
  });
}

// ── step 5: the result ─────────────────────────────────────────────────────

/** Which secrets an entry of `kind` with `permissions` receives (§34.4 step 5). */
export function enrolSecretsAllowed(kind, permissions) {
  return {
    subRoots: kind !== "watch" && kind !== "share",
    wallet: permissions.includes("wallet"),
    umk: kind === "phone" && permissions.includes("admin"),
  };
}

function sealContext(accountId, credId, umkEpoch) {
  const e = new Uint8Array(8);
  new DataView(e.buffer).setBigUint64(0, BigInt(umkEpoch));
  return [hexToBytes(accountId), hexToBytes(credId), e];
}

function senderOf(approverCredId) {
  const s = new Uint8Array(32);
  s.set(hexToBytes(approverCredId), 0);
  return s;
}

function chainOf(hops, now) {
  let state = null;
  for (const hop of hops) {
    const r = verifyHop(state, hop, undefined, now);
    if (!r.ok) return r;
    state = r.state;
  }
  return state ? { ok: true, state } : { ok: false, code: "bad-encoding" };
}

/**
 * D, step 5. `hops` ends with the hop D just signed adding the credential; `approverCredId` is D's own credential.
 * A secret the entry allows but the caller did not pass throws. `eseeds` and `issuedAt` are for vectors only.
 */
export function enrolResult(p) {
  const head = p.hops[p.hops.length - 1].body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry) throw new EnrolError("enrol-mismatch");
  const allow = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (p.record.kemBackupPub === undefined && (allow.subRoots || allow.wallet || allow.umk)) throw new EnrolError("enrol-mismatch");
  const ctx = sealContext(head.accountId, p.credId, head.umkEpoch);
  const opts = (purpose) => ({ purpose, senderKeyId: senderOf(p.approverCredId), issuedAt: p.issuedAt ?? Date.now() });
  const seal = (purpose, pt, eseed) => {
    const pk = hexToBytes(p.record.kemBackupPub);
    return hex(eseed ? hybridSealWithRandomness(pk, opts(purpose), ctx, pt, eseed) : hybridSeal(pk, opts(purpose), ctx, pt));
  };
  const out = { t: "enrol-result", genesisHash: stateHash(p.hops[0].body), hops: p.hops, checkpoint: p.checkpoint };
  if (allow.subRoots) {
    if (!p.subRoots) throw new EnrolError("enrol-mismatch");
    const obj = Object.fromEntries(SUB_ROOT_NAMES.map((n) => [n, p.subRoots[n]]));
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

/**
 * S, after step 5: verifies the chain from `genesisHash`, the head's checkpoint, that the head holds this credential
 * with its record and at most the requested permissions, that exactly the allowed secrets are present and were
 * sealed by the hop's signer (`enrol-mismatch`), then opens them (`decrypt-failed`).
 * Returns `{ state, permissions, subRoots?, walletKey?, umk? }`.
 */
export function acceptEnrolResult(p) {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "enrol-result") throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["t", "genesisHash", "hops", "checkpoint"], ["subRoots", "wallet", "umk"]);
  if (!isLowerHex(m.genesisHash, 32) || !Array.isArray(m.hops) || m.hops.length === 0) throw new EnrolError("bad-encoding");
  for (const k of ["subRoots", "wallet", "umk"]) if (m[k] !== undefined && !isLowerHex(m[k])) throw new EnrolError("bad-encoding");
  const chain = chainOf(m.hops, p.now);
  if (!chain.ok) throw new EnrolError(chain.code);
  if (stateHash(m.hops[0].body) !== m.genesisHash) throw new EnrolError("auth-state-chain");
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
  const last = m.hops[m.hops.length - 1];
  const signer = last.sigs.find((s) => s.role === "credential")?.cred;
  const ctx = sealContext(state.body.accountId, p.credId, state.body.umkEpoch);
  const open = (purpose, sealed) => {
    if (!p.kemBackupSeed || !signer) throw new EnrolError("enrol-mismatch");
    let r;
    try {
      r = hybridOpen(p.kemBackupSeed, purpose, ctx, hexToBytes(sealed));
    } catch {
      throw new EnrolError("decrypt-failed");
    }
    if (hex(r.header.senderKeyId) !== hex(senderOf(signer))) throw new EnrolError("enrol-mismatch");
    return r.plaintext;
  };
  const out = { state, permissions: [...entry.permissions] };
  if (m.subRoots !== undefined) {
    const pt = open(TAG_ENROL_SUBROOTS, m.subRoots);
    let o;
    try {
      o = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(pt));
    } catch {
      throw new EnrolError("bad-encoding");
    }
    if (!isObj(o)) throw new EnrolError("bad-encoding");
    exactKeys(o, SUB_ROOT_NAMES);
    for (const n of SUB_ROOT_NAMES) if (!isLowerHex(o[n], 32)) throw new EnrolError("bad-encoding");
    out.subRoots = o;
  }
  if (m.wallet !== undefined) {
    out.walletKey = open(TAG_ENROL_WALLET, m.wallet);
    if (out.walletKey.length !== 32) throw new EnrolError("bad-encoding");
  }
  if (m.umk !== undefined) {
    out.umk = open(TAG_ENROL_UMK, m.umk);
    if (out.umk.length !== 32) throw new EnrolError("bad-encoding");
  }
  return out;
}
