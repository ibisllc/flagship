// Enrolment v3 in the browser (docs/architecture-v2/pq-suites.md §34.4-§34.5 R2, §31.5) over a QR pipe v3 channel
// (qrPipeV3.js, channel `enrol`). Port of packages/protocol/src/enrolmentV3.ts: the request, the single-use §27.4
// challenge and proof (transcript = the channel's T), the result D builds (a fresh receipt, one
// flagship/enrol-secret/v1 seal per secret the secret-by-permission matrix allows, and D's signed delivery statement)
// and the new device's acceptance of it, plus the stored form that keeps a copy bound to its authenticated result.
// Vectors: packages/protocol/test-vectors/enrolment-v3/ (apps/web/tests/webappEnrolmentV3.test.ts).

import {
  TAG_ENROL_POP,
  kemConfirmChallenge,
  kemConfirmRespond,
  parseCredentialRecord,
  popStatement,
  recordHash,
  signCredential,
  verifyCredentialSignature,
  verifyEnrolmentProof,
} from "./credential.js";
import { credentialIn, effectiveHead, isEffectEntry, parsePermission, receiptFreshness, stateHash } from "./authState.js";
import { hex, hexToBytes, hkdfSha256, hybridOpen, hybridSeal, hybridSealWithRandomness, isLowerHex, sha256 } from "./voiciCore.js";

export const TAG_ENROL_SECRET = "flagship/enrol-secret/v1";
export const TAG_ENROL_DELIVERY = "flagship/enrol-delivery/v1";
export const ENROL_MAX_HOPS = 256;
export const ENROL_SECRET_NAMES = ["directory-key", "household-key", "srk", "thread-seed-root", "umk", "vault-root", "visitor-root", "wallet"];
/** §26.3.1: the purpose sub-roots from the SRK (HKDF with 32 zero bytes of salt = the empty salt, RFC 5869 §2.2). */
export const SUB_ROOT_INFO = Object.freeze({
  "directory-key": "flagship/directory-key/v1",
  "household-key": "flagship/household-key/v2",
  "thread-seed-root": "flagship/thread-seed-root/v1",
  "vault-root": "flagship/vault-root/v1",
  "visitor-root": "flagship/visitor-root/v1",
});
const USE_PERMISSION = {
  "directory-key": "use:directory",
  "household-key": "use:household",
  "thread-seed-root": "use:calls",
  "vault-root": "use:vault",
  "visitor-root": "use:apps",
  wallet: "wallet",
};
const USE_KINDS = new Set(["phone", "browser", "key-surface"]);

export class EnrolError extends Error {
  constructor(code) {
    super(`enrolment-v3: ${code}`);
    this.code = code;
  }
}

const enc = new TextEncoder();
const isObj = (x) => typeof x === "object" && x !== null && !Array.isArray(x);
const isChannel = (c) => c === "none" || isLowerHex(c);

function exactKeys(o, required, optional = []) {
  for (const k of required) if (!(k in o)) throw new EnrolError("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) throw new EnrolError("bad-encoding");
}

function sortedUnique(a) {
  for (let i = 1; i < a.length; i++) if (!(a[i - 1] < a[i])) return false;
  return true;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

const lp8 = (s) => {
  const b = enc.encode(s);
  return concat(Uint8Array.of(b.length), b);
};

/** §34.4 step 4: the first 8 bytes of credId as four groups of four lowercase hex digits. */
export function credentialFingerprint(credId) {
  if (!isLowerHex(credId, 32)) throw new EnrolError("bad-encoding");
  return [0, 4, 8, 12].map((i) => credId.slice(i, i + 4)).join(" ");
}

// ── §26.3.1 and §34.5 ──────────────────────────────────────────────────────

/** One purpose sub-root from the SRK. */
export function deriveSubRoot(srk, name) {
  if (srk.length !== 32 || !SUB_ROOT_INFO[name]) throw new EnrolError("bad-encoding");
  return hkdfSha256(srk, SUB_ROOT_INFO[name], 32);
}

/** Every purpose sub-root from the SRK, by name. */
export function deriveSubRoots(srk) {
  return Object.fromEntries(Object.keys(SUB_ROOT_INFO).map((n) => [n, deriveSubRoot(srk, n)]));
}

/** §34.5: the secrets an entry of `kind` with `permissions` receives, sorted (UMK and SRK only for an admin phone). */
export function enrolSecretsAllowed(kind, permissions) {
  const out = [];
  if (kind === "phone" && permissions.includes("admin")) out.push("umk", "srk");
  if (USE_KINDS.has(kind)) for (const [name, perm] of Object.entries(USE_PERMISSION)) if (permissions.includes(perm)) out.push(name);
  return out.sort();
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

/**
 * D, step 2: `{ message, secret }`; the secret stays on D and is single use (§27.4 step 4): the first proof consumes
 * it, and `enrolResult` needs a good one. `challenge`/`eseeds` are for vectors only.
 */
export function enrolChallenge(accountId, record, opts = {}) {
  if (!isLowerHex(accountId, 16)) throw new EnrolError("bad-encoding");
  const parsed = parseCredentialRecord(record);
  if (!parsed.ok) throw new EnrolError(parsed.code);
  const challenge = opts.challenge ?? hex(crypto.getRandomValues(new Uint8Array(32)));
  const ch = kemConfirmChallenge(record, opts.eseeds);
  const message = { t: "enrol-challenge", accountId, challenge, ctUnlock: hex(ch.ctU), ...(ch.ctB ? { ctBackup: hex(ch.ctB) } : {}) };
  return {
    message,
    secret: {
      accountId, challenge, credId: parsed.credId, ssU: ch.ssU, ctU: ch.ctU, ...(ch.ssB ? { ssB: ch.ssB, ctB: ch.ctB } : {}),
      used: false, verified: false, resultIssued: false,
    },
  };
}

/** S, step 3, with software-held seeds. `transcript` = the channel's T (hex), or null on the surface's path. */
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
  return { t: "enrol-proof", pop: await signCredential(secrets, TAG_ENROL_POP, enc.encode(statement), opts), kemConfirm: hex(confirm) };
}

/** D, after step 3: §27.4's checks against its single-use challenge ("ok" or a refusal; a second proof: "replayed"). */
export function verifyEnrolProof(record, secret, transcript, proofMsg) {
  if (secret.used) return "replayed";
  secret.used = true;
  try {
    if (!isObj(proofMsg)) return "bad-encoding";
    if (proofMsg.t !== "enrol-proof") return typeof proofMsg.t === "string" ? "unsupported-version" : "bad-encoding";
    try {
      exactKeys(proofMsg, ["t", "pop", "kemConfirm"]);
    } catch (e) {
      return e.code;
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
      ssB: secret.ssB,
      ctB: secret.ctB,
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

function sealContext(accountId, credId, umkEpoch, name) {
  const e = new Uint8Array(8);
  new DataView(e.buffer).setBigUint64(0, BigInt(umkEpoch));
  return [hexToBytes(accountId), hexToBytes(credId), e, enc.encode(name)];
}

/** SHA-256(for each secret in order: lp8(name) ‖ SHA-256(seal)), hex. */
export function enrolSecretsDigest(secrets) {
  return hex(sha256(concat(...secrets.flatMap((s) => [lp8(s.name), sha256(hexToBytes(s.seal))]))));
}

/** flagship/enrol-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<channel>|<secretsDigest> (§34.4 step 5). */
export function enrolDeliveryStatement({ accountId, credId, version, stateHash: h, channel, secretsDigest }) {
  return [TAG_ENROL_DELIVERY, accountId, credId, String(version), h, channel, secretsDigest].join("|");
}

/**
 * D, step 5 (async: the browser signs with its credential). `hops` from genesis to the new head D just published;
 * `challenge` the secret whose proof verified; `freshness` D's receipt rule for that head ("fresh" needed); `secrets`
 * by name; `channel` the transcript T, the transaction id or "none". `eseeds`/`issuedAt`/`deterministic`: vectors.
 */
export async function enrolResult(p) {
  if (!p.challenge?.verified || p.challenge.credId !== p.credId) throw new EnrolError("enrol-mismatch");
  if (p.challenge.resultIssued) throw new EnrolError("replayed");
  if (p.freshness !== "fresh") throw new EnrolError("auth-state-stale");
  if (!isLowerHex(p.approver?.credId, 32) || !isChannel(p.channel)) throw new EnrolError("bad-encoding");
  const head = p.hops[p.hops.length - 1].body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry) throw new EnrolError("enrol-mismatch");
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (p.record.kemBackupPub === undefined && allowed.length > 0) throw new EnrolError("enrol-mismatch");
  const opts = { purpose: TAG_ENROL_SECRET, senderKeyId: hexToBytes(p.approver.credId), issuedAt: p.issuedAt ?? Date.now() };
  const secrets = allowed.map((name) => {
    const pt = p.secrets?.[name];
    if (!pt || pt.length !== 32) throw new EnrolError("enrol-mismatch");
    const ctx = sealContext(head.accountId, p.credId, head.umkEpoch, name);
    const pk = hexToBytes(p.record.kemBackupPub);
    const eseed = p.eseeds?.[name];
    return { name, seal: hex(eseed ? hybridSealWithRandomness(pk, opts, ctx, pt, eseed) : hybridSeal(pk, opts, ctx, pt)) };
  });
  const statement = enrolDeliveryStatement({ accountId: head.accountId, credId: p.credId, version: head.version, stateHash: stateHash(head), channel: p.channel, secretsDigest: enrolSecretsDigest(secrets) });
  const delivery = await signCredential(p.approver.secrets, TAG_ENROL_DELIVERY, enc.encode(statement), { deterministic: p.deterministic === true });
  if (delivery.cred !== p.approver.credId) throw new EnrolError("enrol-mismatch");
  p.challenge.resultIssued = true;
  return { t: "enrol-result", genesisHash: stateHash(p.hops[0].body), hops: p.hops.slice(-ENROL_MAX_HOPS), receipt: p.receipt, secrets, delivery };
}

/** S: `{ fromVersion, toVersion }` to fetch when the result does not start at genesis, else null. */
export function enrolResultMissingPrefix(message) {
  if (!isObj(message) || !Array.isArray(message.hops) || message.hops.length === 0) throw new EnrolError("bad-encoding");
  const first = message.hops[0];
  if (isEffectEntry(first) || !isObj(first) || !isObj(first.body) || !Number.isSafeInteger(first.body.version) || first.body.version < 1) throw new EnrolError("bad-encoding");
  const v = first.body.version;
  return v === 1 ? null : { fromVersion: 1, toVersion: v - 1 };
}

function checkSecretsShape(x) {
  if (!Array.isArray(x)) throw new EnrolError("bad-encoding");
  for (const s of x) {
    if (!isObj(s)) throw new EnrolError("bad-encoding");
    exactKeys(s, ["name", "seal"]);
    if (!ENROL_SECRET_NAMES.includes(s.name) || !isLowerHex(s.seal)) throw new EnrolError("bad-encoding");
  }
  if (!sortedUnique(x.map((s) => s.name))) throw new EnrolError("bad-encoding");
  return x;
}

function openDelivered(b, secrets, delivery, approver, kemBackupSeed) {
  const statement = enrolDeliveryStatement({ ...b, secretsDigest: enrolSecretsDigest(secrets) });
  if (!isObj(delivery) || delivery.cred !== approver.credId) throw new EnrolError("enrol-mismatch");
  if (verifyCredentialSignature(approver, TAG_ENROL_DELIVERY, enc.encode(statement), delivery) !== "ok") throw new EnrolError("enrol-mismatch");
  if (secrets.length > 0 && !kemBackupSeed) throw new EnrolError("enrol-mismatch");
  const out = {};
  try {
    for (const s of secrets) {
      let r;
      try {
        r = hybridOpen(kemBackupSeed, TAG_ENROL_SECRET, sealContext(b.accountId, b.credId, b.umkEpoch, s.name), hexToBytes(s.seal));
      } catch {
        throw new EnrolError("decrypt-failed");
      }
      if (hex(r.header.senderKeyId) !== approver.credId) throw new EnrolError("enrol-mismatch");
      if (r.plaintext.length !== 32) throw new EnrolError("bad-encoding");
      out[s.name] = r.plaintext;
    }
  } catch (e) {
    for (const v of Object.values(out)) v.fill(0);
    throw e;
  }
  return out;
}

function recordOf(state, credId) {
  const e = state.body.credentials.find((c) => c.id === credId);
  const r = e ? state.records.get(e.recordHash) : undefined;
  return r ? { credId, edPub: r.edPub, mldsaPub: r.mldsaPub } : null;
}

/**
 * S, after step 5 (as enrolmentV3.ts acceptEnrolResult): chain (with `prefix` when the result does not start at
 * genesis), effective head, the receipt through `verifyReceipt` (P46) making that head fresh, the credential entry,
 * the §34.5 names, D's delivery signature over these seals and `channel`, then the seals. Returns
 * `{ state, permissions, secrets, stored }` (`stored`: §31.5, keep it instead of the bare seals).
 */
export function acceptEnrolResult(p) {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "enrol-result") throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["t", "genesisHash", "hops", "receipt", "secrets", "delivery"]);
  if (!isLowerHex(m.genesisHash, 32) || !Array.isArray(m.hops) || m.hops.length === 0 || m.hops.length > ENROL_MAX_HOPS) throw new EnrolError("bad-encoding");
  if (!isChannel(p.channel)) throw new EnrolError("bad-encoding");
  const secrets = checkSecretsShape(m.secrets);
  const missing = enrolResultMissingPrefix(m);
  if (missing && m.hops.length < ENROL_MAX_HOPS) throw new EnrolError("bad-encoding");
  if (missing && !(p.prefix?.length > 0)) throw new EnrolError("auth-state-unknown");
  const entries = missing ? [...p.prefix, ...m.hops] : m.hops;
  const states = [];
  const eff = effectiveHead(entries, { now: p.now, holder: "client", onState: (s) => void states.push(s), ...(p.verifyDecision ? { verifyDecision: p.verifyDecision } : {}) });
  if (!eff.ok) throw new EnrolError(eff.code);
  if (stateHash(entries[0].body) !== m.genesisHash) throw new EnrolError("auth-state-chain");
  const state = eff.result.head;
  const vr = p.verifyReceipt(m.receipt);
  if (vr === "receipt-bad") throw new EnrolError("receipt-bad");
  const fresh = receiptFreshness({ accountId: state.body.accountId, version: state.body.version, stateHash: state.stateHash }, [vr]);
  if (fresh === "needs-fetch") throw new EnrolError("auth-state-unknown");
  if (fresh !== "fresh") throw new EnrolError("auth-state-stale");
  const entry = credentialIn(state.body, p.credId, p.now);
  if (!entry || entry.recordHash !== p.recordHash) throw new EnrolError("enrol-mismatch");
  if (!entry.permissions.every((x) => p.requested.includes(x))) throw new EnrolError("enrol-mismatch");
  if (secrets.map((s) => s.name).join() !== enrolSecretsAllowed(entry.kind, entry.permissions).join()) throw new EnrolError("enrol-mismatch");
  const last = entries[eff.result.at];
  if (isEffectEntry(last) || states.length < 2) throw new EnrolError("enrol-mismatch");
  const signer = last.sigs.find((s) => s.role === "credential")?.cred;
  const approver = signer ? recordOf(states[states.length - 2], signer) : null;
  if (!approver) throw new EnrolError("enrol-mismatch");
  const b = { accountId: state.body.accountId, credId: p.credId, version: state.body.version, stateHash: state.stateHash, umkEpoch: state.body.umkEpoch, channel: p.channel };
  const opened = openDelivered(b, secrets, m.delivery, approver, p.kemBackupSeed);
  return {
    state,
    permissions: [...entry.permissions],
    secrets: opened,
    stored: { v: 1, accountId: b.accountId, credId: b.credId, version: b.version, stateHash: b.stateHash, channel: b.channel, approver: approver.credId, secrets, delivery: m.delivery },
  };
}

/**
 * §31.5: opens stored enrolment secrets after re-verifying their binding against what the reader trusts from its own
 * verified chain: `{ accountId, credId, version, stateHash, umkEpoch, approver: { credId, edPub, mldsaPub } }`.
 */
export function openStoredEnrolSecrets(stored, trusted, kemBackupSeed, names) {
  if (!isObj(stored)) throw new EnrolError("bad-encoding");
  if (stored.v !== 1) throw new EnrolError("unsupported-version");
  exactKeys(stored, ["v", "accountId", "credId", "version", "stateHash", "channel", "approver", "secrets", "delivery"]);
  const all = checkSecretsShape(stored.secrets);
  if (stored.accountId !== trusted.accountId || stored.credId !== trusted.credId || stored.version !== trusted.version || stored.stateHash !== trusted.stateHash ||
    stored.approver !== trusted.approver.credId || !isChannel(stored.channel)) {
    throw new EnrolError("enrol-mismatch");
  }
  const { approver, ...rest } = trusted;
  const opened = openDelivered({ ...rest, channel: stored.channel }, all, stored.delivery, approver, kemBackupSeed);
  if (!names) return opened;
  const out = {};
  for (const [k, v] of Object.entries(opened)) {
    if (names.includes(k)) out[k] = v;
    else v.fill(0);
  }
  return out;
}

// ── a later delivery: widening and rotation (P28 follow-up, §33.2 step 6) — as enrolmentV3.ts grantDelivery ──

export const TAG_GRANT_DELIVERY = "flagship/grant-delivery/v1";

/** flagship/grant-delivery/v1|<accountId>|<credId>|<version>|<stateHash>|<secretsDigest>. */
export function grantDeliveryStatement({ accountId, credId, version, stateHash: h, secretsDigest }) {
  return [TAG_GRANT_DELIVERY, accountId, credId, String(version), h, secretsDigest].join("|");
}

/**
 * The approver, after publishing the hop that produced `state` ({ body, stateHash }): seals `names` (each allowed to
 * `credId` in that state by §34.5) to the credential's backup KEM key and signs the statement (async: credential).
 */
export async function grantDelivery(p) {
  const head = p.state.body;
  const entry = head.credentials.find((c) => c.id === p.credId);
  if (!entry || entry.recordHash !== recordHash(p.record) || p.record.kemBackupPub === undefined) throw new EnrolError("enrol-mismatch");
  const names = [...new Set(p.names)].sort();
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (names.length === 0 || names.some((n) => !allowed.includes(n))) throw new EnrolError("enrol-mismatch");
  if (!isLowerHex(p.approver?.credId, 32)) throw new EnrolError("bad-encoding");
  const opts = { purpose: TAG_ENROL_SECRET, senderKeyId: hexToBytes(p.approver.credId), issuedAt: p.issuedAt ?? Date.now() };
  const pk = hexToBytes(p.record.kemBackupPub);
  const secrets = names.map((name) => {
    const pt = p.secrets?.[name];
    if (!pt || pt.length !== 32) throw new EnrolError("enrol-mismatch");
    const ctx = sealContext(head.accountId, p.credId, head.umkEpoch, name);
    const eseed = p.eseeds?.[name];
    return { name, seal: hex(eseed ? hybridSealWithRandomness(pk, opts, ctx, pt, eseed) : hybridSeal(pk, opts, ctx, pt)) };
  });
  const statement = grantDeliveryStatement({ accountId: head.accountId, credId: p.credId, version: head.version, stateHash: p.state.stateHash, secretsDigest: enrolSecretsDigest(secrets) });
  const delivery = await signCredential(p.approver.secrets, TAG_GRANT_DELIVERY, enc.encode(statement), { deterministic: p.deterministic === true });
  if (delivery.cred !== p.approver.credId) throw new EnrolError("enrol-mismatch");
  return { v: 1, t: "grant-delivery", accountId: head.accountId, credId: p.credId, version: head.version, stateHash: p.state.stateHash, approver: p.approver.credId, secrets, delivery };
}

/**
 * The credential, fetching a delivery (as enrolmentV3.ts acceptGrantDelivery): `states[i]` is the verified state of
 * `entries[i]` from genesis, `head` the effective head. Returns `{ version, secrets }`.
 */
export function acceptGrantDelivery(p) {
  const m = p.message;
  if (!isObj(m)) throw new EnrolError("bad-encoding");
  if (m.t !== "grant-delivery" || m.v !== 1) throw new EnrolError(typeof m.t === "string" ? "unsupported-version" : "bad-encoding");
  exactKeys(m, ["v", "t", "accountId", "credId", "version", "stateHash", "approver", "secrets", "delivery"]);
  if (!isLowerHex(m.accountId, 16) || !isLowerHex(m.credId, 32) || !isLowerHex(m.stateHash, 32) || !isLowerHex(m.approver, 32) || !Number.isSafeInteger(m.version)) {
    throw new EnrolError("bad-encoding");
  }
  const secrets = checkSecretsShape(m.secrets);
  if (secrets.length === 0 || p.states.length !== p.entries.length) throw new EnrolError("bad-encoding");
  const v = m.version;
  if (m.credId !== p.credId || m.accountId !== p.head.body.accountId || v < 2 || v > p.states.length) throw new EnrolError("enrol-mismatch");
  const at = p.states[v - 1];
  if (at.stateHash !== m.stateHash || at.body.version !== v) throw new EnrolError("enrol-mismatch");
  const hop = p.entries[v - 1];
  if (isEffectEntry(hop) || !isObj(hop) || !Array.isArray(hop.sigs)) throw new EnrolError("enrol-mismatch");
  const signer = hop.sigs.find((s) => s.role === "credential")?.cred;
  const before = p.states[v - 2];
  const approverEntry = signer === m.approver ? before.body.credentials.find((c) => c.id === signer) : undefined;
  if (!approverEntry || !approverEntry.permissions.includes("admin")) throw new EnrolError("enrol-mismatch");
  const approver = recordOf(before, signer);
  const entry = at.body.credentials.find((c) => c.id === p.credId);
  if (!approver || !entry) throw new EnrolError("enrol-mismatch");
  const allowed = enrolSecretsAllowed(entry.kind, entry.permissions);
  if (secrets.some((s) => !allowed.includes(s.name))) throw new EnrolError("enrol-mismatch");
  const live = credentialIn(p.head.body, p.credId, p.now);
  if (!live || live.recordHash !== entry.recordHash) throw new EnrolError("enrol-mismatch");
  const statement = grantDeliveryStatement({ accountId: at.body.accountId, credId: p.credId, version: v, stateHash: at.stateHash, secretsDigest: enrolSecretsDigest(secrets) });
  if (!isObj(m.delivery) || m.delivery.cred !== approver.credId) throw new EnrolError("enrol-mismatch");
  if (verifyCredentialSignature(approver, TAG_GRANT_DELIVERY, enc.encode(statement), m.delivery) !== "ok") throw new EnrolError("enrol-mismatch");
  const out = {};
  try {
    for (const s of secrets) {
      let r;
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
    for (const x of Object.values(out)) x.fill(0);
    throw e;
  }
  return { version: v, secrets: out };
}
