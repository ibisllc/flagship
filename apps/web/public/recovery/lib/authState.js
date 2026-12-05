// Verify-only browser port of packages/protocol/src/authState.ts: the account's authorization state
// (flagship/auth-state/v1, pq-suites.md §28), checkpoints and the 24-hour rule (§28.7), the recovery-replace
// machine (§32.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
// Shared vectors: packages/protocol/test-vectors/auth-state (apps/web/tests/webappAuthStateVectors.test.ts).
// Clean cutover (§26.1): one version; any other is refused with unsupported-version.
//
// The browser never signs a hop (a browser credential never holds admin, §28.4); it verifies the chain from its own
// pinned head. Pure and synchronous; hex lowercase.

import { ed25519, ml_dsa65, sha256 } from "../vendor/noble-post-quantum/pq-verify.js";
import { canonicalJson, canonicalJsonBytes, hex, hexToBytes, isLowerHex, parseHybridSealPublicKey, pqKeyId } from "./voiciCore.js";
import { parseJsonStrict } from "./credential.js";

export const TAG_AUTH_STATE = "flagship/auth-state/v1";
export const TAG_AUTH_CHECKPOINT = "flagship/auth-checkpoint/v1";
export const AUTH_SKEW_MS = 300_000;
export const CHECKPOINT_MAX_AGE_MS = 86_400_000;
export const RECOVERY_DELAY_SEC = 259_200;
/** §32.3 (O-12): a retry within 30 days of a cancel waits 7 days and cannot be cancelled. */
export const RECOVERY_RETRY_DELAY_MS = 604_800_000;
export const RECOVERY_RETRY_WINDOW_MS = 2_592_000_000;
const COMMAND_WINDOW_R = 600_000;
const ZERO_HASH = "0".repeat(64);
const SUITE_TAG = "flagship/hybrid-sig/ed25519-mldsa65/v1";
const TRANSITIONS = ["genesis", "change", "recovery-replace", "umk-rotate"];
const ROLES = ["credential", "recovery-authority", "umk-proof", "umk-proof-new"];
const KINDS = ["phone", "watch", "browser", "key-surface", "share"];
const CUSTODY = ["software", "hardware-wrapped", "hardware"];
const ADMIN_KINDS = ["phone", "key-surface"];
const PERM_FIXED = /^(admin|order:(lifecycle|apps|members|debug)|restore-unlock|wallet)$/;
/** §26.8 caps (bad-encoding above them). */
export const AUTH_CAPS = { credentials: 128, servers: 64, permissions: 64, records: 16, sigs: 3, bodyBytes: 262_144 };
const HEX_DIGITS = /^[0-9a-f]*$/;
const PERM_SCOPED = /^(unlock|backup-open|restore-to):([0-9a-f]{64}|\*)$/;
const PERM_LEASE = /^lease:([0-9a-f]{64})$/;
const DNS_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const RP3 = /^rp3\.[0-9]{1,16}\.[0-9a-f]{64}$/;
const REQUIRED_ROLES = {
  genesis: ["credential", "recovery-authority"],
  change: ["credential"],
  "recovery-replace": ["recovery-authority", "umk-proof"],
  "umk-rotate": ["credential", "umk-proof", "umk-proof-new"],
};
const te = new TextEncoder();

class Refused extends Error {
  constructor(code, got) {
    super(code);
    this.code = code;
    this.got = got;
  }
}
const refuse = (code, got) => {
  throw new Refused(code, got);
};
function asRefusal(e) {
  if (e instanceof Refused) return e.got === undefined ? { ok: false, code: e.code } : { ok: false, code: e.code, got: e.got };
  throw e;
}
const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
const isTime = (x) => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isPosInt = (x) => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const sorted = (keys) => keys.every((k, i) => i === 0 || keys[i - 1] < k);
const same = (a, b) => canonicalJson(a ?? null) === canonicalJson(b ?? null);
function exactKeys(o, required, optional = []) {
  for (const k of required) if (!(k in o)) refuse("bad-encoding");
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) refuse("bad-encoding");
}
function lpTagHash(tag, bytes) {
  const t = te.encode(tag);
  const m = new Uint8Array(1 + t.length + bytes.length);
  m[0] = t.length;
  m.set(t, 1);
  m.set(bytes, 1 + t.length);
  return hex(sha256(m));
}

// ── the three credential functions (§26.2, §27.1, §27.2) ─────────────────

export function credentialId(edPub, mldsaPub) {
  const t = te.encode("flagship/credential-id/v1");
  const m = new Uint8Array(t.length + edPub.length + mldsaPub.length);
  m.set(t, 0);
  m.set(edPub, t.length);
  m.set(mldsaPub, t.length + edPub.length);
  return hex(sha256(m));
}
export const recordHash = (record) => lpTagHash("flagship/credential-record/v1", canonicalJsonBytes(record));
export const stateHash = (body) => lpTagHash(TAG_AUTH_STATE, canonicalJsonBytes(body));

function strictPoint(b) {
  try {
    const p = ed25519.Point.fromBytes(b, false);
    return p.toBytes().every((x, i) => x === b[i]) && !p.isSmallOrder() && p.isTorsionFree();
  } catch {
    return false;
  }
}
function hybridMessage(pk, purpose, payload) {
  const tag = te.encode(SUITE_TAG);
  const p = te.encode(purpose);
  const n = payload.length;
  const parts = [Uint8Array.of(tag.length), tag, Uint8Array.of(0x00, 0x02), pk, Uint8Array.of(p.length), p,
    Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff), payload];
  const out = new Uint8Array(parts.reduce((a, x) => a + x.length, 0));
  let o = 0;
  for (const x of parts) {
    out.set(x, o);
    o += x.length;
  }
  return out;
}
/** §27.2 steps 1, 3-5 for keys `{ edPub, mldsaPub }` (hex). */
export function verifyCredentialSignature(keys, purpose, payload, sig) {
  if (!sig || typeof sig.ed !== "string" || sig.ed === "" || typeof sig.mldsa !== "string" || sig.mldsa === "") return "signature-missing";
  if (!HEX_DIGITS.test(sig.ed) || !HEX_DIGITS.test(sig.mldsa)) return "bad-encoding";
  if (!isLowerHex(sig.ed, 64) || !isLowerHex(sig.mldsa, 3309)) return "bad-signature";
  const ed = hexToBytes(keys.edPub);
  const ml = hexToBytes(keys.mldsaPub);
  const pk = new Uint8Array(1984);
  pk.set(ed, 0);
  pk.set(ml, 32);
  const m = hybridMessage(pk, purpose, payload);
  const s = hexToBytes(sig.ed);
  let edOk = false;
  try {
    edOk = strictPoint(ed) && strictPoint(s.subarray(0, 32)) && ed25519.verify(s, m, ed, { zip215: false });
  } catch {
    edOk = false;
  }
  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(hexToBytes(sig.mldsa), m, ml, { context: te.encode(SUITE_TAG) });
  } catch {
    mlOk = false;
  }
  if (edOk && mlOk) return "ok";
  return edOk || mlOk ? "mixed-credential" : "bad-signature";
}

export function parsePermission(p) {
  if (typeof p !== "string") return null;
  if (PERM_FIXED.test(p)) return { name: p };
  let m = PERM_SCOPED.exec(p);
  if (m) return { name: m[1], server: m[2] };
  m = PERM_LEASE.exec(p);
  return m ? { name: "lease", server: m[1] } : null;
}
const activeAt = (c, now) => c.expiresAt === undefined || now <= c.expiresAt;
export function credentialIn(body, credId, now) {
  const c = body.credentials.find((e) => e.id === credId);
  return c && activeAt(c, now) ? c : undefined;
}

// ── parsing ───────────────────────────────────────────────────────────────

function parseSignerKey(o) {
  if (!isObj(o)) refuse("bad-encoding");
  exactKeys(o, ["id", "edPub", "mldsaPub"]);
  if (!isLowerHex(o.id, 32) || !isLowerHex(o.edPub, 32) || !isLowerHex(o.mldsaPub, 1952)) refuse("bad-encoding");
  if (credentialId(hexToBytes(o.edPub), hexToBytes(o.mldsaPub)) !== o.id) refuse("bad-encoding");
}
function parseBody(b, opts) {
  if (!isObj(b)) refuse("bad-encoding");
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (!TRANSITIONS.includes(b.transition)) refuse("unsupported-version", String(b.transition));
  exactKeys(b, ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
    "recoveryAuthority", "recoveryDelaySec", "servers", "credentials"], ["policy"]);
  if (!isLowerHex(b.accountId, 16) || !isPosInt(b.version) || !isLowerHex(b.prevHash, 32) || !isTime(b.issuedAt) || !isPosInt(b.umkEpoch)) refuse("bad-encoding");
  parseSignerKey(b.umkProofKey);
  parseSignerKey(b.recoveryAuthority);
  const r = b.accountBackupRecipient;
  if (!isObj(r)) refuse("bad-encoding");
  exactKeys(r, ["keyId", "xwingPub"]);
  if (!isLowerHex(r.keyId, 32) || !isLowerHex(r.xwingPub, 1216) || hex(pqKeyId(0x0001, hexToBytes(r.xwingPub))) !== r.keyId) refuse("bad-encoding");
  if (opts.gym ? !isPosInt(b.recoveryDelaySec) : b.recoveryDelaySec !== RECOVERY_DELAY_SEC) refuse("bad-encoding");
  if (!Array.isArray(b.servers) || b.servers.length > AUTH_CAPS.servers) refuse("bad-encoding");
  const domains = new Set();
  for (const e of b.servers) {
    if (!isObj(e)) refuse("bad-encoding");
    exactKeys(e, ["serverId", "domain", "stkEd", "stkMldsa", "bootKeyId", "boxKemId", "custody", "unlockMode"]);
    if (!isLowerHex(e.serverId, 32) || !isLowerHex(e.stkEd, 32) || !isLowerHex(e.stkMldsa, 1952) || !isLowerHex(e.bootKeyId, 32) ||
      !isLowerHex(e.boxKemId, 32) || typeof e.domain !== "string" || !DNS_NAME.test(e.domain) ||
      (e.custody !== "tpm" && e.custody !== "software") || (e.unlockMode !== "approve" && e.unlockMode !== "lease")) refuse("bad-encoding");
    if (hex(pqKeyId(0x0002, hexToBytes(e.stkEd + e.stkMldsa))) !== e.serverId || domains.has(e.domain)) refuse("bad-encoding");
    domains.add(e.domain);
  }
  if (!sorted(b.servers.map((s) => s.serverId))) refuse("bad-encoding");
  if (!Array.isArray(b.credentials) || b.credentials.length > AUTH_CAPS.credentials) refuse("bad-encoding");
  for (const e of b.credentials) {
    if (!isObj(e)) refuse("bad-encoding");
    if (!KINDS.includes(e.kind)) refuse("unsupported-version", String(e.kind));
    exactKeys(e, ["id", "kind", "recordHash", "custody", "permissions", ...(e.kind === "share" ? ["servers"] : [])], ["label", "expiresAt"]);
    if (e.kind === "share") {
      const sv = e.servers;
      if (!Array.isArray(sv) || sv.length === 0 || !sv.every((x) => isLowerHex(x, 32)) || !sorted(sv)) refuse("bad-encoding");
    }
    if (!isLowerHex(e.id, 32) || !isLowerHex(e.recordHash, 32) || !CUSTODY.includes(e.custody)) refuse("bad-encoding");
    if (!Array.isArray(e.permissions) || e.permissions.length === 0 || e.permissions.length > AUTH_CAPS.permissions || e.permissions.some((p) => !parsePermission(p)) || !sorted(e.permissions)) refuse("bad-encoding");
    if (e.label !== undefined && !(isLowerHex(e.label) && e.label.length >= 56)) refuse("bad-encoding");
    if (e.expiresAt !== undefined && !isTime(e.expiresAt)) refuse("bad-encoding");
  }
  if (!sorted(b.credentials.map((c) => c.id))) refuse("bad-encoding");
  if (canonicalJsonBytes(b).length > AUTH_CAPS.bodyBytes) refuse("bad-encoding");
  if (b.policy !== undefined) {
    if (!isObj(b.policy)) refuse("bad-encoding");
    exactKeys(b.policy, ["minCustody"]);
    if (!isObj(b.policy.minCustody)) refuse("bad-encoding");
    for (const [k, v] of Object.entries(b.policy.minCustody)) if (!parsePermission(k) || !CUSTODY.includes(v)) refuse("bad-encoding");
  }
  return b;
}
function parseSig(s) {
  if (!isObj(s) || !ROLES.includes(s.role)) refuse("bad-encoding");
  if (s.role === "credential") {
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, 32)) refuse("bad-encoding");
  } else exactKeys(s, ["role"], ["ed", "mldsa"]);
  for (const k of ["ed", "mldsa"]) if (s[k] !== undefined && !(typeof s[k] === "string" && HEX_DIGITS.test(s[k]))) refuse("bad-encoding");
  return s;
}
const RECORD_KEYS = ["v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "kemBackupPub", "custody", "createdAt"];
function parseRecord(r) {
  if (!isObj(r)) refuse("bad-encoding");
  if (r.v !== 1) refuse("unsupported-version", String(r.v));
  if (!KINDS.includes(r.kind)) refuse("unsupported-version", String(r.kind));
  for (const k of Object.keys(r)) if (!RECORD_KEYS.includes(k)) refuse("bad-encoding");
  if (!isLowerHex(r.edPub, 32) || !isLowerHex(r.mldsaPub, 1952) || !isLowerHex(r.kemUnlockPub, 1216)) refuse("bad-encoding");
  if (r.kind === "watch" ? r.kemBackupPub !== undefined && !isLowerHex(r.kemBackupPub, 1216) : !isLowerHex(r.kemBackupPub, 1216)) refuse("bad-encoding");
  if (!CUSTODY.includes(r.custody) || !isTime(r.createdAt)) refuse("bad-encoding");
  for (const k of ["v", "kind", "edPub", "mldsaPub", "kemUnlockPub", "custody", "createdAt"]) if (!(k in r)) refuse("bad-encoding");
  return r;
}
const recordId = (r) => credentialId(hexToBytes(r.edPub), hexToBytes(r.mldsaPub));

function parseHopOrThrow(h, opts) {
  if (!isObj(h)) refuse("bad-encoding");
  const body = parseBody(h.body, opts);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (body.transition !== "recovery-replace" || typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  if (!Array.isArray(h.sigs) || !Array.isArray(h.records)) refuse("bad-encoding");
  if (h.sigs.length > AUTH_CAPS.sigs || h.records.length > AUTH_CAPS.records) refuse("bad-encoding");
  const sigs = h.sigs.map(parseSig);
  if (!sorted(sigs.map((s) => `${s.role}\u0000${s.cred ?? ""}`))) refuse("bad-encoding");
  const records = h.records.map(parseRecord);
  if (!sorted(records.map(recordId))) refuse("bad-encoding");
  return { body, sigs, records };
}
export function parseHop(json, opts = {}) {
  try {
    return { ok: true, hop: parseHopOrThrow(typeof json === "string" ? parseJsonStrict(json) : json, opts) };
  } catch (e) {
    if (e instanceof SyntaxError) return { ok: false, code: "bad-encoding" };
    return asRefusal(e);
  }
}

function sigKeyOk(edHex, mlHex) {
  return strictPoint(hexToBytes(edHex)) && mlHex.length === 3904;
}

/** §28.3, in order. `prev` is an accepted state `{ body, stateHash, records: Map }` or null for a genesis. */
export function verifyHop(prev, hopJson, records, now, opts = {}) {
  try {
    let h = hopJson;
    if (typeof h === "string") {
      try {
        h = parseJsonStrict(h);
      } catch {
        refuse("bad-encoding");
      }
    }
    return { ok: true, state: verifyHopOrThrow(prev, h, records ?? prev?.records ?? new Map(), now, opts) };
  } catch (e) {
    return asRefusal(e);
  }
}
function verifyHopOrThrow(prev, hopJson, store, now, opts) {
  const hop = parseHopOrThrow(hopJson, opts);
  const body = hop.body;
  const fresh = new Map(hop.records.map((r) => [recordId(r), r]));
  // §26.8 deterministic delivery: exactly the records the body names that no entry of S_prev names.
  const carried = new Set((prev?.body.credentials ?? []).map((c) => c.recordHash));
  const used = new Set();
  const merged = new Map();
  for (const c of body.credentials) {
    let rec;
    if (carried.has(c.recordHash)) {
      rec = store.get(c.recordHash);
      if (!rec || recordId(rec) !== c.id) refuse("bad-encoding");
    } else {
      rec = fresh.get(c.id);
      if (!rec || recordHash(rec) !== c.recordHash) refuse("bad-encoding");
      used.add(c.id);
    }
    if (rec.kind !== c.kind || rec.custody !== c.custody) refuse("bad-encoding");
    merged.set(c.recordHash, rec);
  }
  if (used.size !== fresh.size) refuse("bad-encoding");
  const keysOk = [body.umkProofKey, body.recoveryAuthority].every((k) => sigKeyOk(k.edPub, k.mldsaPub)) &&
    body.servers.every((s) => sigKeyOk(s.stkEd, s.stkMldsa));
  if (!keysOk) refuse("bad-public-key");
  try {
    parseHybridSealPublicKey(hexToBytes(body.accountBackupRecipient.xwingPub));
    for (const id of used) {
      const r = fresh.get(id);
      if (!sigKeyOk(r.edPub, r.mldsaPub)) refuse("bad-public-key");
      parseHybridSealPublicKey(hexToBytes(r.kemUnlockPub));
      if (r.kemBackupPub !== undefined) parseHybridSealPublicKey(hexToBytes(r.kemBackupPub));
      if (r.kemBackupPub === r.kemUnlockPub) refuse("bad-public-key");
    }
  } catch {
    refuse("bad-public-key");
  }
  if (prev === null) {
    if (body.transition !== "genesis" || body.version !== 1 || body.prevHash !== ZERO_HASH) refuse("auth-state-chain");
  } else {
    const p = prev.body;
    if (body.transition === "genesis" || body.accountId !== p.accountId || body.version !== p.version + 1 || body.prevHash !== prev.stateHash ||
      !(body.issuedAt > p.issuedAt)) refuse("auth-state-chain");
  }
  if (body.issuedAt > now + AUTH_SKEW_MS) refuse("not-yet-valid");
  const want = [...REQUIRED_ROLES[body.transition]].sort();
  const got = hop.sigs.map((s) => s.role).sort();
  if (want.length !== got.length || want.some((r, i) => r !== got[i])) refuse("auth-state-signers");
  const payload = canonicalJsonBytes(body);
  const keyState = body.transition === "genesis" ? body : prev.body;
  const keyRecords = body.transition === "genesis" ? merged : prev.records;
  for (const s of hop.sigs) {
    if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") refuse("signature-missing");
    let keys;
    let entry;
    if (s.role === "credential") {
      entry = credentialIn(keyState, s.cred, body.issuedAt); // §28.11: unexpired at the hop's own issuedAt
      keys = entry && keyRecords.get(entry.recordHash);
      if (!keys) refuse("signer-unknown");
    } else if (s.role === "recovery-authority") keys = keyState.recoveryAuthority;
    else if (s.role === "umk-proof") keys = prev.body.umkProofKey;
    else keys = body.umkProofKey;
    const r = verifyCredentialSignature(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r);
    if (entry && !entry.permissions.includes("admin")) refuse("auth-state-signers");
  }
  checkScope(prev ? prev.body : null, body);
  if (!body.credentials.some((c) => activeAt(c, body.issuedAt) && c.permissions.includes("admin"))) refuse("no-admin-left");
  const min = body.policy?.minCustody ?? {};
  for (const c of body.credentials) {
    for (const p of c.permissions) if (min[p] && CUSTODY.indexOf(c.custody) < CUSTODY.indexOf(min[p])) refuse("custody-below-policy");
  }
  return { body, stateHash: stateHash(body), records: merged };
}
function checkScope(prev, b) {
  const ids = new Set(b.servers.map((s) => s.serverId));
  for (const c of b.credentials) {
    for (const p of c.permissions) {
      const q = parsePermission(p);
      if (q.server && q.server !== "*" && !ids.has(q.server)) refuse("auth-state-scope");
      if (c.kind === "browser" && ["admin", "restore-unlock"].includes(q.name)) refuse("auth-state-scope");
      if (c.kind === "watch" && q.name !== "unlock") refuse("auth-state-scope");
      if (c.kind === "share" && !(q.name === "unlock" && q.server !== "*" && (c.servers ?? []).includes(q.server)) &&
        !["order:apps", "order:members", "order:lifecycle"].includes(q.name)) refuse("auth-state-scope");
      if (q.name === "admin" && !ADMIN_KINDS.includes(c.kind)) refuse("auth-state-scope");
      if (q.name === "wallet" && (c.kind === "watch" || c.kind === "share")) refuse("auth-state-scope");
    }
    for (const sv of c.servers ?? []) if (!ids.has(sv)) refuse("auth-state-scope");
  }
  if (prev === null) {
    if (b.umkEpoch !== 1) refuse("auth-state-scope");
    return;
  }
  const keep = (...f) => {
    for (const k of f) if (!same(prev[k], b[k])) refuse("auth-state-scope");
  };
  if (b.transition === "change") keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec");
  else if (b.transition === "recovery-replace") {
    keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "servers", "policy", "recoveryDelaySec");
    if (b.recoveryAuthority.id === prev.recoveryAuthority.id) refuse("auth-state-scope");
  } else {
    keep("servers", "policy", "recoveryDelaySec");
    if (b.umkEpoch !== prev.umkEpoch + 1 || b.umkProofKey.id === prev.umkProofKey.id || b.accountBackupRecipient.keyId === prev.accountBackupRecipient.keyId ||
      b.recoveryAuthority.id === prev.recoveryAuthority.id) refuse("auth-state-scope");
  }
}

// ── checkpoints (§28.7): interim until P02R/P46, signed by an admin credential's own pair (R2 deletes them) ──

export function checkpointBytes(c) {
  return te.encode([TAG_AUTH_CHECKPOINT, c.accountId, String(c.version), c.stateHash, String(c.issuedAt)].join("|"));
}
export function verifyCheckpoint(head, c, now) {
  if (!isObj(c)) return "bad-encoding";
  if (c.v !== 1) return "unsupported-version";
  try {
    exactKeys(c, ["v", "accountId", "version", "stateHash", "issuedAt", "sig"]);
    if (!isLowerHex(c.accountId, 16) || !isPosInt(c.version) || !isLowerHex(c.stateHash, 32) || !isTime(c.issuedAt)) refuse("bad-encoding");
    const s = c.sig;
    if (!isObj(s) || s.role !== "credential") refuse("bad-encoding");
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, 32)) refuse("bad-encoding");
    for (const k of ["ed", "mldsa"]) if (s[k] !== undefined && !(typeof s[k] === "string" && HEX_DIGITS.test(s[k]))) refuse("bad-encoding");
  } catch (e) {
    return asRefusal(e).code;
  }
  if (c.accountId !== head.body.accountId) return "bad-encoding";
  if (c.issuedAt > now + AUTH_SKEW_MS) return "not-yet-valid";
  if (now - c.issuedAt > CHECKPOINT_MAX_AGE_MS || c.version < head.body.version) return "auth-state-stale";
  if (c.version > head.body.version) return "needs-fetch";
  if (c.stateHash !== head.stateHash) return "auth-state-fork";
  const s = c.sig;
  if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") return "signature-missing";
  const entry = credentialIn(head.body, s.cred, now);
  const rec = entry && head.records.get(entry.recordHash);
  if (!rec) return "signer-unknown";
  const r = verifyCredentialSignature(rec, TAG_AUTH_CHECKPOINT, checkpointBytes(c), s);
  if (r !== "ok") return r;
  return entry.permissions.includes("admin") ? "ok" : "permission-denied";
}
/** freshnessDetail of authState.ts: "fresh", "needs-fetch", or the first checkpoint's refusal / auth-state-stale. */
export function freshnessDetail(head, checkpoints, now, command) {
  const results = checkpoints.map((c) => verifyCheckpoint(head, c, now));
  if (results.includes("needs-fetch")) return "needs-fetch";
  if (results.includes("ok")) return "fresh";
  if (command) {
    const e = credentialIn(head.body, command.signer, now);
    if (e && e.permissions.includes("admin") && command.issuedAt <= now + AUTH_SKEW_MS && now - command.issuedAt <= CHECKPOINT_MAX_AGE_MS) return "fresh";
  }
  return results.length ? results[0] : "auth-state-stale";
}
export function freshness(head, checkpoints, now, command) {
  const d = freshnessDetail(head, checkpoints, now, command);
  return d === "fresh" || d === "needs-fetch" ? d : "auth-state-stale";
}

// ── holder floor (§28.5) and recovery (§32.3) ─────────────────────────────

export function holderCheck(floor, offered, accepted) {
  if (!floor || offered.version > floor.version) return { ok: true, result: "advance" };
  if (offered.version === floor.version) return offered.stateHash === floor.stateHash ? { ok: true, result: "same" } : { ok: false, code: "auth-state-fork" };
  const known = accepted?.get(offered.version);
  return known !== undefined && known !== offered.stateHash ? { ok: false, code: "auth-state-fork" } : { ok: false, code: "auth-state-rollback" };
}
/** Interim until P02R (R2 deletes `uv`; cancels become factor-proved): `admin` and custody hardware-wrapped or hardware. */
export function canCancelRecovery(entry) {
  return entry.permissions.includes("admin") && (entry.custody === "hardware-wrapped" || entry.custody === "hardware");
}
export function canCancelRecoveryIn(head, credId, now) {
  const e = credentialIn(head.body, credId, now);
  return !!e && canCancelRecovery(e, head.records.get(e.recordHash));
}
/**
 * recoveryStep of authState.ts (§32.3): `holder` "com" decides cancels and applies at `cancelBy + R + skew`; "box"
 * also waits its own full delay and for `.com`'s head (`tick.comHead`).
 */
export function recoveryStep(record, head, event, now, holder = "box", opts = {}) {
  const pending = record?.state === "pending" ? record : null;
  if (event.type === "proposal") {
    const body = event.hop.body;
    if (body.transition !== "recovery-replace") return { ok: false, code: "bad-encoding" };
    const ph = stateHash(body);
    if (pending) return pending.proposalHash === ph ? { ok: true, record: pending } : { ok: false, code: "recovery-pending" };
    if (body.version !== head.body.version + 1 || body.prevHash !== head.stateHash) return { ok: false, code: "auth-state-chain" };
    if (holder === "com") {
      if (body.issuedAt > now + AUTH_SKEW_MS) return { ok: false, code: "not-yet-valid" };
      if (now - body.issuedAt > AUTH_SKEW_MS) return { ok: false, code: "expired" };
    }
    const retry = record?.state === "cancelled" && record.cancelledAt !== undefined &&
      body.issuedAt - record.cancelledAt < (opts.retryWindowMs ?? RECOVERY_RETRY_WINDOW_MS);
    const delay = retry ? (opts.retryDelayMs ?? RECOVERY_RETRY_DELAY_MS) : head.body.recoveryDelaySec * 1000;
    const cancelBy = body.issuedAt + delay;
    const comEffect = cancelBy + COMMAND_WINDOW_R + AUTH_SKEW_MS;
    return { ok: true, record: { proposalHash: ph, baseVersion: head.body.version, baseHash: head.stateHash, hop: event.hop, firstSeenAt: now,
      cancelBy, effectAt: holder === "com" ? comEffect : Math.max(now + delay, comEffect), retry, state: "pending" } };
  }
  if (event.type === "cancel") {
    if (!event.qualified) return { ok: false, code: "permission-denied" };
    if (!record || record.proposalHash !== event.proposalHash) return { ok: false, code: "recovery-not-pending" };
    if (record.state === "effective") return { ok: false, code: "recovery-effective" };
    if (record.state !== "pending") return { ok: false, code: "recovery-not-pending" };
    if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
    if (record.retry) return { ok: false, code: "recovery-not-cancellable" };
    return { ok: true, record: { ...record, state: "cancelled", cancelledAt: event.issuedAt } };
  }
  if (event.type === "hop") {
    if (!pending) return { ok: true, record };
    if (pending.retry || !event.qualified) return { ok: false, code: "recovery-pending" };
    return { ok: true, record: { ...pending, state: "void" } };
  }
  if (pending && now >= pending.effectAt && (holder === "com" || event.comHead === true)) {
    return { ok: true, record: { ...pending, state: "effective" }, accept: pending.hop };
  }
  return { ok: true, record };
}
