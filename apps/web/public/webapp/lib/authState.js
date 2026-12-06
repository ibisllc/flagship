// Verify-only browser port of packages/protocol/src/authState.ts (spec R2): the account's authorization state
// (flagship/auth-state/v1, pq-suites.md §28: people, per-person recovery factors), the recovery-replace delta, its
// effect entry and the effective head (§28.10), the cancel (§32.6), the recovery machine (§32.3), the receipt
// freshness hook (§26.7.3) and the holder's floor rule (§28.5). The /boot projection is the box's and is not here.
// Shared vectors: packages/protocol/test-vectors/auth-state (apps/web/tests/webappAuthStateVectors.test.ts).
// Clean cutover (§26.1): one version; any other is refused with unsupported-version.
//
// The browser never signs a hop (a browser credential never holds admin, §28.4); it verifies the chain from its own
// pinned head. Pure and synchronous; hex lowercase.

import { ed25519, ml_dsa65, sha256 } from "../vendor/noble-post-quantum/pq-verify.js";
import { canonicalJson, canonicalJsonBytes, hex, hexToBytes, isLowerHex, parseHybridSealPublicKey, pqKeyId } from "./voiciCore.js";
import { parseJsonStrict } from "./credential.js";

export const TAG_AUTH_STATE = "flagship/auth-state/v1";
export const TAG_RECOVERY_PROPOSAL = "flagship/recovery-proposal/v1";
export const TAG_RECOVERY_CANCEL = "flagship/recovery-cancel/v1";
export const TAG_SERVER_JOIN = "flagship/server-join/v1";
/** §28.12: a join slot lives no longer than the longest recipe (24 h). */
export const JOIN_SLOT_MAX_MS = 86_400_000;
export const AUTH_SKEW_MS = 300_000;
export const RECEIPT_MAX_AGE_MS = 86_400_000;
export const RECOVERY_DELAY_SEC = 259_200;
const ZERO_HASH = "0".repeat(64);
const SUITE_TAG = "flagship/hybrid-sig/ed25519-mldsa65/v1";
const TRANSITIONS = ["genesis", "change", "recovery-replace", "umk-rotate", "recovery-retire", "server-join"];
const ROLES = ["credential", "recovery-authority", "recovery-authority-new", "umk-proof", "umk-proof-new", "join-slot", "server"];
const LEVELS = ["admin", "member"];
const KINDS = ["phone", "watch", "browser", "key-surface", "share"];
const CUSTODY = ["software", "hardware-wrapped", "hardware"];
const ADMIN_KINDS = ["phone", "key-surface"];
const PERM_FIXED = /^(admin|order:(lifecycle|apps|members|debug)|restore-unlock|wallet|use:(apps|directory|household|calls|vault))$/;
/** §26.8 caps (bad-encoding above them). */
export const AUTH_CAPS = { credentials: 128, people: 64, servers: 64, permissions: 64, records: 16, sigs: 3, slots: 16, bodyBytes: 262_144 };
const HEX_DIGITS = /^[0-9a-f]*$/;
const PERM_SCOPED = /^(unlock|backup-open|restore-to):([0-9a-f]{64}|\*)$/;
const PERM_LEASE = /^lease:([0-9a-f]{64})$/;
const DNS_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const RP3 = /^rp3\.[0-9a-z.]{1,256}$/;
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
  if (e instanceof SyntaxError) return { ok: false, code: "bad-encoding" };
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
/** §32.2: the recovery-replace hop without its rp3. */
export const proposalHash = (hop) => lpTagHash(TAG_RECOVERY_PROPOSAL, canonicalJsonBytes({ body: hop.body, records: hop.records, sigs: hop.sigs }));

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
export const personIn = (body, id) => body.people.find((p) => p.id === id);

// ── parsing ───────────────────────────────────────────────────────────────

function parseSignerKey(o, extra = []) {
  if (!isObj(o)) refuse("bad-encoding");
  exactKeys(o, ["id", "edPub", "mldsaPub", ...extra]);
  if (!isLowerHex(o.id, 32) || !isLowerHex(o.edPub, 32) || !isLowerHex(o.mldsaPub, 1952)) refuse("bad-encoding");
  if (credentialId(hexToBytes(o.edPub), hexToBytes(o.mldsaPub)) !== o.id) refuse("bad-encoding");
}
function parseRecoverySet(o) {
  parseSignerKey(o, ["escrowKemPub", "escrowKemKeyId", "escrowDigest"]);
  if (!isLowerHex(o.escrowKemPub, 1216) || !isLowerHex(o.escrowKemKeyId, 32) || !isLowerHex(o.escrowDigest, 32)) refuse("bad-encoding");
  if (hex(pqKeyId(0x0001, hexToBytes(o.escrowKemPub))) !== o.escrowKemKeyId) refuse("bad-encoding");
}
function parsePeople(x) {
  if (!Array.isArray(x) || x.length > AUTH_CAPS.people) refuse("bad-encoding");
  for (const p of x) {
    if (!isObj(p)) refuse("bad-encoding");
    exactKeys(p, ["id", "level"], ["label", "recovery"]);
    if (!isLowerHex(p.id, 16) || !LEVELS.includes(p.level)) refuse("bad-encoding");
    if (p.label !== undefined && !(isLowerHex(p.label) && p.label.length >= 56)) refuse("bad-encoding");
    if (p.recovery !== undefined) parseRecoverySet(p.recovery);
  }
  if (!sorted(x.map((p) => p.id))) refuse("bad-encoding");
}
function parseEntries(x, cap) {
  if (!Array.isArray(x) || x.length > cap) refuse("bad-encoding");
  for (const e of x) {
    if (!isObj(e)) refuse("bad-encoding");
    if (!KINDS.includes(e.kind)) refuse("unsupported-version", String(e.kind));
    const share = e.kind === "share";
    exactKeys(e, ["id", "kind", "recordHash", "custody", "permissions", ...(share ? ["servers"] : ["person"])], ["label", "expiresAt"]);
    if (share) {
      const sv = e.servers;
      if (!Array.isArray(sv) || sv.length === 0 || !sv.every((s) => isLowerHex(s, 32)) || !sorted(sv)) refuse("bad-encoding");
    } else if (!isLowerHex(e.person, 16)) refuse("bad-encoding");
    if (!isLowerHex(e.id, 32) || !isLowerHex(e.recordHash, 32) || !CUSTODY.includes(e.custody)) refuse("bad-encoding");
    if (!Array.isArray(e.permissions) || e.permissions.length === 0 || e.permissions.length > AUTH_CAPS.permissions || e.permissions.some((p) => !parsePermission(p)) || !sorted(e.permissions)) refuse("bad-encoding");
    if (e.label !== undefined && !(isLowerHex(e.label) && e.label.length >= 56)) refuse("bad-encoding");
    if (e.expiresAt !== undefined && !isTime(e.expiresAt)) refuse("bad-encoding");
  }
  if (!sorted(x.map((c) => c.id))) refuse("bad-encoding");
  return x;
}
/** §28.12 reserved join slots, sorted by domain. */
function parseSlots(x) {
  if (!Array.isArray(x) || x.length === 0 || x.length > AUTH_CAPS.slots) refuse("bad-encoding");
  for (const e of x) {
    if (!isObj(e)) refuse("bad-encoding");
    exactKeys(e, ["domain", "enrolKey", "expiresAt", "unlockMode", "by"], ["replaces"]);
    if (typeof e.domain !== "string" || !DNS_NAME.test(e.domain) || !isTime(e.expiresAt) || (e.unlockMode !== "approve" && e.unlockMode !== "lease") ||
      !isLowerHex(e.by, 32) || (e.replaces !== undefined && !isLowerHex(e.replaces, 32))) refuse("bad-encoding");
    parseSignerKey(e.enrolKey);
  }
  if (!sorted(x.map((e) => e.domain))) refuse("bad-encoding");
}
function parseBody(b, opts) {
  if (!isObj(b)) refuse("bad-encoding");
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (!TRANSITIONS.includes(b.transition)) refuse("unsupported-version", String(b.transition));
  exactKeys(b, ["v", "accountId", "version", "prevHash", "transition", "issuedAt", "umkEpoch", "umkProofKey", "accountBackupRecipient",
    "people", "recoveryDelaySec", "servers", "credentials"], ["policy", "slots"]);
  if (!isLowerHex(b.accountId, 16) || !isPosInt(b.version) || !isLowerHex(b.prevHash, 32) || !isTime(b.issuedAt) || !isPosInt(b.umkEpoch)) refuse("bad-encoding");
  parseSignerKey(b.umkProofKey);
  const r = b.accountBackupRecipient;
  if (!isObj(r)) refuse("bad-encoding");
  exactKeys(r, ["keyId", "xwingPub"]);
  if (!isLowerHex(r.keyId, 32) || !isLowerHex(r.xwingPub, 1216) || hex(pqKeyId(0x0001, hexToBytes(r.xwingPub))) !== r.keyId) refuse("bad-encoding");
  if (opts.gym ? !isPosInt(b.recoveryDelaySec) : b.recoveryDelaySec !== RECOVERY_DELAY_SEC) refuse("bad-encoding");
  parsePeople(b.people);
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
  parseEntries(b.credentials, AUTH_CAPS.credentials);
  if (b.slots !== undefined) parseSlots(b.slots);
  if (canonicalJsonBytes(b).length > AUTH_CAPS.bodyBytes) refuse("bad-encoding");
  if (b.policy !== undefined) {
    if (!isObj(b.policy)) refuse("bad-encoding");
    exactKeys(b.policy, ["minCustody"]);
    if (!isObj(b.policy.minCustody)) refuse("bad-encoding");
    for (const [k, v] of Object.entries(b.policy.minCustody)) if (!parsePermission(k) || !CUSTODY.includes(v)) refuse("bad-encoding");
  }
  return b;
}
function parseDelta(b) {
  if (!isObj(b)) refuse("bad-encoding");
  if (b.v !== 1) refuse("unsupported-version", String(b.v));
  if (b.transition !== "recovery-replace") refuse("unsupported-version", String(b.transition));
  exactKeys(b, ["v", "accountId", "transition", "issuedAt", "baseVersion", "baseHash", "person", "add", "remove"], ["recovery"]);
  if (!isLowerHex(b.accountId, 16) || !isTime(b.issuedAt) || !isPosInt(b.baseVersion) || !isLowerHex(b.baseHash, 32) || !isLowerHex(b.person, 16)) refuse("bad-encoding");
  const add = parseEntries(b.add, AUTH_CAPS.records);
  for (const a of add) if (a.kind === "share" || a.person !== b.person) refuse("bad-encoding");
  if (!Array.isArray(b.remove) || b.remove.length > AUTH_CAPS.credentials || !b.remove.every((r) => isLowerHex(r, 32)) || !sorted(b.remove)) refuse("bad-encoding");
  if (b.recovery !== undefined) parseRecoverySet(b.recovery);
  if (add.length === 0 && b.remove.length === 0 && b.recovery === undefined) refuse("bad-encoding");
  if (canonicalJsonBytes(b).length > AUTH_CAPS.bodyBytes) refuse("bad-encoding");
  return b;
}
function parseSig(s) {
  if (!isObj(s) || !ROLES.includes(s.role)) refuse("bad-encoding");
  if (s.role === "credential") {
    exactKeys(s, ["role", "cred"], ["ed", "mldsa"]);
    if (!isLowerHex(s.cred, 32)) refuse("bad-encoding");
  } else if (s.role === "recovery-authority" || s.role === "recovery-authority-new") {
    exactKeys(s, ["role", "person"], ["ed", "mldsa"]);
    if (!isLowerHex(s.person, 16)) refuse("bad-encoding");
  } else exactKeys(s, ["role"], ["ed", "mldsa"]);
  for (const k of ["ed", "mldsa"]) if (s[k] !== undefined && !(typeof s[k] === "string" && HEX_DIGITS.test(s[k]))) refuse("bad-encoding");
  return s;
}
const sigKey = (s) => `${s.role}\u0000${s.cred ?? s.person ?? ""}`;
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
function parseSigsAndRecords(h) {
  if (!Array.isArray(h.sigs) || !Array.isArray(h.records)) refuse("bad-encoding");
  if (h.sigs.length > AUTH_CAPS.sigs || h.records.length > AUTH_CAPS.records) refuse("bad-encoding");
  const sigs = h.sigs.map(parseSig);
  if (!sorted(sigs.map(sigKey))) refuse("bad-encoding");
  const records = h.records.map(parseRecord);
  if (!sorted(records.map(recordId))) refuse("bad-encoding");
  return { sigs, records };
}
const textOrObj = (x) => (typeof x === "string" ? parseJsonStrict(x) : x);
function parseHopOrThrow(h, opts) {
  h = textOrObj(h);
  if (!isObj(h)) refuse("bad-encoding");
  if (isObj(h.body) && h.body.v === 1 && h.body.transition === "recovery-replace") refuse("auth-state-chain");
  const body = parseBody(h.body, opts);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (body.transition !== "recovery-retire" || typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  return { body, ...parseSigsAndRecords(h), ...(h.rp3 !== undefined ? { rp3: h.rp3 } : {}) };
}
function parseProposalOrThrow(h) {
  h = textOrObj(h);
  if (!isObj(h)) refuse("bad-encoding");
  const body = parseDelta(h.body);
  exactKeys(h, ["body", "sigs", "records"], ["rp3"]);
  if (h.rp3 !== undefined && (typeof h.rp3 !== "string" || !RP3.test(h.rp3))) refuse("bad-encoding");
  return { body, ...parseSigsAndRecords(h), ...(h.rp3 !== undefined ? { rp3: h.rp3 } : {}) };
}
export function parseHop(json, opts = {}) {
  try {
    return { ok: true, hop: parseHopOrThrow(json, opts) };
  } catch (e) {
    return asRefusal(e);
  }
}
export function parseProposal(json) {
  try {
    return { ok: true, hop: parseProposalOrThrow(json) };
  } catch (e) {
    return asRefusal(e);
  }
}

function sigKeyOk(edHex, mlHex) {
  return strictPoint(hexToBytes(edHex)) && mlHex.length === 3904;
}
function requireHalves(s) {
  if (typeof s.ed !== "string" || s.ed === "" || typeof s.mldsa !== "string" || s.mldsa === "") refuse("signature-missing");
}
function recordKeysOk(r) {
  if (!sigKeyOk(r.edPub, r.mldsaPub)) refuse("bad-public-key");
  try {
    parseHybridSealPublicKey(hexToBytes(r.kemUnlockPub));
    if (r.kemBackupPub !== undefined) parseHybridSealPublicKey(hexToBytes(r.kemBackupPub));
  } catch {
    refuse("bad-public-key");
  }
  if (r.kemBackupPub === r.kemUnlockPub) refuse("bad-public-key");
}
function recoverySetKeysOk(set) {
  if (!sigKeyOk(set.edPub, set.mldsaPub)) refuse("bad-public-key");
  try {
    parseHybridSealPublicKey(hexToBytes(set.escrowKemPub));
  } catch {
    refuse("bad-public-key");
  }
}
/** §26.8 deterministic delivery: exactly the records the entries name that no entry of `prevCreds` names. */
function resolveRecords(entries, prevCreds, carried, store) {
  const fresh = new Map(carried.map((r) => [recordId(r), r]));
  const known = new Set(prevCreds.map((c) => c.recordHash));
  const used = new Set();
  const merged = new Map();
  for (const c of entries) {
    let rec;
    if (known.has(c.recordHash)) {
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
  return { merged, fresh };
}

/** §28.3, in order. `prev` is an accepted state `{ body, stateHash, records: Map }` or null for a genesis. */
export function verifyHop(prev, hopJson, records, now, opts = {}) {
  try {
    return { ok: true, state: verifyHopOrThrow(prev, hopJson, records ?? prev?.records ?? new Map(), now, opts) };
  } catch (e) {
    return asRefusal(e);
  }
}
function verifyHopOrThrow(prev, hopJson, store, now, opts) {
  const hop = parseHopOrThrow(hopJson, opts);
  const body = hop.body;
  const { merged, fresh } = resolveRecords(body.credentials, prev?.body.credentials ?? [], hop.records, store);
  if (!sigKeyOk(body.umkProofKey.edPub, body.umkProofKey.mldsaPub) || !body.servers.every((s) => sigKeyOk(s.stkEd, s.stkMldsa)) ||
    !(body.slots ?? []).every((s) => sigKeyOk(s.enrolKey.edPub, s.enrolKey.mldsaPub))) refuse("bad-public-key");
  for (const p of body.people) if (p.recovery) recoverySetKeysOk(p.recovery);
  try {
    parseHybridSealPublicKey(hexToBytes(body.accountBackupRecipient.xwingPub));
  } catch {
    refuse("bad-public-key");
  }
  for (const r of fresh.values()) recordKeysOk(r);
  if (prev === null) {
    if (body.transition !== "genesis" || body.version !== 1 || body.prevHash !== ZERO_HASH) refuse("auth-state-chain");
  } else {
    const p = prev.body;
    if (body.transition === "genesis" || body.accountId !== p.accountId || body.version !== p.version + 1 || body.prevHash !== prev.stateHash ||
      !(body.issuedAt > p.issuedAt)) refuse("auth-state-chain");
  }
  if (body.issuedAt > now + AUTH_SKEW_MS) refuse("not-yet-valid");
  if (body.transition === "server-join") {
    checkServerJoin(prev, body, hop.sigs);
    checkKindsAndPeople(body);
    checkInvariants(body);
    return { body, stateHash: stateHash(body), records: merged };
  }
  checkSigners(prev, body, hop.sigs, merged);
  checkScope(prev ? prev.body : null, body, hop.sigs);
  checkInvariants(body);
  return { body, stateHash: stateHash(body), records: merged };
}
/** §28.3 self-removal: `next` is `prev` with exactly `credId` removed and nothing else changed. */
export function isSelfRemoval(prev, next, credId) {
  if (!prev.credentials.some((c) => c.id === credId)) return false;
  const strip = (x) => ({ ...x, version: 0, prevHash: "", transition: "", issuedAt: 0 });
  return same(strip({ ...prev, credentials: prev.credentials.filter((c) => c.id !== credId) }), strip(next));
}

function recoverySetOfSigner(body, credId, at, prevBody) {
  const e = credentialIn(prevBody ?? body, credId, at);
  if (!e?.person) return undefined;
  return personIn(body, e.person)?.recovery;
}
function checkSigners(prev, body, sigs, merged) {
  const payload = canonicalJsonBytes(body);
  const keyState = body.transition === "genesis" ? body : prev.body;
  const keyRecords = body.transition === "genesis" ? merged : prev.records;
  const roles = sigs.map((s) => s.role).sort();
  const only = (want) => {
    const w = [...want].sort();
    return w.length === roles.length && w.every((r, i) => r === roles[i]);
  };
  const credSig = sigs.find((s) => s.role === "credential");
  if (body.transition === "genesis") {
    // The founder's person may start without recovery factors [P48]: then only its credential signs.
    const set = credSig ? recoverySetOfSigner(body, credSig.cred, body.issuedAt) : undefined;
    if (!only(set ? ["credential", "recovery-authority"] : ["credential"])) refuse("auth-state-signers");
  } else if (body.transition === "change") {
    const prevSet = credSig ? recoverySetOfSigner(prev.body, credSig.cred, body.issuedAt) : undefined;
    const newSet = credSig ? recoverySetOfSigner(body, credSig.cred, body.issuedAt, prev.body) : undefined;
    const setting = newSet !== undefined && !same(prevSet, newSet);
    if (!only(setting ? ["credential", "recovery-authority-new"] : ["credential"])) refuse("auth-state-signers");
  } else if (body.transition === "umk-rotate") {
    if (!only(["credential", "umk-proof", "umk-proof-new"])) refuse("auth-state-signers");
  } else if (body.transition === "recovery-retire") {
    if (!only(["recovery-authority", "umk-proof"])) refuse("auth-state-signers");
  } else refuse("auth-state-chain");
  let signerEntry;
  for (const s of sigs) {
    requireHalves(s);
    let keys;
    if (s.role === "credential") {
      signerEntry = credentialIn(keyState, s.cred, body.issuedAt); // §28.11: unexpired at the hop's own issuedAt
      keys = signerEntry && keyRecords.get(signerEntry.recordHash);
      if (!keys) refuse("signer-unknown");
    } else if (s.role === "recovery-authority") {
      const p = personIn(keyState, s.person);
      if (!p || p.level !== "admin") refuse("auth-state-signers");
      if (!p.recovery) refuse(body.transition === "recovery-retire" ? "recovery-retired" : "auth-state-signers");
      keys = p.recovery;
    } else if (s.role === "recovery-authority-new") {
      const p = personIn(body, s.person);
      if (!p?.recovery) refuse("auth-state-signers");
      keys = p.recovery;
    } else if (s.role === "umk-proof") keys = prev.body.umkProofKey;
    else keys = body.umkProofKey;
    const r = verifyCredentialSignature(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r);
  }
  // §28.3 self-removal: a credential without `admin` may sign only the change that removes itself.
  if (signerEntry && !signerEntry.permissions.includes("admin") && !(body.transition === "change" && isSelfRemoval(prev.body, body, signerEntry.id))) {
    refuse("auth-state-signers");
  }
  const raSig = sigs.find((s) => s.role === "recovery-authority" || s.role === "recovery-authority-new");
  if (raSig && (body.transition === "genesis" || body.transition === "change")) {
    if (!signerEntry || raSig.person !== signerEntry.person) refuse("auth-state-signers");
  }
}
export const serverJoinMessage = (role, accountId, joinStateHash) => te.encode(`${TAG_SERVER_JOIN}|${role}|${accountId}|${joinStateHash}`);

/** §28.12: the state a server-join makes from `prev`, computed the same by every verifier. */
export function applyServerJoin(prev, entry, issuedAt) {
  const slot = (prev.slots ?? []).find((s) => s.domain === entry.domain);
  if (!slot) refuse("slot-unavailable");
  const gone = slot.replaces;
  const servers = [...prev.servers.filter((s) => s.domain !== entry.domain && s.serverId !== gone), { ...entry }]
    .sort((a, b) => (a.serverId < b.serverId ? -1 : 1));
  const lease = entry.unlockMode === "lease" ? `lease:${entry.serverId}` : null;
  const credentials = [];
  for (const c of prev.credentials) {
    let permissions = gone ? c.permissions.filter((p) => parsePermission(p)?.server !== gone) : c.permissions;
    if (lease && c.id === slot.by && !permissions.includes(lease)) permissions = [...permissions, lease].sort();
    const shared = c.servers?.filter((s) => s !== gone);
    if (permissions.length === 0 || (shared && shared.length === 0)) continue;
    credentials.push({ ...c, permissions, ...(shared ? { servers: shared } : {}) });
  }
  const slots = prev.slots.filter((s) => s !== slot);
  const { slots: _s, ...rest } = prev;
  return { ...rest, version: prev.version + 1, prevHash: stateHash(prev), transition: "server-join", issuedAt, servers, credentials, ...(slots.length ? { slots } : {}) };
}

/** §28.12: one slot filled, unexpired, its reserver still admin; signed by the slot key and the new STK. */
function checkServerJoin(prev, body, sigs) {
  const left = new Set((body.slots ?? []).map((s) => s.domain));
  const filled = (prev.body.slots ?? []).filter((s) => !left.has(s.domain));
  if (filled.length !== 1) refuse("slot-unavailable");
  const slot = filled[0];
  if (body.issuedAt > slot.expiresAt) refuse("expired");
  if (!credentialIn(prev.body, slot.by, body.issuedAt)?.permissions.includes("admin")) refuse("permission-denied");
  const entry = body.servers.find((s) => s.domain === slot.domain);
  const held = prev.body.servers.find((s) => s.domain === slot.domain);
  if (!entry) refuse("auth-state-scope");
  const roles = sigs.map((s) => s.role);
  if (roles.length !== 2 || !roles.includes("join-slot") || !roles.includes("server")) refuse("auth-state-signers");
  const hash = stateHash(body);
  for (const s of sigs) {
    requireHalves(s);
    const server = s.role === "server";
    const keys = server ? { edPub: entry.stkEd, mldsaPub: entry.stkMldsa } : slot.enrolKey;
    const r = verifyCredentialSignature(keys, TAG_SERVER_JOIN, serverJoinMessage(server ? "server" : "slot", body.accountId, hash), s);
    if (r !== "ok") refuse(r);
  }
  if (held?.serverId !== slot.replaces || entry.unlockMode !== slot.unlockMode) refuse("auth-state-scope");
  if (prev.body.servers.some((s) => s.serverId === entry.serverId && s.domain !== slot.domain)) refuse("auth-state-scope");
  if (!same(applyServerJoin(prev.body, entry, body.issuedAt), body)) refuse("auth-state-scope");
}

/** §28.12: the slots a change adds or alters. */
function checkNewSlots(prev, next, signer) {
  const before = new Map((prev.slots ?? []).map((s) => [s.domain, s]));
  for (const s of next.slots ?? []) {
    if (same(before.get(s.domain), s)) continue;
    const held = next.servers.find((x) => x.domain === s.domain);
    if (s.by !== signer || held?.serverId !== s.replaces || !(s.expiresAt > next.issuedAt) ||
      s.expiresAt > next.issuedAt + JOIN_SLOT_MAX_MS + AUTH_SKEW_MS) refuse("auth-state-scope");
  }
}

const withoutMode = (e) => {
  const { unlockMode: _m, ...rest } = e;
  return rest;
};
const leaseHolders = (b, serverId) => new Set(b.credentials.filter((c) => c.permissions.includes(`lease:${serverId}`)).map((c) => c.id));

// §28.13: a change adds no server and alters no key of one; it may drop a server and switch its unlockMode
// (to approve: no credential keeps its lease; to lease: only the signer's own credential gains it).
function checkServersChange(prev, next, signer) {
  const held = new Map(prev.servers.map((s) => [s.serverId, s]));
  for (const s of next.servers) {
    const old = held.get(s.serverId);
    if (!old || !same(withoutMode(old), withoutMode(s))) refuse("auth-state-scope");
    if (old.unlockMode === s.unlockMode) continue;
    if (s.unlockMode === "approve") {
      if (leaseHolders(next, s.serverId).size > 0) refuse("auth-state-scope");
    } else {
      const before = leaseHolders(prev, s.serverId);
      for (const id of leaseHolders(next, s.serverId)) if (id !== signer && !before.has(id)) refuse("auth-state-scope");
    }
  }
}

function checkKindsAndPeople(b) {
  const ids = new Set(b.servers.map((s) => s.serverId));
  const people = new Map(b.people.map((p) => [p.id, p]));
  for (const p of b.people) if (p.recovery && p.level !== "admin") refuse("auth-state-scope");
  for (const c of b.credentials) {
    if (c.kind !== "share" && !people.has(c.person)) refuse("auth-state-scope");
    for (const p of c.permissions) {
      const q = parsePermission(p);
      if (q.server && q.server !== "*" && !ids.has(q.server)) refuse("auth-state-scope");
      if (c.kind === "browser" && ["admin", "restore-unlock"].includes(q.name)) refuse("auth-state-scope");
      if (c.kind === "watch" && q.name !== "unlock") refuse("auth-state-scope");
      if (c.kind === "share" && !(q.name === "unlock" && q.server !== "*" && (c.servers ?? []).includes(q.server)) &&
        !["order:apps", "order:members", "order:lifecycle"].includes(q.name)) refuse("auth-state-scope");
      if (q.name === "admin" && (!ADMIN_KINDS.includes(c.kind) || people.get(c.person)?.level !== "admin")) refuse("auth-state-scope");
      if ((q.name === "wallet" || q.name.startsWith("use:")) && (c.kind === "watch" || c.kind === "share")) refuse("auth-state-scope");
    }
    for (const sv of c.servers ?? []) if (!ids.has(sv)) refuse("auth-state-scope");
  }
}
function checkInvariants(body) {
  if (!body.credentials.some((c) => activeAt(c, body.issuedAt) && c.permissions.includes("admin"))) refuse("no-admin-left");
  const min = body.policy?.minCustody ?? {};
  for (const c of body.credentials) {
    for (const p of c.permissions) if (min[p] && CUSTODY.indexOf(c.custody) < CUSTODY.indexOf(min[p])) refuse("custody-below-policy");
  }
}
const withoutRecovery = (people, id) => people.map((p) => {
  if (p.id !== id) return p;
  const { recovery: _r, ...rest } = p;
  return rest;
});
function checkScope(prev, b, sigs) {
  checkKindsAndPeople(b);
  if (prev === null) {
    if (b.umkEpoch !== 1 || b.slots !== undefined) refuse("auth-state-scope");
    const founder = b.credentials.find((c) => c.id === sigs.find((s) => s.role === "credential").cred);
    for (const p of b.people) if (p.recovery && p.id !== founder?.person) refuse("auth-state-scope");
    return;
  }
  const keep = (...f) => {
    for (const k of f) if (!same(prev[k], b[k])) refuse("auth-state-scope");
  };
  if (b.transition === "change") {
    keep("umkEpoch", "umkProofKey", "accountBackupRecipient", "recoveryDelaySec");
    const signer = credentialIn(prev, sigs.find((s) => s.role === "credential").cred, b.issuedAt);
    const prevPeople = new Map(prev.people.map((p) => [p.id, p]));
    for (const p of b.people) {
      if (p.id === signer.person) continue;
      if (!same(prevPeople.get(p.id)?.recovery, p.recovery)) refuse("auth-state-scope");
    }
    checkNewSlots(prev, b, signer.id);
    checkServersChange(prev, b, signer.id);
  } else if (b.transition === "umk-rotate") {
    keep("servers", "slots", "policy", "recoveryDelaySec", "people");
    if (b.umkEpoch !== prev.umkEpoch + 1 || b.umkProofKey.id === prev.umkProofKey.id || b.accountBackupRecipient.keyId === prev.accountBackupRecipient.keyId) refuse("auth-state-scope");
  } else if (b.transition === "recovery-retire") {
    const removed = prev.people.filter((p) => p.recovery && !personIn(b, p.id)?.recovery);
    if (removed.length !== 1) refuse("auth-state-scope");
    const strip = (x) => ({ ...x, version: 0, prevHash: "", transition: "", issuedAt: 0 });
    if (!same(strip({ ...prev, people: withoutRecovery(prev.people, removed[0].id) }), strip(b))) refuse("auth-state-scope");
  } else refuse("auth-state-chain");
}
/** Verifies a chain of full-state hops from its genesis; the result is the head. */
export function verifyChain(hops, now, opts = {}) {
  let state = null;
  for (let i = 0; i < hops.length; i++) {
    const r = verifyHop(state, hops[i], undefined, now, opts);
    if (!r.ok) return { ...r, at: i };
    state = r.state;
  }
  return state ? { ok: true, state } : { ok: false, code: "bad-encoding", at: 0 };
}
/** True when the hop from `prev` to `body` touches person `personId` (§32.3). */
export function hopTouchesPerson(prev, body, personId) {
  if (!same(personIn(prev, personId), personIn(body, personId))) return true;
  const of = (b) => b.credentials.filter((c) => c.person === personId);
  return !same(of(prev), of(body));
}

// ── the recovery-replace delta (§28.3 R2, §32.2) ──────────────────────────

function verifyDeltaSigs(base, hop) {
  const roles = hop.sigs.map((s) => s.role);
  if (roles.length !== 2 || !roles.includes("recovery-authority") || !roles.includes("umk-proof")) refuse("auth-state-signers");
  const payload = canonicalJsonBytes(hop.body);
  for (const s of hop.sigs) {
    requireHalves(s);
    let keys;
    if (s.role === "recovery-authority") {
      if (s.person !== hop.body.person) refuse("auth-state-signers");
      keys = personIn(base, s.person).recovery;
    } else keys = base.umkProofKey;
    const r = verifyCredentialSignature(keys, TAG_AUTH_STATE, payload, s);
    if (r !== "ok") refuse(r);
  }
}
const personView = (b, id) => ({ person: personIn(b, id) ?? null, creds: b.credentials.filter((c) => c.person === id) });
function applyDeltaOrThrow(head, base, hop, issuedAt) {
  const d = hop.body;
  const P = d.person;
  if (!same(personView(head.body, P), personView(base.body, P))) refuse("auth-state-scope");
  if (!(issuedAt > head.body.issuedAt)) refuse("auth-state-chain");
  const ofP = new Set(base.body.credentials.filter((c) => c.person === P).map((c) => c.id));
  for (const id of d.remove) if (!ofP.has(id)) refuse("auth-state-scope");
  const removed = new Set(d.remove);
  const kept = head.body.credentials.filter((c) => !removed.has(c.id));
  for (const a of d.add) if (kept.some((c) => c.id === a.id)) refuse("auth-state-scope");
  const credentials = [...kept, ...d.add].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (credentials.length > AUTH_CAPS.credentials) refuse("bad-encoding");
  const people = head.body.people.map((p) => (p.id === P && d.recovery ? { ...p, recovery: d.recovery } : p));
  const body = { ...head.body, version: head.body.version + 1, prevHash: head.stateHash, transition: "recovery-replace", issuedAt, people, credentials };
  const records = new Map(head.records);
  for (const r of hop.records) records.set(recordHash(r), r);
  const merged = new Map();
  for (const c of credentials) {
    if (!records.has(c.recordHash)) refuse("bad-encoding");
    merged.set(c.recordHash, records.get(c.recordHash));
  }
  checkKindsAndPeople(body);
  checkInvariants(body);
  return { body, stateHash: stateHash(body), records: merged };
}
/** verifyProposal of authState.ts: a recovery-replace delta against its base state; signature-valid only. */
export function verifyProposal(base, hopJson, now, opts = {}) {
  try {
    const hop = parseProposalOrThrow(hopJson);
    const d = hop.body;
    const { fresh } = resolveRecords(d.add, base.body.credentials, hop.records, base.records);
    for (const r of fresh.values()) recordKeysOk(r);
    if (d.recovery) recoverySetKeysOk(d.recovery);
    if (d.accountId !== base.body.accountId || d.baseVersion !== base.body.version || d.baseHash !== base.stateHash || !(d.issuedAt > base.body.issuedAt)) refuse("auth-state-chain");
    if (d.issuedAt > now + AUTH_SKEW_MS) refuse("not-yet-valid");
    const p = personIn(base.body, d.person);
    if (!p || p.level !== "admin") refuse("auth-state-scope");
    if (!p.recovery) refuse("recovery-retired");
    verifyDeltaSigs(base.body, hop);
    applyDeltaOrThrow(base, base, hop, d.issuedAt);
    void opts;
    return { ok: true, proposal: { hop, proposalHash: proposalHash(hop), person: d.person, baseVersion: d.baseVersion, baseHash: d.baseHash,
      cancelBy: d.issuedAt + base.body.recoveryDelaySec * 1000 } };
  } catch (e) {
    return asRefusal(e);
  }
}
/** applyRecoveryDelta of authState.ts: S' = apply(head, delta) at effect, `S'.issuedAt = cancelBy`. */
export function applyRecoveryDelta(head, base, hopJson) {
  try {
    const hop = parseProposalOrThrow(hopJson);
    const d = hop.body;
    if (d.accountId !== base.body.accountId || d.baseVersion !== base.body.version || d.baseHash !== base.stateHash) refuse("auth-state-chain");
    const p = personIn(base.body, d.person);
    if (!p || p.level !== "admin") refuse("auth-state-scope");
    if (!p.recovery) refuse("recovery-retired");
    verifyDeltaSigs(base.body, hop);
    return { ok: true, state: applyDeltaOrThrow(head, base, hop, d.issuedAt + base.body.recoveryDelaySec * 1000) };
  } catch (e) {
    return asRefusal(e);
  }
}
/** decisionFields of authState.ts: the decision's fields, encoding only (P46 adds the receipt-key signature). */
export function decisionFields(x) {
  if (!isObj(x)) return { ok: false, code: "bad-encoding" };
  if (x.v !== 1) return { ok: false, code: "unsupported-version" };
  try {
    exactKeys(x, ["v", "accountId", "proposalHash", "outcome", "baseVersion", "baseHash", "cancelBy", "decidedAt", "cancelDigest"], ["sig"]);
  } catch {
    return { ok: false, code: "bad-encoding" };
  }
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.proposalHash, 32) || (x.outcome !== "cancelled" && x.outcome !== "effective") ||
    !isPosInt(x.baseVersion) || !isLowerHex(x.baseHash, 32) || !isTime(x.cancelBy) || !isTime(x.decidedAt) ||
    (x.outcome === "effective" ? x.cancelDigest !== "none" : !isLowerHex(x.cancelDigest, 32))) return { ok: false, code: "bad-encoding" };
  const { v: _v, sig: _s, ...fields } = x;
  return fields;
}
const decisionMatches = (d, p, accountId) =>
  d.accountId === accountId && d.proposalHash === p.proposalHash && d.baseVersion === p.baseVersion && d.baseHash === p.baseHash && d.cancelBy === p.cancelBy;

// ── the effective head (§28.10) ───────────────────────────────────────────

export const isEffectEntry = (x) => isObj(x) && "effect" in x && "delta" in x;
/** effectiveHead of authState.ts. ctx: { now, holder, opts?, verifyDecision?, waitPassed?, receiptVersion?, onState? }. */
export function effectiveHead(entries, ctx) {
  const opts = ctx.opts ?? {};
  let state = null;
  let at = -1;
  const states = new Map();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (isEffectEntry(e)) {
      if (!state) return { ok: false, code: "auth-state-chain", at: i };
      const r = verifyEffect(state, states, e, ctx);
      if (!r.ok) return { ...r, at: i };
      if (r.stop) return { ok: true, result: { head: state, at, pending: entries.length - i, stop: r.stop } };
      if (ctx.receiptVersion !== undefined && r.state.body.version > ctx.receiptVersion) return { ok: true, result: { head: state, at, pending: entries.length - i, stop: "receipt" } };
      state = r.state;
    } else {
      const r = verifyHop(state, e, undefined, ctx.now, opts);
      if (!r.ok) return { ...r, at: i };
      if (ctx.receiptVersion !== undefined && r.state.body.version > ctx.receiptVersion) return { ok: true, result: { head: state ?? r.state, at, pending: entries.length - i, stop: "receipt" } };
      state = r.state;
    }
    states.set(state.body.version, state);
    ctx.onState?.(state);
    at = i;
  }
  if (!state) return { ok: false, code: "bad-encoding", at: 0 };
  return { ok: true, result: { head: state, at, pending: 0 } };
}
function verifyEffect(head, states, e, ctx) {
  try {
    exactKeys(e, ["effect", "delta", "decision"]);
    if (!isLowerHex(e.effect, 32)) refuse("bad-encoding");
  } catch (x) {
    return asRefusal(x);
  }
  const parsed = parseProposal(e.delta);
  if (!parsed.ok) return parsed;
  if (parsed.hop.rp3 !== undefined) return { ok: false, code: "bad-encoding" };
  const d = parsed.hop.body;
  const base = states.get(d.baseVersion);
  if (!base || base.stateHash !== d.baseHash) return { ok: false, code: "auth-state-chain" };
  const p = { proposalHash: proposalHash(parsed.hop), baseVersion: d.baseVersion, baseHash: d.baseHash, cancelBy: d.issuedAt + base.body.recoveryDelaySec * 1000 };
  if (!ctx.verifyDecision) return { ok: true, stop: "decision-missing" };
  const dec = ctx.verifyDecision(e.decision);
  if ("ok" in dec) return { ok: false, code: dec.code };
  if (!decisionMatches(dec, p, head.body.accountId)) return { ok: false, code: "auth-state-chain" };
  if (dec.outcome !== "effective") return { ok: false, code: "equivocation" };
  if (ctx.holder === "box" && !(ctx.waitPassed?.(p.proposalHash) ?? false)) return { ok: true, stop: "wait" };
  const r = applyRecoveryDelta(head, base, parsed.hop);
  if (!r.ok) return r;
  if (r.state.stateHash !== e.effect) return { ok: false, code: "auth-state-chain" };
  return { ok: true, state: r.state };
}
/** requireEffective of authState.ts. */
export function requireEffective(effective, used) {
  if (used.version > effective.version) return "authority-pending";
  if (used.version < effective.version) return "auth-state-stale";
  return used.stateHash === effective.stateHash ? "ok" : "auth-state-fork";
}

// ── freshness: the receipt hook (§26.7.3) ─────────────────────────────────

export const receiptAgeMs = (r) => r.elapsedSinceVerifyMs + Math.max(0, r.firstVerifiedAt - r.issuedAt);
/** receiptFreshness of authState.ts over receipts P46 verified (with this holder's first-verify time and elapsed clock). */
export function receiptFreshness(effective, receipts) {
  const valid = receipts.filter((r) => r.accountId === effective.accountId && r.verifiedThisBoot !== false && r.issuedAt <= r.firstVerifiedAt + AUTH_SKEW_MS &&
    r.elapsedSinceVerifyMs >= 0 && receiptAgeMs(r) <= RECEIPT_MAX_AGE_MS);
  if (valid.some((r) => r.version > effective.version)) return "needs-fetch";
  if (valid.some((r) => r.version === effective.version && r.stateHash === effective.stateHash)) return "fresh";
  return "auth-state-stale";
}

// ── holder floor (§28.5), the cancel (§32.6) and recovery (§32.3) ─────────

export function holderCheck(floor, offered, accepted) {
  if (!floor || offered.version > floor.version) return { ok: true, result: "advance" };
  if (offered.version === floor.version) return offered.stateHash === floor.stateHash ? { ok: true, result: "same" } : { ok: false, code: "auth-state-fork" };
  const known = accepted?.get(offered.version);
  return known !== undefined && known !== offered.stateHash ? { ok: false, code: "auth-state-fork" } : { ok: false, code: "auth-state-rollback" };
}
export const recoveryCancelBytes = (c) => te.encode([TAG_RECOVERY_CANCEL, c.accountId, c.proposalHash, c.canceller, c.baseHash, String(c.issuedAt)].join("|"));
/** verifyRecoveryCancel of authState.ts. */
export function verifyRecoveryCancel(base, proposal, cancelJson, head, now = Number.MAX_SAFE_INTEGER, opts = {}) {
  try {
    const c = textOrObj(cancelJson);
    if (!isObj(c)) refuse("bad-encoding");
    if (c.v !== 1) refuse("unsupported-version", String(c.v));
    exactKeys(c, ["v", "accountId", "proposalHash", "canceller", "baseHash", "issuedAt", "sigs", "retireHop"], ["rp3"]);
    if (!isLowerHex(c.accountId, 16) || !isLowerHex(c.proposalHash, 32) || !isLowerHex(c.canceller, 16) || !isLowerHex(c.baseHash, 32) ||
      !isTime(c.issuedAt) || !Array.isArray(c.sigs) || c.sigs.length !== 2) refuse("bad-encoding");
    if (c.rp3 !== undefined && (typeof c.rp3 !== "string" || !RP3.test(c.rp3))) refuse("bad-encoding");
    const sigs = c.sigs.map(parseSig);
    if (!sorted(sigs.map(sigKey))) refuse("bad-encoding");
    if (c.accountId !== base.body.accountId || c.baseHash !== base.stateHash || c.baseHash !== proposal.baseHash) refuse("auth-state-chain");
    if (c.proposalHash !== proposal.proposalHash) refuse("recovery-not-pending");
    const q = personIn(base.body, c.canceller);
    if (!q || q.level !== "admin" || !q.recovery) refuse("auth-state-signers");
    const roles = sigs.map((s) => s.role).sort();
    if (roles[0] !== "recovery-authority" || roles[1] !== "umk-proof") refuse("auth-state-signers");
    const bytes = recoveryCancelBytes(c);
    for (const s of sigs) {
      requireHalves(s);
      if (s.role === "recovery-authority" && s.person !== c.canceller) refuse("auth-state-signers");
      const r = verifyCredentialSignature(s.role === "recovery-authority" ? q.recovery : base.body.umkProofKey, TAG_RECOVERY_CANCEL, bytes, s);
      if (r !== "ok") refuse(r);
    }
    const retire = parseHopOrThrow(c.retireHop, opts);
    if (retire.body.transition !== "recovery-retire") refuse("bad-encoding");
    const rs = retire.sigs.find((s) => s.role === "recovery-authority");
    if (!rs || rs.person !== c.canceller) refuse("auth-state-signers");
    let retired;
    if (head) {
      const r = verifyHop(head, c.retireHop, undefined, now, opts);
      if (!r.ok) refuse(r.code, r.got);
      retired = r.state;
      if (!personIn(head.body, proposal.person)?.recovery || personIn(retired.body, proposal.person)?.recovery) refuse("auth-state-scope");
    }
    return { ok: true, cancel: { ...c, sigs }, ...(retired ? { retired } : {}) };
  } catch (e) {
    return asRefusal(e);
  }
}
/** recoveryStep of authState.ts (§32.3 R2). */
export function recoveryStep(record, head, event, now, holder = "box") {
  const pending = record?.state === "pending" ? record : null;
  const delay = head.body.recoveryDelaySec * 1000;
  const conflict = (d) => !!d && !!record?.decision && d.proposalHash === record.proposalHash && !same(d, record.decision);
  if (event.type === "proposal") {
    const p = event.proposal;
    if (pending) return pending.proposalHash === p.proposalHash ? { ok: true, record: pending } : { ok: false, code: "recovery-pending" };
    const person = personIn(head.body, p.person);
    if (!person || person.level !== "admin") return { ok: false, code: "auth-state-scope" };
    if (!person.recovery) return { ok: false, code: "recovery-retired" };
    if (holder === "com") {
      if (p.baseVersion !== head.body.version || p.baseHash !== head.stateHash) return { ok: false, code: "auth-state-chain" };
      const t = p.hop.body.issuedAt;
      if (t > now + AUTH_SKEW_MS) return { ok: false, code: "not-yet-valid" };
      if (now - t > AUTH_SKEW_MS) return { ok: false, code: "expired" };
      if (event.grant !== true) return { ok: false, code: "factors-required" };
    } else if (p.baseVersion > head.body.version) return { ok: false, code: "auth-state-chain" };
    return { ok: true, record: { proposalHash: p.proposalHash, person: p.person, baseVersion: p.baseVersion, baseHash: p.baseHash, hop: p.hop, cancelBy: p.cancelBy,
      firstSeenAt: now, ...(holder === "box" && event.elapsed !== undefined ? { firstSeenElapsed: event.elapsed } : {}), state: "pending" } };
  }
  if (event.type === "cancel") {
    if (conflict(event.decision)) return { ok: false, code: "equivocation" };
    if (!record || record.proposalHash !== event.proposalHash || record.state === "cancelled") return { ok: false, code: "recovery-not-pending" };
    if (record.state === "effective") return { ok: false, code: "recovery-effective" };
    if (holder === "com") {
      if (now > record.cancelBy) return { ok: false, code: "recovery-late" };
      if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
      if (event.grant !== true) return { ok: false, code: "factors-required" };
      return { ok: true, record: { ...record, state: "cancelled" }, retire: true };
    }
    if (event.issuedAt >= record.cancelBy) return { ok: false, code: "recovery-effective" };
    const d = event.decision;
    if (!d || d.proposalHash !== record.proposalHash || d.outcome !== "cancelled") return { ok: true, record };
    return { ok: true, record: { ...record, state: "cancelled", decision: d }, retire: true };
  }
  if (event.type === "hop") {
    if (pending && event.touches) return { ok: false, code: "recovery-pending" };
    return { ok: true, record };
  }
  if (conflict(event.decision)) return { ok: false, code: "equivocation" };
  if (!pending) return { ok: true, record };
  if (holder === "com") return now > pending.cancelBy ? { ok: true, record: { ...pending, state: "effective" }, effect: true } : { ok: true, record };
  const d = event.decision;
  if (!d || d.proposalHash !== pending.proposalHash || d.outcome !== "effective") return { ok: true, record };
  const waited = now - pending.firstSeenAt >= delay && pending.firstSeenElapsed !== undefined && event.elapsed !== undefined && event.elapsed - pending.firstSeenElapsed >= delay;
  if (!waited || event.receiptCovers !== true) return { ok: true, record: { ...pending, decision: d } };
  return { ok: true, record: { ...pending, state: "effective", decision: d }, effect: true };
}
