// Strict quantum-resistant vs Compatibility per scope: the browser's port of
// packages/protocol/src/assurancePolicy.ts (vectors in packages/protocol/test-vectors/assurance-policy/;
// spec docs/architecture-v2/pq-suites.md §11). The browser only VERIFIES: it replays the owner's
// signed chain that .com serves and never signs a change (the keyless-web rule).

import { sha256 } from "../vendor/noble-post-quantum/pq-verify.js";
import { canonicalNameChangeBytes } from "./nameChange.js";

export const TAG_ASSURANCE_POLICY = "flagship/assurance-policy/v1";
export const GENESIS_DIGEST = "0".repeat(64);
export const MAX_POLICY_GENERATION = 2 ** 31 - 1;
export const POLICY_SCOPE_KINDS = ["installation", "service", "data", "connector", "device"];
export const ROLLOUT_STATES = ["legacy", "capable", "prepared", "enforced", "retired"];
export const SIGNATURE_SUITES = ["ed25519/v1", "hybrid-ed25519-mldsa65/v1"];
export const PROTECTION_LOSS_CODES = [
  "classical-signatures-accepted",
  "classical-key-exchange-accepted",
  "browser-without-pq-authentication",
  "connector-classical-last-leg",
  "firmware-root-classical",
  "legacy-recovery-path",
];
const OWNER_SIGNERS = ["admin-device", "admin-root"];
const HEX64 = /^[0-9a-f]{64}$/;
const KEY_ID = /^[0-9a-f]{16,128}$/;

export class PolicyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "PolicyError";
    this.code = code;
  }
}
const refuse = (code, message) => {
  throw new PolicyError(code, message);
};

function canonicalField(v, field) {
  if (typeof v !== "string" || v.length === 0) throw new Error(`assurance-policy: empty "${field}"`);
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c === 0x7c || c <= 0x1f || c === 0x7f) throw new Error(`assurance-policy field "${field}" is not canonical`);
  }
}

export function canonicalAssurancePolicyChange(c) {
  canonicalField(c.account, "account");
  canonicalField(c.scope?.id, "scope.id");
  if (!POLICY_SCOPE_KINDS.includes(c.scope.kind)) throw new Error("assurance-policy: bad scope kind");
  for (const p of [c.prior, c.next]) if (p !== "strict" && p !== "compatibility") throw new Error("assurance-policy: bad profile");
  if (!Number.isSafeInteger(c.generation) || c.generation < 1 || c.generation > MAX_POLICY_GENERATION) throw new Error("assurance-policy: bad generation");
  if (!Number.isSafeInteger(c.issuedAt) || c.issuedAt < 0) throw new Error("assurance-policy: bad issuedAt");
  for (const v of [c.prevDigest, c.affectedPeersDigest]) if (!HEX64.test(v)) throw new Error("assurance-policy: digests must be 32-byte hex");
  if (!KEY_ID.test(c.signerKeyId)) throw new Error("assurance-policy: bad signerKeyId");
  if (!SIGNATURE_SUITES.includes(c.suite)) throw new Error("assurance-policy: bad suite");
  const loss = [...new Set(c.acknowledgedLoss)].sort();
  if (loss.length !== c.acknowledgedLoss.length) throw new Error("assurance-policy: repeated loss code");
  for (const l of loss) if (!PROTECTION_LOSS_CODES.includes(l)) throw new Error("assurance-policy: unknown loss code");
  const r = c.reentry;
  if (r) for (const v of Object.values(r)) if (!HEX64.test(v)) throw new Error("assurance-policy: reentry digests must be 32-byte hex");
  const reentry = r ? [r.verifierChecksDigest, r.enrollmentDigest, r.rekeyReceiptDigest, r.recoveryTestDigest].join(",") : "-";
  return new TextEncoder().encode(
    [TAG_ASSURANCE_POLICY, c.account, c.scope.kind, c.scope.id, c.prior, c.next, String(c.generation), c.prevDigest, c.affectedPeersDigest,
      loss.length ? loss.join(",") : "-", reentry, c.signerKind, c.signerKeyId, c.suite, String(c.issuedAt)].join("|"),
  );
}

export function assurancePolicyDigest(c) {
  return Array.from(sha256(canonicalAssurancePolicyChange(c)), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function legacyPolicyState(scope) {
  return { scope, profile: "compatibility", rollout: "legacy", generation: 0, headDigest: GENESIS_DIGEST, enforcedEver: false };
}

/** True when the scope's strict profile is in force (classical-only messages refused). */
export function strictInForce(s) {
  return s?.profile === "strict" && (s.rollout === "enforced" || s.rollout === "retired");
}

// Strict from genesis (0.5 PQ gate B-1; packages/protocol/src/assurancePolicy.ts, same rules): every scope but a
// connector's is strict and enforced before any owner change; the replayed chain is history. Until gate B-5 a scope
// strict from genesis keeps the browser exception the default strict change carried.
export const GENESIS_ACKNOWLEDGED_LOSS = Object.freeze(["browser-without-pq-authentication"]);

export function genesisStrict(scope) {
  return scope?.kind !== "connector";
}

/** The policy in force for a replayed state (never weaker than it). */
export function effectivePolicy(s) {
  if (!s || !genesisStrict(s.scope) || strictInForce(s)) return s;
  return { ...s, profile: "strict", rollout: "enforced", enforcedEver: true };
}

/** What the owner acknowledged for the policy in force: the head's losses, or the genesis ones. */
export function effectiveAcknowledgedLoss(s, headLoss) {
  if (strictInForce(s)) return headLoss ?? [];
  return s && genesisStrict(s.scope) ? GENESIS_ACKNOWLEDGED_LOSS : [];
}

/** `check(msg, change)` → { suiteVerified, signerActive }, as in the TS original. */
export function applyPolicyChange(state, change, check) {
  if (change.scope.kind !== state.scope.kind || change.scope.id !== state.scope.id) refuse("wrong-scope", "the change is for another scope");
  if (change.generation <= state.generation) refuse("stale-generation", "the change is older than the policy in force");
  if (change.generation !== state.generation + 1) refuse("stale-generation", "the change skips a generation");
  if (change.prevDigest !== state.headDigest) refuse("broken-chain", "the change does not follow the policy in force");
  if (change.prior !== state.profile) refuse("wrong-prior", "the change starts from another profile");
  if (change.next === change.prior) refuse("no-change", "the change does not change the profile");
  if (!OWNER_SIGNERS.includes(change.signerKind)) refuse("not-owner-authority", "only the owner's admin device or admin root can change protection");
  const verdict = check(canonicalAssurancePolicyChange(change), change);
  if (!verdict.suiteVerified) refuse("bad-signature", "the signature does not verify");
  if (!verdict.signerActive) refuse("signer-not-active", "the signer is not an active device of the account");
  if (strictInForce(state) && change.suite !== "hybrid-ed25519-mldsa65/v1") refuse("classical-signer-refused", "a strict scope can only be changed by a signer that meets strict");
  if (change.next === "compatibility") {
    if (change.acknowledgedLoss.length === 0) refuse("loss-not-acknowledged", "the owner must be told what protection is lost");
  } else {
    if (change.suite !== "hybrid-ed25519-mldsa65/v1") refuse("classical-signer-refused", "turning on strict needs a strict signer");
    if (state.rollout === "legacy" || state.rollout === "capable") refuse("not-prepared", "new keys, recipients and recovery are not ready");
    const r = change.reentry;
    if (state.enforcedEver && !(r && r.verifierChecksDigest && r.enrollmentDigest && r.rekeyReceiptDigest && r.recoveryTestDigest)) {
      refuse("reentry-incomplete", "returning to strict needs fresh checks, enrollment, rekeying and a tested recovery");
    }
  }
  const rollout = change.next === "strict" && state.rollout === "prepared" ? "enforced" : state.rollout;
  return {
    scope: state.scope,
    profile: change.next,
    rollout,
    generation: change.generation,
    headDigest: assurancePolicyDigest(change),
    enforcedEver: state.enforcedEver || rollout === "enforced" || rollout === "retired",
  };
}

/** Taking a stored state never moves backwards. */
export function adoptStoredState(current, stored) {
  if (!current) return stored;
  if (stored.scope.kind !== current.scope.kind || stored.scope.id !== current.scope.id) refuse("wrong-scope", "stored state is for another scope");
  const older =
    stored.generation < current.generation ||
    ROLLOUT_STATES.indexOf(stored.rollout) < ROLLOUT_STATES.indexOf(current.rollout) ||
    (stored.generation === current.generation && stored.headDigest !== current.headDigest) ||
    (current.enforcedEver && !stored.enforcedEver);
  if (older) refuse("rollback-refused", "the stored policy is older than the one in force");
  return stored;
}

// ── carrying a chain across an account rename (packages/protocol/src/assurancePolicyCarry.ts) ──────────────

export const TAG_ASSURANCE_POLICY_CARRY = "flagship/assurance-policy-carry/v1";
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const hexOf = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export function canonicalAssurancePolicyCarry(c) {
  for (const [n, v] of [["account", c.account], ["scope.id", c.scope?.id], ["fromAccount", c.fromAccount], ["fromScopeId", c.fromScopeId]]) canonicalField(v, n);
  if (!POLICY_SCOPE_KINDS.includes(c.scope.kind)) throw new Error("assurance-policy-carry: bad scope kind");
  if (c.profile !== "strict" && c.profile !== "compatibility") throw new Error("assurance-policy-carry: bad profile");
  for (const g of [c.fromGeneration, c.generation]) if (!Number.isSafeInteger(g) || g < 1 || g > MAX_POLICY_GENERATION) throw new Error("assurance-policy-carry: bad generation");
  if (!Number.isSafeInteger(c.issuedAt) || c.issuedAt < 0) throw new Error("assurance-policy-carry: bad issuedAt");
  for (const v of [c.fromHeadDigest, c.renameOrderDigest]) if (!HEX64.test(v)) throw new Error("assurance-policy-carry: digests must be 32-byte hex");
  if (!KEY_ID.test(c.signerKeyId)) throw new Error("assurance-policy-carry: bad signerKeyId");
  if (!SIGNATURE_SUITES.includes(c.suite)) throw new Error("assurance-policy-carry: bad suite");
  return new TextEncoder().encode(
    [TAG_ASSURANCE_POLICY_CARRY, c.account, c.scope.kind, c.scope.id, c.fromAccount, c.fromScopeId, String(c.fromGeneration), c.fromHeadDigest,
      c.renameOrderDigest, c.profile, String(c.generation), c.signerKind, c.signerKeyId, c.suite, String(c.issuedAt)].join("|"),
  );
}

export function assurancePolicyCarryDigest(c) {
  return hexOf(sha256(canonicalAssurancePolicyCarry(c)));
}

export function renameOrderDigest(order) {
  return hexOf(sha256(canonicalNameChangeBytes(order)));
}

/** A scope id after the account moved `oldName` → `newName` (a device scope keeps its id); null when not one of its. */
export function renamedPolicyScopeId(kind, id, oldName, newName) {
  const from = String(oldName).toLowerCase();
  const to = String(newName).toLowerCase();
  if (!LABEL.test(from) || !LABEL.test(to) || from === to || typeof id !== "string") return null;
  if (kind === "device") return id;
  if (!POLICY_SCOPE_KINDS.includes(kind)) return null;
  const colon = id.indexOf(":");
  if ((kind === "installation") !== (colon < 0)) return null;
  const domain = colon < 0 ? id : id.slice(0, colon);
  const rest = colon < 0 ? "" : id.slice(colon);
  const labels = domain.split(".");
  if (labels.length < 3 || labels[1] !== from || !labels.every((l) => LABEL.test(l))) return null;
  labels[1] = to;
  return labels.join(".") + rest;
}

/** The unsigned carry for a scope's head under the old name (`state.scope.id` the old id), or null. */
export function carryForRename({ state, order, signerKind, signerKeyId, suite, issuedAt }) {
  const fromAccount = order.oldUsername.toLowerCase();
  const account = order.newUsername.toLowerCase();
  const id = renamedPolicyScopeId(state.scope.kind, state.scope.id, fromAccount, account);
  if (!id || state.generation < 1 || state.generation >= MAX_POLICY_GENERATION) return null;
  return {
    account, scope: { kind: state.scope.kind, id }, fromAccount, fromScopeId: state.scope.id, fromGeneration: state.generation,
    fromHeadDigest: state.headDigest, renameOrderDigest: renameOrderDigest(order), profile: state.profile, generation: state.generation + 1,
    signerKind, signerKeyId: signerKeyId.toLowerCase(), suite, issuedAt,
  };
}

/** Same checks, order and codes as the TS applyPolicyCarry. `renameOrder` is the order already verified, or null. */
export function applyPolicyCarry(state, carry, { account, renameOrder, check }) {
  if (!renameOrder) refuse("no-rename-order", "a carried policy needs the rename order it names");
  if (carry.account !== String(account).toLowerCase()) refuse("wrong-account", "the carry is for another account");
  if (renameOrderDigest(renameOrder) !== carry.renameOrderDigest) refuse("rename-mismatch", "the carry names another rename");
  if (renameOrder.oldUsername.toLowerCase() !== carry.fromAccount || renameOrder.newUsername.toLowerCase() !== carry.account) refuse("rename-mismatch", "the rename order moves another account");
  if (state.scope.kind !== carry.scope.kind || state.scope.id !== carry.fromScopeId) refuse("wrong-scope", "the carry is for another scope");
  if (renamedPolicyScopeId(carry.scope.kind, carry.fromScopeId, carry.fromAccount, carry.account) !== carry.scope.id) refuse("wrong-scope", "the carried scope is not the old one under the new name");
  if (state.generation < 1) refuse("no-change", "there is no chain to carry");
  if (carry.fromGeneration !== state.generation || carry.fromHeadDigest !== state.headDigest) refuse("broken-chain", "the carry does not start at the policy in force");
  if (carry.generation !== state.generation + 1) refuse("stale-generation", "the carry skips a generation");
  if (carry.profile !== state.profile) refuse("wrong-prior", "the carry changes the profile");
  if (!OWNER_SIGNERS.includes(carry.signerKind)) refuse("not-owner-authority", "only the owner's admin device or admin root can carry protection");
  const verdict = check(canonicalAssurancePolicyCarry(carry), carry);
  if (!verdict.suiteVerified) refuse("bad-signature", "the signature does not verify");
  if (!verdict.signerActive) refuse("signer-not-active", "the signer is not an active device of the account");
  if (strictInForce(state) && carry.suite !== "hybrid-ed25519-mldsa65/v1") refuse("classical-signer-refused", "a strict scope can only be carried by a signer that meets strict");
  return { scope: { kind: carry.scope.kind, id: carry.scope.id }, profile: state.profile, rollout: state.rollout, generation: carry.generation, headDigest: assurancePolicyCarryDigest(carry), enforcedEver: state.enforcedEver };
}

/**
 * Replays a chain .com served, from legacy, stopping at the first change that fails.
 * `prepared(state, change)` is consulted before a change to strict (the reader's own evidence),
 * `check(msg, change, signature, state)` verifies the signature and the signer. A chain carried from an earlier name
 * of the account (entries `{carry, renameOrder, signature}`) is followed only with `account` (the account's name now)
 * and `verifyRenameOrder(order)`, which checks the owner's rename order; otherwise its old part is not used.
 */
export function replayPolicyChain(scope, chain, { prepared, check, account = null, verifyRenameOrder = null }) {
  const list = Array.isArray(chain) ? chain : [];
  const ctx = new Array(list.length).fill(null);
  let cur = account ? { account: String(account).toLowerCase(), scopeId: scope.id } : { account: null, scopeId: scope.id };
  for (let i = list.length - 1; i >= 0 && cur; i--) {
    const c = list[i]?.carry;
    if (c === undefined) {
      ctx[i] = cur;
      continue;
    }
    if (!account || !c || c.account !== cur.account || c.scope?.id !== cur.scopeId || c.scope?.kind !== scope.kind) break;
    ctx[i] = cur;
    cur = { account: c.fromAccount, scopeId: c.fromScopeId };
  }
  let s = legacyPolicyState({ kind: scope.kind, id: ctx[0]?.scopeId ?? scope.id });
  for (let i = 0; i < list.length; i++) {
    const e = list[i];
    const c = ctx[i];
    if (!c || !e?.signature) break;
    try {
      if (e.carry !== undefined) {
        const order = e.renameOrder?.request ?? null;
        const ok = !!order && !!verifyRenameOrder && verifyRenameOrder(e.renameOrder) === true;
        const before = s;
        s = applyPolicyCarry(s, e.carry, { account: c.account, renameOrder: ok ? order : null, check: (msg, x) => check(msg, x, e.signature, before) });
        continue;
      }
      if (!e.change || (c.account !== null && e.change.account !== c.account) || e.change.scope?.id !== c.scopeId) break;
      if (e.change.next === "strict" && (s.rollout === "legacy" || s.rollout === "capable") && prepared(s, e.change)) {
        s = { ...s, rollout: "prepared" };
      }
      const before = s;
      s = applyPolicyChange(s, e.change, (msg, x) => check(msg, x, e.signature, before));
    } catch {
      break;
    }
  }
  return s.scope.id === scope.id ? s : legacyPolicyState(scope);
}
