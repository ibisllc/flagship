/**
 * Carrying an assurance-policy chain across an account rename (docs/naming-recovery-and-name-change.md §5,
 * "Quantum-safe keys and the policy chain").
 *
 * Every policy change signs the account name and its scope (a server's scope id is its name, which a rename moves),
 * so a chain cannot simply be relabelled. The owner signs one carry instead: the first entry under the new name,
 * naming the old chain's head (generation and digest), the old scope, and the rename order that moved the account.
 * It keeps the profile in force, so a strict scope stays strict through the rename with no gap, and the generation
 * goes on from the old head, so anti-rollback state never resets. Changes after it chain to its digest as usual.
 *
 * Accepted only together with the matching rename order (`flagship/name-change/v1`, verified by the caller under the
 * authority it pins: `.com` against the order it stored at the rename, a box under its pinned admin authority):
 * the order's digest, old and new names must match, and the carried scope id must be the old one moved by the order.
 *
 *   flagship/assurance-policy-carry/v1|<account>|<scope.kind>|<scope.id>|<fromAccount>|<fromScopeId>|<fromGeneration>
 *     |<fromHeadDigest>|<renameOrderDigest>|<profile>|<generation>|<signerKind>|<signerKeyId>|<suite>|<issuedAt>
 *
 * Vectors: `test-vectors/assurance-policy/carry.json` (`tools/assurance-policy-carry-vectors.ts`).
 */
import { sha256 } from "@noble/hashes/sha256";
import { assertCanonicalField, hex } from "./canonicalBase.js";
import {
  MAX_POLICY_GENERATION,
  POLICY_SCOPE_KINDS,
  PolicyError,
  SIGNATURE_SUITES,
  strictInForce,
  type AssuranceProfile,
  type PolicyScope,
  type PolicySignerKind,
  type PolicyState,
  type SignatureSuite,
} from "./assurancePolicy.js";
import { canonicalNameChange, type NameChange } from "./nameDibs.js";
import type { Bytes } from "./types.js";

export const TAG_ASSURANCE_POLICY_CARRY = "flagship/assurance-policy-carry/v1";

export interface AssurancePolicyCarry {
  /** The account's new name. */
  account: string;
  /** The scope under the new name. */
  scope: PolicyScope;
  fromAccount: string;
  fromScopeId: string;
  fromGeneration: number;
  fromHeadDigest: string;
  /** sha256 of the rename order's canonical bytes, hex. */
  renameOrderDigest: string;
  /** The profile in force at the old head, kept. */
  profile: AssuranceProfile;
  /** fromGeneration + 1. */
  generation: number;
  signerKind: PolicySignerKind;
  signerKeyId: string;
  suite: SignatureSuite;
  issuedAt: number;
}

/** The rename order as a carry entry carries it (the same shape `.com` hands a box). */
export interface CarriedRenameOrder {
  request: NameChange;
  signatureHex: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const KEY_ID = /^[0-9a-f]{16,128}$/;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function canonicalAssurancePolicyCarry(c: AssurancePolicyCarry): Bytes {
  for (const [n, v] of [["account", c.account], ["scope.id", c.scope.id], ["fromAccount", c.fromAccount], ["fromScopeId", c.fromScopeId]] as const) {
    assertCanonicalField(v, "assurance-policy-carry", n);
  }
  if (!(POLICY_SCOPE_KINDS as readonly string[]).includes(c.scope.kind)) throw new Error("assurance-policy-carry: bad scope kind");
  if (c.profile !== "strict" && c.profile !== "compatibility") throw new Error("assurance-policy-carry: bad profile");
  for (const [n, g] of [["fromGeneration", c.fromGeneration], ["generation", c.generation]] as const) {
    if (!Number.isSafeInteger(g) || g < 1 || g > MAX_POLICY_GENERATION) throw new Error(`assurance-policy-carry: bad ${n}`);
  }
  if (!Number.isSafeInteger(c.issuedAt) || c.issuedAt < 0) throw new Error("assurance-policy-carry: bad issuedAt");
  for (const [n, v] of [["fromHeadDigest", c.fromHeadDigest], ["renameOrderDigest", c.renameOrderDigest]] as const) {
    if (!HEX64.test(v)) throw new Error(`assurance-policy-carry: ${n} must be 32-byte hex`);
  }
  if (!KEY_ID.test(c.signerKeyId)) throw new Error("assurance-policy-carry: bad signerKeyId");
  if (!(SIGNATURE_SUITES as readonly string[]).includes(c.suite)) throw new Error("assurance-policy-carry: bad suite");
  const text = [
    TAG_ASSURANCE_POLICY_CARRY,
    c.account,
    c.scope.kind,
    c.scope.id,
    c.fromAccount,
    c.fromScopeId,
    String(c.fromGeneration),
    c.fromHeadDigest,
    c.renameOrderDigest,
    c.profile,
    String(c.generation),
    c.signerKind,
    c.signerKeyId,
    c.suite,
    String(c.issuedAt),
  ].join("|");
  return new TextEncoder().encode(text);
}

/** The carry's digest: the head of the chain under the new name. */
export function assurancePolicyCarryDigest(c: AssurancePolicyCarry): string {
  return hex(sha256(canonicalAssurancePolicyCarry(c)));
}

export function renameOrderDigest(order: NameChange): string {
  return hex(sha256(canonicalNameChange(order)));
}

/**
 * A scope id after its account moved from `oldName` to `newName`: a device scope keeps its id; a server's scope
 * (`<server>.<account>.<apex>`, or `<that>:<name>` for its apps and connectors) moves to the new account label.
 * Null when the id is not one of `oldName`'s.
 */
export function renamedPolicyScopeId(kind: string, id: string, oldName: string, newName: string): string | null {
  const from = String(oldName).toLowerCase();
  const to = String(newName).toLowerCase();
  if (!LABEL.test(from) || !LABEL.test(to) || from === to || typeof id !== "string") return null;
  if (kind === "device") return id;
  if (!(POLICY_SCOPE_KINDS as readonly string[]).includes(kind)) return null;
  const colon = id.indexOf(":");
  if ((kind === "installation") !== (colon < 0)) return null;
  const domain = colon < 0 ? id : id.slice(0, colon);
  const rest = colon < 0 ? "" : id.slice(colon);
  const labels = domain.split(".");
  if (labels.length < 3 || labels[1] !== from || !labels.every((l) => LABEL.test(l))) return null;
  labels[1] = to;
  return labels.join(".") + rest;
}

/** The unsigned carry for a scope's head under the old name; the owner signs its canonical bytes. */
export function carryForRename(args: {
  state: PolicyState;
  order: NameChange;
  signerKind: "admin-device" | "admin-root";
  signerKeyId: string;
  suite: SignatureSuite;
  issuedAt: number;
}): AssurancePolicyCarry | null {
  const { state, order } = args;
  const fromAccount = order.oldUsername.toLowerCase();
  const account = order.newUsername.toLowerCase();
  const id = renamedPolicyScopeId(state.scope.kind, state.scope.id, fromAccount, account);
  if (!id || state.generation < 1 || state.generation >= MAX_POLICY_GENERATION) return null;
  return {
    account,
    scope: { kind: state.scope.kind, id },
    fromAccount,
    fromScopeId: state.scope.id,
    fromGeneration: state.generation,
    fromHeadDigest: state.headDigest,
    renameOrderDigest: renameOrderDigest(order),
    profile: state.profile,
    generation: state.generation + 1,
    signerKind: args.signerKind,
    signerKeyId: args.signerKeyId.toLowerCase(),
    suite: args.suite,
    issuedAt: args.issuedAt,
  };
}

export type CarrySignatureCheck = (msg: Bytes, carry: AssurancePolicyCarry) => { suiteVerified: boolean; signerActive: boolean };

const OWNER_SIGNERS: readonly PolicySignerKind[] = ["admin-device", "admin-root"];

/**
 * Applies a carry to `state`, the scope's state at the old chain's head (scope id the old one). `account` is the
 * account the replayer is under now; `renameOrder` the order the carry names, whose signature the caller has already
 * verified under its own authority (null when none came with it). Returns the state under the new name.
 */
export function applyPolicyCarry(
  state: PolicyState,
  carry: AssurancePolicyCarry,
  opts: { account: string; renameOrder: NameChange | null; check: CarrySignatureCheck },
): PolicyState {
  const order = opts.renameOrder;
  if (!order) throw new PolicyError("no-rename-order", "a carried policy needs the rename order it names");
  if (carry.account !== String(opts.account).toLowerCase()) throw new PolicyError("wrong-account", "the carry is for another account");
  if (renameOrderDigest(order) !== carry.renameOrderDigest) throw new PolicyError("rename-mismatch", "the carry names another rename");
  if (order.oldUsername.toLowerCase() !== carry.fromAccount || order.newUsername.toLowerCase() !== carry.account) {
    throw new PolicyError("rename-mismatch", "the rename order moves another account");
  }
  if (state.scope.kind !== carry.scope.kind || state.scope.id !== carry.fromScopeId) throw new PolicyError("wrong-scope", "the carry is for another scope");
  if (renamedPolicyScopeId(carry.scope.kind, carry.fromScopeId, carry.fromAccount, carry.account) !== carry.scope.id) {
    throw new PolicyError("wrong-scope", "the carried scope is not the old one under the new name");
  }
  if (state.generation < 1) throw new PolicyError("no-change", "there is no chain to carry");
  if (carry.fromGeneration !== state.generation || carry.fromHeadDigest !== state.headDigest) {
    throw new PolicyError("broken-chain", "the carry does not start at the policy in force");
  }
  if (carry.generation !== state.generation + 1) throw new PolicyError("stale-generation", "the carry skips a generation");
  if (carry.profile !== state.profile) throw new PolicyError("wrong-prior", "the carry changes the profile");
  if (!OWNER_SIGNERS.includes(carry.signerKind)) throw new PolicyError("not-owner-authority", "only the owner's admin device or admin root can carry protection");
  const verdict = opts.check(canonicalAssurancePolicyCarry(carry), carry);
  if (!verdict.suiteVerified) throw new PolicyError("bad-signature", "the signature does not verify");
  if (!verdict.signerActive) throw new PolicyError("signer-not-active", "the signer is not an active device of the account");
  if (strictInForce(state) && carry.suite !== "hybrid-ed25519-mldsa65/v1") {
    throw new PolicyError("classical-signer-refused", "a strict scope can only be carried by a signer that meets strict");
  }
  return {
    scope: { kind: carry.scope.kind, id: carry.scope.id },
    profile: state.profile,
    rollout: state.rollout,
    generation: carry.generation,
    headDigest: assurancePolicyCarryDigest(carry),
    enforcedEver: state.enforcedEver,
  };
}

const CARRY_KEYS = [
  "account", "fromAccount", "fromGeneration", "fromHeadDigest", "fromScopeId", "generation", "issuedAt", "profile",
  "renameOrderDigest", "scope", "signerKeyId", "signerKind", "suite",
].join(",");

/** A carry from untrusted JSON (exact keys, canonical fields), or null. */
export function parseAssurancePolicyCarry(raw: unknown): AssurancePolicyCarry | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== CARRY_KEYS) return null;
  const scope = o.scope as Record<string, unknown> | null;
  if (!scope || typeof scope !== "object" || Object.keys(scope).sort().join(",") !== "id,kind") return null;
  const c = { ...o, scope: { kind: scope.kind, id: scope.id } } as unknown as AssurancePolicyCarry;
  for (const k of ["account", "fromAccount", "fromScopeId", "fromHeadDigest", "renameOrderDigest", "profile", "signerKind", "signerKeyId", "suite"] as const) {
    if (typeof c[k] !== "string") return null;
  }
  if (typeof c.scope.id !== "string" || typeof c.scope.kind !== "string") return null;
  try {
    canonicalAssurancePolicyCarry(c);
  } catch {
    return null;
  }
  return c;
}

/** A rename order from untrusted JSON, or null. */
export function parseCarriedRenameOrder(raw: unknown): CarriedRenameOrder | null {
  const o = raw as { request?: Record<string, unknown>; signatureHex?: unknown } | null;
  const r = o?.request;
  if (!r || typeof r !== "object" || typeof o!.signatureHex !== "string" || !/^[0-9a-f]{128}$/.test(o!.signatureHex)) return null;
  if (typeof r.aidPubHex !== "string" || !HEX64.test(r.aidPubHex) || typeof r.oldUsername !== "string" || typeof r.newUsername !== "string") return null;
  if (!Number.isSafeInteger(r.issuedAt)) return null;
  return {
    request: { aidPubHex: r.aidPubHex, oldUsername: r.oldUsername, newUsername: r.newUsername, issuedAt: r.issuedAt as number },
    signatureHex: o!.signatureHex,
  };
}
