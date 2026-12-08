import { sha256 } from "@noble/hashes/sha256";
import { hybridSign, hybridVerify, HYBRID_SIG_PUBLIC_KEY_LEN, HYBRID_SIG_LEN } from "./pqHybrid.js";
import { canonicalVaultWriterEnrollmentV3, vaultGenesisDigestV3, verifyVaultGenesisV3, verifyVaultWriterPossessionV3, type VaultGenesisV3, type VaultWriterEnrollmentV3 } from "./vaultAuthority.js";
import { canonicalVaultWriterReplacementV3, verifyVaultWriterReplacementV3, type VaultWriterReplacementV3 } from "./vaultWriterReplacement.js";
import type { Bytes } from "./types.js";

export const TAG_VAULT_AUTHORITY_CHANGE_V3 = "flagship/vault-authority-change/v3";
export const TAG_VAULT_OWNER_SUCCESSOR_V3 = "flagship/vault-owner-successor/v3";
const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const key = (s: string) => typeof s === "string" && s.length === HYBRID_SIG_PUBLIC_KEY_LEN * 2 && /^[0-9a-f]+$/.test(s);
const signature = (s: string) => typeof s === "string" && s.length === HYBRID_SIG_LEN * 2 && /^[0-9a-f]+$/.test(s);
const enc = (s: string): Bytes => new TextEncoder().encode(s);
const hex = (b: Bytes): string => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const bytes = (s: string): Bytes => Uint8Array.from(s.match(/../g)!.map(x => parseInt(x, 16)));

export interface VaultWriterGrantV3 {
  grantId: string;
  writerPub: string;
  permissionsDigest: string;
  writerGeneration: number;
  retired: boolean;
}
export interface VaultAuthorityStateV3 extends VaultGenesisV3 {
  genesisDigest: string;
  sequence: number;
  headDigest: string;
  grants: readonly VaultWriterGrantV3[];
  retiredWriterKeys: readonly string[];
}
interface ChangeBase {
  vaultId: string;
  genesisDigest: string;
  sequence: number;
  previousDigest: string;
}
export type VaultAuthorityChangeV3 = ChangeBase & (
  { operation: "enroll-writer"; enrollment: VaultWriterEnrollmentV3; writerProof: string; replaces: string } |
  { operation: "retire-writer"; grantId: string } |
  { operation: "retire-writer-key"; writerPub: string } |
  { operation: "replace-compromised-writer"; writerPub: string; replacement: VaultWriterReplacementV3; writerProof: string } |
  { operation: "rotate-owner"; ownerPub: string; ownerGeneration: number }
);

export function initializeVaultAuthorityV3(genesis: VaultGenesisV3, ownerSignature: string, pinnedGenesisDigest: string): VaultAuthorityStateV3 | null {
  try {
    const digest = vaultGenesisDigestV3(genesis);
    if (digest !== pinnedGenesisDigest || !verifyVaultGenesisV3(genesis, ownerSignature)) return null;
    return { ...genesis, genesisDigest: digest, sequence: 0, headDigest: digest, grants: [], retiredWriterKeys: [] };
  } catch { return null; }
}

export function canonicalVaultAuthorityChangeV3(c: VaultAuthorityChangeV3): Bytes {
  if (!c || typeof c.vaultId !== "string" || !HEX16.test(c.vaultId) || !HEX32.test(c.genesisDigest) || !HEX32.test(c.previousDigest) ||
      !Number.isSafeInteger(c.sequence) || c.sequence < 1) throw new Error("vault-authority-change: malformed");
  const fields = [TAG_VAULT_AUTHORITY_CHANGE_V3, c.vaultId, c.genesisDigest, String(c.sequence), c.previousDigest, c.operation];
  if (c.operation === "enroll-writer") {
    if (!signature(c.writerProof) || (c.replaces !== "" && !HEX16.test(c.replaces))) throw new Error("vault-authority-change: malformed");
    fields.push(new TextDecoder().decode(canonicalVaultWriterEnrollmentV3(c.enrollment)), c.writerProof, c.replaces);
  } else if (c.operation === "retire-writer-key" || c.operation === "replace-compromised-writer") {
    if (!key(c.writerPub)) throw new Error("vault-authority-change: malformed");
    fields.push(c.writerPub);
    if (c.operation === "replace-compromised-writer") {
      if (!signature(c.writerProof)) throw new Error("vault-authority-change: malformed");
      fields.push(new TextDecoder().decode(canonicalVaultWriterReplacementV3(c.replacement)), c.writerProof);
    }
  } else if (c.operation === "retire-writer") {
    if (typeof c.grantId !== "string" || !HEX16.test(c.grantId)) throw new Error("vault-authority-change: malformed");
    fields.push(c.grantId);
  } else if (c.operation === "rotate-owner") {
    if (!key(c.ownerPub) || !Number.isSafeInteger(c.ownerGeneration) || c.ownerGeneration < 1) throw new Error("vault-authority-change: malformed");
    fields.push(c.ownerPub, String(c.ownerGeneration));
  } else throw new Error("vault-authority-change: unsupported-operation");
  return enc(fields.join("|"));
}
export function vaultAuthorityChangeDigestV3(c: VaultAuthorityChangeV3): string {
  return hex(sha256(canonicalVaultAuthorityChangeV3(c)));
}
export function signVaultAuthorityChangeV3(c: VaultAuthorityChangeV3, ownerSecret: Bytes): string {
  return hex(hybridSign(ownerSecret, TAG_VAULT_AUTHORITY_CHANGE_V3, canonicalVaultAuthorityChangeV3(c)));
}
export function signVaultOwnerSuccessorV3(c: VaultAuthorityChangeV3, successorSecret: Bytes): string {
  if (c.operation !== "rotate-owner") throw new Error("vault-owner-successor: wrong-operation");
  return hex(hybridSign(successorSecret, TAG_VAULT_OWNER_SUCCESSOR_V3, canonicalVaultAuthorityChangeV3(c)));
}

/** Start from a pinned verified genesis or checkpoint. Persist the new head before acknowledging; fresh-head comparison remains separate. */
export function applyVaultAuthorityChangeV3(state: VaultAuthorityStateV3, c: VaultAuthorityChangeV3, ownerSignature: string, successorProof?: string): VaultAuthorityStateV3 | null {
  try {
    if (!key(state.ownerPub) || !signature(ownerSignature) || c.vaultId !== state.vaultId || c.genesisDigest !== state.genesisDigest ||
        c.previousDigest !== state.headDigest || !Number.isSafeInteger(state.sequence) || state.sequence < 0 || c.sequence !== state.sequence + 1) return null;
    if (!Array.isArray(state.retiredWriterKeys) || !state.retiredWriterKeys.every(key)) return null;
    const canonical = canonicalVaultAuthorityChangeV3(c);
    hybridVerify(bytes(state.ownerPub), TAG_VAULT_AUTHORITY_CHANGE_V3, canonical, bytes(ownerSignature));
    const next = { ...state, sequence: c.sequence, headDigest: vaultAuthorityChangeDigestV3(c), grants: state.grants.map(g => ({...g})), retiredWriterKeys: [...state.retiredWriterKeys] };
    if (c.operation === "rotate-owner") {
      if (c.ownerPub === state.ownerPub || c.ownerGeneration !== state.ownerGeneration + 1 || !successorProof || !signature(successorProof)) return null;
      hybridVerify(bytes(c.ownerPub), TAG_VAULT_OWNER_SUCCESSOR_V3, canonical, bytes(successorProof));
      next.ownerPub = c.ownerPub;
      next.ownerGeneration = c.ownerGeneration;
    } else if (c.operation === "retire-writer") {
      const grant = next.grants.find(g => g.grantId === c.grantId);
      if (!grant || grant.retired) return null;
      grant.retired = true;
    } else {
      if (c.operation === "retire-writer-key" || c.operation === "replace-compromised-writer") {
        if (state.retiredWriterKeys.includes(c.writerPub)) {
          if (c.operation === "retire-writer-key") return null;
        } else next.retiredWriterKeys.push(c.writerPub);
        for (const grant of next.grants) if (vaultWriterKeyRetiredV3(next, grant.writerPub)) grant.retired = true;
        if (c.operation === "retire-writer-key") return next;
      }
      const e = c.operation === "replace-compromised-writer" ? c.replacement : c.enrollment;
      let generation = state.grants.find(g => g.writerPub === e.writerPub)?.writerGeneration ?? 0;
      if (c.operation === "replace-compromised-writer") {
        const old = state.grants.filter(g => g.writerPub === c.writerPub);
        if (c.replacement.oldWriterPub !== c.writerPub || old.length === 0 ||
            old.some(g => g.writerGeneration !== c.replacement.oldGeneration) ||
            !verifyVaultWriterReplacementV3(c.replacement, c.writerProof)) return null;
        generation = c.replacement.newGeneration;
      } else if (!verifyVaultWriterPossessionV3(e, c.writerProof)) return null;
      if (e.vaultId !== state.vaultId || e.genesisDigest !== state.genesisDigest || e.stateDigest !== state.headDigest ||
          state.grants.some(g => g.grantId === e.grantId) || vaultWriterKeyRetiredV3(next, e.writerPub)) return null;
      if (c.operation === "enroll-writer" && c.replaces) {
        const old = next.grants.find(g => g.grantId === c.replaces);
        if (!old || old.retired) return null;
        old.retired = true;
      }
      next.grants.push({ grantId: e.grantId, writerPub: e.writerPub, permissionsDigest: e.permissionsDigest, writerGeneration: generation, retired: false });
    }
    return next;
  } catch { return null; }
}

/** Authorization is scoped to one grant at the caller's current, durably pinned head. */
export function vaultWriterAuthorizedV3(state: VaultAuthorityStateV3, request: { vaultId: string; headDigest: string; grantId: string; writerPub: string; permissionsDigest: string }): boolean {
  try {
    return !vaultWriterKeyRetiredV3(state, request.writerPub) && request.vaultId === state.vaultId && request.headDigest === state.headDigest &&
      state.grants.some(g => g.retired === false && g.grantId === request.grantId && g.writerPub === request.writerPub && g.permissionsDigest === request.permissionsDigest);
  } catch { return false; }
}

/** A compromised hybrid writer must not return with either exposed component reused. */
export function vaultWriterKeyRetiredV3(state: VaultAuthorityStateV3, writerPub: string): boolean {
  if (!key(writerPub) || !Array.isArray(state.retiredWriterKeys)) return true;
  return state.retiredWriterKeys.some(retired => !key(retired) || retired.slice(0, 64) === writerPub.slice(0, 64) || retired.slice(64) === writerPub.slice(64));
}
