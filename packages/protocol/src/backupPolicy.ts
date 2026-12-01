/**
 * A server's backup policy (docs/server-backup-and-clone.md, "Backup policy"),
 * chosen when the server is created and changed from its page:
 *
 *   flagship/backup-policy/v1|<serverDomain>|<policy>|<phoneReserveBytes>|<issuedAt ms>
 *
 * policy: "phone" (the server makes a backup on a schedule and the owner's
 * phone keeps a copy, so the server's data may not outgrow the space the phone
 * reserved), "peer" (encrypted bricks on other servers; the server may use a
 * third of its own disk for its data) or "none". phoneReserveBytes is 0 unless
 * the policy is "phone". Signed with the sensitive-order key (admin root, else
 * IRK); the box keeps the newest one it has verified.
 *
 * v2 (docs/plans-and-backup-offer.md §10.2) adds the `cluster` policy and the
 * Vault flag:
 *
 *   flagship/backup-policy/v2|<serverDomain>|<policy>|<phoneReserveBytes>|<vault 0|1>|<issuedAt ms>
 *
 * The apps sign v1 whenever v1 can say it (no cluster, vault off), so older
 * boxes keep taking the orders they know.
 */
import { ed } from "./edSync.js";
import { legacyFieldGuard, resolveMsgSigner, type MsgSigner } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_BACKUP_POLICY = "flagship/backup-policy/v1";
export const TAG_BACKUP_POLICY_V2 = "flagship/backup-policy/v2";
/** Every policy a v2 order may name; v1 knows all but `cluster`. */
export const BACKUP_POLICIES = ["phone", "peer", "cluster", "none"] as const;
export const BACKUP_POLICIES_V1 = ["phone", "peer", "none"] as const;
export type BackupPolicyKind = (typeof BACKUP_POLICIES)[number];

export interface BackupPolicyOrder {
  serverDomain: string;
  policy: BackupPolicyKind;
  /** Bytes the owner's phone keeps for this server's backup; 0 unless policy is "phone". */
  phoneReserveBytes: number;
  issuedAt: number;
  /** 2 for a v2 order; absent (or 1) for v1. */
  v?: 1 | 2;
  /** v2 only: an off-site copy goes to the Flagship Vault too. */
  vault?: boolean;
}

/** The order to sign: v1 when v1 can say it, else v2. */
export function backupPolicyOrderFor(o: { serverDomain: string; policy: BackupPolicyKind; phoneReserveBytes: number; vault: boolean; issuedAt: number }): BackupPolicyOrder {
  const base = { serverDomain: o.serverDomain, policy: o.policy, phoneReserveBytes: o.phoneReserveBytes, issuedAt: o.issuedAt };
  return o.policy === "cluster" || o.vault ? { ...base, v: 2, vault: o.vault } : base;
}

export function backupPolicyCanonicalBytes(o: BackupPolicyOrder): Bytes {
  if (o.serverDomain.length === 0) throw new Error("backup-policy: empty serverDomain");
  legacyFieldGuard("serverDomain", o.serverDomain);
  const v2 = o.v === 2;
  if (o.v !== undefined && o.v !== 1 && o.v !== 2) throw new Error("backup-policy: bad version");
  if (!v2 && o.vault !== undefined && o.vault !== false) throw new Error("backup-policy: the vault flag needs v2");
  if (v2 && typeof o.vault !== "boolean") throw new Error("backup-policy: v2 names the vault flag");
  if (!((v2 ? BACKUP_POLICIES : BACKUP_POLICIES_V1) as readonly string[]).includes(o.policy)) throw new Error("backup-policy: bad policy");
  if (!Number.isSafeInteger(o.phoneReserveBytes) || o.phoneReserveBytes < 0) throw new Error("backup-policy: bad phoneReserveBytes");
  if (o.policy === "phone" ? o.phoneReserveBytes === 0 : o.phoneReserveBytes !== 0) {
    throw new Error("backup-policy: phoneReserveBytes is set exactly when the policy is phone");
  }
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt < 0) throw new Error("backup-policy: bad issuedAt");
  const fields = v2
    ? [TAG_BACKUP_POLICY_V2, o.serverDomain, o.policy, String(o.phoneReserveBytes), o.vault ? "1" : "0", String(o.issuedAt)]
    : [TAG_BACKUP_POLICY, o.serverDomain, o.policy, String(o.phoneReserveBytes), String(o.issuedAt)];
  return new TextEncoder().encode(fields.join("|"));
}

export function signBackupPolicy(o: BackupPolicyOrder, signer: MsgSigner): Bytes {
  return resolveMsgSigner(signer)(backupPolicyCanonicalBytes(o));
}

/** Never throws: a malformed order simply fails. */
export function verifyBackupPolicy(o: BackupPolicyOrder, sig: Bytes, pub: Bytes): boolean {
  try {
    return ed.verify(sig, backupPolicyCanonicalBytes(o), pub);
  } catch {
    return false;
  }
}

/** Shape-check an untrusted order (no signature check). */
export function parseBackupPolicy(v: unknown): BackupPolicyOrder | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (typeof r.serverDomain !== "string" || typeof r.policy !== "string") return null;
  if (typeof r.phoneReserveBytes !== "number" || typeof r.issuedAt !== "number") return null;
  const o: BackupPolicyOrder = {
    serverDomain: r.serverDomain,
    policy: r.policy as BackupPolicyKind,
    phoneReserveBytes: r.phoneReserveBytes,
    issuedAt: r.issuedAt,
  };
  if (r.v === 2) {
    if (typeof r.vault !== "boolean") return null;
    o.v = 2;
    o.vault = r.vault;
  } else if (r.v !== undefined && r.v !== 1) {
    return null;
  } else if (r.vault !== undefined && r.vault !== false) {
    return null;
  }
  try {
    backupPolicyCanonicalBytes(o);
  } catch {
    return null;
  }
  return o;
}
