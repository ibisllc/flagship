/**
 * Revocation (pq-suites.md §33.1 R2, owner decisions O-1 and O-11; Q01 P28).
 *
 * Removing a credential, narrowing its permissions or naming it is an admin-signed `change` hop (§28.3): every client
 * builds the new `credentials` array with `credentialEdit`, signs the body with its own admin credential and runs the
 * shared `verifyHop` before it publishes. Revoking a credential that never held the UMK (browser, member phone, watch,
 * share) needs no account-wide rotation (re-review finding 7); `revocationReport` says what the credential was
 * delivered (§34.5) and what ends each copy, and whether a UMK rotation is required, recommended, offered or not
 * needed. `unattendedRedeposits` is O-11's gate: the servers whose unattended lease this credential re-deposits after a
 * state that rotated `K_boot`, only while unattended mode is effectively consented (§30.7).
 */
import type { AuthCredentialEntry, AuthStateBody, PersonLevel } from "./authState.js";
import { parsePermission } from "./authState.js";
import { ADMIN_KINDS, type CredentialKind } from "./credential.js";
import { enrolSecretsAllowed, type EnrolSecretName } from "./enrolmentV3.js";

export class RevocationError extends Error {
  constructor(readonly code: "signer-unknown" | "bad-encoding" | "no-admin-left") {
    super(code);
    this.name = "RevocationError";
  }
}

/**
 * One edit of the credentials list: remove a credential, set its permissions (narrower or wider, within the kind's
 * limits, `permissionAllowed`), or set (null: clear) its label. Any credential may remove itself (§28.3 self-removal,
 * signed by the leaving credential); every other edit is signed by an admin credential.
 */
export type CredentialEditOp =
  | { type: "revoke"; credId: string }
  | { type: "permissions"; credId: string; permissions: readonly string[] }
  | { type: "label"; credId: string; label: string | null };

const utf16Less = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The `credentials` of the next `change` body after `edit` (sorted by id, permissions sorted and unique). Refuses an
 * unknown target (`signer-unknown`), an empty or unparsable permission set and a label that is not hex
 * (`bad-encoding`), and removing or demoting the last credential holding `admin` (`no-admin-left`). Kind and scope
 * limits are `verifyHop`'s, which every client runs on the signed hop before publishing.
 */
export function credentialEdit(credentials: readonly AuthCredentialEntry[], edit: CredentialEditOp): AuthCredentialEntry[] {
  const target = credentials.find((c) => c.id === edit.credId);
  if (!target) throw new RevocationError("signer-unknown");
  let next: AuthCredentialEntry[];
  switch (edit.type) {
    case "revoke":
      next = credentials.filter((c) => c.id !== edit.credId).map((c) => ({ ...c }));
      break;
    case "permissions": {
      const perms = [...new Set(edit.permissions)].sort(utf16Less);
      if (perms.length === 0 || perms.some((p) => !parsePermission(p))) throw new RevocationError("bad-encoding");
      next = credentials.map((c) => (c.id === edit.credId ? { ...c, permissions: perms } : { ...c }));
      break;
    }
    case "label": {
      if (edit.label !== null && !/^(?:[0-9a-f]{2})+$/.test(edit.label)) throw new RevocationError("bad-encoding");
      next = credentials.map((c) => {
        if (c.id !== edit.credId) return { ...c };
        const { label: _old, ...rest } = c;
        return edit.label === null ? rest : { ...rest, label: edit.label };
      });
      break;
    }
  }
  if (!next.some((c) => c.permissions.includes("admin"))) throw new RevocationError("no-admin-left");
  return next.sort((a, b) => utf16Less(a.id, b.id));
}

/** What a revoked credential may have kept (§34.5) and what ends each copy (§33.1 R2). */
export type DeliveredItem =
  | "umk"
  | "srk"
  | "visitor-root"
  | "directory-key"
  | "household-key"
  | "thread-seed-root"
  | "vault-root"
  | "wallet-key"
  | "unlock-wraps"
  | "backup-wraps";
export type DeliveredAction = "umk-rotate" | "wallet-reissue" | "automatic" | "later-backups-only";
/**
 * `required`: the credential held the UMK in software custody, or a compromise is reported (O-1: force).
 * `recommended`: an admin phone with hardware(-wrapped) custody (O-1: recommend, do not force).
 * `offered`: it held sub-roots or the vault root only (a rotation re-derives them; nothing else ends those copies).
 * `none`: nothing a rotation would change (an unlock-only browser, a watch, a share).
 */
export type RotationAdvice = "required" | "recommended" | "offered" | "none";

export interface RevocationReport {
  rotation: RotationAdvice;
  items: { item: DeliveredItem; action: DeliveredAction }[];
}

const USE_ITEMS: ReadonlyArray<[string, DeliveredItem]> = [
  ["use:apps", "visitor-root"],
  ["use:directory", "directory-key"],
  ["use:household", "household-key"],
  ["use:calls", "thread-seed-root"],
  ["use:vault", "vault-root"],
];

/** Whether `entry` was delivered the UMK and SRK (§34.5: `admin` on a phone; a key surface keeps its own, §32.5). */
export function heldUmk(entry: Pick<AuthCredentialEntry, "kind" | "permissions">): boolean {
  return entry.permissions.includes("admin") && (entry.kind === "phone" || entry.kind === "key-surface");
}

/** The revocation screen's list and advice for `entry` (in this fixed order). */
export function revocationReport(entry: Pick<AuthCredentialEntry, "kind" | "custody" | "permissions">, opts: { compromise?: boolean } = {}): RevocationReport {
  const items: RevocationReport["items"] = [];
  const umk = heldUmk(entry);
  if (umk) items.push({ item: "umk", action: "umk-rotate" }, { item: "srk", action: "umk-rotate" });
  const delivers = entry.kind !== "watch" && entry.kind !== "share";
  if (delivers) for (const [perm, item] of USE_ITEMS) if (umk || entry.permissions.includes(perm)) items.push({ item, action: "umk-rotate" });
  if (delivers && (umk || entry.permissions.includes("wallet"))) items.push({ item: "wallet-key", action: "wallet-reissue" });
  const names = entry.permissions.map((p) => parsePermission(p)?.name);
  if (names.some((n) => n === "unlock" || n === "lease")) items.push({ item: "unlock-wraps", action: "automatic" });
  if (names.includes("backup-open")) items.push({ item: "backup-wraps", action: "later-backups-only" });
  let rotation: RotationAdvice = "none";
  if (umk) rotation = opts.compromise === true || entry.custody === "software" ? "required" : "recommended";
  else if (items.some((i) => i.action === "umk-rotate")) rotation = opts.compromise === true ? "recommended" : "offered";
  return { rotation, items };
}

/**
 * O-11 (§30.7 R2): the servers whose unattended lease `credId` re-deposits on `body` (the effective head, with a fresh
 * receipt: the caller's check): those whose entry says `unlockMode: "lease"` (an admin's signed consent) and for which
 * the credential, unexpired at `now`, holds `lease:<serverId>`. Sorted. Anything else deposits nothing: the box then
 * shows "needs one approval".
 */
export function unattendedRedeposits(body: Pick<AuthStateBody, "servers" | "credentials">, credId: string, now: number): string[] {
  const c = body.credentials.find((e) => e.id === credId);
  if (!c || (c.expiresAt !== undefined && now > c.expiresAt)) return [];
  return body.servers
    .filter((s) => s.unlockMode === "lease" && c.permissions.includes(`lease:${s.serverId}`))
    .map((s) => s.serverId)
    .sort(utf16Less);
}

/** The credential ids present in `prev` and gone from `next` (what `.com` drops push tokens, labels and wraps for). */
export function revokedCredentials(prev: Pick<AuthStateBody, "credentials">, next: Pick<AuthStateBody, "credentials">): string[] {
  const kept = new Set(next.credentials.map((c) => c.id));
  return prev.credentials.filter((c) => !kept.has(c.id)).map((c) => c.id).sort(utf16Less);
}

/**
 * §28.4 kind limits, the same rules `verifyHop` enforces, for one permission of an entry of `kind` whose person has
 * `level` (`servers`: a share's covered servers). What the permission editor offers when widening (P28 follow-up:
 * an admin may widen as well as narrow, within these limits).
 */
export function permissionAllowed(kind: CredentialKind, level: PersonLevel | null, permission: string, servers: readonly string[] = []): boolean {
  const q = parsePermission(permission);
  if (!q) return false;
  if (kind === "share") {
    if (q.name === "unlock") return q.server !== "*" && servers.includes(q.server!);
    return q.name === "order:apps" || q.name === "order:members" || q.name === "order:lifecycle";
  }
  if (kind === "watch") return q.name === "unlock";
  if (kind === "browser" && (q.name === "admin" || q.name === "restore-unlock")) return false;
  if (q.name === "admin") return ADMIN_KINDS.includes(kind) && level === "admin";
  return true;
}

/**
 * The secrets a permission change newly allows the entry (§34.5), sorted: what the approver delivers after a widening
 * `change` (`grantDelivery`). Empty for a narrowing or a change that adds nothing deliverable.
 */
export function widenedSecrets(kind: string, before: readonly string[], after: readonly string[]): EnrolSecretName[] {
  const had = new Set(enrolSecretsAllowed(kind, before));
  return enrolSecretsAllowed(kind, after).filter((n) => !had.has(n));
}
