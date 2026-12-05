// Revocation as a `change` (pq-suites.md §33.1 R2, O-1, O-11; Q01 P28). Port of packages/protocol/src/revocation.ts;
// packages/protocol/test-vectors/revocation pins both. The recovery window keeps a byte-identical copy (its lib/).
//
//   credentialEdit        the next `credentials` of a revoke / permissions / label change (signed by an admin
//                         credential: a browser never holds `admin`, so it asks the recovery window or an admin phone)
//   revocationReport      what the credential was delivered and what ends each copy; the UMK-rotation advice
//   unattendedRedeposits  the servers whose unattended lease a credential re-deposits (O-11)
//   permissionAllowed     the §28.4 kind limits an admin's widening stays within (P28 follow-up)
//   widenedSecrets        the §34.5 secrets a permission change newly allows (what the approver delivers)

import { parsePermission } from "./authState.js";
import { enrolSecretsAllowed } from "./enrolmentV3.js";

export class RevocationError extends Error {
  constructor(code) {
    super(code);
    this.name = "RevocationError";
    this.code = code;
  }
}

const utf16Less = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** `edit` = { type: "revoke" | "permissions" | "label", credId, permissions?, label? (hex or null) }. */
export function credentialEdit(credentials, edit) {
  const target = credentials.find((c) => c.id === edit.credId);
  if (!target) throw new RevocationError("signer-unknown");
  let next;
  if (edit.type === "revoke") next = credentials.filter((c) => c.id !== edit.credId).map((c) => ({ ...c }));
  else if (edit.type === "permissions") {
    const perms = [...new Set(edit.permissions ?? [])].sort(utf16Less);
    if (perms.length === 0 || perms.some((p) => !parsePermission(p))) throw new RevocationError("bad-encoding");
    next = credentials.map((c) => (c.id === edit.credId ? { ...c, permissions: perms } : { ...c }));
  } else if (edit.type === "label") {
    if (edit.label !== null && !/^(?:[0-9a-f]{2})+$/.test(edit.label ?? "")) throw new RevocationError("bad-encoding");
    next = credentials.map((c) => {
      if (c.id !== edit.credId) return { ...c };
      const { label: _old, ...rest } = c;
      return edit.label === null ? rest : { ...rest, label: edit.label };
    });
  } else throw new RevocationError("bad-encoding");
  if (!next.some((c) => c.permissions.includes("admin"))) throw new RevocationError("no-admin-left");
  return next.sort((a, b) => utf16Less(a.id, b.id));
}

const USE_ITEMS = [
  ["use:apps", "visitor-root"],
  ["use:directory", "directory-key"],
  ["use:household", "household-key"],
  ["use:calls", "thread-seed-root"],
  ["use:vault", "vault-root"],
];

export function heldUmk(entry) {
  return entry.permissions.includes("admin") && (entry.kind === "phone" || entry.kind === "key-surface");
}

/** `{ rotation: "required" | "recommended" | "offered" | "none", items: [{ item, action }] }`. */
export function revocationReport(entry, { compromise = false } = {}) {
  const items = [];
  const umk = heldUmk(entry);
  if (umk) items.push({ item: "umk", action: "umk-rotate" }, { item: "srk", action: "umk-rotate" });
  const delivers = entry.kind !== "watch" && entry.kind !== "share";
  if (delivers) for (const [perm, item] of USE_ITEMS) if (umk || entry.permissions.includes(perm)) items.push({ item, action: "umk-rotate" });
  if (delivers && (umk || entry.permissions.includes("wallet"))) items.push({ item: "wallet-key", action: "wallet-reissue" });
  const names = entry.permissions.map((p) => parsePermission(p)?.name);
  if (names.some((n) => n === "unlock" || n === "lease")) items.push({ item: "unlock-wraps", action: "automatic" });
  if (names.includes("backup-open")) items.push({ item: "backup-wraps", action: "later-backups-only" });
  let rotation = "none";
  if (umk) rotation = compromise === true || entry.custody === "software" ? "required" : "recommended";
  else if (items.some((i) => i.action === "umk-rotate")) rotation = compromise === true ? "recommended" : "offered";
  return { rotation, items };
}

export function unattendedRedeposits(body, credId, now) {
  const c = body.credentials.find((e) => e.id === credId);
  if (!c || (c.expiresAt !== undefined && now > c.expiresAt)) return [];
  return body.servers
    .filter((s) => s.unlockMode === "lease" && c.permissions.includes(`lease:${s.serverId}`))
    .map((s) => s.serverId)
    .sort(utf16Less);
}

export function revokedCredentials(prev, next) {
  const kept = new Set(next.credentials.map((c) => c.id));
  return prev.credentials.filter((c) => !kept.has(c.id)).map((c) => c.id).sort(utf16Less);
}

/** §28.4 kind limits for one permission of an entry of `kind` whose person has `level` (`servers`: a share's). */
export function permissionAllowed(kind, level, permission, servers = []) {
  const q = parsePermission(permission);
  if (!q) return false;
  if (kind === "share") {
    if (q.name === "unlock") return q.server !== "*" && servers.includes(q.server);
    return q.name === "order:apps" || q.name === "order:members" || q.name === "order:lifecycle";
  }
  if (kind === "watch") return q.name === "unlock";
  if (kind === "browser" && (q.name === "admin" || q.name === "restore-unlock")) return false;
  if (q.name === "admin") return (kind === "phone" || kind === "key-surface") && level === "admin";
  return true;
}

/** The secrets a permission change newly allows the entry (§34.5), sorted. */
export function widenedSecrets(kind, before, after) {
  const had = new Set(enrolSecretsAllowed(kind, before));
  return enrolSecretsAllowed(kind, after).filter((n) => !had.has(n));
}
