/**
 * The §29.5 op table as data (docs/architecture-v2/pq-suites.md §29.5): targets, permissions, windows, payload
 * schemas, the Sens. column, which ops a share credential may send, and signer rules. A leaf module (no imports
 * from `command.ts` or `authState.ts`), so both read sensitivity from one source.
 */
export const TAG_COMMAND_V1 = "flagship/command/v1";
/** §26.2: allowed clock skew into the future. */
export const COMMAND_SKEW_MS = 300_000;
/** §29.5 windows: routine and deposited. */
export const COMMAND_WINDOW_R = 600_000;
export const COMMAND_WINDOW_D = 1_209_600_000;


export type CommandTarget = "server" | "account" | "com";

export type CommandField =
  | { t: "sid" | "ref" | "h32" | "id16" | "commit" | "uint" | "bool" | "dns-label" | "hex32b" | "hosts" | "sids" | "object" | "env-name" }
  | { t: "enum"; v: readonly string[] }
  | { t: "str"; max: number };

export interface CommandOpSpec {
  target: CommandTarget;
  /** The permission column as written in §29.5 (documentation; the checks are `permissions` below). */
  permission: string;
  window: number;
  /** Payload fields; a key ending in `?` is optional. */
  payload: Readonly<Record<string, CommandField>>;
  /** The op carries `opId` and is deduplicated on it (§29.4). */
  opId: boolean;
  /** §29.5 "Share credentials": a share credential may send it (on a covered server). */
  share: boolean;
  /** An extra rule on the signer's entry and record (§28.4 `canCancelRecovery`). */
  signerRule?: "can-cancel-recovery";
}

const sid: CommandField = { t: "sid" };
const ref: CommandField = { t: "ref" };
const h32: CommandField = { t: "h32" };
const id16: CommandField = { t: "id16" };
const commit: CommandField = { t: "commit" };
const uint: CommandField = { t: "uint" };
const hosts: CommandField = { t: "hosts" };
const R = COMMAND_WINDOW_R;
const D = COMMAND_WINDOW_D;
const RANKS = ["member", "manager", "master"] as const;

/** Ops a share credential never sends (§28.4 "co-manage, never destroy"); also every admin, debug, restore, lease, unlock op. */
const SHARE_DENIED = new Set(["server.decommission", "server.migrate", "server.self-delete", "server.order", "server.rescue", "server.restore"]);

function op(target: CommandTarget, permission: string, window: number, payload: Record<string, CommandField>, extra: Partial<Pick<CommandOpSpec, "signerRule">> = {}): CommandOpSpec {
  return { target, permission, window, payload, opId: "opId" in payload, share: false, ...extra };
}

function shareAllowed(name: string, spec: CommandOpSpec): boolean {
  if (SHARE_DENIED.has(name)) return false;
  return /^order:(apps|members|lifecycle)/.test(spec.permission) || name === "com.read-token";
}

/** §29.5, the normative op table, as data. */
const TABLE: Record<string, CommandOpSpec> = {
  "server.update": op("server", "order:lifecycle", D, { release: commit, from: commit, endorsementDigest: h32 }),
  "server.decommission": op("server", "order:lifecycle", D, { mode: { t: "enum", v: ["wipe-now", "after-migrate"] }, "successor?": sid }),
  "server.migrate": op("server", "order:lifecycle", D, { target: sid, opId: id16 }),
  "server.self-delete": op("account", "order:lifecycle", D, { reason: { t: "enum", v: ["account-delete"] } }),
  "server.order": op("account", "order:lifecycle", D, { order: { t: "sids" } }),
  "server.power": op("server", "order:lifecycle", R, { action: { t: "enum", v: ["restart", "power-off", "shut-down"] } }),
  "server.backup-policy": op("server", "order:lifecycle", R, { policy: { t: "enum", v: ["phone", "peer", "none"] }, limitBytes: uint }),
  "server.backup-now": op("server", "order:lifecycle", R, { opId: id16 }),
  "server.restore": op("server", "restore-to:<this sid>", R, { archiveId: id16, archiveDigest: h32, opId: id16 }),
  "server.rescue": op("server", "order:lifecycle", R, { rescueKeyId: h32 }),
  "debug.grant": op("server", "order:debug", R, { sshPublicKey: { t: "str", max: 1024 }, endsAt: uint, opId: id16 }),
  "debug.revoke": op("server", "order:debug", R, { grantId: id16 }),
  "app.install": op("server", "order:apps", R, { ref, manifestDigest: h32, opId: id16 }),
  "app.uninstall": op("server", "order:apps", R, { ref }),
  "app.env": op("server", "order:apps", R, { ref, name: { t: "env-name" }, change: { t: "enum", v: ["set", "unset"] }, "valueHash?": h32 }),
  "app.copy": op("server", "order:apps", R, { ref, source: sid, opId: id16 }),
  "app.egress": op("server", "order:apps", R, { ref, allow: hosts, deny: hosts }),
  "app.access-list": op("server", "order:apps", R, { ref, allow: hosts, deny: hosts }),
  "app.api-key-create": op("server", "order:apps", R, { ref, keyId: id16, scope: { t: "enum", v: ["read", "write"] } }),
  "app.api-key-revoke": op("server", "order:apps", R, { ref, keyId: id16 }),
  "app.db-write": op("server", "order:apps", R, { ref, statementDigest: h32, opId: id16 }),
  "app.chat-approval": op("server", "order:apps", R, { ref, sender: h32, decision: { t: "enum", v: ["allow", "always", "deny", "revoke"] } }),
  "app.gpu-approval": op("server", "order:apps", R, { ref, device: { t: "str", max: 64 }, decision: { t: "enum", v: ["allow", "withdraw"] } }),
  "members.invite": op("com", "order:members (rank member) / admin (higher)", R, { ref, server: sid, inviteId: id16, rank: { t: "enum", v: RANKS }, bundleDigest: h32 }),
  "members.invite-withdraw": op("com", "order:members (own invites) / admin", R, { ref, inviteId: id16 }),
  "members.rank": op("server", "admin", R, { ref, target: h32, rank: { t: "enum", v: [...RANKS, "refused"] } }),
  "members.access-mode": op("server", "admin", R, { ref, mode: { t: "enum", v: ["open", "members"] } }),
  "members.remove": op("server", "admin", R, { ref, target: h32 }),
  "keys.swk-deliver": op("server", "admin", D, { sealedDigest: h32, epoch: uint }),
  "keys.cgk-deliver": op("account", "admin", D, { sealedDigest: h32, epoch: uint }),
  "share.update": op("server", "order:lifecycle (share credential)", R, { release: commit, from: commit, endorsementDigest: h32 }),
  "recovery.cancel": op("com", "admin", R, { proposalHash: h32 }, { signerRule: "can-cancel-recovery" }),
  "com.read-token": op("com", "any unexpired credential", R, { scope: { t: "enum", v: ["account"] } }),
  "com.server-create": op("com", "admin", R, { name: { t: "dns-label" }, authCodeDigest: h32, opId: id16 }),
  "com.rck-register": op("com", "admin", R, { server: sid, rckPub: { t: "hex32b" } }),
  "com.lock-clear": op("com", "admin", R, { reason: { t: "str", max: 64 } }),
  "com.voici-name": op("com", "order:apps", R, { name: { t: "str", max: 63 }, change: { t: "enum", v: ["claim", "release"] }, ref }),
  "com.recovery-totp": op("com", "admin", R, { enabled: { t: "bool" }, "secretDigest?": h32 }),
  "com.assurance-connector": op("com", "admin", R, { scope: { t: "object" } }),
  "com.lease-deposit": op("com", "lease:<server>", R, { server: sid, leaseId: id16, sealedDigest: h32, expiresAt: uint, maxUses: uint }),
  "com.unlock-wraps-read": op("com", "unlock:<server>", R, { server: sid }),
  "com.account-rename": op("com", "order:lifecycle", R, { from: { t: "str", max: 63 }, to: { t: "str", max: 63 }, opId: id16 }),
};
for (const [name, spec] of Object.entries(TABLE)) spec.share = shareAllowed(name, spec);
export const OPS: Readonly<Record<string, CommandOpSpec>> = Object.freeze(TABLE);

/** Sensitive ops (§29.5 "Sens." column; `members.invite` above Member is sensitive, `server.backup-now` is not). */
const SENSITIVE = new Set([
  "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
  "server.backup-policy", "server.restore", "server.rescue", "debug.grant", "debug.revoke", "members.rank",
  "members.access-mode", "members.remove", "keys.swk-deliver", "keys.cgk-deliver", "share.update", "recovery.cancel",
  "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp", "com.assurance-connector",
  "com.account-rename",
]);

export function commandIsSensitive(opName: string, payload: Record<string, unknown>): boolean {
  if (opName === "members.invite") return payload.rank !== "member";
  return SENSITIVE.has(opName);
}

/** The family of an op: the part before the first `.` (§29.1). */
export function commandFamily(opName: string): string {
  return opName.slice(0, opName.indexOf("."));
}


/**
 * Interim (P01R): R2 deletes the record's `uv` and makes recovery cancels factor-proved, never a credential (§28.4,
 * §32.6); P02R/P03R remove `recovery.cancel` and this rule. Until then: an admin entry of custody `hardware-wrapped`
 * or `hardware`. `record` is accepted and ignored so the callers keep their shape.
 */
export function canCancelRecovery(entry: { permissions: readonly string[]; custody?: string }, _record?: unknown): boolean {
  return entry.permissions.includes("admin") && (entry.custody === "hardware-wrapped" || entry.custody === "hardware");
}
