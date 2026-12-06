/**
 * The §29.5 op table as data (docs/architecture-v2/pq-suites.md §29.5 R2): targets, permissions, windows, payload
 * schemas, the F (freshness) column with its payload-conditional rows, which `com` ops are judged as sensitive, and
 * which ops a share credential may send. A leaf module (no imports from `command.ts` or `authState.ts`), so both read
 * sensitivity from one source. Every op carries `opId` (§29.4).
 */
export const TAG_COMMAND_V1 = "flagship/command/v1";
/** §26.2: allowed clock skew into the future. */
export const COMMAND_SKEW_MS = 300_000;
/** §29.5 windows: routine and deposited. */
export const COMMAND_WINDOW_R = 600_000;
export const COMMAND_WINDOW_D = 1_209_600_000;

export type CommandTarget = "server" | "account" | "com";

export type CommandField =
  | { t: "sid" | "ref" | "h32" | "id16" | "commit" | "uint" | "bool" | "dns-label" | "hex32b" | "push-key" | "hosts" | "sids" | "object" | "env-name" }
  | { t: "enum"; v: readonly string[] }
  | { t: "str"; max: number };

/**
 * §29.5 column F: `F` needs a fresh head receipt for the verifier's effective head (§26.7.3); `-` runs on the last
 * effective head; `com` is verified at `.com` against its own current head.
 */
export type CommandFreshClass = "F" | "-" | "com";

export interface CommandOpSpec {
  target: CommandTarget;
  /** The permission column as written in §29.5 (documentation; the checks are in `command.ts`). */
  permission: string;
  window: number;
  /** Payload fields (`opId` included); a key ending in `?` is optional. */
  payload: Readonly<Record<string, CommandField>>;
  /** §29.5 "Share credentials": a share credential may send it (on a covered server). */
  share: boolean;
  /** Column F. */
  fresh: CommandFreshClass;
  /** Sensitive (§28.4 R2): every `F` op, and the `com` ops the table marks as judged on `.com`'s head as sensitive. */
  sensitive: boolean;
  /** A payload-conditional row: with `payload[field]` one of `values` the op is `-` and not sensitive. */
  routineWhen?: { field: string; values: readonly string[] };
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
/** The actions of `server.offline-control` (docs/data-sovereignty.md "Offline control"). */
export const OFFLINE_ACTIONS = ["app-start", "app-stop", "app-restart", "server-restart", "server-shutdown"] as const;
/** The families whose operations each verifier keeps (§29.4): the box's (targets `server`, `account`) and `.com`'s. */
export const BOX_FAMILIES = ["app", "debug", "keys", "members", "server", "share"] as const;
export const COM_FAMILIES = ["com", "members", "wallet"] as const;
/** §29.4 R2: an admin's signed acknowledgement of one `unknown` operation (`opBinding` as listed), never a re-run. */
const opAck = (families: readonly string[]) => ({ family: { t: "enum", v: families } as CommandField, ackOpId: id16, ackBinding: h32 });

/** Ops a share credential never sends (§28.4 "co-manage, never destroy"); also every admin, debug, restore, lease op. */
const SHARE_DENIED = new Set(["server.decommission", "server.migrate", "server.self-delete", "server.order", "server.rescue", "server.offline-control", "server.restore", "com.migration-control"]);

type Extra = Partial<Pick<CommandOpSpec, "routineWhen">> & { sensitive?: boolean };

function op(target: CommandTarget, permission: string, window: number, fresh: CommandFreshClass, payload: Record<string, CommandField>, extra: Extra = {}): CommandOpSpec {
  if (target === "com" ? fresh !== "com" : fresh === "com") throw new Error("commandOps: a com op is judged at .com, every other op is F or -");
  const sensitive = fresh === "com" ? extra.sensitive === true : fresh === "F" || extra.sensitive === true;
  return {
    target, permission, window, payload: { ...payload, opId: id16 }, share: false, fresh, sensitive,
    ...(extra.routineWhen ? { routineWhen: extra.routineWhen } : {}),
  };
}

function shareAllowed(name: string, spec: CommandOpSpec): boolean {
  if (SHARE_DENIED.has(name)) return false;
  // §29.5 R2: a share holding `unlock:<id>` reads its own wrap for that covered server (§30.2).
  return /^order:(apps|members|lifecycle)/.test(spec.permission) || name === "com.read-token" || name === "com.unlock-wraps-read";
}

const UPDATE = { release: commit, from: commit, endorsementDigest: h32 };
const HOST_LISTS = { ref, allow: hosts, deny: hosts };

/** §29.5, the normative op table, as data. */
const TABLE: Record<string, CommandOpSpec> = {
  "server.update": op("server", "order:lifecycle", D, "F", UPDATE),
  "server.decommission": op("server", "order:lifecycle", D, "F", { mode: { t: "enum", v: ["wipe-now", "after-migrate"] }, "successor?": sid }),
  "server.migrate": op("server", "order:lifecycle", D, "F", { target: sid }),
  "server.self-delete": op("account", "order:lifecycle", D, "F", { reason: { t: "enum", v: ["account-delete"] } }),
  "server.order": op("account", "order:lifecycle", D, "F", { order: { t: "sids" } }),
  "server.power": op("server", "order:lifecycle", R, "F", { action: { t: "enum", v: ["restart", "power-off", "shut-down"] } }),
  "server.backup-policy": op("server", "order:lifecycle", R, "F", { policy: { t: "enum", v: ["phone", "peer", "cluster", "none"] }, limitBytes: uint, vault: { t: "bool" } }),
  "server.backup-now": op("server", "order:lifecycle", R, "-", {}),
  // P29c: `bytes` is the data file's exact size (what the create-time `server-restore` order carried beside its SHA-256),
  // so the box that waits for the backup knows how much to take and accepts that file and no other. `into` says whether the
  // box is a new server made to take a whole server's backup (it waits, and refuses if it already has apps) or a running
  // one a restore-merge plan (§31.4) restores apps into (it only authorizes the key envelope, once).
  "server.restore": op("server", "restore-to:<this sid>", R, "F", { archiveId: id16, archiveDigest: h32, bytes: uint, keyEnvelopeDigest: h32, into: { t: "enum", v: ["new-server", "running-server"] } }),
  // §29.5 R2 (P29c, owner 2026-12-05): rescue is for when `.com` is gone, so it runs on the box's last confirmed head with
  // no fresh receipt (`-`, but sensitive), from an admin device, on the local network. `helloDigest` binds it to one
  // box hello (one connection, one certificate, one nonce).
  "server.rescue": op("server", "admin", R, "-", { helloDigest: h32 }, { sensitive: true }),
  // The basic offline controls of an open rescue session: each action is its own command, bound to that session's hello.
  "server.offline-control": op("server", "admin", R, "-", { helloDigest: h32, action: { t: "enum", v: OFFLINE_ACTIONS }, target: { t: "str", max: 253 } }, { sensitive: true }),
  "server.disk-backup-verified": op("server", "admin or restore-unlock", R, "F", { keyslotGen: uint, manifestDigest: h32 }),
  // §33.2 step 4 (P27): start or resume this server's part of a UMK rotation; `keyDigest` binds the sealed current disk
  // passphrase riding beside the command (opened by keyd only in its fixed shape).
  "server.umk-migrate": op("server", "admin", R, "F", { migrationId: id16, toEpoch: uint, compromise: { t: "bool" }, keyDigest: h32 }),
  // §33.4 (O-3): start, or decline, the full re-encryption after a compromise rotation's keyslot change.
  "server.reencrypt": op("server", "admin", R, "F", { migrationId: id16, action: { t: "enum", v: ["start", "decline"] } }),
  // P30 (owner decision recorded in pq-suites §29.5 "P30 as built"): the server's front page (which app answers at the
  // server's own address) and a read of one unit's log lines are owner commands too.
  "server.front-page": op("server", "order:apps", R, "F", { label: { t: "str", max: 63 } }),
  "server.journal-read": op("server", "admin", R, "F", { unit: { t: "str", max: 64 }, lines: uint }),
  "debug.grant": op("server", "order:debug", R, "F", { sshPublicKey: { t: "str", max: 1024 }, endsAt: uint }),
  "debug.revoke": op("server", "order:debug", R, "-", { grantId: id16 }),
  "app.install": op("server", "order:apps", R, "F", { ref, manifestDigest: h32 }),
  "app.uninstall": op("server", "order:apps", R, "F", { ref }),
  "app.env": op("server", "order:apps", R, "F", { ref, name: { t: "env-name" }, change: { t: "enum", v: ["set", "unset"] }, "valueHash?": h32 }),
  "app.copy": op("server", "order:apps", R, "F", { ref, source: sid }),
  "app.egress": op("server", "order:apps", R, "F", HOST_LISTS),
  "app.access-list": op("server", "order:apps", R, "F", { ...HOST_LISTS, "listDigest?": h32 }),
  "app.api-key-create": op("server", "order:apps", R, "F", { ref, keyId: id16, scope: { t: "enum", v: ["read", "write"] }, "label?": { t: "str", max: 256 }, "expiresAt?": uint }),
  "app.api-key-revoke": op("server", "order:apps", R, "-", { ref, keyId: id16 }),
  "app.db-write": op("server", "order:apps", R, "F", { ref, statementDigest: h32, store: { t: "str", max: 64 } }),
  "app.chat-approval": op("server", "order:apps", R, "F", { ref, sender: h32, decision: { t: "enum", v: ["allow", "always", "deny", "revoke"] } }, {
    routineWhen: { field: "decision", values: ["deny", "revoke"] },
  }),
  "app.gpu-approval": op("server", "order:apps", R, "F", { ref, device: { t: "str", max: 64 }, decision: { t: "enum", v: ["allow", "withdraw"] } }, {
    routineWhen: { field: "decision", values: ["withdraw"] },
  }),
  "members.invite": op("com", "order:members (rank member) / admin (higher)", R, "com", { ref, server: sid, inviteId: id16, rank: { t: "enum", v: RANKS }, bundleDigest: h32 }, {
    sensitive: true,
    routineWhen: { field: "rank", values: ["member"] },
  }),
  "members.invite-withdraw": op("com", "order:members (own invites) / admin", R, "com", { ref, inviteId: id16 }),
  // P30: `target` is the rank target string of the app's access page (`device:<pub>`, `share:<id>`, `aid:<hex>`,
  // `invite:<id>`, `grant:<invite>:<aid>`, appAccessOrders.ts `parseAppRankTarget`), not only a bare digest.
  "members.rank": op("server", "admin", R, "F", { ref, target: { t: "str", max: 200 }, rank: { t: "enum", v: [...RANKS, "refused"] } }),
  "members.access-mode": op("server", "admin", R, "F", { ref, mode: { t: "enum", v: ["open", "members"] } }),
  "members.remove": op("server", "admin", R, "F", { ref, target: h32 }),
  "keys.swk-deliver": op("server", "admin", D, "F", { sealedDigest: h32, epoch: uint }),
  "keys.cgk-deliver": op("account", "admin", D, "F", { sealedDigest: h32, epoch: uint }),
  "share.update": op("server", "order:lifecycle (share credential)", R, "F", UPDATE),
  "server.op-ack": op("server", "admin", R, "F", opAck(BOX_FAMILIES)),
  // §26.7.2 R2 (Q01 P25): an admin, on a device that re-verified the chain from genesis to `headHash`, clears one held
  // equivocation proof. Sensitive and audited, but column `-`: a held proof makes every `F` op answer `equivocation`,
  // so the way out cannot need freshness. The box clears it only while its own head is `headVersion`/`headHash`.
  "server.equivocation-ack": op("server", "admin", R, "-", { proofId: h32, headVersion: uint, headHash: h32 }, { sensitive: true }),
  // P29c: the two admin controls of a migration session at `.com` (`confirm-ready`: the new server holds everything;
  // `abort`: the old server stays). Judged on `.com`'s head like every `com` op; the session is `.com`'s own state.
  "com.migration-control": op("com", "order:lifecycle", R, "com", { server: sid, action: { t: "enum", v: ["confirm-ready", "abort"] } }, { sensitive: true }),
  "com.read-token": op("com", "any unexpired credential", R, "com", { scope: { t: "enum", v: ["account"] } }),
  "com.server-create": op("com", "admin", R, "com", { name: { t: "dns-label" }, authCodeDigest: h32 }, { sensitive: true }),
  "com.rck-register": op("com", "admin", R, "com", { server: sid, rckPub: { t: "hex32b" } }, { sensitive: true }),
  "com.lock-clear": op("com", "admin", R, "com", { reason: { t: "str", max: 64 } }, { sensitive: true }),
  "com.voici-name": op("com", "order:apps", R, "com", { name: { t: "str", max: 63 }, change: { t: "enum", v: ["claim", "release", "dibs-start", "dibs-verify"] }, ref, "claimNonce?": h32 }),
  "com.recovery-totp": op("com", "admin", R, "com", { enabled: { t: "bool" }, "secretDigest?": h32 }, { sensitive: true }),
  "com.assurance-connector": op("com", "admin", R, "com", { scope: { t: "object" } }, { sensitive: true }),
  "com.lease-deposit": op("com", "lease:<server>", R, "com", { server: sid, leaseId: id16, sealedDigest: h32, expiresAt: uint, maxUses: uint }),
  "com.unlock-wraps-read": op("com", "unlock:<server> or lease:<server>", R, "com", { server: sid }),
  // Owner (2026-12-05): the paid rename stays `order:lifecycle` and sensitive, judged on `.com`'s current head.
  "com.account-rename": op("com", "order:lifecycle", R, "com", { from: { t: "str", max: 63 }, to: { t: "str", max: 63 } }, { sensitive: true }),
  // Q01 P15: the account's display name (sealed under the directory key's profile key), as sensitive as a rename.
  "com.profile-write": op("com", "order:lifecycle", R, "com", { revision: uint, keyVersion: uint, profileDigest: h32 }, { sensitive: true }),
  // Q01 P15: a credential keeps its own sealed device name (§28.1.1) at .com; the entry's label, if any, wins.
  "com.device-label": op("com", "use:directory", R, "com", { labelDigest: h32 }),
  // Q01 P15: a credential registers or drops its own push token (any unexpired credential, for itself only).
  "com.push-token": op("com", "any unexpired credential", R, "com", {
    change: { t: "enum", v: ["register", "revoke"] },
    platform: { t: "enum", v: ["apns", "fcm", "webpush", "unifiedpush"] },
    tokenDigest: h32,
    "pushKey?": { t: "push-key" },
  }),
  "wallet.reissue": op("com", "wallet", R, "com", { nullifierSetDigest: h32, blindedDigest: h32 }),
  "com.op-ack": op("com", "admin", R, "com", opAck(COM_FAMILIES), { sensitive: true }),
};
for (const [name, spec] of Object.entries(TABLE)) spec.share = shareAllowed(name, spec);
for (const [want, targets] of [[BOX_FAMILIES, ["server", "account"]], [COM_FAMILIES, ["com"]]] as const) {
  const got = [...new Set(Object.entries(TABLE).filter(([, s]) => (targets as readonly string[]).includes(s.target)).map(([n]) => n.slice(0, n.indexOf("."))))].sort();
  if (got.join() !== want.join()) throw new Error(`commandOps: the op-ack families must be ${got.join()}`);
}
export const OPS: Readonly<Record<string, CommandOpSpec>> = Object.freeze(TABLE);

function routine(spec: CommandOpSpec, payload: Record<string, unknown>): boolean {
  const r = spec.routineWhen;
  return r !== undefined && typeof payload[r.field] === "string" && r.values.includes(payload[r.field] as string);
}

/** Column F for this op and payload (the payload-conditional rows applied); an unknown op is `-`. */
export function commandFreshClass(opName: string, payload: Record<string, unknown>): CommandFreshClass {
  const spec = Object.prototype.hasOwnProperty.call(OPS, opName) ? OPS[opName] : undefined;
  if (!spec) return "-";
  if (spec.fresh === "F" && routine(spec, payload)) return "-";
  return spec.fresh;
}

/** §28.4 R2 "Sensitive operation": `F` (payload rows applied), or a `com` op the table judges as sensitive. */
export function commandIsSensitive(opName: string, payload: Record<string, unknown>): boolean {
  const spec = Object.prototype.hasOwnProperty.call(OPS, opName) ? OPS[opName] : undefined;
  return spec !== undefined && spec.sensitive && !routine(spec, payload);
}

/**
 * The servers an op's payload names besides its target (§29.3 step 6 R2): each must be a server of the effective
 * head, so a command cannot point an account's server at a foreign one. `com.rck-register` is not listed: it names
 * the server being registered, which joins the state only afterwards.
 */
export function commandPayloadServers(opName: string, payload: Record<string, unknown>): string[] {
  const one = (k: string): string[] => (typeof payload[k] === "string" ? [payload[k] as string] : []);
  switch (opName) {
    case "app.copy":
      return one("source");
    case "server.decommission":
      return one("successor");
    case "server.migrate":
      return one("target");
    case "com.migration-control":
      return one("server");
    case "server.order":
      return Array.isArray(payload.order) ? payload.order.filter((x): x is string => typeof x === "string") : [];
    case "members.invite":
    case "com.lease-deposit":
    case "com.unlock-wraps-read":
      return one("server");
    default:
      return [];
  }
}

/** The family of an op: the part before the first `.` (§29.1). */
export function commandFamily(opName: string): string {
  return opName.slice(0, opName.indexOf("."));
}
