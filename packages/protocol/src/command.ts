/**
 * `flagship/command/v1` (docs/architecture-v2/pq-suites.md §29): the one signed form of every owner order in 0.5.
 * One credential signs it hybrid (§27.2); the box (`server-daemon/src/commandGate.ts`) and `.com`
 * (`control-plane/src/commandGate.ts`) verify it in the §29.3 order and run it at most once (§29.4,
 * `commandReplay.ts`). Clean cutover (§26.1): there is no other version and no legacy order form here.
 * Vectors: `test-vectors/command-v1/` (generator `scripts/q01-vectors/command-v1.mjs`).
 */
import { sha256 } from "@noble/hashes/sha256";
import { canonicalJson, hexToBytes, isLowerHex } from "./webEnvelope.js";
import { hybridSign } from "./pqHybrid.js";
import { verifyCredentialSignature } from "./credential.js";

export const TAG_COMMAND_V1 = "flagship/command/v1";
/** §26.2: allowed clock skew into the future. */
export const COMMAND_SKEW_MS = 300_000;
/** §29.5 windows: routine and deposited. */
export const COMMAND_WINDOW_R = 600_000;
export const COMMAND_WINDOW_D = 1_209_600_000;
const SEVEN_DAYS = 604_800_000;
const MAX_TIME = Number.MAX_SAFE_INTEGER;

const enc = new TextEncoder();
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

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

function op(target: CommandTarget, permission: string, window: number, payload: Record<string, CommandField>): CommandOpSpec {
  return { target, permission, window, payload, opId: "opId" in payload };
}

/** §29.5, the normative op table, as data. */
export const OPS: Readonly<Record<string, CommandOpSpec>> = Object.freeze({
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
  "recovery.cancel": op("account", "admin", D, { proposalHash: h32 }),
  "com.read-token": op("com", "any unexpired credential", R, { scope: { t: "enum", v: ["account"] } }),
  "com.server-create": op("com", "admin", R, { name: { t: "dns-label" }, authCodeDigest: h32, opId: id16 }),
  "com.rck-register": op("com", "admin", R, { server: sid, rckPub: { t: "hex32b" } }),
  "com.lock-clear": op("com", "admin", R, { reason: { t: "str", max: 64 } }),
  "com.voici-name": op("com", "order:apps", R, { name: { t: "str", max: 63 }, change: { t: "enum", v: ["claim", "release"] }, ref }),
  "com.recovery-totp": op("com", "admin", R, { enabled: { t: "bool" }, "secretDigest?": h32 }),
  "com.assurance-connector": op("com", "admin", R, { scope: { t: "object" } }),
  "com.lease-deposit": op("com", "lease:<server>", R, { server: sid, leaseId: id16, sealedDigest: h32, expiresAt: uint, maxUses: uint }),
  "com.unlock-wraps-read": op("com", "unlock:<server>", R, { server: sid }),
});

/** Sensitive ops (§29.5 "Sens." column; `members.invite` above Member is sensitive, `server.backup-now` is not). */
const SENSITIVE = new Set([
  "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
  "server.backup-policy", "server.restore", "server.rescue", "debug.grant", "debug.revoke", "members.rank",
  "members.access-mode", "members.remove", "keys.swk-deliver", "keys.cgk-deliver", "share.update", "recovery.cancel",
  "com.server-create", "com.rck-register", "com.lock-clear", "com.recovery-totp", "com.assurance-connector",
]);

export function commandIsSensitive(opName: string, payload: Record<string, unknown>): boolean {
  if (opName === "members.invite") return payload.rank !== "member";
  return SENSITIVE.has(opName);
}

/** The family of an op: the part before the first `.` (§29.1). */
export function commandFamily(opName: string): string {
  return opName.slice(0, opName.indexOf("."));
}

export interface CommandSig {
  cred: string;
  ed: string;
  mldsa: string;
}

export interface Command {
  v: 1;
  op: string;
  accountId: string;
  serverId: string;
  signer: string;
  authVersion: number;
  stateHash: string;
  payload: Record<string, unknown>;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
  sig?: CommandSig;
}

export type CommandUnsigned = Omit<Command, "sig">;

export type CommandRefusal =
  | "unsupported-version" | "bad-encoding" | "wrong-server" | "signer-stale-state" | "auth-state-unknown"
  | "auth-state-fork" | "signature-missing" | "signer-unknown" | "bad-signature" | "mixed-credential"
  | "bad-public-key" | "permission-denied" | "auth-state-stale" | "not-yet-valid" | "bad-window" | "expired";

/** `SHA-256(canonicalJson(payload))`, lowercase hex (§29.1). */
export function payloadHash(payload: Record<string, unknown>): string {
  return hex(sha256(enc.encode(canonicalJson(payload))));
}

/** The canonical bytes as text (§29.1). */
export function commandCanonical(cmd: CommandUnsigned): string {
  return [
    TAG_COMMAND_V1, cmd.op, cmd.accountId, cmd.serverId, cmd.signer, String(cmd.authVersion), cmd.stateHash,
    payloadHash(cmd.payload), cmd.nonce, String(cmd.issuedAt), String(cmd.expiresAt),
  ].join("|");
}

/** `SHA-256(canonical bytes ‖ sig.ed ‖ sig.mldsa)` (raw signature bytes), the replay store's identity (§29.4). */
export function commandHash(cmd: Command): string {
  const sig = cmd.sig;
  if (!sig) throw new Error("command: unsigned");
  const c = enc.encode(commandCanonical(cmd));
  const ed = hexToBytes(sig.ed);
  const ml = hexToBytes(sig.mldsa);
  const all = new Uint8Array(c.length + ed.length + ml.length);
  all.set(c, 0);
  all.set(ed, c.length);
  all.set(ml, c.length + ed.length);
  return hex(sha256(all));
}

/** Signs with one credential's seeds (`deterministic` only for vectors). The caller supplies `signer` = credId. */
export function signCommand(cmd: CommandUnsigned, edSeed: Uint8Array, mldsaSeed: Uint8Array, opts: { deterministic?: boolean } = {}): Command {
  const sk = new Uint8Array(64);
  sk.set(edSeed, 0);
  sk.set(mldsaSeed, 32);
  try {
    const s = hybridSign(sk, TAG_COMMAND_V1, enc.encode(commandCanonical(cmd)), opts);
    return { ...cmd, sig: { cred: cmd.signer, ed: hex(s.subarray(0, 64)), mldsa: hex(s.subarray(64)) } };
  } finally {
    sk.fill(0);
  }
}

// ── parsing (§29.3 steps 1 and 2) ────────────────────────────────────────────

const WIRE_KEYS = new Set(["v", "op", "accountId", "serverId", "signer", "authVersion", "stateHash", "payload", "nonce", "issuedAt", "expiresAt", "sig"]);
const REF_RE = /^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const HOST_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOST_RE = new RegExp(`^(?:\\*\\.)?${HOST_LABEL}(?:\\.${HOST_LABEL})+$`);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function isUint(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && !Object.is(v, -0);
}

function isHost(h: unknown): boolean {
  return typeof h === "string" && h.length <= 253 && HOST_RE.test(h) && !/^[0-9.]+$/.test(h.replace(/^\*\./, ""));
}

function sortedUnique(a: readonly string[]): boolean {
  for (let i = 1; i < a.length; i++) if (!(a[i - 1]! < a[i]!)) return false;
  return true;
}

function fieldOk(f: CommandField, v: unknown): boolean {
  switch (f.t) {
    case "sid":
      return isLowerHex(v, 32);
    case "h32":
      return isLowerHex(v, 32);
    case "id16":
      return isLowerHex(v, 16);
    case "hex32b":
      return isLowerHex(v, 32);
    case "commit":
      return typeof v === "string" && COMMIT_RE.test(v);
    case "ref":
      return typeof v === "string" && REF_RE.test(v);
    case "dns-label":
      return typeof v === "string" && DNS_LABEL_RE.test(v);
    case "env-name":
      return typeof v === "string" && ENV_RE.test(v);
    case "uint":
      return isUint(v);
    case "bool":
      return typeof v === "boolean";
    case "enum":
      return typeof v === "string" && f.v.includes(v);
    case "str":
      return typeof v === "string" && enc.encode(v).length <= f.max;
    case "hosts":
      return Array.isArray(v) && v.every(isHost) && sortedUnique(v as string[]);
    case "sids":
      return Array.isArray(v) && v.length > 0 && v.every((x) => isLowerHex(x, 32)) && new Set(v).size === v.length;
    case "object":
      return isPlainObject(v);
  }
}

function payloadOk(opName: string, spec: CommandOpSpec, p: unknown, issuedAt: number): boolean {
  if (!isPlainObject(p)) return false;
  const allowed = new Set<string>();
  for (const [k, f] of Object.entries(spec.payload)) {
    const optional = k.endsWith("?");
    const name = optional ? k.slice(0, -1) : k;
    allowed.add(name);
    if (!(name in p)) {
      if (!optional) return false;
      continue;
    }
    if (!fieldOk(f, p[name])) return false;
  }
  for (const k of Object.keys(p)) if (!allowed.has(k)) return false;
  if (opName === "app.env" && (p.change === "set") !== ("valueHash" in p)) return false;
  if (opName === "com.recovery-totp" && (p.enabled === true) !== ("secretDigest" in p)) return false;
  if (opName === "debug.grant" && (p.endsAt as number) > issuedAt + SEVEN_DAYS) return false;
  try {
    canonicalJson(p);
  } catch {
    return false;
  }
  return true;
}

export type CommandParse = { ok: true; cmd: Command; spec: CommandOpSpec } | { ok: false; code: "unsupported-version" | "bad-encoding"; got?: string };

/** §29.3 steps 1-2: version and op, then encoding, payload fields and `sig.cred = signer`. */
export function parseCommand(input: unknown): CommandParse {
  if (!isPlainObject(input)) return { ok: false, code: "bad-encoding" };
  if (input.v !== 1) return { ok: false, code: "unsupported-version", got: `v=${JSON.stringify(input.v) ?? "absent"}` };
  const opName = input.op;
  const spec = typeof opName === "string" && Object.prototype.hasOwnProperty.call(OPS, opName) ? OPS[opName] : undefined;
  if (!spec || typeof opName !== "string") return { ok: false, code: "unsupported-version", got: `op=${JSON.stringify(opName) ?? "absent"}` };
  for (const k of Object.keys(input)) if (!WIRE_KEYS.has(k)) return { ok: false, code: "bad-encoding" };
  const { accountId, serverId, signer, authVersion, stateHash, payload, nonce, issuedAt, expiresAt, sig } = input;
  if (
    !isLowerHex(accountId, 16) ||
    !(serverId === "*" || isLowerHex(serverId, 32)) ||
    !isLowerHex(signer, 16) ||
    !isUint(authVersion) || authVersion < 1 ||
    !isLowerHex(stateHash, 32) ||
    !isLowerHex(nonce, 16) ||
    !isUint(issuedAt) || issuedAt > MAX_TIME ||
    !isUint(expiresAt) || expiresAt > MAX_TIME
  ) {
    return { ok: false, code: "bad-encoding" };
  }
  if (!payloadOk(opName, spec, payload, issuedAt)) return { ok: false, code: "bad-encoding" };
  if (sig !== undefined) {
    if (!isPlainObject(sig) || sig.cred !== signer) return { ok: false, code: "bad-encoding" };
    for (const k of Object.keys(sig)) if (k !== "cred" && k !== "ed" && k !== "mldsa") return { ok: false, code: "bad-encoding" };
  }
  const cmd: Command = {
    v: 1, op: opName, accountId, serverId: serverId as string, signer, authVersion, stateHash,
    payload: payload as Record<string, unknown>, nonce, issuedAt, expiresAt,
    ...(sig !== undefined ? { sig: sig as unknown as CommandSig } : {}),
  };
  return { ok: true, cmd, spec };
}

// ── verification (§29.3 steps 3-9; step 10 is commandReplay.ts) ─────────────

/** The fields of a state's credential entry the gate reads (§28.1). */
export interface CommandCredentialEntry {
  id: string;
  kind: string;
  recordHash: string;
  permissions: readonly string[];
  expiresAt?: number;
}

/** The verifier's accepted head: the body fields the gate reads, and its §28.2 hash. */
export interface CommandHead {
  body: { accountId: string; version: number; credentials: readonly CommandCredentialEntry[] };
  stateHash: string;
}

export type CommandFreshness = "fresh" | "needs-fetch" | "auth-state-stale";

export interface CommandContext {
  head: CommandHead;
  /** The record store, keyed by recordHash (§28.2); only the two signing keys are read. */
  records: Readonly<Record<string, { edPub: string; mldsaPub: string }>>;
  /** This box's serverId; `null` when the verifier is `.com`. */
  serverId: string | null;
  now: number;
  /** §28.7 bound to the holder's checkpoints; called only for sensitive ops. */
  freshness: (cmd: Command) => CommandFreshness;
}

export type CommandVerdict =
  | { ok: true; cmd: Command; spec: CommandOpSpec; family: string; sensitive: boolean }
  | { ok: false; code: CommandRefusal; got?: string };

function permissionMatches(granted: readonly string[], needed: string): boolean {
  if (granted.includes(needed)) return true;
  const i = needed.indexOf(":");
  if (i > 0 && /^[0-9a-f]{64}$/.test(needed.slice(i + 1))) return granted.includes(`${needed.slice(0, i)}:*`);
  return false;
}

/** The servers a `share` credential covers: the serverIds its own permissions name (§28.4 kind limits). */
function shareServers(entry: CommandCredentialEntry): Set<string> {
  const out = new Set<string>();
  for (const p of entry.permissions) {
    const m = /^[a-z-]+:([0-9a-f]{64})$/.exec(p);
    if (m) out.add(m[1]!);
  }
  return out;
}

/** The alternatives of which the signer must hold one; `null` means any unexpired credential. */
function requiredPermissions(opName: string, spec: CommandOpSpec, cmd: Command): string[] | null {
  const p = cmd.payload;
  switch (opName) {
    case "server.restore":
      return [`restore-to:${cmd.serverId}`];
    case "members.invite":
      return [p.rank === "member" ? "order:members" : "admin"];
    case "members.invite-withdraw":
      return ["order:members", "admin"];
    case "share.update":
      return ["order:lifecycle"];
    case "com.read-token":
      return null;
    case "com.lease-deposit":
      return [`lease:${p.server as string}`];
    case "com.unlock-wraps-read":
      return [`unlock:${p.server as string}`];
    default:
      return [spec.permission];
  }
}

function permissionOk(opName: string, spec: CommandOpSpec, cmd: Command, entry: CommandCredentialEntry): boolean {
  if (opName === "share.update" && entry.kind !== "share") return false;
  if (entry.kind === "share") {
    const covered = shareServers(entry);
    const server = spec.target === "server" ? cmd.serverId : typeof cmd.payload.server === "string" ? cmd.payload.server : null;
    if (server === null) {
      if (opName !== "com.read-token") return false;
    } else if (!covered.has(server)) {
      return false;
    }
  }
  const need = requiredPermissions(opName, spec, cmd);
  return need === null || need.some((n) => permissionMatches(entry.permissions, n));
}

/** §29.3 steps 1-9 with the verdict's detail (the parsed command, its family and whether it is sensitive). */
export function commandVerdict(input: unknown, ctx: CommandContext): CommandVerdict {
  const parsed = parseCommand(input);
  if (!parsed.ok) return parsed.got !== undefined ? { ok: false, code: parsed.code, got: parsed.got } : { ok: false, code: parsed.code };
  const { cmd, spec } = parsed;
  const head = ctx.head;
  const isCom = ctx.serverId === null;
  if (cmd.accountId !== head.body.accountId) return { ok: false, code: isCom ? "bad-encoding" : "wrong-server" };
  if (cmd.authVersion < head.body.version) return { ok: false, code: "signer-stale-state" };
  if (cmd.authVersion > head.body.version) return { ok: false, code: "auth-state-unknown" };
  if (cmd.stateHash !== head.stateHash) return { ok: false, code: "auth-state-fork" };
  const sig = cmd.sig;
  if (!sig || typeof sig.ed !== "string" || sig.ed === "" || typeof sig.mldsa !== "string" || sig.mldsa === "") {
    return { ok: false, code: "signature-missing" };
  }
  const entry = head.body.credentials.find((c) => c.id === cmd.signer && (c.expiresAt === undefined || ctx.now <= c.expiresAt));
  const keys = entry ? ctx.records[entry.recordHash] : undefined;
  if (!entry || !keys) return { ok: false, code: "signer-unknown" };
  const s = verifyCredentialSignature(keys, TAG_COMMAND_V1, enc.encode(commandCanonical(cmd)), sig);
  if (s !== "ok") return { ok: false, code: s === "pop-bad-signature" || s === "kem-confirm-failed" || s === "unsupported-version" ? "bad-encoding" : s };
  const opName = cmd.op;
  if (!permissionOk(opName, spec, cmd, entry)) return { ok: false, code: "permission-denied" };
  if (spec.target === "server") {
    if (isCom || cmd.serverId !== ctx.serverId) return { ok: false, code: "wrong-server" };
  } else {
    if (cmd.serverId !== "*") return { ok: false, code: "bad-encoding" };
    if ((spec.target === "com") !== isCom) return { ok: false, code: "wrong-server" };
  }
  const sensitive = commandIsSensitive(opName, cmd.payload);
  if (sensitive) {
    const f = ctx.freshness(cmd);
    if (f === "needs-fetch") return { ok: false, code: "auth-state-unknown" };
    if (f !== "fresh") return { ok: false, code: "auth-state-stale" };
  }
  if (cmd.issuedAt > ctx.now + COMMAND_SKEW_MS) return { ok: false, code: "not-yet-valid" };
  if (cmd.expiresAt <= cmd.issuedAt || cmd.expiresAt - cmd.issuedAt > spec.window) return { ok: false, code: "bad-window" };
  if (ctx.now > cmd.expiresAt) return { ok: false, code: "expired" };
  return { ok: true, cmd, spec, family: commandFamily(opName), sensitive };
}

/** §26.6.3: `"ok"` or the refusal code. */
export function verifyCommand(input: unknown, ctx: CommandContext): "ok" | CommandRefusal {
  const v = commandVerdict(input, ctx);
  return v.ok ? "ok" : v.code;
}
