/**
 * `flagship/command/v1` (docs/architecture-v2/pq-suites.md §29): the one signed form of every owner order in 0.5.
 * One credential signs it hybrid (§27.2); the box (`server-daemon/src/commandGate.ts`) and `.com`
 * (`control-plane/src/commandGate.ts`) verify it in the §29.3 order and execute each operation (`opId`) at most once
 * (§29.4 R2, `commandReplay.ts`). Clean cutover (§26.1): there is no other version and no legacy order form here.
 * Vectors: `test-vectors/command-v1/` (generator `scripts/q01-vectors/command-v1.mjs`).
 */
import { sha256 } from "@noble/hashes/sha256";
import { canonicalJson, hexToBytes, isLowerHex } from "./webEnvelope.js";
import { hybridSign } from "./pqHybrid.js";
import { verifyCredentialSignature } from "./credential.js";

export {
  TAG_COMMAND_V1, COMMAND_SKEW_MS, COMMAND_WINDOW_R, COMMAND_WINDOW_D, OPS, commandIsSensitive, commandFreshClass, commandFamily,
  commandPayloadServers, BOX_FAMILIES, COM_FAMILIES,
  type CommandTarget, type CommandField, type CommandOpSpec, type CommandFreshClass,
} from "./commandOps.js";
import { TAG_COMMAND_V1, COMMAND_SKEW_MS, OPS, commandIsSensitive, commandFreshClass, commandFamily, commandPayloadServers, type CommandField, type CommandFreshClass, type CommandOpSpec } from "./commandOps.js";

const SEVEN_DAYS = 604_800_000;
const MAX_TIME = Number.MAX_SAFE_INTEGER;
const enc = new TextEncoder();
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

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
  | "bad-public-key" | "permission-denied" | "auth-state-stale" | "equivocation" | "not-yet-valid" | "bad-window" | "expired";

const TAG_OP_BINDING = "flagship/op-binding/v1";

/** A fresh `opId` (§26.2): `u64be(intentAt) ‖ 8 random bytes`, chosen once per intent and reused by its retries. */
export function commandOpId(intentAt: number, random8?: Uint8Array): string {
  if (!Number.isSafeInteger(intentAt) || intentAt < 0) throw new Error("command: bad intent time");
  const r = random8 ?? crypto.getRandomValues(new Uint8Array(8));
  if (r.length !== 8) throw new Error("command: opId randomness is 8 bytes");
  const b = new Uint8Array(16);
  new DataView(b.buffer).setBigUint64(0, BigInt(intentAt));
  b.set(r, 8);
  return hex(b);
}

/** The intent time an `opId` carries (its first 8 bytes); above 2^53 − 1 it reads as `Infinity` (always expired). */
export function opIdIntentAt(opId: string): number {
  const b = hexToBytes(opId);
  const t = new DataView(b.buffer, b.byteOffset, b.byteLength).getBigUint64(0);
  return t > BigInt(Number.MAX_SAFE_INTEGER) ? Number.POSITIVE_INFINITY : Number(t);
}

/**
 * `opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(serverId or "*") ‖ utf8(op) ‖
 * payloadHash(32))` (§29.4): the operation an `opId` names. The payload (the `opId` in it) is covered whole, so a retry
 * repeats it exactly.
 */
export function opBinding(cmd: Pick<Command, "accountId" | "serverId" | "op" | "payload">): string {
  const tag = enc.encode(TAG_OP_BINDING);
  const parts = [Uint8Array.of(tag.length), tag, hexToBytes(cmd.accountId), enc.encode(cmd.serverId), enc.encode(cmd.op), hexToBytes(payloadHash(cmd.payload))];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    all.set(p, o);
    o += p.length;
  }
  return hex(sha256(all));
}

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
    case "push-key":
      return isLowerHex(v, 32) || isLowerHex(v, 1216);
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
  if (opName === "com.lease-deposit" && ((p.maxUses as number) < 1 || (p.maxUses as number) > 16)) return false;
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
    !isLowerHex(signer, 32) ||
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
  /** §27.1 custody label (disclosure only, R2: no rule reads it). */
  custody?: string;
  /** Kind `share`: the servers the share covers (§28.1). */
  servers?: readonly string[];
  expiresAt?: number;
}

/** The verifier's accepted head: the body fields the gate reads, and its §28.2 hash. */
export interface CommandHead {
  /** `servers`: the account's servers (§28.1); a server an op's payload names must be one of them (§29.3 step 6). */
  body: { accountId: string; version: number; credentials: readonly CommandCredentialEntry[]; servers: readonly { serverId: string }[] };
  stateHash: string;
}

/** §26.7.3 over the holder's verified receipts; `equivocation` while it holds an equivocation proof (§26.7.2). */
export type CommandFreshness = "fresh" | "needs-fetch" | "auth-state-stale" | "equivocation";

export interface CommandContext {
  head: CommandHead;
  /** The record store, keyed by recordHash (§28.2); the two signing keys are read. */
  records: Readonly<Record<string, { edPub: string; mldsaPub: string }>>;
  /** This box's serverId; `null` when the verifier is `.com`. */
  serverId: string | null;
  now: number;
  /**
   * §26.7.3 over the holder's verified head receipts for its effective head (P46 verifies them; `receiptFreshness`
   * is the rule); called only for ops whose column F is `F` (§29.3 step 8), never at `.com`.
   */
  freshness: (cmd: Command) => CommandFreshness;
}

export type CommandVerdict =
  | { ok: true; cmd: Command; spec: CommandOpSpec; family: string; sensitive: boolean; fresh: CommandFreshClass }
  | { ok: false; code: CommandRefusal; got?: string };

function permissionMatches(granted: readonly string[], needed: string): boolean {
  if (granted.includes(needed)) return true;
  const i = needed.indexOf(":");
  if (i > 0 && /^[0-9a-f]{64}$/.test(needed.slice(i + 1))) return granted.includes(`${needed.slice(0, i)}:*`);
  return false;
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
    case "com.push-token":
      return null;
    case "com.lease-deposit":
      return [`lease:${p.server as string}`];
    case "com.unlock-wraps-read":
      return [`unlock:${p.server as string}`, `lease:${p.server as string}`];
    case "server.disk-backup-verified":
      return ["admin", "restore-unlock"];
    default:
      return [spec.permission];
  }
}

function permissionOk(opName: string, spec: CommandOpSpec, cmd: Command, entry: CommandCredentialEntry, head: CommandHead): boolean {
  // §29.3 step 6 R2: a source, destination or listed server must belong to the account (the effective head's servers).
  const named = commandPayloadServers(opName, cmd.payload);
  if (named.length > 0) {
    const mine = new Set(head.body.servers.map((s) => s.serverId));
    if (!named.every((s) => mine.has(s))) return false;
  }
  if (opName === "share.update" && entry.kind !== "share") return false;
  if (entry.kind === "share") {
    // §29.3 step 6: the op must be open to shares and name a server in the entry's `servers` (§28.4).
    if (!spec.share) return false;
    const covered = new Set(entry.servers ?? []);
    const server = spec.target === "server" ? cmd.serverId : typeof cmd.payload.server === "string" ? cmd.payload.server : null;
    if (server === null) {
      if (opName !== "com.read-token") return false;
    } else if (!covered.has(server)) {
      return false;
    }
    // §29.3 step 6 R2: a copy also needs the share's coverage of the source server.
    if (opName === "app.copy" && !covered.has(cmd.payload.source as string)) return false;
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
  if (!permissionOk(opName, spec, cmd, entry, head)) return { ok: false, code: "permission-denied" };
  if (spec.target === "server") {
    if (isCom || cmd.serverId !== ctx.serverId) return { ok: false, code: "wrong-server" };
  } else {
    if (cmd.serverId !== "*") return { ok: false, code: "bad-encoding" };
    if ((spec.target === "com") !== isCom) return { ok: false, code: "wrong-server" };
  }
  const fresh = commandFreshClass(opName, cmd.payload);
  if (fresh === "F") {
    // §29.3 step 8: a valid receipt naming a newer version makes the holder fetch (`auth-state-unknown` → refresh).
    const f = ctx.freshness(cmd);
    if (f === "needs-fetch") return { ok: false, code: "auth-state-unknown" };
    if (f === "equivocation") return { ok: false, code: "equivocation" };
    if (f !== "fresh") return { ok: false, code: "auth-state-stale" };
  }
  if (cmd.issuedAt > ctx.now + COMMAND_SKEW_MS) return { ok: false, code: "not-yet-valid" };
  if (cmd.expiresAt <= cmd.issuedAt || cmd.expiresAt - cmd.issuedAt > spec.window) return { ok: false, code: "bad-window" };
  if (ctx.now > cmd.expiresAt) return { ok: false, code: "expired" };
  return { ok: true, cmd, spec, family: commandFamily(opName), sensitive: commandIsSensitive(opName, cmd.payload), fresh };
}

/** §26.6.3: `"ok"` or the refusal code. */
export function verifyCommand(input: unknown, ctx: CommandContext): "ok" | CommandRefusal {
  const v = commandVerdict(input, ctx);
  return v.ok ? "ok" : v.code;
}
