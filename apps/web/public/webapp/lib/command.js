// flagship/command/v1 signing in the browser (docs/architecture-v2/pq-suites.md §29): the canonical bytes, the payload
// hash and one browser credential's hybrid signature (§27.2, lib/pqSign.js). Port of packages/protocol/src/command.ts
// (commandCanonical, payloadHash, commandHash, signCommand); the deterministic outputs match
// packages/protocol/test-vectors/command-v1 byte for byte. The browser only signs: the box and .com verify.
// Clean cutover (§26.1): one version; an op outside the §29.5 table is refused before anything is signed.

import { canonicalJson, hexToBytes, sha256Hex } from "./voiciCore.js";
import { hybridSign } from "./pqSign.js";

import { tr } from "./i18n.js";
export const TAG_COMMAND_V1 = "flagship/command/v1";

const R = 600_000;
const D = 1_209_600_000;

/**
 * Per op: [target, permission as the §29.5 column names it, window ms, column F ("F", "-" or "com")]. The webapp reads
 * it to refuse an op its credential lacks before asking for anything, to pick the window, and to know whether the op
 * needs a fresh head receipt beside it; the box and .com decide. A test keeps it equal to
 * packages/protocol/src/commandOps.ts.
 */
export const COMMAND_OP_RULES = Object.freeze({
  "server.update": ["server", "order:lifecycle", D, "F"], "server.decommission": ["server", "order:lifecycle", D, "F"],
  "server.migrate": ["server", "order:lifecycle", D, "F"], "server.self-delete": ["account", "order:lifecycle", D, "F"],
  "server.order": ["account", "order:lifecycle", D, "F"], "server.power": ["server", "order:lifecycle", R, "F"],
  "server.backup-policy": ["server", "order:lifecycle", R, "F"], "server.backup-now": ["server", "order:lifecycle", R, "-"],
  "server.restore": ["server", "restore-to:<this sid>", R, "F"], "server.rescue": ["server", "admin", R, "-"], "server.offline-control": ["server", "admin", R, "-"], "com.migration-control": ["com", "order:lifecycle", R, "com"],
  "server.disk-backup-verified": ["server", "admin or restore-unlock", R, "F"],
  "server.umk-migrate": ["server", "admin", R, "F"], "server.reencrypt": ["server", "admin", R, "F"],
  "server.front-page": ["server", "order:apps", R, "F"], "server.journal-read": ["server", "admin", R, "F"],
  "debug.grant": ["server", "order:debug", R, "F"], "debug.revoke": ["server", "order:debug", R, "-"],
  "app.install": ["server", "order:apps", R, "F"], "app.uninstall": ["server", "order:apps", R, "F"],
  "app.env": ["server", "order:apps", R, "F"], "app.copy": ["server", "order:apps", R, "F"], "app.egress": ["server", "order:apps", R, "F"],
  "app.access-list": ["server", "order:apps", R, "F"], "app.api-key-create": ["server", "order:apps", R, "F"],
  "app.api-key-revoke": ["server", "order:apps", R, "-"], "app.db-write": ["server", "order:apps", R, "F"],
  "app.chat-approval": ["server", "order:apps", R, "F"], "app.gpu-approval": ["server", "order:apps", R, "F"],
  "members.invite": ["com", "order:members (rank member) / admin (higher)", R, "com"],
  "members.invite-withdraw": ["com", "order:members (own invites) / admin", R, "com"],
  "members.rank": ["server", "admin", R, "F"], "members.access-mode": ["server", "admin", R, "F"], "members.remove": ["server", "admin", R, "F"],
  "keys.swk-deliver": ["server", "admin", D, "F"], "keys.cgk-deliver": ["account", "admin", D, "F"],
  "share.update": ["server", "order:lifecycle (share credential)", R, "F"], "server.op-ack": ["server", "admin", R, "F"],
  "server.equivocation-ack": ["server", "admin", R, "-"],
  "com.read-token": ["com", "any unexpired credential", R, "com"], "com.server-create": ["com", "admin", R, "com"],
  "com.rck-register": ["com", "admin", R, "com"], "com.lock-clear": ["com", "admin", R, "com"], "com.voici-name": ["com", "order:apps", R, "com"],
  "com.recovery-totp": ["com", "admin", R, "com"], "com.assurance-connector": ["com", "admin", R, "com"],
  "com.lease-deposit": ["com", "lease:<server>", R, "com"], "com.unlock-wraps-read": ["com", "unlock:<server> or lease:<server>", R, "com"],
  "com.account-rename": ["com", "order:lifecycle", R, "com"], "wallet.reissue": ["com", "wallet", R, "com"],
  "com.op-ack": ["com", "admin", R, "com"], "com.profile-write": ["com", "order:lifecycle", R, "com"],
  "com.device-label": ["com", "use:directory", R, "com"], "com.push-token": ["com", "any unexpired credential", R, "com"],
});

/** The op names of the §29.5 table (the box and .com check each op's payload, permission and window). */
export const COMMAND_OPS = Object.freeze(Object.keys(COMMAND_OP_RULES));

/** The payload-conditional rows of column F: with `payload[field]` one of `values` the op is routine ("-"). */
const ROUTINE_WHEN = Object.freeze({
  "app.chat-approval": ["decision", ["deny", "revoke"]],
  "app.gpu-approval": ["decision", ["withdraw"]],
});

/** Does `op` with `payload` need a fresh head receipt for its verifier's head (§29.5 column F)? */
export function commandNeedsReceipt(op, payload = {}) {
  const rule = COMMAND_OP_RULES[op];
  if (!rule || rule[3] !== "F") return false;
  const r = ROUTINE_WHEN[op];
  return !(r && r[1].includes(payload?.[r[0]]));
}

/** The permissions of which the signer must hold one (as packages/protocol/src/command.ts); null = any credential. */
export function requiredPermissions(op, serverId, payload) {
  const rule = COMMAND_OP_RULES[op];
  if (!rule) fail("unsupported-version", `op=${JSON.stringify(op)}`);
  switch (op) {
    case "server.restore":
      return [`restore-to:${serverId}`];
    case "members.invite":
      return [payload?.rank === "member" ? "order:members" : "admin"];
    case "members.invite-withdraw":
      return ["order:members", "admin"];
    case "share.update":
      return ["order:lifecycle"];
    case "com.read-token":
    case "com.push-token":
      return null;
    case "com.lease-deposit":
      return [`lease:${payload?.server}`];
    case "com.unlock-wraps-read":
      return [`unlock:${payload?.server}`, `lease:${payload?.server}`];
    case "server.disk-backup-verified":
      return ["admin", "restore-unlock"];
    default:
      return [rule[1]];
  }
}

/** A granted list covers `needed` (exact, or `<name>:*` for a server-scoped permission). */
export function permissionMatches(granted, needed) {
  if (granted.includes(needed)) return true;
  const i = needed.indexOf(":");
  return i > 0 && /^[0-9a-f]{64}$/.test(needed.slice(i + 1)) && granted.includes(`${needed.slice(0, i)}:*`);
}

const enc = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function fail(code, got) {
  throw Object.assign(new Error(code), { code, ...(got !== undefined ? { got } : {}) });
}

/** SHA-256(canonicalJson(payload)), lowercase hex. */
export function payloadHash(payload) {
  return sha256Hex(enc.encode(canonicalJson(payload)));
}

/** The canonical bytes as text (§29.1). */
export function commandCanonical(cmd) {
  return [
    TAG_COMMAND_V1, cmd.op, cmd.accountId, cmd.serverId, cmd.signer, String(cmd.authVersion), cmd.stateHash,
    payloadHash(cmd.payload), cmd.nonce, String(cmd.issuedAt), String(cmd.expiresAt),
  ].join("|");
}

/** SHA-256(canonical bytes ‖ sig.ed ‖ sig.mldsa), the replay identity (§29.4). */
export function commandHash(cmd) {
  const c = enc.encode(commandCanonical(cmd));
  const ed = hexToBytes(cmd.sig.ed);
  const ml = hexToBytes(cmd.sig.mldsa);
  const all = new Uint8Array(c.length + ed.length + ml.length);
  all.set(c, 0);
  all.set(ed, c.length);
  all.set(ml, c.length + ed.length);
  return sha256Hex(all);
}

/** A fresh `opId` (§26.2, §29.4): u64be(intentAt) ‖ 8 random bytes; chosen once per intent, reused by its retries. */
export function commandOpId(intentAt, random8 = crypto.getRandomValues(new Uint8Array(8))) {
  if (!Number.isSafeInteger(intentAt) || intentAt < 0 || random8.length !== 8) fail("bad-encoding");
  const b = new Uint8Array(16);
  new DataView(b.buffer).setBigUint64(0, BigInt(intentAt));
  b.set(random8, 8);
  return hex(b);
}

/** opBinding = SHA-256(lp8("flagship/op-binding/v1") ‖ accountId(16) ‖ utf8(serverId) ‖ utf8(op) ‖ payloadHash(32)) (§29.4). */
export function opBinding(cmd) {
  const tag = enc.encode("flagship/op-binding/v1");
  const parts = [Uint8Array.of(tag.length), tag, hexToBytes(cmd.accountId), enc.encode(cmd.serverId), enc.encode(cmd.op), hexToBytes(payloadHash(cmd.payload))];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    all.set(p, o);
    o += p.length;
  }
  return sha256Hex(all);
}

/** A fresh 16-byte nonce (§26.2). */
export function commandNonce() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return hex(b);
}

/**
 * Signs `cmd` (every wire field but `sig`; `signer` is this credential's id) with the credential's two seeds, which
 * the caller unwrapped for this one action and wipes after. Returns the wire command with `sig`.
 */
export async function signCommand(cmd, edSeed, mldsaSeed, opts = {}) {
  if (cmd.v !== 1) fail("unsupported-version", `v=${JSON.stringify(cmd.v)}`);
  if (!COMMAND_OPS.includes(cmd.op)) fail("unsupported-version", `op=${JSON.stringify(cmd.op)}`);
  if (typeof cmd.payload?.opId !== "string") fail("bad-encoding", "opId");
  const sig = await hybridSign(edSeed, mldsaSeed, TAG_COMMAND_V1, enc.encode(commandCanonical(cmd)), opts);
  return { ...cmd, sig: { cred: cmd.signer, ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) } };
}
