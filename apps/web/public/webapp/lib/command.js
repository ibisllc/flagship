// flagship/command/v1 signing in the browser (docs/architecture-v2/pq-suites.md §29): the canonical bytes, the payload
// hash and one browser credential's hybrid signature (§27.2, lib/pqSign.js). Port of packages/protocol/src/command.ts
// (commandCanonical, payloadHash, commandHash, signCommand); the deterministic outputs match
// packages/protocol/test-vectors/command-v1 byte for byte. The browser only signs: the box and .com verify.
// Clean cutover (§26.1): one version; an op outside the §29.5 table is refused before anything is signed.

import { canonicalJson, hexToBytes, sha256Hex } from "./voiciCore.js";
import { hybridSign } from "./pqSign.js";

import { tr } from "./i18n.js";
export const TAG_COMMAND_V1 = "flagship/command/v1";

/** The op names of the §29.5 table (the box and .com check each op's payload, permission and window). */
export const COMMAND_OPS = Object.freeze([
  "server.update", "server.decommission", "server.migrate", "server.self-delete", "server.order", "server.power",
  "server.backup-policy", "server.backup-now", "server.restore", "server.rescue", "debug.grant", "debug.revoke",
  "app.install", "app.uninstall", "app.env", "app.copy", "app.egress", "app.access-list", "app.api-key-create",
  "app.api-key-revoke", "app.db-write", "app.chat-approval", "app.gpu-approval", "members.invite",
  "members.invite-withdraw", "members.rank", "members.access-mode", "members.remove", "keys.swk-deliver",
  "keys.cgk-deliver", "share.update", "recovery.cancel", "com.read-token", "com.server-create", "com.rck-register",
  "com.lock-clear", "com.voici-name", "com.recovery-totp", "com.assurance-connector", "com.lease-deposit",
  "com.unlock-wraps-read", "com.account-rename",
]);

const R = 600_000;
const D = 1_209_600_000;

/**
 * Per op: [target, permission as the §29.5 column names it, window ms]. The webapp reads it only to refuse an op its
 * credential lacks before asking for anything, and to pick the window; the box and .com decide. A test keeps it equal
 * to packages/protocol/src/commandOps.ts.
 */
export const COMMAND_OP_RULES = Object.freeze({
  "server.update": ["server", "order:lifecycle", D], "server.decommission": ["server", "order:lifecycle", D],
  "server.migrate": ["server", "order:lifecycle", D], "server.self-delete": ["account", "order:lifecycle", D],
  "server.order": ["account", "order:lifecycle", D], "server.power": ["server", "order:lifecycle", R],
  "server.backup-policy": ["server", "order:lifecycle", R], "server.backup-now": ["server", "order:lifecycle", R],
  "server.restore": ["server", "restore-to:<this sid>", R], "server.rescue": ["server", "order:lifecycle", R],
  "debug.grant": ["server", "order:debug", R], "debug.revoke": ["server", "order:debug", R],
  "app.install": ["server", "order:apps", R], "app.uninstall": ["server", "order:apps", R],
  "app.env": ["server", "order:apps", R], "app.copy": ["server", "order:apps", R], "app.egress": ["server", "order:apps", R],
  "app.access-list": ["server", "order:apps", R], "app.api-key-create": ["server", "order:apps", R],
  "app.api-key-revoke": ["server", "order:apps", R], "app.db-write": ["server", "order:apps", R],
  "app.chat-approval": ["server", "order:apps", R], "app.gpu-approval": ["server", "order:apps", R],
  "members.invite": ["com", "order:members (rank member) / admin (higher)", R],
  "members.invite-withdraw": ["com", "order:members (own invites) / admin", R],
  "members.rank": ["server", "admin", R], "members.access-mode": ["server", "admin", R], "members.remove": ["server", "admin", R],
  "keys.swk-deliver": ["server", "admin", D], "keys.cgk-deliver": ["account", "admin", D],
  "share.update": ["server", "order:lifecycle (share credential)", R], "recovery.cancel": ["com", "admin", R],
  "com.read-token": ["com", "any unexpired credential", R], "com.server-create": ["com", "admin", R],
  "com.rck-register": ["com", "admin", R], "com.lock-clear": ["com", "admin", R], "com.voici-name": ["com", "order:apps", R],
  "com.recovery-totp": ["com", "admin", R], "com.assurance-connector": ["com", "admin", R],
  "com.lease-deposit": ["com", "lease:<server>", R], "com.unlock-wraps-read": ["com", "unlock:<server>", R],
  "com.account-rename": ["com", "order:lifecycle", R],
});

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
      return null;
    case "com.lease-deposit":
      return [`lease:${payload?.server}`];
    case "com.unlock-wraps-read":
      return [`unlock:${payload?.server}`];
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
  const sig = await hybridSign(edSeed, mldsaSeed, TAG_COMMAND_V1, enc.encode(commandCanonical(cmd)), opts);
  return { ...cmd, sig: { cred: cmd.signer, ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) } };
}
