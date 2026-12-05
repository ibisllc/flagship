// flagship/command/v1 signing in the browser (docs/architecture-v2/pq-suites.md §29): the canonical bytes, the payload
// hash and one browser credential's hybrid signature (§27.2, lib/pqSign.js). Port of packages/protocol/src/command.ts
// (commandCanonical, payloadHash, commandHash, signCommand); the deterministic outputs match
// packages/protocol/test-vectors/command-v1 byte for byte. The browser only signs: the box and .com verify.
// Clean cutover (§26.1): one version; an op outside the §29.5 table is refused before anything is signed.

import { canonicalJson, hexToBytes, sha256Hex } from "./voiciCore.js";
import { hybridSign } from "./pqSign.js";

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
  "com.unlock-wraps-read",
]);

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
