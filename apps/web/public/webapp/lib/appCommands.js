// The owner's app and member orders as command v1 (docs/architecture-v2/pq-suites.md §29.5; Q01 P30): `app.install`,
// `app.uninstall`, `app.env`, `members.rank`, `members.access-mode`, `members.remove`, `members.invite-withdraw`. The browser signs with the
// session's credential and hands the command straight to the box (`POST /api/commands`), which verifies it on its own
// effective head and runs it once. The manifest of an install and the value of an env change ride beside the command
// as its attachment (hex of the UTF-8 text); the signed payload carries only their digests.

import { getPodBaseUrl } from "./api.js";
import { postCommandToBox, serverIdOf, signBoxCommand } from "./boxCommand.js";
import { getSession } from "./state.js";
import { tr } from "./i18n.js";

const enc = new TextEncoder();

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

/** Lowercase hex SHA-256 of `text` (UTF-8). */
export async function sha256Hex(text) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text))));
}

export const textAttachment = (text) => toHex(enc.encode(text));

/**
 * Signs `op` for the server at `baseUrl` (default: the paired one) and posts it to that box. Resolves the gate's answer.
 * `deps.session`, `deps.sign` and `deps.post` are for tests.
 */
export async function commandApp(op, payload, { baseUrl = getPodBaseUrl(), attachment, deps = {} } = {}) {
  const host = new URL(String(baseUrl || "")).host;
  const session = deps.session ?? getSession();
  const serverId = serverIdOf(session, host);
  if (!serverId) throw new Error(tr("This server isn't in the account yet. Try again in a minute."));
  const command = await (deps.sign ?? ((p) => signBoxCommand(session, { op, serverId, payload: p })))(payload);
  return (deps.post ?? ((c) => postCommandToBox(session, host, c, { attachment })))(command);
}

/** Installs the app `ref` from `manifestJson` on this server, or updates it in place when it is already there. */
export async function installApp({ ref, manifestJson, baseUrl, deps }) {
  return commandApp("app.install", { ref, manifestDigest: await sha256Hex(manifestJson) }, { baseUrl, attachment: textAttachment(manifestJson), deps });
}

export const uninstallApp = ({ ref, baseUrl, deps }) => commandApp("app.uninstall", { ref }, { baseUrl, deps });

/** Sets (with `value`) or unsets one variable; the value is never signed, only its hash. */
export async function changeAppEnv({ ref, name, value, baseUrl, deps }) {
  if (value === undefined) return commandApp("app.env", { ref, name, change: "unset" }, { baseUrl, deps });
  return commandApp("app.env", { ref, name, change: "set", valueHash: await sha256Hex(value) }, { baseUrl, attachment: textAttachment(value), deps });
}

/** `mode` is the box's "open" | "restricted"; the command says "members" for restricted. */
export const setAppMode = ({ ref, mode, baseUrl, deps }) =>
  commandApp("members.access-mode", { ref, mode: mode === "restricted" ? "members" : "open" }, { baseUrl, deps });

export const setAppRankCommand = ({ ref, target, rank, baseUrl, deps }) => commandApp("members.rank", { ref, target, rank }, { baseUrl, deps });

export const removeAppMember = ({ ref, target, baseUrl, deps }) => commandApp("members.remove", { ref, target: String(target).toLowerCase() }, { baseUrl, deps });

export const withdrawAppInvite = ({ ref, inviteId, baseUrl, deps }) => commandApp("members.invite-withdraw", { ref, inviteId: String(inviteId).toLowerCase() }, { baseUrl, deps });
