// Owner orders to a box as credential commands (docs/architecture-v2/pq-suites.md §29; Q01 P29). A box verifies
// every command on its own effective head and runs each operation at most once, so the browser only signs and
// delivers: straight to the box (`POST /api/commands`) when it is online, or into `.com`'s command lane
// (`POST /api/accounts/<accountId>/box-commands`) for an order the box picks up later (window D) and for the
// account-wide ones every server reads (`server.order`, `server.self-delete`).

import { controlApex } from "./apex.js";
import { signSessionCommand, needsApprovalError } from "./browserSession.js";
import { userError } from "./humanError.js";
import { tr } from "./i18n.js";

/** The serverId (§28.1) the session's head gives a server's domain, or null. */
export function serverIdOf(session, domain) {
  const d = String(domain ?? "").toLowerCase();
  return session?.authState?.body?.servers?.find((s) => s.domain === d)?.serverId ?? null;
}

/** The domain and STK of a serverId in the session's head, or null. */
export function serverOf(session, serverId) {
  return session?.authState?.body?.servers?.find((s) => s.serverId === serverId) ?? null;
}

/** The sentence for a refusal code a box or `.com` gave a command. */
export function commandRefusalText(code) {
  switch (code) {
    case "auth-state-stale":
    case "auth-state-unknown":
      return tr("The server is waiting for the latest account state. Try again in a minute.");
    case "permission-denied":
      return tr("This device isn't allowed to do that. Ask an admin device.");
    case "in-progress":
      return tr("This is already running on the server.");
    case "outcome-unknown":
      return tr("The server restarted while doing this. Check the server, then try again.");
    case "op-expired":
    case "expired":
      return tr("This request is too old. Try again.");
    case "unsupported-version":
      return tr("This server doesn't support that yet. Update the server first.");
    default:
      return tr("The server refused this ({0}).", String(code ?? "?"));
  }
}

/** Refusals whose `detail` is the box's own sentence for the person (how much space, what to do instead). */
const BOX_SENTENCE = new Set(["over-backup-limit", "peer-backup-not-available", "backup-busy", "no-keys"]);

async function refusalOf(r) {
  let body = null;
  try {
    body = await r.json();
  } catch {
    /* not JSON */
  }
  const code = typeof body?.code === "string" ? body.code : null;
  if (code === "permission-denied") return needsApprovalError(body?.op ?? "server", []);
  if (BOX_SENTENCE.has(code) && typeof body?.detail === "string") return userError(body.detail, { status: r.status, code });
  return userError(commandRefusalText(code ?? `HTTP ${r.status}`), { status: r.status, code });
}

/**
 * Signs `op` for `serverId` (or `*`) with the session's credential. `opId` in `payload` retries that intent; without
 * one a new intent starts. Returns the signed command (the caller may keep `payload.opId` for a retry).
 */
export function signBoxCommand(session, { op, serverId = "*", payload = {}, ...rest }) {
  return signSessionCommand(session, { op, serverId, payload, ...rest });
}

/** The receipt this browser holds for its head, to ride beside an F command (§29.3 step 8), or undefined. */
function besideReceipt(session) {
  return session?.receipt?.raw ?? undefined;
}

/**
 * Hands a signed command straight to the box at `fqdn`. Resolves the gate's answer `{ ok, op, state, outcome }`;
 * throws a user error with the refusal's sentence otherwise.
 */
export async function postCommandToBox(session, fqdn, command, { attachment, fetchImpl = fetch } = {}) {
  const receipt = besideReceipt(session);
  const r = await fetchImpl(`https://${String(fqdn).toLowerCase()}/api/commands`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command, ...(receipt ? { receipt } : {}), ...(attachment ? { attachment } : {}) }),
  });
  if (!r.ok) throw await refusalOf(r);
  return r.json();
}

/** Deposits a signed command in `.com`'s lane for the account's boxes. Resolves `{ ok, expiresAt }`. */
export async function depositBoxCommand(session, command, { attachment, fetchImpl = fetch, apex } = {}) {
  const r = await fetchImpl(`${apex ?? controlApex()}/api/accounts/${encodeURIComponent(session.accountId)}/box-commands`, {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command, ...(attachment ? { attachment } : {}) }),
  });
  if (!r.ok) throw await refusalOf(r);
  return r.json();
}

/**
 * An order that only makes sense now (window R): signs it for the server at `domain` and hands it to that box.
 * Resolves the box's answer.
 */
export async function commandServer(session, domain, op, payload = {}, { send = sendBoxCommand } = {}) {
  const serverId = serverIdOf(session, domain);
  if (!serverId) throw userError(tr("This server isn't in the account yet. Try again in a minute."), { status: 400 });
  return (await send(session, { op, serverId, payload, fqdn: domain, lane: false })).answer;
}

/**
 * Signs and sends one box order: straight to `fqdn` when given (falling back to the lane if the box can't be reached
 * and the op may wait), else into the lane. Resolves `{ via: "box" | "lane", answer, command }`.
 */
export async function sendBoxCommand(session, { op, serverId = "*", payload = {}, fqdn = null, lane = true, attachment, fetchImpl = fetch, apex } = {}) {
  const command = await signBoxCommand(session, { op, serverId, payload, fetchImpl, ...(apex ? { apex } : {}) });
  if (fqdn) {
    try {
      return { via: "box", answer: await postCommandToBox(session, fqdn, command, { attachment, fetchImpl }), command };
    } catch (e) {
      if (!lane || e?.status) throw e;
    }
  }
  return { via: "lane", answer: await depositBoxCommand(session, command, { attachment, fetchImpl, apex }), command };
}
