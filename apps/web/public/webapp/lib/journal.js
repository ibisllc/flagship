// Owner diagnostics: read the box's flagship-daemon systemd journal with a `server.journal-read` command v1
// (pq-suites.md §29.5; Q01 P30) sent straight to the box (`POST /api/journal`, which runs it through the box command
// gate). The gate verifies the credential's `admin` permission and a fresh head receipt; the lines are the reply to that
// one run. .com never sees the request or the journal.

import { serverIdOf, signBoxCommand } from "./boxCommand.js";
import { getSession } from "./state.js";

/** Units the daemon allows + the default. Mirrors journalHttp.ts. */
export const JOURNAL_UNITS = ["flagship-daemon", "flagship-data-services"];
export const JOURNAL_DEFAULT_UNIT = "flagship-daemon";
export const JOURNAL_DEFAULT_LINES = 200;
export const JOURNAL_MAX_LINES = 500;

function defaultBytesToHex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function err(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

function podBase(baseUrl) {
  const b = String(baseUrl || "").replace(/\/+$/, "");
  if (!/^https:\/\//.test(b)) throw err("pod baseUrl must be https://", "400");
  return b;
}

/**
 * Sign `server.journal-read` and POST it to the pod; resolve with the lines.
 *
 * @param {object} args
 * @param {string} args.baseUrl  the pod base URL (https://<server>.<user>.flagship.services)
 * @param {string} [args.unit]   systemd unit (default flagship-daemon; must be allowlisted)
 * @param {number} [args.lines]  trailing lines to fetch (clamped to JOURNAL_MAX_LINES)
 * @param {{ fetch?, session?, sign? }} [deps]
 * @returns {Promise<{ ok: true, unit: string, lines: string[] }>}
 */
export async function fetchJournal(args, deps = {}) {
  const unit = args.unit || JOURNAL_DEFAULT_UNIT;
  let lines = Number(args.lines ?? JOURNAL_DEFAULT_LINES);
  if (!Number.isFinite(lines)) lines = JOURNAL_DEFAULT_LINES;
  lines = Math.max(1, Math.min(JOURNAL_MAX_LINES, Math.floor(lines)));
  const base = podBase(args.baseUrl);
  const host = new URL(base).host;
  const session = deps.session ?? getSession();
  const serverId = serverIdOf(session, host);
  if (!serverId) throw err("this server isn't in the account yet", "400");
  const f = deps.fetch || fetch;
  const payload = { unit, lines };
  const command = await (deps.sign ?? ((p) => signBoxCommand(session, { op: "server.journal-read", serverId, payload: p })))(payload);
  const receipt = session?.receipt?.raw;
  let resp;
  try {
    resp = await f(`${base}/api/journal`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ command, ...(receipt ? { receipt } : {}) }),
    });
  } catch {
    throw err("could not reach the server", "network");
  }
  if (!resp.ok) {
    const text = await resp.text().catch(() => "");
    throw err(`request failed (${resp.status}): ${text}`.trim(), String(resp.status));
  }
  const body = await resp.json().catch(() => ({}));
  return { ok: true, unit, lines: Array.isArray(body.lines) ? body.lines : [] };
}
