// Owner-assignable apex ("front page"): webapp client.
//
// The box's root domain 302s to one of its installed services' tier-1 canonical, or serves the default Flagship page
// when unassigned. Setting it is a `server.front-page` command v1 (Q01 P30) sent straight to the box
// (`POST /api/commands`); reads ride two unauthenticated pod GETs: /api/front-page (current assignment) and
// /api/services (the picker options).

import { postCommandToBox, serverIdOf, signBoxCommand } from "./boxCommand.js";
import { getSession } from "./state.js";

const DNS_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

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


/** GET the current assignment: `{ label: string|null, active: boolean }`. */
export async function getFrontPage({ baseUrl }, deps = {}) {
  const f = deps.fetch || fetch;
  const resp = await f(`${podBase(baseUrl)}/api/front-page`);
  if (!resp.ok) throw err(`request failed (${resp.status})`, String(resp.status));
  return resp.json();
}

/**
 * GET the picker options — the pod's installed services as
 * `[{ urlLabel, name }]`.
 */
export async function listFrontPageOptions({ baseUrl }, deps = {}) {
  const f = deps.fetch || fetch;
  const resp = await f(`${podBase(baseUrl)}/api/services`);
  if (!resp.ok) throw err(`request failed (${resp.status})`, String(resp.status));
  const body = await resp.json();
  return (body.apps || []).map((a) => ({ urlLabel: a.urlLabel, name: a.name }));
}

/**
 * Sign and send `server.front-page` (pq-suites.md §29.5; Q01 P30) to the box. `label` is the service url-label to
 * front-page, or "" to restore the default page.
 *
 * @param {object} args
 * @param {string} args.baseUrl    the pod base URL (https://<server>.<user>.flagship.services)
 * @param {string} args.label
 * @param {{ session?: object, sign?: Function, post?: Function }} [deps]
 */
export async function sendSetFrontPage(args, deps = {}) {
  const { baseUrl, label } = args;
  const host = new URL(podBase(baseUrl)).host;
  const session = deps.session ?? getSession();
  const serverId = serverIdOf(session, host);
  if (!serverId) throw err("this server isn't in the account yet", "400");
  const payload = { label };
  const command = await (deps.sign ?? ((p) => signBoxCommand(session, { op: "server.front-page", serverId, payload: p })))(payload);
  const body = await (deps.post ?? ((c) => postCommandToBox(session, host, c)))(command);
  return { ok: true, serverId: host, label, body };
}
