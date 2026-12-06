// Custom voi.ci names for services (docs/named-links.md).
//
// A service keeps its random code; an admin may give it one readable name on
// top. The name rules live in nameRules.js (the one format usernames share,
// docs/voici-namespace-spec.md); `.com` stays the authority on what is taken
// or held for a .com owner.
// A credential with order:apps can claim or release a name.

import { controlApex } from "./apex.js";
import { accountReadFetch } from "./accountRead.js";
import { getSession } from "./state.js";
import { signSessionCommand } from "./browserSession.js";

export { VOICI_NAME_MIN, VOICI_NAME_MAX, voiciNameProblem, voiciNameKey } from "./nameRules.js";

/** A refusal from `.com`: `code` says why (taken, reserved, dibs, change-limit, name-limit, ...), the rest is its data. */
export class VoiciNameError extends Error {
  constructor(status, body) {
    super(body?.error ?? `HTTP ${status}`);
    this.status = status;
    this.code = body?.code ?? null;
    this.data = body ?? {};
  }
}

async function asBody(r) {
  try {
    return await r.json();
  } catch {
    return {};
  }
}

/** `GET .../voici-name-check` → `{status, ...}` (available, current, invalid, reserved, taken, dibs, dibs-unchecked). */
export async function checkVoiciName({ username, serviceId, name }, deps = {}) {
  const origin = deps.origin ?? controlApex();
  const q = new URLSearchParams({ name: String(name).toLowerCase() });
  if (serviceId) q.set("service", serviceId);
  const read = deps.accountReadFetch ?? accountReadFetch;
  const r = await read(`${origin}/api/users/${encodeURIComponent(username)}/voici-name-check?${q}`, { cache: "no-store" });
  const body = await asBody(r);
  if (!r.ok) throw new VoiciNameError(r.status, body);
  return body;
}

/** `GET .../voici-names` → `[{serviceId, name, setAt}]`, the account's live names. */
export async function listVoiciNames(username, deps = {}) {
  const origin = deps.origin ?? controlApex();
  const read = deps.accountReadFetch ?? accountReadFetch;
  const r = await read(`${origin}/api/users/${encodeURIComponent(username)}/voici-names`, { cache: "no-store" });
  const body = await asBody(r);
  if (!r.ok) throw new VoiciNameError(r.status, body);
  return body.names ?? [];
}

/** Set (`name` given) or clear (`name` ""): resolves to the service's new link state, or throws a {@link VoiciNameError}. */
export async function saveVoiciName({ username, serviceId, name }, deps = {}) {
  const body = await linkNameOrder({ username, serviceId, name, change: name ? "claim" : "release" }, deps);
  return body.link;
}

export function linkNameDibs({ username, serviceId, name, claimNonce }, deps = {}) {
  return linkNameOrder({ username, serviceId, name, claimNonce, change: claimNonce ? "dibs-verify" : "dibs-start" }, deps);
}

async function linkNameOrder({ username, serviceId, name, change, claimNonce }, deps) {
  const origin = deps.origin ?? controlApex();
  const sign = deps.signSessionCommand ?? signSessionCommand;
  const command = await sign(deps.session ?? getSession(), {
    op: "com.voici-name",
    payload: { ref: serviceId, name: String(name ?? "").toLowerCase(), change, ...(claimNonce ? { claimNonce } : {}) },
  });
  const f = deps.fetch ?? fetch;
  const r = await f(`${origin}/api/users/${encodeURIComponent(username)}/apps/${encodeURIComponent(serviceId)}/voici-name`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ command }),
  });
  const body = await asBody(r);
  if (!r.ok) throw new VoiciNameError(r.status, body);
  return body;
}
