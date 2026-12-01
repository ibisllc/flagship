// "Connect to an existing account": one field takes an account name or a
// pairing link. A name signs in (resolve → recovery / demo); a pairing link or
// bare `sid=…&pk=…` code joins through the pairing relay. Same rules as iOS
// ConnectInput and Android ConnectInput. Pure: no DOM, no network.

import { parseJoinLink } from "./crossDevicePairing.js";

import { tr } from "./i18n.js";
export const CONNECT_TITLE = tr("Connect to an existing account");
export const CONNECT_FIELD_LABEL = tr("Account name or pairing link");
export const CONNECT_PAIR_HELPER = tr("Settings → Trusted devices → Add a device");
export const CONNECT_BAD_LINK =
  tr("That link isn't a pairing link. Ask the other device to show a new code.");

/** What a typed or pasted value is.
 *  @param {string} text
 *  @returns {{ kind: "empty" } | { kind: "pairing", link: string } | { kind: "name", name: string } | { kind: "bad-link" }}
 */
export function classifyConnectInput(text) {
  const raw = String(text ?? "").trim();
  if (!raw) return { kind: "empty" };
  if (parseJoinLink(raw)) return { kind: "pairing", link: raw };
  if (looksLikeLink(raw)) return { kind: "bad-link" };
  return { kind: "name", name: raw.replace(/^@/, "").toLowerCase() };
}

/** The one field: a name signs in, a pairing link or code joins. */
export function readConnectField(text) {
  const c = classifyConnectInput(text);
  if (c.kind === "pairing") return { action: "join", link: c.link };
  if (c.kind === "bad-link") return { action: "error", error: CONNECT_BAD_LINK };
  if (c.kind === "empty") return { action: "none" };
  return { action: "sign-in", name: c.name };
}

function looksLikeLink(raw) {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) || raw.includes("/join") || /(^|[?&])(sid|pk)=/.test(raw);
}
