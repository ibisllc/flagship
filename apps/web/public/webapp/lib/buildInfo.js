// What this build is, for the security notice (docs/security-notices.md): a
// notice names the oldest build and protocol level it still accepts, and the
// app compares them with these.
//
// WEB_BUILD is the shell version number in service-worker.js (SHELL_VERSION
// "v163" is 170); a test fails when they drift, so bump both together.
// PROTOCOL_LEVEL mirrors CLIENT_PROTOCOL_LEVEL in packages/protocol: raise it
// only when a breaking change to a signed message or wire contract ships.

import { tr } from "./i18n.js";

export const PLATFORM = "web";
export const WEB_BUILD = 336;
export const PROTOCOL_LEVEL = 1;

// The one product version every Flagship surface shows (release/version.json;
// scripts/check-versions.mjs --write keeps these two in step). It is not a
// protocol or wire version and nothing compares it.
export const PRODUCT_VERSION = "0.4";
export const PRODUCT_LABEL = "Beta";
// Whether this release shows the marketplace (release/version.json "marketplace"; off in 0.4,
// 0.5 turns it on). While false no screen links to it and its routes are ignored.
export const MARKETPLACE_ENABLED = false;
// voi.ci comments and reposts (release/version.json "voiciComments", docs/voici-and-messages.md §15.9): while false
// no screen shows them and the repost link is ignored.
export const VOICI_COMMENTS_ENABLED = true;
// Settings → "Change your account name" (release/version.json "accountRename", lib/accountRename.js): while false the
// entry is not shown. It ships only if the gym's `rename` group passes in the release round.
export const ACCOUNT_RENAME_ENABLED = true;

export function aboutVersionLine() {
  return tr("Flagship {0} {1} (web build {2})", PRODUCT_VERSION, PRODUCT_LABEL, WEB_BUILD);
}

export function clientIdentity() {
  return { platform: PLATFORM, build: WEB_BUILD, protocol: PROTOCOL_LEVEL };
}
