// "Change your account name" from Settings (owner, 2026-12-01). The paid rename and everything the renaming device
// signs again afterwards are the sign-up choice's (lib/chooseName.js claimChosenName / settleRenamedAccount); this
// file is only what Settings adds in front of it: who sees the entry, the warning that comes first (nothing is signed
// or paid before it), and the typed name that must match before Pay or Confirm turns on.
//
// The entry shows only on a device that holds the admin root: `.com` takes the rename order only under the account's
// admin authority (control-plane nameChange.ts). It sits behind release/version.json "accountRename"
// (ACCOUNT_RENAME_ENABLED, scripts/check-versions.mjs).

import { ACCOUNT_RENAME_ENABLED } from "./buildInfo.js";
import { isAdminRootKey } from "./keyCustody.js";
import { tr } from "./i18n.js";

/** How long `.com` holds the old name for the account after a rename (storage names.ts NAME_HOLD_MS). */
export const OLD_NAME_HOLD_DAYS = 30;

/** The Settings entry shows: the release switch is on, this device holds the admin root, and it is not a demo. */
export function canChangeAccountName({ session, demo = false, enabled = ACCOUNT_RENAME_ENABLED } = {}) {
  return !!enabled && !demo && !!session?.username && isAdminRootKey(session?.adminRootSeed);
}

/** The warning shown before anything else: what a new name breaks, in plain words. */
export function accountRenameWarning(current) {
  return {
    title: tr("This can't be undone"),
    intro: tr("Changing your account name moves everything from {0} to the new name.", current),
    items: [
      tr("Visitors and members of your apps can't find the new name. They lose their access until you send each of them a new invite."),
      tr("Links to your servers, apps and invites under {0} stop working.", current),
      tr("Your voi.ci page moves to the new name, and its old address stops working."),
      tr("Draft posts for your voi.ci page must be sent or discarded first."),
      tr("Servers that unlock themselves will ask your phone once at their next start."),
      tr("{0} stays held for you for {1} days, so nobody else can take it.", current, String(OLD_NAME_HOLD_DAYS)),
    ],
    go: tr("I understand, continue"),
    cancel: tr("Cancel"),
  };
}

/** The typed confirmation matches only the new name exactly (spaces around it aside). */
export function renameConfirmMatches(typed, wanted) {
  const w = String(wanted ?? "");
  return w !== "" && String(typed ?? "").trim() === w;
}

/** The confirm screen's text for the chosen name and way to pay. */
export function renameConfirmText({ name, method }) {
  return {
    title: tr("Change your account name to {0}?", name),
    prompt: tr("Type {0} to confirm.", name),
    button: method === "grant" ? tr("Change name") : method === "code" ? tr("Use voucher") : tr("Pay $10"),
    cancel: tr("Cancel"),
  };
}

/**
 * The whole Settings flow, with the screens handed in (`ui.warn`, `ui.choose`, `ui.confirm`) and the rename itself
 * (`run`, lib/chooseName.js through views/choose-name.js finishChosenName). `grant` is a name the owner set aside
 * for this person (a name-grant link), offered on the name screen. The warning comes first; nothing is
 * signed or paid unless the person went on, chose a name and typed it. Resolves to `{cancelled: true}` or what
 * `run` resolves to.
 */
export async function changeAccountName({ current, deviceId, oldGrantIds = [], grant = null }, ui, run) {
  if (!(await ui.warn(accountRenameWarning(current)))) return { cancelled: true };
  const choice = await ui.choose({ keepName: current, grant });
  if (!choice || choice.keep) return { cancelled: true };
  if (!(await ui.confirm(renameConfirmText(choice), choice.name))) return { cancelled: true };
  return run({
    suggested: current,
    wanted: choice.name,
    method: choice.method,
    ...(choice.code ? { code: choice.code } : {}),
    ...(grant && grant.name === choice.name ? { grant } : {}),
    stage: "quote",
    deviceId,
    oldGrantIds,
    settings: true,
  });
}
