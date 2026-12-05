import { unlockUmk, hasWrappedUmk, resetDevice } from "../keystore.js";
import { $, registerView, show, setSubtitle } from "../lib/router.js";
import { dispatchInitialView } from "../lib/deepLink.js";
import { unlockDemoSession, lockSession, getSession, setCredentialSession } from "../lib/state.js";
import { forgetCredential, hasCredential, openCredentialSession, removeSelfIfReachable, stillListedNotice } from "../lib/browserSession.js";
import { humanError } from "../lib/humanError.js";
import { toast } from "../lib/toast.js";
import { stopRenewals } from "./home.js";
import { remove as profileRemove } from "../lib/profilesStore.js";
import { clearPin } from "../lib/pinLock.js";
import { hasCloudRecovery } from "../lib/recovery.js";
import { resolveAccount } from "../lib/accountResolve.js";
import { accountDeletePolicy } from "../lib/accountDeletion.js";
import { enterAccountDelete, removeDemoFromBrowser } from "./account-delete.js";
import { getActiveProfile } from "../lib/profiles.js";
import { isDemoProfile } from "../lib/demoAccount.js";

import { tr } from "../lib/i18n.js";
registerView("view-unlock");

/** The active profile's credential, when this browser keeps one (a real 0.5 account). */
async function credentialProfile() {
  const p = getActiveProfile();
  return p?.accountId && (await hasCredential(p.accountId).catch(() => false)) ? p : null;
}

async function handleUnlock() {
  // A real account opens its credential: no passphrase stands behind it (a PIN lock has its own screen).
  const cp = await credentialProfile();
  if (cp) {
    try {
      setCredentialSession(await openCredentialSession({ accountId: cp.accountId, username: cp.cloudName }));
      await dispatchInitialView();
      toast(tr("Unlocked"));
    } catch (e) {
      toast(humanError(e), "err");
    }
    return;
  }
  // Demo accounts only (operator-held key; P42 moves them to credentials).
  const a = $("unlock-passphrase").value;
  try {
    const seed = await unlockUmk(a);
    await unlockDemoSession(seed);
    // The reset rule: restoring via the full passphrase (chosen, or after a
    // forgotten PIN / lockout) clears any PIN — the passphrase is the real
    // key, and the PIN must be re-set deliberately afterwards.
    try {
      await clearPin();
    } catch {
      /* best-effort — never block an otherwise-good unlock */
    }
    await dispatchInitialView();
    toast(tr("Unlocked"));
  } catch {
    toast(tr("Wrong passphrase"), "err");
  }
}

export async function handleReset() {
  // A demo is operator-managed and this browser holds none of its keys:
  // "remove this device" just forgets it here (no recovery to point at).
  if (isDemoProfile(getActiveProfile())) {
    await removeDemoFromBrowser();
    return;
  }
  // Fold the device-reset under the SignOutPolicy gate so it can't bypass the
  // deletion ceremony: with NO cloud recovery on the LAST device, a reset is
  // account DEATH and must run the full ceremony (typed-username + confirm),
  // not a one-tap key wipe that silently orphans the only copy of the key.
  // With recovery (or another device), the key survives — the existing
  // reset-and-come-back-via-recovery path is unchanged.
  const username = getSession().username;
  let enrolled = false;
  try {
    enrolled = await hasCloudRecovery(username);
  } catch {
    enrolled = false; // fail-closed → treat as no recovery
  }
  if (!enrolled) {
    let resolution = null;
    try {
      resolution = await resolveAccount(username);
    } catch {
      resolution = null;
    }
    const policy = accountDeletePolicy({
      hasCloudRecovery: false,
      isDemoAccount: resolution?.kind === "demo",
    });
    if (policy === "ceremony") {
      enterAccountDelete();
      return;
    }
  }
  const { inlineConfirm } = await import("../lib/modal.js");
  const ok = await inlineConfirm({
    title: tr("Reset this device?"),
    message: tr("Removes this device's local key. You'll need your cloud recovery passkey and your recovery passphrase, or your account key backup file, to come back. Continue?"),
    okLabel: tr("Reset"),
    danger: true,
  });
  if (!ok) return;
  const cp = await credentialProfile();
  // The self-removal goes first, while the keys can still sign it (pq-suites §28.3).
  let listed = false;
  const session = getSession();
  if (cp && session?.credential) {
    try {
      listed = !(await removeSelfIfReachable(session));
    } catch (e) {
      console.warn("self-removal refused", e?.code ?? e);
      listed = true;
    }
  } else {
    // Locked: nothing can sign, so the account still lists this browser.
    listed = !!cp;
  }
  if (cp) await forgetCredential(cp.accountId);
  await resetDevice();
  profileRemove("sessionId");
  // `username` is device-wide-or-pre-profile, so profileRemove also drops
  // the legacy flat key (which keystore.js still reads at boot).
  profileRemove("username");
  profileRemove("sessionToken");
  profileRemove("podBaseUrl");
  lockSession();
  stopRenewals();
  setSubtitle(tr("device reset"));
  show("view-bootstrap");
  if (listed) {
    const { inlineAlert } = await import("../lib/modal.js");
    await inlineAlert(stillListedNotice());
  }
}

export function initUnlockView() {
  void credentialProfile().then((cp) => {
    if (cp) $("unlock-passphrase")?.closest(".card")?.classList.add("hidden");
  });
  $("unlock-go")?.addEventListener("click", handleUnlock);
  // The lock screens' Sign out (the same footer as Welcome): the device
  // reset Settings offers, under the same recovery gate.
  $("unlock-sign-out")?.addEventListener("click", () => void handleReset());
  $("pin-unlock-sign-out")?.addEventListener("click", () => void handleReset());
}

export { hasWrappedUmk };
