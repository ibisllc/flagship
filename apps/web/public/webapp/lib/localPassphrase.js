// The passphrase that locks an account's key in this browser.
//
// Every flow that brings a key into this browser (creating an account, joining
// one from another device, taking one over, restoring a backup file) wraps it
// under a passphrase the owner chose, since the lock screen asks for exactly
// that one on the next load. A generated passphrase nobody kept would lock the
// owner out of the account here after a reload.
import { tr } from "./i18n.js";
import { assessPassphrase } from "./passphraseStrength.js";

export const LOCAL_PASSPHRASE_MIN = 8;

/** True when `p` can lock a key in this browser. */
export function isLocalPassphrase(p) {
  return typeof p === "string" && p.length >= LOCAL_PASSPHRASE_MIN;
}

/** Warn that a passphrase is easy to guess; the owner may keep it anyway. The check runs here, in
 *  the browser, and nothing about the passphrase is sent anywhere. Resolves true to keep it.
 *
 *  @param {string} pass
 *  @param {(opts: object) => Promise<boolean>} [confirm]  lib/modal.js inlineConfirm (loaded on demand)
 */
export async function acceptPassphraseStrength(pass, confirm) {
  if (!assessPassphrase(pass).weak) return true;
  const ask = confirm ?? (await import("./modal.js")).inlineConfirm;
  return ask({
    title: tr("This passphrase is easy to guess"),
    message: tr("Anyone who gets a copy of this browser's data could try it quickly. A few random words are much safer. This check ran on this device only."),
    okLabel: tr("Use it anyway"),
    cancelLabel: tr("Choose another"),
  });
}

/** Ask the owner to choose this browser's passphrase, typed twice. Resolves to
 *  the passphrase, or null when they cancel. An easy-to-guess one is warned about
 *  once and kept if the owner insists.
 *
 *  @param {(opts: object) => Promise<string|null>} prompt  lib/modal.js inlinePrompt
 *  @param {(opts: object) => Promise<boolean>} [confirm]   lib/modal.js inlineConfirm
 *  @param {{ title?: string, message?: string, placeholder?: string }} [copy]
 *  @returns {Promise<string|null>}
 */
export async function askLocalPassphrase(prompt, confirm, copy = {}) {
  for (;;) {
    const pass = await prompt({
      title: copy.title ?? tr("Lock this browser"),
      message:
        copy.message ?? tr("Choose a passphrase (8+ characters). You'll type it to unlock this account on this browser. flagshipserver.com never sees it."),
      placeholder: copy.placeholder ?? tr("Passphrase"),
      type: "password",
      okLabel: tr("Continue"),
      validate: (v) => (isLocalPassphrase(v) ? null : tr("Use at least 8 characters")),
    });
    if (!pass) return null;
    if (!(await acceptPassphraseStrength(pass, confirm))) continue;
    const again = await prompt({
      title: tr("Confirm passphrase"),
      message: tr("Type it again."),
      placeholder: tr("Passphrase"),
      type: "password",
      validate: (v) => (v !== pass ? tr("passphrases don't match") : null),
    });
    return again == null ? null : pass;
  }
}
