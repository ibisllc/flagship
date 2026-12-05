// Account recovery, as the webapp shows it (Q01 P12, P14; owner decision D1).
//
// The account key (UMK) and its escrow live on the recovery surface (`recovery.<apex>`, its own Worker and passkey
// RP ID): signup makes the escrow there (record v4, passkey + passphrase), and only the surface ever opens it. So this
// screen holds nothing secret and does nothing with the key: it says whether recovery is in place and explains it.
// Setting recovery up again, a code check (TOTP), the `.flagshipkey` export and import, and the old wrapped-UMK
// export all moved to the recovery surface (P13, P25) or were deleted; the app origin never handles the key again.

import { $, registerView, show } from "../lib/router.js";
import { getSession } from "../lib/state.js";
import { toast } from "../lib/toast.js";
import { userError } from "../lib/humanError.js";
import { tr } from "../lib/i18n.js";
import { helpCircleIcon } from "../lib/icons.js";

registerView("view-recovery");

/** Hidden here: every control that used to set up, remove or export the account key from this page. */
const MOVED = ["recovery-cloud-update", "recovery-cloud-setup", "recovery-cloud-remove", "recovery-totp-card", "recovery-reattach-card"];

/** Why a key-file or key-export action does nothing here any more. */
function movedError() {
  return userError(tr("Your account key never comes to this page. Key backups open in your recovery window."), { code: "umk-not-held" });
}

/** The `.flagshipkey` export: moved to the recovery surface (P13). */
export async function runKeyfileExportCeremony() {
  toast(movedError().message, "err");
}

/** The `.flagshipkey` import: moved to the recovery surface (P13). */
export async function runKeyfileImport() {
  toast(movedError().message, "err");
}

/** A key-file takeover this browser started under the old protocol: nothing to reopen. */
export async function reopenKeyfileTakeover() {
  return false;
}

/** Cloud recovery's "How this works", in a dialog made on demand (the lock sweep removes every dialog in the page). */
export function openRecoveryHelp() {
  const dlg = document.createElement("dialog");
  dlg.className = "modal-card";
  dlg.id = "recovery-help-dialog";
  dlg.setAttribute("aria-label", tr("How this works"));
  dlg.innerHTML = `
    <h3 class="modal-title">${tr("How this works")}</h3>
    <p class="modal-message">${tr("Recovery requires both your recovery passphrase and access to the passkey stored by your browser or password manager. Together they unlock the encrypted account key; Flagship cannot read it or reset your passphrase.")}</p>
    <div class="row-2 mt-3"><button id="recovery-help-close">${tr("Close")}</button></div>`;
  document.body.appendChild(dlg);
  const close = () => {
    if (dlg.open) dlg.close();
    dlg.remove();
  };
  dlg.querySelector("#recovery-help-close")?.addEventListener("click", close);
  dlg.addEventListener("cancel", close);
  dlg.showModal();
}

function paint() {
  for (const id of MOVED) $(id)?.classList.add("hidden");
  for (const id of ["recovery-keyfile-input", "recovery-keyfile-export", "recovery-export"]) $(id)?.closest(".card, details")?.classList.add("hidden");
  const pill = $("recovery-cloud-pill");
  // Every 0.5 account is made with its escrow (signup on the recovery surface), so a credential session has it.
  if (pill) pill.textContent = getSession()?.credential ? tr("On") : tr("Off");
}

export function initRecoveryView() {
  $("recovery-back")?.addEventListener("click", () => show("view-settings-tab"));
  const help = $("recovery-help");
  const helpIcon = help?.querySelector(".icon");
  if (helpIcon) helpIcon.innerHTML = helpCircleIcon;
  help?.addEventListener("click", openRecoveryHelp);
}

export function enterRecovery() {
  show("view-recovery");
  paint();
}
