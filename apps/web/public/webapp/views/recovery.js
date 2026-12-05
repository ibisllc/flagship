// P2.12 — Recovery flow.
//
// Two paths coexist:
//
//   (A) Cloud-shard recovery via WebAuthn passkey (primary).
//       Wraps the UMK seed under a passkey's PRF output and
//       uploads the ciphertext to .com. Recovery from a new
//       browser: enter username → WebAuthn → unwrap → restore.
//       See lib/recovery.js + protocol's UploadRecoveryRecord.
//
//   (B) Manual export/import of the wrapped UMK (fallback).
//       The user moves a JSON file between browsers themselves.
//       Useful for devices without WebAuthn or for paranoid
//       users who don't want any cloud copy.

import { $, registerView, show } from "../lib/router.js";
import {
  deleteCloudRecovery,
  recoveryPasskeyStatus,
  setupCloudRecovery,
} from "../lib/recovery.js";
import { RECOVERY_UPDATE_COPY, runRecoveryUpdate } from "../lib/recoveryUpdate.js";
import { RECOVERY_TOTP_COPY, askRecoveryTotpCode, beginRecoveryTotp, setRecoveryTotp } from "../lib/recoveryTotp.js";
import { ensureUsername, getSession, unlockSession } from "../lib/state.js";
import { toast } from "../lib/toast.js";
import { failureText } from "../lib/rateLimited.js";
import { humanError } from "../lib/humanError.js";
import {
  KEYFILE_COPY,
  createBackupFile,
  passphraseStrengthError,
  openBackupFile,
  installRestoredKey,
  importErrorMessage,
} from "../lib/keyfileBackup.js";
import { escapeHtml } from "../lib/util.js";
import { get as profileGet, set as profileSet } from "../lib/profilesStore.js";
import { screensFetch } from "../lib/api.js";
import { wrappedUmkRecordKey } from "../keystore.js";

import { tr } from "../lib/i18n.js";
import { helpCircleIcon } from "../lib/icons.js";
registerView("view-recovery");

// The active profile's row, as keystore.js keys it (`wrappedUmk` for the
// DEFAULT profile, `wrappedUmk.<profileId>` for a named account): both sides
// must read and write the same IndexedDB row.
const WRAPPED_UMK_KEY = () => wrappedUmkRecordKey();

async function exportWrapped() {
  // The keystore module stores the wrapped UMK in IndexedDB. We fetch
  // it via a thin re-implementation of what keystore.js does — the
  // full module-internal handle isn't exported, but the schema is
  // stable enough that direct access works for export/import.
  try {
    const db = await openDb();
    const tx = db.transaction("keystore", "readonly");
    const store = tx.objectStore("keystore");
    const wrapped = await reqToPromise(store.get(WRAPPED_UMK_KEY()));
    if (!wrapped) return toast(tr("No wrapped UMK on this device yet"), "err");
    const json = JSON.stringify(wrapped, (_, v) => {
      if (v instanceof ArrayBuffer) {
        return { __ab: Array.from(new Uint8Array(v)) };
      }
      if (v instanceof Uint8Array) {
        return { __u8: Array.from(v) };
      }
      return v;
    });
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `flagship-wrapped-umk-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast(tr("Downloaded wrapped UMK — store it like a passport"));
  } catch (e) {
    toast(tr("Export failed: {0}", e.message), "err");
  }
}

async function importWrapped(file) {
  try {
    const text = await file.text();
    const parsed = JSON.parse(text, (_, v) => {
      if (v && typeof v === "object" && Array.isArray(v.__ab)) {
        return new Uint8Array(v.__ab).buffer;
      }
      if (v && typeof v === "object" && Array.isArray(v.__u8)) {
        return new Uint8Array(v.__u8);
      }
      return v;
    });
    const db = await openDb();
    const tx = db.transaction("keystore", "readwrite");
    tx.objectStore("keystore").put(parsed, WRAPPED_UMK_KEY());
    await txDone(tx);
    toast(tr("Imported — refresh, then unlock with your passphrase"));
  } catch (e) {
    toast(tr("Import failed: {0}", e.message), "err");
  }
}

function openDb() {
  // Must match keystore.js's DB_NAME + VERSION exactly. The shared
  // `flagship-webapp` DB is at version 2 (keystore.js / providers.js /
  // buildDraft.js); opening at a lower version throws
  // VersionError once a v2 store exists. Create every known store so the
  // first creator provisions them all.
  return new Promise((resolve, reject) => {
    const r = indexedDB.open("flagship-webapp", 2);
    r.onupgradeneeded = () => {
      const db = r.result;
      if (!db.objectStoreNames.contains("keystore")) db.createObjectStore("keystore");
      if (!db.objectStoreNames.contains("labelBook")) db.createObjectStore("labelBook");
      if (!db.objectStoreNames.contains("buildDrafts")) {
        db.createObjectStore("buildDrafts", { keyPath: "id" });
      }
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
function reqToPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

async function refreshCloudStatus() {
  const pill = $("recovery-cloud-pill");
  const setupBtn = $("recovery-cloud-setup");
  const removeBtn = $("recovery-cloud-remove");
  if (!pill || !setupBtn || !removeBtn) return;
  const username = (await import("../lib/state.js")).getSession().username;
  if (!username) {
    pill.textContent = tr("no username yet");
    setupBtn.textContent = tr("Set up cloud recovery");
    removeBtn.style.display = "none";
    return;
  }
  pill.textContent = tr("checking…");
  const st = await recoveryPasskeyStatus(username);
  const exists = st?.exists === true;
  pill.textContent = exists ? "on" : "off";
  const updateBtn = $("recovery-cloud-update");
  updateBtn?.classList.toggle("hidden", !(exists && st.legacy));
  setupBtn.textContent = exists ? tr("Re-register passkey") : tr("Set up cloud recovery");
  removeBtn.style.display = exists ? "" : "none";
  // The admin's code check on the download sits with the record it guards.
  const totpCard = $("recovery-totp-card");
  totpCard?.classList.toggle("hidden", !exists);
  const totpPill = $("recovery-totp-pill");
  if (totpPill) totpPill.textContent = st?.totpRequired ? tr("on") : tr("off");
  const totpBtn = $("recovery-totp-toggle");
  if (totpBtn) {
    totpBtn.textContent = st?.totpRequired ? RECOVERY_TOTP_COPY.turnOff : RECOVERY_TOTP_COPY.turnOn;
    totpBtn.dataset.on = st?.totpRequired ? "1" : "0";
  }
}

async function runToggleRecoveryTotp() {
  const btn = $("recovery-totp-toggle");
  const username = getSession().username;
  if (!btn || !username) return;
  const turnOff = btn.dataset.on === "1";
  btn.disabled = true;
  try {
    if (turnOff) {
      const { inlineConfirm } = await import("../lib/modal.js");
      if (!(await inlineConfirm({ title: RECOVERY_TOTP_COPY.confirmOff, message: RECOVERY_TOTP_COPY.explainer, okLabel: RECOVERY_TOTP_COPY.turnOff }))) return;
      await setRecoveryTotp({ username, enabled: false });
      toast(RECOVERY_TOTP_COPY.off, "ok");
    } else {
      const begin = await beginRecoveryTotp(username);
      const code = await askRecoveryTotpCode(begin);
      if (!code) return;
      await setRecoveryTotp({ username, enabled: true, begin, code });
      toast(RECOVERY_TOTP_COPY.on, "ok");
    }
  } catch (e) {
    toast(failureText(e, ""), "err");
  } finally {
    btn.disabled = false;
    const { forgetRecoveryRecordState } = await import("../lib/recoveryRecordCache.js");
    forgetRecoveryRecordState(username);
    void refreshCloudStatus();
  }
}

async function refreshReattachVisibility() {
  const card = $("recovery-reattach-card");
  if (!card) return;
  card.classList.add("hidden");
  try {
    const snapshot = (await screensFetch("/api/screens/post-recovery/status")).report;
    const pending = snapshot?.state?.lastSeen;
    const active = Boolean(pending && pending.objectedAt == null && snapshot.state.lastSwapTo == null);
    card.classList.toggle("hidden", !active);
  } catch {
    card.classList.add("hidden");
  }
}

async function runSetupCloud() {
  const btn = $("recovery-cloud-setup");
  if (btn) {
    btn.disabled = true;
    btn.textContent = tr("Waiting for passkey…");
  }
  try {
    const username = await ensureUsername();
    await setupCloudRecovery(username);
    toast(tr("Cloud recovery on for {0}", username), "ok");
  } catch (e) {
    toast(tr("Setup failed: {0}", e.message ?? e), "err");
  } finally {
    if (btn) btn.disabled = false;
    void refreshCloudStatus();
  }
}

async function runUpdateCloud() {
  const btn = $("recovery-cloud-update");
  if (btn) btn.disabled = true;
  try {
    await runRecoveryUpdate(await ensureUsername());
  } catch (e) {
    toast(tr("Setup failed: {0}", e.message ?? e), "err");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = RECOVERY_UPDATE_COPY.row;
    }
    void refreshCloudStatus();
  }
}

async function runRemoveCloud() {
  const btn = $("recovery-cloud-remove");
  const username = (await import("../lib/state.js")).getSession().username;
  if (!username) return;
  const { inlineConfirm } = await import("../lib/modal.js");
  const ok = await inlineConfirm({
    title: tr("Remove cloud recovery for {0}?", username),
    message: tr("You'll lose the ability to recover this account from a new browser unless you have a manual export."),
    okLabel: tr("Remove"),
    danger: true,
  });
  if (!ok) return;
  if (btn) {
    btn.disabled = true;
    btn.textContent = tr("Removing…");
  }
  try {
    await deleteCloudRecovery(username);
    toast(tr("Cloud recovery removed"), "ok");
  } catch (e) {
    toast(failureText(e, tr("Remove failed: ")), "err");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = tr("Remove cloud recovery");
    }
    void refreshCloudStatus();
  }
}

/* ---------- `.flagshipkey` backup (primary path) ---------- */

// Build the export ceremony overlay: the warning, a strong passphrase
// (entered twice), and the required acknowledgment. The "Create backup
// file" button stays disabled until the box is ticked and the
// passphrases match + pass the strength gate. Returns { passphrase } on
// confirm or null on cancel.
function openExportCeremony() {
  return new Promise((resolve) => {
    let host = document.getElementById("flagship-modal-host");
    if (!host) {
      host = document.createElement("div");
      host.id = "flagship-modal-host";
      document.body.appendChild(host);
    }
    const overlay = document.createElement("div");
    overlay.className = "modal-overlay";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    const ackHtml = KEYFILE_COPY.acks
      .map(
        (a, i) =>
          `<label class="modal-ack"><input type="checkbox" data-ack="${i}" /> <span>${escapeHtml(a)}</span></label>`,
      )
      .join("");
    overlay.innerHTML = `
      <div class="modal-card" role="document">
        <p class="fs-detail-label">${tr("ACCOUNT BACKUP")}</p>
        <p class="modal-message err-text"><strong>${escapeHtml(KEYFILE_COPY.danger)}</strong></p>
        <input type="password" class="modal-input" data-pass1 placeholder="${tr("Passphrase")}" autocomplete="new-password" />
        <input type="password" class="modal-input mt-2" data-pass2 placeholder="${tr("Confirm Passphrase")}" autocomplete="new-password" />
        <p class="faint-sm mt-2">${escapeHtml(KEYFILE_COPY.passphrase)}</p>
        <p class="modal-error err-text hidden" data-err></p>
        <div class="modal-acks mt-3">${ackHtml}</div>
        <div class="row-2 mt-3">
          <button class="secondary" data-cancel>${tr("Cancel")}</button>
          <button data-ok disabled>${escapeHtml(KEYFILE_COPY.createButton)}</button>
        </div>
      </div>
    `;
    host.appendChild(overlay);
    document.body.classList.add("modal-open");

    const pass1 = overlay.querySelector("[data-pass1]");
    const pass2 = overlay.querySelector("[data-pass2]");
    const errEl = overlay.querySelector("[data-err]");
    const okBtn = overlay.querySelector("[data-ok]");
    const cancelBtn = overlay.querySelector("[data-cancel]");
    const acks = Array.from(overlay.querySelectorAll("[data-ack]"));
    queueMicrotask(() => pass1?.focus({ preventScroll: true }));

    const allAcked = () => acks.every((c) => c.checked);
    const validate = () => {
      // Strength + match. Only surface an error once the user has typed.
      const p1 = pass1.value;
      const p2 = pass2.value;
      let reason = null;
      if (p1) {
        reason = passphraseStrengthError(p1);
        if (!reason && p2 && p1 !== p2) reason = tr("Passphrases don't match.");
      }
      if (reason) {
        errEl.textContent = reason;
        errEl.classList.remove("hidden");
      } else {
        errEl.classList.add("hidden");
      }
      const ready = !reason && p1.length > 0 && p1 === p2 && allAcked();
      okBtn.disabled = !ready;
      return ready;
    };

    const close = (value) => {
      overlay.remove();
      document.body.classList.remove("modal-open");
      document.removeEventListener("keydown", onKey);
      resolve(value);
    };
    const onKey = (ev) => {
      if (ev.key === "Escape") { ev.preventDefault(); close(null); }
    };
    pass1.addEventListener("input", validate);
    pass2.addEventListener("input", validate);
    acks.forEach((c) => c.addEventListener("change", validate));
    okBtn.addEventListener("click", () => {
      if (validate()) close({ passphrase: pass1.value });
    });
    cancelBtn.addEventListener("click", () => close(null));
    overlay.addEventListener("click", (ev) => {
      if (ev.target === overlay) close(null);
    });
    document.addEventListener("keydown", onKey);
  });
}

/**
 * Run the `.flagshipkey` export ceremony (heavy warning + strong
 * passphrase + acknowledgment) and download the file.
 * Returns true when a backup file was actually written, false when the
 * user cancelled the ceremony or the export errored. Exported so the
 * first-run wizard's "Secure your account" step can reuse this exact
 * flow instead of rebuilding the backup crypto.
 */
export async function runKeyfileExportCeremony() {
  const session = getSession();
  if (!session.umk) {
    toast(tr("Unlock first"), "err");
    return false;
  }
  const username =
    session.username || profileGet("username") || "";
  const ceremony = await openExportCeremony();
  if (!ceremony) return false;
  try {
    const accountId = profileGet("accountId") || undefined;
    await createBackupFile({
      seed: session.umk,
      username: username || "account",
      accountId,
      passphrase: ceremony.passphrase,
    });
    try { profileSet("keyBackupAt", Date.now()); } catch { /* the warning just asks again */ }
    toast(KEYFILE_COPY.afterSave, "ok");
    return true;
  } catch (e) {
    toast(tr("Backup failed: {0}", e?.message ?? e), "err");
    return false;
  }
}

function runKeyfileExport() {
  void runKeyfileExportCeremony();
}

export async function runKeyfileImport(file) {
  const { inlinePrompt } = await import("../lib/modal.js");
  const fileText = await file.text();
  const passphrase = await inlinePrompt({
    title: tr("Open backup file"),
    message: tr("Enter the passphrase you set when you created this backup."),
    placeholder: tr("Passphrase"),
    type: "password",
    okLabel: tr("Restore"),
    validate: (v) => (v ? null : tr("Passphrase required")),
  });
  if (!passphrase) return;
  const localPassphrase = await inlinePrompt({
    title: tr("Lock this browser"),
    message: tr("Set a passphrase to unlock this account on this browser from now on (8+ characters)."),
    placeholder: tr("New device passphrase"),
    type: "password",
    okLabel: tr("Restore account"),
    validate: (v) => (v && v.length >= 8 ? null : tr("Use at least 8 characters")),
  });
  if (!localPassphrase) return;
  const keystore = await import("../keystore.js");
  let opened;
  let installed = false;
  try {
    opened = await openBackupFile(fileText, passphrase);
    const username = opened.meta.username;
    if (!username) throw new Error("key file names no account");

    // Which key does the account hold now? Every client's derivation of the file's seed is tried
    // (lib/irkLineage.js). A file that holds it signs this browser in at once, as one more device of
    // the account: no re-pair, no wait, nothing changes for the other devices (docs/multi-device.md
    // "A recovered device"). A file that doesn't open the account is refused; nothing is stored.
    const { keyfileImportRefusal } = await import("../lib/keyfileImportTakeover.js");
    const { fetchAccountKeys } = await import("../lib/accountKeyChange.js");
    let account;
    try {
      account = await fetchAccountKeys(username);
    } catch (e) {
      throw keyfileImportRefusal(e?.status === 404 ? "account-not-found" : "unreachable", username);
    }
    const { findRegisteredIrk } = await import("../lib/irkLineage.js");
    const registered = await findRegisteredIrk(opened.seed, account.irkPub);
    if (!registered) throw keyfileImportRefusal("key-mismatch", username);

    const adminRoot = await keyfileAdminRoot(opened, username, keystore, account);
    installed = true;
    // Sign with the key the account holds, whichever client made it, from the first unlock on.
    keystore.adoptRegisteredIrk(registered);
    await installRestoredKey({
      seed: opened.seed,
      meta: opened.meta,
      localPassphrase,
      keystore,
      unlockSession,
      adminRootSeed: adminRoot?.seed ?? null,
    });
    const { addProfile, getActiveProfile, loadProfiles } = await import("../lib/profiles.js");
    const { generateDeviceId } = await import("../lib/accountMetadata.js");
    const { rememberFormerDeviceId, settleOwnDevice } = await import("../lib/recoveredDevice.js");
    // The id this browser held for the account before stays evidence, so the settle adopts its entry.
    rememberFormerDeviceId(username, loadProfiles().profiles.find((p) => p.cloudName === username)?.deviceId);
    const deviceId = generateDeviceId();
    await keystore.ensureRandomAccountDeviceSeed(opened.seed, username, deviceId);
    addProfile({
      cloudName: username,
      cloudRootPubHex: registered.pubHex,
      accountId: username,
      deviceId,
      deviceCapability: null,
      demoServer: null,
    });
    installed = false;
    await pinKeyfileAdminRoot(username, adminRoot);
    // Which device of the account this browser is: a live entry it holds the key of, else a new member device.
    await settleOwnDevice({ session: getSession(), profile: getActiveProfile() }).catch(() => null);
    toast(tr("Signed in to {0}", username), "ok");
    const { dispatchInitialView } = await import("../lib/deepLink.js");
    await dispatchInitialView();
  } catch (e) {
    if (installed) await rollBackImportedKey(keystore, opened?.meta?.username);
    await showImportRefusal(importErrorMessage(e));
  }
}

/**
 * The key file's admin root (iOS and Android v2 files carry it), only when it is the account's own: checked
 * against the admin root the account pinned at claim, as `.com` serves it, and this browser's pin if it has one.
 * A file root that doesn't match is left out, and the person is told.
 */
async function keyfileAdminRoot(opened, username, keystore, account) {
  if (!opened?.adminRootSeed) return null;
  const { matchingAdminRoot } = await import("../lib/keyfileImportTakeover.js");
  const { pinnedAdminRoot } = await import("../lib/accountKeyChange.js");
  const root = account
    ? await matchingAdminRoot(opened.adminRootSeed, {
      accountAdminRootPub: account.adminRootPub,
      localPin: pinnedAdminRoot(username),
      pubHexOf: keystore.adminRootPubHex,
    })
    : null;
  if (!root) toast(tr("The admin key in this file isn't this account's admin key, so this browser didn't keep it."), "err");
  return root;
}

async function pinKeyfileAdminRoot(username, adminRoot) {
  if (!adminRoot) return;
  const { pinAdminRoot } = await import("../lib/accountKeyChange.js");
  pinAdminRoot(username, adminRoot.pubHex);
}

/** A refused import is a sentence in a dialog, not a toast that is gone in a second. */
async function showImportRefusal(message) {
  try {
    const { inlineAlert } = await import("../lib/modal.js");
    await inlineAlert({ title: tr("Couldn't restore this key file"), message });
  } catch {
    toast(message, "err");
  }
}

/** Undo a half-finished install: no key, no unlocked session, no profile. */
async function rollBackImportedKey(keystore, username) {
  try { await keystore.resetDevice(); } catch { /* nothing stored */ }
  try {
    const { lockSession } = await import("../lib/state.js");
    lockSession();
  } catch { /* already locked */ }
  if (username) {
    try {
      const { removeProfile } = await import("../lib/profiles.js");
      removeProfile(username);
    } catch { /* never recorded */ }
  }
}

/**
 * H6 — the grace-period countdown after a keyfile-import takeover is initiated:
 * a live "this device takes over in N — your other devices are being alerted"
 * line, "Finish now" (armed once the grace has elapsed: completes the re-pair
 * and opens the account), "Cancel this request" (the new key signs `.com`'s
 * re-pair objection, then this browser forgets the key file and returns to the
 * welcome page) and Close (the request stays pending; Settings, Trusted devices
 * opens this again).
 *
 * Reuses loginTakeover.js's pure `graceTimeline` (label + ready flag),
 * `finishTakeover` (the CAS-swap completion) and `cancelTakeover`.
 */
async function runImportGraceCountdown(takeover, keystore) {
  const { graceTimeline, finishTakeover, cancelTakeover } = await import("../lib/loginTakeover.js");
  const { clearPendingKeyfileTakeover, savePendingKeyfileTakeover } = await import("../lib/keyfileImportTakeover.js");
  const { dispatchInitialView } = await import("../lib/deepLink.js");
  savePendingKeyfileTakeover(takeover);

  let host = document.getElementById("flagship-modal-host");
  if (!host) {
    host = document.createElement("div");
    host.id = "flagship-modal-host";
    document.body.appendChild(host);
  }
  const overlay = document.createElement("div");
  overlay.className = "modal-overlay";
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.innerHTML = `
    <div class="modal-card" role="document" data-testid="keyfile-takeover-countdown">
      <h3 class="modal-title">${tr("Bringing this device in")}</h3>
      <p class="modal-message" data-grace-line></p>
      <p class="modal-message">${tr("When it finishes, the account's identity key changes, your other devices are told, and your servers end their browser sessions.")}</p>
      <p class="modal-message note small">${tr("You can close this: the request stays pending. Open it again from Settings, Trusted devices.")}</p>
      <div class="row-2 mt-3">
        <button data-grace-finish disabled>${tr("Finish now")}</button>
        <button class="secondary" data-grace-close data-testid="keyfile-takeover-close">${tr("Close")}</button>
      </div>
      <button class="danger full-width mt-2" data-grace-cancel data-testid="keyfile-takeover-cancel">${tr("Cancel this request")}</button>
    </div>
  `;
  host.appendChild(overlay);
  document.body.classList.add("modal-open");

  const lineEl = overlay.querySelector("[data-grace-line]");
  const finishBtn = overlay.querySelector("[data-grace-finish]");
  const closeBtn = overlay.querySelector("[data-grace-close]");
  const cancelBtn = overlay.querySelector("[data-grace-cancel]");
  let tickHandle = null;
  let busy = false;

  const close = () => {
    if (tickHandle) clearInterval(tickHandle);
    document.removeEventListener("keydown", onKey);
    overlay.remove();
    document.body.classList.remove("modal-open");
  };

  const paint = () => {
    const vm = graceTimeline(takeover.rePair);
    lineEl.textContent = vm.label;
    finishBtn.disabled = !vm.actionEnabled || busy;
    cancelBtn.disabled = busy;
    closeBtn.disabled = busy;
  };

  const dismiss = async () => {
    if (busy) return;
    close();
    toast(tr("The request is still pending. Open it again from Settings, Trusted devices."), "ok");
    await dispatchInitialView();
  };
  function onKey(ev) {
    // A confirm opened above this card handles its own Escape.
    if (ev.key === "Escape" && host.lastElementChild === overlay) { ev.preventDefault(); void dismiss(); }
  }
  document.addEventListener("keydown", onKey);
  closeBtn.addEventListener("click", () => { void dismiss(); });

  cancelBtn.addEventListener("click", async () => {
    if (busy) return;
    const { inlineConfirm } = await import("../lib/modal.js");
    const ok = await inlineConfirm({
      title: tr("Cancel this request?"),
      message: tr("Your account keeps its current key and nothing changes on your other devices. This browser forgets the key file; you can sign in again later."),
      okLabel: tr("Cancel this request"),
      cancelLabel: tr("Keep waiting"),
      danger: true,
    });
    document.body.classList.add("modal-open");
    if (!ok) return;
    busy = true;
    paint();
    try {
      await cancelTakeover(takeover, {
        signWithIrkVersioned: keystore.signWithIrkVersioned,
        deriveIrkVersioned: keystore.deriveIrkVersioned,
        bytesToHex: keystore.bytesToHex,
      });
      clearPendingKeyfileTakeover(takeover.username);
      close();
      await rollBackImportedKey(keystore, takeover.username);
      toast(tr("Request cancelled. Your account keeps its key."), "ok");
      show("view-bootstrap");
    } catch (e) {
      busy = false;
      paint();
      toast(failureText(e, tr("Couldn't cancel the request: ")), "err");
    }
  });

  finishBtn.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    finishBtn.disabled = true;
    finishBtn.textContent = tr("Finishing…");
    try {
      const result = await finishTakeover(takeover, {
        signWithIrkVersioned: keystore.signWithIrkVersioned,
        deriveIrkVersioned: keystore.deriveIrkVersioned,
        bytesToHex: keystore.bytesToHex,
        // The re-pair ROTATED to takeover.newIrkVersion; once the swap
        // completes server-side, persist that version locally so subsequent
        // signing (push, orders, …) uses the rotated device key — mirrors
        // Android's setPendingIrkRotationVersion + finalize.
        finalizeV2Irk: async () => {
          clearPendingKeyfileTakeover(takeover.username);
          if (takeover?.newIrkVersion) {
            try {
              const { setCurrentIrkVersion } = await import("../keystore.js");
              setCurrentIrkVersion(takeover.newIrkVersion);
            } catch { /* best-effort — the swap already succeeded server-side */ }
          }
        },
        openAccount: async () => {
          close();
          await dispatchInitialView();
        },
      });
      if (result.outcome === "objected" || result.outcome === "expired" || result.outcome === "needs-key") {
        clearPendingKeyfileTakeover(takeover.username);
        toast(result.message, "err");
        close();
      } else if (result.outcome === "too-early") {
        // The button shouldn't be reachable before the deadline; re-arm.
        busy = false;
        finishBtn.textContent = tr("Finish now");
        paint();
      }
    } catch (e) {
      toast(humanError(e), "err");
      busy = false;
      finishBtn.textContent = tr("Finish now");
      paint();
    }
  });

  paint();
  tickHandle = setInterval(paint, 1000);
}

/**
 * Open the countdown of a key-file takeover this browser started and closed. The
 * key comes from the unlocked account. Resolves false when there is nothing to open.
 */
export async function reopenKeyfileTakeover(username) {
  const { pendingKeyfileTakeover } = await import("../lib/keyfileImportTakeover.js");
  const saved = pendingKeyfileTakeover(username);
  const seed = getSession()?.umk;
  if (!saved || !(seed instanceof Uint8Array)) return false;
  const keystore = await import("../keystore.js");
  await runImportGraceCountdown({ ...saved, seed }, keystore);
  return true;
}

/** Cloud recovery's "How this works", in a dialog made on demand (the lock
 *  sweep removes every dialog in the page, so none can live in the markup). */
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

export function initRecoveryView() {
  $("recovery-back")?.addEventListener("click", () => show("view-settings-tab"));
  // "How this works" sits behind the (?) at the top right, as on iOS and Android.
  const help = $("recovery-help");
  const helpIcon = help?.querySelector(".icon");
  if (helpIcon) helpIcon.innerHTML = helpCircleIcon;
  help?.addEventListener("click", openRecoveryHelp);
  $("recovery-keyfile-export")?.addEventListener("click", runKeyfileExport);
  $("recovery-keyfile-input")?.addEventListener("change", (ev) => {
    const f = ev.target.files?.[0];
    if (f) runKeyfileImport(f);
    ev.target.value = "";
  });
  $("recovery-export")?.addEventListener("click", exportWrapped);
  $("recovery-import-input")?.addEventListener("change", (ev) => {
    const f = ev.target.files?.[0];
    if (f) importWrapped(f);
  });
  $("recovery-cloud-setup")?.addEventListener("click", runSetupCloud);
  $("recovery-cloud-update")?.addEventListener("click", runUpdateCloud);
  $("recovery-cloud-remove")?.addEventListener("click", runRemoveCloud);
  $("recovery-totp-toggle")?.addEventListener("click", runToggleRecoveryTotp);
  // J.4 integration: after a recovery binds, the user lands here. The
  // "reattach progress" button opens the per-app re-issuance summary.
  $("recovery-open-reattach")?.addEventListener("click", async () => {
    const { enterPostRecovery } = await import("./post-recovery.js");
    enterPostRecovery();
  });
}

export function enterRecovery() {
  show("view-recovery");
  void refreshCloudStatus();
  void refreshReattachVisibility();
}
