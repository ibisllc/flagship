// The incoming /join view (Q01 P14 part 2; docs/architecture-v2/pq-suites.md §34): this browser joins an account over
// QR pipe v3 and enrolment v3 as the scanner. An admin device (an admin phone, or the account's recovery window in
// another browser) shows the QR; this page opens its link (deep link, paste or scan), both screens show the same
// 6-digit code, and only after the person confirms it here does this browser send its new credential's public record
// and the permissions it asks for. The admin confirms there; this page verifies what comes back (lib/enrolJoin.js) and
// opens the account with the new credential. No account key ever comes here.

import { $, registerView, show } from "../lib/router.js";
import { addProfile } from "../lib/profiles.js";
import { dispatchInitialView } from "../lib/deepLink.js";
import { toast } from "../lib/toast.js";
import { humanError } from "../lib/humanError.js";
import { escapeHtml } from "../lib/util.js";
import { joinWithQr, parseJoinLink } from "../lib/enrolJoin.js";
import { openCredentialSession, saveEnrolment, sessionAccountName } from "../lib/browserSession.js";
import { setCredentialSession } from "../lib/state.js";
import { set as profileSet } from "../lib/profilesStore.js";

import { tr } from "../lib/i18n.js";
registerView("view-join");

// Anti-double-tap gate (ms) for "Codes match": mirrors the iOS AddDeviceViewModel 600 ms `gateExpired` window (Android
// ConfirmSas.gateExpired), so a reflexive double-tap cannot confirm a code the person has not compared.
export const SAS_CONFIRM_GATE_MS = 600;

export const INCOMING_RISK_WARNING =
  tr("Scanning this links this device to someone else's Flagship account and copies their account keys here. Only continue if you trust the person showing the code.");
export const NO_SCREENSHOT_WARNING =
  tr("Don't screenshot this code. A captured still can be used to join the account. The code also expires shortly.");

let pendingLink = null; // the v3 join link text
let activeCancel = null;

function setStatus(kind, text) {
  const el = $("join-status");
  if (!el) return;
  el.classList.remove("ok", "err", "warn");
  if (kind === "done") el.classList.add("ok");
  else if (kind === "error") el.classList.add("err");
  else if (kind === "active") el.classList.add("warn");
  el.textContent = text;
}

function joinText(e) {
  switch (e?.code) {
    case "qr-commit-mismatch":
      return tr("The other device's code check failed. Nothing was changed. Start again with a new code.");
    case "expired":
      return tr("This code expired. Ask the other device for a new one.");
    case "session-closed":
      return tr("The other device left or the code didn't match. Nothing was changed. Start again with a new code.");
    case "enrol-mismatch":
    case "auth-state-stale":
    case "auth-state-unknown":
    case "receipt-bad":
      return tr("What the other device sent doesn't check out. Nothing was saved here.");
    default:
      return tr("Couldn't join ({0}). Try again with a new code.", String(e?.code ?? e?.message ?? "failed"));
  }
}

/** A device name the request carries: 1-64 UTF-8 bytes (§34.4). */
function labelOf(name) {
  let s = String(name ?? "").trim();
  while (new TextEncoder().encode(s).length > 64) s = s.slice(0, -1);
  return s || tr("This browser");
}

function waitForSasConfirm(sas) {
  $("join-sas").textContent = `${sas.slice(0, 3)} ${sas.slice(3)}`;
  setStatus("active", tr("Compare this code with the other screen, then confirm."));
  return new Promise((resolve) => {
    const ok = $("join-confirm");
    const cancel = $("join-cancel");
    if (!ok) return resolve(false);
    ok.disabled = true;
    setTimeout(() => {
      if ($("join-confirm") === ok) ok.disabled = false;
    }, SAS_CONFIRM_GATE_MS);
    const onOk = () => {
      cancel?.removeEventListener("click", onCancel);
      ok.disabled = true;
      resolve(true);
    };
    const onCancel = () => {
      ok.removeEventListener("click", onOk);
      resolve(false);
    };
    ok.addEventListener("click", onOk, { once: true });
    cancel?.addEventListener("click", onCancel, { once: true });
    activeCancel = onCancel;
  });
}

async function startJoin() {
  if (!pendingLink) {
    setStatus("error", tr("No pairing link. Open the code the other device shows."));
    return;
  }
  const link = pendingLink;
  pendingLink = null;
  setStatus("active", tr("Connecting to the other device…"));
  try {
    const label = labelOf(tr("This browser"));
    const enrolled = await joinWithQr({
      link,
      label,
      onSas: waitForSasConfirm,
      onStep: (step) => {
        if (step === "approval") setStatus("active", tr("Waiting for approval on the other device…"));
      },
    });
    await saveEnrolment(enrolled);
    const opened = await openCredentialSession({ accountId: enrolled.accountId, username: null, stored: enrolled.stored });
    const username = (await sessionAccountName(opened)) ?? enrolled.accountId;
    opened.username = username;
    addProfile({ cloudName: username, accountId: enrolled.accountId, credId: enrolled.credId, deviceCapability: null, demoServer: null }, { setActive: true });
    try { profileSet("username", username); } catch { /* storage off */ }
    setCredentialSession(opened);
    // P15: with `use:directory` the browser keeps its own sealed name, so Trusted devices can show it everywhere.
    if (opened.permissions.includes("use:directory")) {
      import("../lib/credentialDirectory.js").then((cd) => cd.writeOwnDeviceLabel(opened, label)).catch(() => { /* named again from Trusted devices */ });
    }
    setStatus("done", tr("This browser is now part of the account."));
    toast(tr("Joined"), "ok");
    await dispatchInitialView();
  } catch (e) {
    console.error(e);
    setStatus("error", joinText(e));
  } finally {
    activeCancel = null;
  }
}

/** Called by the boot path for a /join deep link, or with a pasted or scanned link. */
export function enterJoin(link) {
  pendingLink = typeof link === "string" && parseJoinLink(link) ? link : null;
  show("view-join");
  renderJoin();
}

function renderJoin() {
  const root = $("join-content");
  if (!root) return;
  root.innerHTML = `
    <div class="card warning" data-section="risk">
      <p class="note">${tr("<strong>Heads up.</strong> {0}", escapeHtml(INCOMING_RISK_WARNING))}</p>
    </div>
    <div class="card" data-section="sas">
      <div class="row"><span class="label">${tr("Match code")}</span>
        <span class="value mono" id="join-sas">— — —</span></div>
      <p class="note small">${tr("This must match the 6-digit code on the other screen. If it doesn't, cancel: someone may be intercepting.")}</p>
      <p class="note small err-text" data-section="no-screenshot">⚠️ ${escapeHtml(NO_SCREENSHOT_WARNING)}</p>
      <div class="row-2 mt-2">
        <button class="secondary" id="join-cancel">${tr("Cancel")}</button>
        <button id="join-confirm" disabled>${tr("Codes match — continue")}</button>
      </div>
    </div>
    <p class="note" id="join-status"></p>
  `;
  $("join-cancel")?.addEventListener("click", () => activeCancel?.());
  void startJoin().catch((e) => setStatus("error", humanError(e)));
}

export function initJoinView() {
  // No router event needed: enterJoin() is called from the boot path.
}

// Settings → "Scan a code or enter a link": one place for every Flagship code
// or link (a pairing code that adds this browser to another account, a
// private app's sign-in link, a share link, a server transfer offer). A pasted
// link takes the same parser and the same screen as a scanned one, so it is no
// weaker: a join still asks for the 6-digit match code on both screens.
// MIRRORS iOS ScanOrLinkScreen and Android ScanOrLinkScreen.

export const JOIN_ANOTHER_TITLE = tr("Scan a code or enter a link");
export const JOIN_ANOTHER_MESSAGE =
  tr("Scan a Flagship QR code, or paste its link. To add this browser to another account, open Settings → Trusted devices → Add device on a device of that account.");
export const JOIN_LINK_INVALID = tr("That isn't a pairing link. It looks like https://flagshipserver.com/join#v=3&c=enrol…");
export const LINK_INVALID = tr("That isn't a Flagship code or link. Copy the whole link and try again.");
export const JOIN_SCAN_FAILED = tr("Couldn't scan. Paste the link instead.");

/** The pairing link in what was pasted or scanned, or an error sentence. */
export function readJoinInput(text) {
  const raw = String(text ?? "").trim();
  return parseJoinLink(raw) ? { link: raw, error: "" } : { link: null, error: JOIN_LINK_INVALID };
}

/** Open what was scanned or pasted on the screen a tapped link opens. */
export async function openFlagshipLink(found) {
  switch (found.kind) {
    case "join":
      return enterJoin(found.value);
    case "access": {
      const { enterAccessAuthorize } = await import("./access-authorize.js");
      return enterAccessAuthorize(found.value);
    }
    case "share": {
      const { enterShareAccept } = await import("./share-accept.js");
      const { canAddServers, refuseAddServer } = await import("../lib/addServerGate.js");
      if (!canAddServers()) return refuseAddServer();
      return enterShareAccept(found.value);
    }
    case "transfer": {
      const { enterTransferClaim } = await import("./transfer-claim.js");
      return enterTransferClaim(found.value).catch((e) => {
        if (e?.code !== "cancelled") throw e;
      });
    }
    default:
      return undefined;
  }
}

export async function openScanOrLink({ canScan = null } = {}) {
  const { scanWithCamera, hasBarcodeDetector } = await import("../qrScanner.js");
  const { classifyFlagshipLink } = await import("../lib/flagshipLinkInput.js");
  const scan = canScan ?? hasBarcodeDetector();
  const canPaste = typeof navigator !== "undefined" && typeof navigator.clipboard?.readText === "function";
  const dlg = document.createElement("dialog");
  dlg.className = "modal-card";
  dlg.setAttribute("aria-label", JOIN_ANOTHER_TITLE);
  dlg.innerHTML = `
    <h3 class="modal-title">${escapeHtml(JOIN_ANOTHER_TITLE)}</h3>
    <p class="modal-message">${escapeHtml(JOIN_ANOTHER_MESSAGE)}</p>
    ${scan
      ? `<button class="secondary full-width mt-2" data-join-scan>${tr("Scan QR with camera")}</button>
         <video class="full-width mt-2 hidden scan-video" data-join-video playsinline muted></video>`
      : ""}
    <label class="mt-3" for="scan-or-link-input">${tr("Code or link")}</label>
    <div class="input-with-action">
      <input id="scan-or-link-input" data-join-input placeholder="https://flagshipserver.com/…" autocomplete="off" autocapitalize="off" spellcheck="false" />
      ${canPaste ? `<button class="secondary" data-join-paste>${tr("Paste")}</button>` : ""}
    </div>
    <p class="modal-error err-text hidden" data-join-error></p>
    <div class="row-2 mt-3">
      <button class="secondary" data-join-cancel>${tr("Cancel")}</button>
      <button data-join-continue>${tr("Open")}</button>
    </div>`;
  document.body.appendChild(dlg);
  dlg.showModal();
  const q = (s) => dlg.querySelector(s);
  const input = q("[data-join-input]");
  const err = q("[data-join-error]");
  const video = q("[data-join-video]");
  const showError = (text) => {
    err.textContent = text;
    err.classList.remove("hidden");
  };
  const stopScan = () => {
    const stream = video?.srcObject;
    stream?.getTracks?.().forEach((t) => t.stop());
    if (video) video.srcObject = null;
  };
  const close = () => {
    stopScan();
    if (dlg.open) dlg.close();
    dlg.remove();
  };
  const go = (text) => {
    const found = classifyFlagshipLink(text);
    if (!found) return showError(LINK_INVALID);
    close();
    void openFlagshipLink(found).catch((e) => toast(humanError(e), "err"));
  };
  q("[data-join-cancel]").addEventListener("click", close);
  q("[data-join-continue]").addEventListener("click", () => go(input.value));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      go(input.value);
    }
  });
  q("[data-join-paste]")?.addEventListener("click", async () => {
    try {
      input.value = (await navigator.clipboard.readText()) ?? "";
      err.classList.add("hidden");
      input.focus();
    } catch {
      input.focus();
    }
  });
  q("[data-join-scan]")?.addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    btn.textContent = tr("Scanning…");
    video?.classList.remove("hidden");
    try {
      go(String(await scanWithCamera(video, { timeoutMs: 30_000 })));
    } catch {
      showError(JOIN_SCAN_FAILED);
    } finally {
      stopScan();
      video?.classList.add("hidden");
      btn.disabled = false;
      btn.textContent = tr("Scan QR with camera");
    }
  });
  input.focus();
}
