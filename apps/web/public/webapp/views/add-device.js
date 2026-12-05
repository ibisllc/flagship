// "Add a device" in the webapp (Q01 P14 part 2; docs/architecture-v2/pq-suites.md §34, §32.5).
//
// A browser never holds `admin` (§28.4), so it cannot add a device itself. When this browser profile keeps the
// account's recovery key (the key surface made at sign-up), the recovery window is the admin: it makes the QR's key,
// shows the 6-digit code and the request, and confirms with the recovery passkey; this page shows the QR it is handed
// and carries the sealed frames to the relay (lib/recoverySurface.js addDeviceThroughSurface). Otherwise an admin phone
// adds devices (Settings, Add a device there), and this page says so.

import { $, registerView, show } from "../lib/router.js";
import { getSession } from "../lib/state.js";
import { toast } from "../lib/toast.js";
import { escapeHtml } from "../lib/util.js";
import { addDeviceThroughSurface, openRecoverySurface } from "../lib/recoverySurface.js";
import { openQrRelayV3 } from "../lib/qrRelayV3.js";
import { parseJoinLink } from "../lib/enrolJoin.js";
import { controlHost } from "../lib/apex.js";
import { needsApprovalText } from "../lib/browserSession.js";
import { humanError } from "../lib/humanError.js";

import { tr } from "../lib/i18n.js";
registerView("view-add-device");

/** Who may add a device (§28.4): an admin credential only; from a browser that is its recovery window. */
export const ADD_DEVICE_ADMIN_ONLY = tr("Only an admin device of this account can add devices.");

export const ADMIN_RISK_WARNING =
  tr("This shares your account keys with the new device. Anyone who scans this code can join your account, so only use it for your own devices. To give another person access, use Share this server on the server's page.");
export const NO_SCREENSHOT_WARNING =
  tr("Don't screenshot this code. A captured still can be used to join the account. The code also expires shortly.");

let running = false;

function setStatus(kind, text) {
  const el = $("add-device-status");
  if (!el) return;
  el.classList.remove("ok", "err", "warn");
  if (kind === "done") el.classList.add("ok");
  else if (kind === "error") el.classList.add("err");
  else if (kind === "active") el.classList.add("warn");
  el.textContent = text;
}

async function renderQr(link) {
  const box = $("add-device-qr");
  if (!box) return;
  try {
    const m = await import("/qrEncoder.js");
    box.innerHTML = m.renderQrSvg(link, { size: 240, foreground: "#0A0A09", background: "transparent" });
  } catch {
    box.textContent = link;
  }
  const linkBox = $("add-device-link");
  if (linkBox) linkBox.value = link;
  $("add-device-qr-card")?.classList.remove("hidden");
}

function addDeviceText(e) {
  switch (e?.code) {
    case "popup-blocked":
      return tr("Allow pop-ups for this site, then try again: devices are added in your recovery window.");
    case "no-key-surface":
      return tr("This browser doesn't keep your account's recovery key. Add the device from an admin phone: Settings, Add a device.");
    case "cancelled":
      return tr("Cancelled. Nothing was changed.");
    case "expired":
    case "session-closed":
      return tr("The other device left or the code didn't match. Nothing was changed. Start again with a new code.");
    default:
      return e?.code ? tr("Couldn't add the device ({0}). Try again.", String(e.code)) : humanError(e);
  }
}

async function startWithSurface() {
  if (running) return;
  const session = getSession();
  const account = session.accountId ?? session.username;
  if (!account) return toast(tr("Unlock the webapp first"), "err");
  running = true;
  setStatus("active", tr("Confirm in the recovery window. It shows the code to compare."));
  try {
    await addDeviceThroughSurface({
      account,
      win: openRecoverySurface("add"),
      onQr: (url) => {
        void renderQr(url);
        setStatus("active", tr("Scan this code with the other browser, or open the link there. Then compare the 6-digit code in the recovery window with the other screen."));
      },
      relay: openQrRelayV3,
      parseQr: parseJoinLink,
      apexHost: controlHost(),
    });
    setStatus("done", tr("Added. The other browser is now part of this account."));
    toast(tr("Device added"), "ok");
  } catch (e) {
    console.error(e);
    setStatus("error", addDeviceText(e));
  } finally {
    running = false;
    $("add-device-qr-card")?.classList.add("hidden");
  }
}

export function renderAddDevice() {
  const root = $("add-device-content");
  if (!root) return;
  // A demo profile (operator-held until P42) has no recovery window to approve from.
  const canUseSurface = !!getSession().credential;
  root.innerHTML = `
    <div class="card warning" data-section="risk">
      <p class="note">${tr("<strong>Heads up.</strong> {0}", escapeHtml(ADMIN_RISK_WARNING))}</p>
    </div>
    <div class="card" data-section="approve">
      <p class="note">${escapeHtml(needsApprovalText())}</p>
      <p class="note small">${tr("From this browser: your recovery window adds the device after you confirm with your recovery passkey. From a phone: open Settings, Add a device on an admin phone and scan its code with the new device.")}</p>
      <button id="add-device-surface" class="full-width mt-2" ${canUseSurface ? "" : "disabled"}>${tr("Add with my recovery window")}</button>
    </div>
    <div class="card mt-2 hidden" id="add-device-qr-card" data-section="qr">
      <div id="add-device-qr" class="qr-box" aria-label="${tr("Pairing QR")}"></div>
      <p class="note small err-text" data-section="no-screenshot">⚠️ ${escapeHtml(NO_SCREENSHOT_WARNING)}</p>
      <label class="mt-2 small">${tr("Or share this link")}</label>
      <input id="add-device-link" class="modal-input" readonly value="" />
    </div>
    <p class="note" id="add-device-status"></p>
    <div class="row-2 mt-2">
      <button class="secondary" id="add-device-back">${tr("← Back")}</button>
    </div>
  `;
  $("add-device-surface")?.addEventListener("click", () => void startWithSurface());
  $("add-device-back")?.addEventListener("click", () => show("view-trusted-devices"));
}

export async function enterAddDevice() {
  show("view-add-device");
}

export function initAddDeviceView() {
  document.addEventListener("flagship:view-shown", (ev) => {
    if (ev.detail?.id === "view-add-device") renderAddDevice();
  });
}
