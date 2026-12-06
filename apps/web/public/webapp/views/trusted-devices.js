// Trusted devices are loaded only through the signed account directory.
// Human names are decrypted in this unlocked client and never returned by
// the control plane.

import { adminGrantKey } from "../lib/adminByGrant.js";
import { $, registerView, show } from "../lib/router.js";
import { humanError } from "../lib/humanError.js";
import { getSession, unlockSession } from "../lib/state.js";
import { forgetCredential, holds, maySign, removeOwnCredential, removeSelfIfReachable, stillListedNotice } from "../lib/browserSession.js";
import { permissionAllowed } from "../lib/revocation.js";
import { isAdminDevice } from "../lib/memberRoles.js";
import { ADD_DEVICE_ADMIN_ONLY } from "./add-device.js";
import { escapeHtml } from "../lib/util.js";
import { toast } from "../lib/toast.js";
import { formatWhen } from "../lib/dateFormat.js";
import {
  completeReplaceDeviceCeremony,
  fetchPendingRePair,
} from "../lib/replaceDeviceCeremony.js";
import { currentIrkVersion, setCurrentIrkVersion } from "../keystore.js";
import { renderPendingBanner, shouldRenderBanner } from "../lib/pendingRePairBanner.js";
import {
  VETO_CONFIRM_MESSAGE,
  VETO_CONFIRM_TITLE,
  renderRecoveryReview,
  shouldRenderRecoveryReview,
  submitRecoveryVeto,
} from "../lib/recoveryVeto.js";
import { updateAccountDisplayName, updateSelfDisplayName } from "../lib/accountDirectory.js";
import { editWithRecoverySurface } from "../lib/recoverySurface.js";

import { tr } from "../lib/i18n.js";
registerView("view-trusted-devices");

/** Cached state: last-fetched devices + ETag for the If-Match flow.
 *  `pendingRePair` mirrors the GET /api/users/:u/re-pair snapshot so a
 *  fresh load can surface the banner without re-initiating. */
const state = {
  username: "",
  devices: [],
  accountDisplayName: null,
  accountProfile: null,
  selfProfiles: [],
  managedProfiles: [],
  pendingRePair: null,
  keyfileTakeover: false,
};

function platformIcon(p) {
  return ({
    ios: "📱",
    android: "🤖",
    web: "🌐",
    macos: "💻",
    windows: "💻",
    linux: "💻",
  })[p] ?? "❔";
}

function platformDisplay(p) {
  return ({
    ios: "iPhone / iPad",
    android: "Android",
    web: "Web",
    macos: "Mac",
    windows: tr("Windows PC"),
    linux: tr("Linux PC"),
  })[p] ?? (p || tr("Unknown platform"));
}

/** The name shown for a device row. Never renders the literal string
 *  "undefined": falls back to a platform-derived label, then a short
 *  token id, then a generic name — so a record missing its `label`
 *  (or `label` AND `platform`) still reads sensibly. */
function deviceName(device) {
  if (device.displayName) return device.displayName;
  return tr("{0} · Device {1}", platformDisplay(device.platformClass), device.supportCode ?? device.deviceId.slice(0, 8));
}

function relative(ms) {
  if (!ms) return "unknown";
  const d = Date.now() - ms;
  const s = Math.max(0, Math.floor(d / 1000));
  if (s < 60) return tr("just now");
  if (s < 3600) return tr("{0}m ago", Math.floor(s / 60));
  if (s < 86_400) return tr("{0}h ago", Math.floor(s / 3600));
  return tr("{0}d ago", Math.floor(s / 86_400));
}

async function fetchDevices() {
  const session = getSession();
  const username = session.username;
  if (!username) {
    state.username = "";
    state.devices = [];
    state.accountDisplayName = null;
    return;
  }
  state.username = username;
  const directory = await (await import("./rotateAccountKey.js")).directoryWithSelf();
  state.accountDisplayName = directory.accountDisplayName;
  state.accountProfile = directory.accountProfile;
  state.selfProfiles = directory.selfProfiles;
  state.managedProfiles = directory.managedProfiles;
  state.devices = directory.devices;
}

async function fetchPendingRePairSnapshot() {
  if (!state.username) {
    state.pendingRePair = null;
    return;
  }
  try {
    const out = await fetchPendingRePair({ username: state.username });
    state.pendingRePair = out;
  } catch {
    state.pendingRePair = null;
  }
}

/** v1.2 Phase 4 — a row is quarantined while its 14-day window from
 *  admission has not yet elapsed. The clock icon + disabled Remove
 *  button surface the state to the user. */
function isQuarantined(device) {
  const until = device.quarantineUntil;
  return typeof until === "number" && until > 0 && until > Date.now();
}

/** Tooltip / toast copy for a quarantined row. Mirrors the iOS +
 *  Android helpers so the message is byte-stable across surfaces. */
function quarantineMessage(device) {
  const until = device.quarantineUntil;
  if (!until) return tr("This device is in quarantine. Use another device.");
  return tr("Quarantined until {0}. Use another device.", formatWhen(until));
}

/** A credential kind in words. */
function kindName(kind) {
  return { phone: tr("Phone"), browser: tr("Browser"), "key-surface": tr("Recovery window"), watch: tr("Watch"), share: tr("Shared server") }[kind] ?? kind;
}

/** The first 8 bytes of credId in four groups (a display aid only). */
function fingerprintOf(credId) {
  return [0, 4, 8, 12].map((i) => credId.slice(i, i + 4)).join(" ");
}

/**
 * A 0.5 credential of the verified head (Q01 P15, P28): its name (the admin's managed label first, else its own),
 * kind and fingerprint; Remove, Edit permissions and the managed name go through the recovery window, which signs the
 * `change` (a browser never holds `admin`).
 */
function renderCredentialCard(device) {
  const kind = kindName(device.kind);
  const fingerprint = fingerprintOf(device.credId);
  const id = escapeHtml(device.credId);
  return `
    <div class="card" data-device-id="${id}">
      <div class="row">
        <div class="weight-600">
          ${escapeHtml(device.displayName ?? tr("{0} · Device {1}", kind, fingerprint))}
          ${device.isCurrent ? `<span class="pill">${tr("This device")}</span>` : ""}
          ${device.permissions.includes("admin") ? `<span class="pill">${tr("Administrator")}</span>` : ""}
          ${device.managed ? `<span class="pill">${tr("Managed")}</span>` : ""}
        </div>
      </div>
      <div class="note small">${escapeHtml(kind)} · <span class="mono">${escapeHtml(fingerprint)}</span></div>
      <div class="row mt-2">
        ${device.isCurrent && holds(getSession(), "use:directory") ? `<button class="secondary" data-self-rename="${id}">${tr("Rename this device")}</button>` : ""}
        ${device.isCurrent ? "" : `<button class="secondary" data-cred-name="${id}">${device.managed ? tr("Edit managed name") : tr("Set managed name")}</button>`}
        ${device.managed && !device.isCurrent ? `<button class="secondary" data-cred-name-clear="${id}">${tr("Remove managed name")}</button>` : ""}
        ${device.isCurrent ? "" : `<button class="secondary" data-cred-perms="${id}">${tr("Edit permissions")}</button>`}
        <button class="secondary danger" data-cred-remove="${id}">${device.isCurrent ? tr("Remove this browser") : tr("Remove from account")}</button>
      </div>
    </div>
  `;
}

function renderDeviceCard(device) {
  if (device.credId) return renderCredentialCard(device);
  const quarantined = isQuarantined(device);
  const quarantineMsg = quarantined ? quarantineMessage(device) : "";
  return `
    <div class="card" data-device-id="${escapeHtml(device.deviceId)}"
         ${quarantined ? `data-quarantined="true"` : ""}>
      <div class="row">
        <div class="weight-600">
          <span aria-hidden="true">${platformIcon(device.platformClass)}</span>
          ${escapeHtml(deviceName(device))}
          ${device.isCurrent ? `<span class="pill">${tr("This device")}</span>` : ""}
          ${device.grant?.signerRoot === "admin-root" ? `<span class="pill">${tr("Administrator")}</span>` : ""}
          ${device.managed ? `<span class="pill">${device.locked ? tr("Managed · locked") : tr("Managed")}</span>` : ""}
        </div>
      </div>
      <div class="note small">
        ${device.lastSeenAt > device.createdAt
          ? tr("{0} · Device {1} · added {2} · last seen {3}", escapeHtml(platformDisplay(device.platformClass)), escapeHtml(device.supportCode ?? device.deviceId.slice(0, 8)), escapeHtml(relative(device.createdAt)), escapeHtml(relative(device.lastSeenAt)))
          : tr("{0} · Device {1} · added {2}", escapeHtml(platformDisplay(device.platformClass)), escapeHtml(device.supportCode ?? device.deviceId.slice(0, 8)), escapeHtml(relative(device.createdAt)))}
      </div>
      <div class="row mt-2">
        ${device.isCurrent ? `<button class="secondary" data-self-rename="${escapeHtml(device.deviceId)}">${tr("Rename this device")}</button>` : ""}
      </div>
      ${quarantined
        ? `<div class="note small err-text">${escapeHtml(quarantineMsg)}</div>`
        : ""}
    </div>
  `;
}

function renderAddDeviceGate() {
  const btn = $("trusted-devices-add");
  if (!btn) return;
  // A credential session adds devices through its recovery window (views/add-device.js).
  const admin = isAdminDevice(getSession()) || !!getSession().credential;
  btn.disabled = !admin;
  let note = $("trusted-devices-add-note");
  if (!admin && !note) {
    note = document.createElement("p");
    note.id = "trusted-devices-add-note";
    note.className = "note small";
    note.textContent = ADD_DEVICE_ADMIN_ONLY;
    btn.insertAdjacentElement("afterend", note);
  } else if (admin && note) note.remove();
}

async function renderTrustedDevices() {
  const root = $("trusted-devices-list");
  if (!root) return;
  renderAddDeviceGate();
  root.innerHTML = `<div class="card placeholder">${tr("Loading devices…")}</div>`;
  try {
    await fetchDevices();
    await fetchPendingRePairSnapshot();
    state.keyfileTakeover = await keyfileTakeoverPending(state.username, state.pendingRePair);
    state.ownReplace = state.keyfileTakeover || await isOwnReplacement(state.pendingRePair);
    const bannerHtml = state.keyfileTakeover
      ? renderKeyfileTakeoverCard()
      : (!state.ownReplace && renderRecoveryReview(state.pendingRePair, isAdminDevice(getSession()))) || renderPendingBanner(state.pendingRePair);
    if (state.devices.length === 0) {
      root.innerHTML = `
        ${bannerHtml}
        <div class="card">
          <div class="weight-600">${tr("Just this device")}</div>
          <p class="note small">
            ${tr("Sign in on a phone or tablet to add a trusted device.")}
          </p>
        </div>`;
      bindPendingBanner();
      return;
    }
    const accountHeader = `
      <div class="card">
        <div class="weight-600">${escapeHtml(state.accountDisplayName ?? `@${state.username}`)}</div>
        <div class="note small">${tr("@{0} · public routing address", escapeHtml(state.username))}</div>
        ${getSession().adminRootSeed || (maySign(getSession(), "com.profile-write") && holds(getSession(), "use:directory")) ? `<button class="secondary mt-2" id="edit-account-display-name">${tr("Edit account name")}</button>` : ""}
      </div>`;
    const keyChange = await import("./rotateAccountKey.js");
    const progressCard = await keyChange.renderAccountKeyProgress().catch(() => "");
    const live = state.devices.filter((d) => d.revokedAt == null);
    root.innerHTML = bannerHtml + progressCard + accountHeader + live.map(renderDeviceCard).join("");
    keyChange.bindAccountKeyProgress(root, () => renderTrustedDevices());
    bindPrivateNameActions(root);
    bindCredentialActions(root);
    bindPendingBanner();
  } catch (e) {
    root.innerHTML = `<div class="card placeholder err-text">${escapeHtml(e.message ?? tr("Couldn't load devices"))}</div>`;
  }
}

function bindPrivateNameActions(root) {
  document.getElementById("edit-account-display-name")?.addEventListener("click", async () => {
    const { inlinePrompt } = await import("../lib/modal.js");
    const name = await inlinePrompt({
      title: tr("Edit account name"),
      message: tr("Encrypted presentation only. Your public routing username does not change."),
      initial: state.accountDisplayName ?? "",
      validate: (value) => value?.trim() ? null : tr("Enter an account name"),
    });
    if (!name) return;
    try {
      await updateAccountDisplayName(name, state.accountProfile);
      toast(tr("Account name updated"));
      await renderTrustedDevices();
    } catch (error) {
      toast(error?.message ?? tr("Couldn't update account name"), "err");
    }
  });
  root.querySelectorAll("[data-self-rename]").forEach((button) => button.addEventListener("click", async () => {
    const deviceId = button.getAttribute("data-self-rename");
    const device = state.devices.find((item) => item.deviceId === deviceId);
    const current = state.selfProfiles.find((item) => item.deviceId === deviceId) ?? null;
    const { inlinePrompt } = await import("../lib/modal.js");
    const name = await inlinePrompt({
      title: tr("Rename this device"),
      message: tr("This name applies only inside this Flagship account."),
      initial: device?.selfDisplayName ?? "",
      validate: (value) => value?.trim() ? null : tr("Enter a device name"),
    });
    if (!name) return;
    try {
      await updateSelfDisplayName(name, current);
      toast(device?.managed ? tr("Suggestion saved; the managed name remains visible") : tr("Device renamed"));
      await renderTrustedDevices();
    } catch (error) {
      toast(error?.message ?? tr("Couldn't rename device"), "err");
    }
  }));
}

/** The words of "Remove from account" (docs/revocation-ui.md, pq-suites §33.1). Exported for tests. */
export const REMOVE_DEVICE_COPY = Object.freeze({
  action: tr("Remove from account"),
  title: (name) => tr("Remove {0} from your account?", name),
  message: tr("It loses access to your account and your servers. You confirm in your recovery window, which lists what it may still hold."),
  selfTitle: tr("Remove this browser from your account?"),
  selfMessage: tr("This browser loses access to your account and is signed out."),
  failedTitle: tr("Couldn't change the device"),
  removed: tr("Device removed"),
  saved: tr("Saved"),
});

/** Why the recovery window refused, in words the person can act on. Exported for tests. */
export function editErrorText(e) {
  switch (e?.code) {
    case "popup-blocked":
      return tr("Allow pop-ups for this site, then try again: devices are changed in your recovery window.");
    case "no-key-surface":
      return tr("This browser doesn't keep your account's recovery key. Make this change from an admin phone: Settings, Trusted devices.");
    case "cancelled":
      return tr("Cancelled. Nothing was changed.");
    case "no-admin-left":
      return tr("This is the last admin device. Add another admin device first. Nothing was changed.");
    case "enrol-mismatch":
    case "signer-unknown":
      return tr("The device list changed meanwhile. Nothing was changed. Try again.");
    default:
      return e?.code ? tr("Couldn't change the device ({0}). Try again.", String(e.code)) : humanError(e);
  }
}

/** The account-key advice after removing a device that held it (O-1; §33.1). Exported for tests. */
export const ROTATION_ADVICE = Object.freeze({
  title: tr("Change your account key"),
  required: tr("The removed device held your account key in software. Change the account key so its copy stops working."),
  recommended: tr("The removed device held your account key. Changing the account key is recommended if it could be unlocked by someone else."),
});

/**
 * O-1 (§33.1): removing a device that held the UMK offers a UMK rotation (required for software custody or a reported
 * compromise, recommended otherwise). The rotation itself is P27's (`umk-rotate`, §33.2); until it lands this is its
 * entry point and says what the owner should do.
 */
export async function offerUmkRotation(rotation, modal) {
  if (rotation !== "required" && rotation !== "recommended") return;
  // P27: start `umk-rotate` from here (admin phone or recovery window).
  await modal.inlineAlert({ title: ROTATION_ADVICE.title, message: ROTATION_ADVICE[rotation] });
}

/**
 * One credential edit through the recovery window (§33.1): `op` "revoke" | "permissions" | "label". Resolves true
 * once the head changed. `deps` = { modal, edit } for tests.
 */
export async function credentialEditFlow(device, op, deps = {}) {
  const modal = deps.modal ?? (await import("../lib/modal.js"));
  const edit = deps.edit ?? editWithRecoverySurface;
  const session = getSession();
  const name = device.displayName ?? tr("{0} · Device {1}", kindName(device.kind), fingerprintOf(device.credId));
  let request;
  if (op === "revoke") {
    const ok = await modal.inlineConfirm({
      title: device.isCurrent ? REMOVE_DEVICE_COPY.selfTitle : REMOVE_DEVICE_COPY.title(name),
      message: device.isCurrent ? REMOVE_DEVICE_COPY.selfMessage : REMOVE_DEVICE_COPY.message,
      okLabel: REMOVE_DEVICE_COPY.action,
      danger: true,
    });
    if (!ok) return false;
    request = { op, device };
  } else if (op === "permissions") {
    // P28 follow-up: an admin may widen as well as narrow, within the kind's limits (§28.4); the recovery window shows
    // and confirms every permission added.
    const entry = session.authState?.body?.credentials?.find((c) => c.id === device.credId);
    const level = session.authState?.body?.people?.find((p) => p.id === entry?.person)?.level ?? null;
    const extra = WIDEN_CANDIDATES.filter((p) => !device.permissions.includes(p) && permissionAllowed(device.kind, level, p, entry?.servers ?? []));
    const keep = await modal.inlineChecklist({
      title: tr("What {0} can do", name),
      message: tr("Tick what it may do. You confirm what is added in your recovery window."),
      items: [...device.permissions.map((p) => ({ id: p, label: permissionLine(p), checked: true })), ...extra.map((p) => ({ id: p, label: permissionLine(p), checked: false }))],
    });
    if (!keep || keep.length === 0 || (keep.length === device.permissions.length && keep.every((p) => device.permissions.includes(p)))) return false;
    request = { op, device, keep };
  } else {
    const clear = op === "label-clear";
    let value = null;
    if (!clear) {
      value = await modal.inlinePrompt({
        title: tr("Managed device name"),
        message: tr("This encrypted name overrides the device's own suggestion."),
        initial: device.managedDisplayName ?? device.selfDisplayName ?? "",
        validate: (v) => (v?.trim() ? null : tr("Enter a device name")),
      });
      if (!value) return false;
    }
    request = { op: "label", device, name: value };
  }
  let out;
  let listed = false;
  try {
    // §28.3 self-removal: this browser signs its own removal; only a key surface needs its recovery window for it.
    if (op === "revoke" && device.isCurrent && device.kind === "browser") {
      listed = !(await removeSelfIfReachable(session, { remove: deps.removeOwn ?? removeOwnCredential }));
    } else {
      out = await edit({ account: session.accountId, edit: request });
    }
  } catch (e) {
    await modal.inlineAlert({ title: REMOVE_DEVICE_COPY.failedTitle, message: editErrorText(e) });
    return false;
  }
  if (op === "revoke" && device.isCurrent) {
    await (deps.forget ?? forgetCredential)(session.accountId);
    if (listed) await modal.inlineAlert(stillListedNotice());
    location.reload();
    return true;
  }
  if (op === "revoke") await offerUmkRotation(out.rotation, modal);
  return true;
}

/** What an admin may add to a credential (P28 follow-up), filtered by `permissionAllowed` for its kind and person. */
const WIDEN_CANDIDATES = [
  "admin", "restore-unlock", "order:lifecycle", "order:apps", "order:members", "order:debug", "unlock:*", "backup-open:*", "restore-to:*",
  "wallet", "use:apps", "use:directory", "use:household", "use:calls", "use:vault",
];

/** A permission in plain words (§34.5 lines, as the recovery window shows them). */
function permissionLine(p) {
  const lines = {
    admin: tr("Add and remove devices, and change who can do what"),
    "restore-unlock": tr("Unlock a server's disk after a restore"),
    "order:apps": tr("Install, change and remove apps"),
    "order:lifecycle": tr("Update, restart, move and delete servers"),
    "order:members": tr("Invite people to apps as members"),
    "order:debug": tr("Turn on debug access to a server"),
    "unlock:*": tr("Start your servers after a restart"),
    "backup-open:*": tr("Open a server's backups"),
    "restore-to:*": tr("Restore a backup onto a server"),
    "use:apps": tr("Sign in to your apps as you"),
    "use:directory": tr("See your devices' names"),
    "use:household": tr("Use your household's shared key"),
    "use:calls": tr("Make and receive voi.ci calls and messages"),
    "use:vault": tr("Open your Vault"),
    wallet: tr("Spend from your voucher wallet"),
  };
  if (lines[p]) return lines[p];
  if (p.startsWith("unlock:")) return tr("Start one server after a restart");
  if (p.startsWith("lease:")) return tr("Keep one server starting by itself");
  if (p.startsWith("backup-open:")) return tr("Can open this server's backups");
  if (p.startsWith("restore-to:")) return tr("Can restore onto this server");
  return p;
}

function bindCredentialActions(root) {
  const on = (attr, op) =>
    root.querySelectorAll(`[${attr}]`).forEach((button) => button.addEventListener("click", async () => {
      const device = state.devices.find((d) => d.credId === button.getAttribute(attr));
      if (!device) return;
      if (await credentialEditFlow(device, op)) {
        toast(op === "revoke" ? REMOVE_DEVICE_COPY.removed : REMOVE_DEVICE_COPY.saved);
        const session = getSession();
        const { refreshAuthState } = await import("../lib/browserSession.js");
        await refreshAuthState(session).catch(() => {});
        await renderTrustedDevices();
      }
    }));
  on("data-cred-remove", "revoke");
  on("data-cred-perms", "permissions");
  on("data-cred-name", "label");
  on("data-cred-name-clear", "label-clear");
}

/**
 * Is the waiting recovery THIS device's own replacement (the key it would install next)? Then it
 * finalizes it; anyone else's is something an admin reviews and may reject. A snapshot that does
 * not name the new key is treated as this device's own, as before.
 */
async function isOwnReplacement(snapshot) {
  const named = snapshot?.pending?.newIrkPub;
  if (typeof named !== "string") return true;
  const umk = getSession()?.umk;
  if (!umk) return true;
  try {
    const { deriveIrkVersioned, bytesToHex } = await import("../keystore.js");
    const next = await deriveIrkVersioned(umk, currentIrkVersion() + 1);
    return bytesToHex(next.publicKey) === named.toLowerCase();
  } catch {
    return true;
  }
}

/** Key-file takeovers ran on the browser-held account key and are gone (Q01 P14): none is ever pending here. */
async function keyfileTakeoverPending() {
  return false;
}

function renderKeyfileTakeoverCard() {
  return `
    <div class="card" data-keyfile-takeover role="status">
      <div class="weight-600">${tr("Your key-file request is pending")}</div>
      <p class="note small">${tr("This browser asked to take over the account with its key file. Finish it once the wait is over, or cancel it.")}</p>
      <button class="secondary mt-2" id="reopen-keyfile-takeover">${tr("Open the request")}</button>
    </div>`;
}

function bindPendingBanner() {
  if (state.keyfileTakeover) {
    document.getElementById("reopen-keyfile-takeover")?.addEventListener("click", async () => {
      const { reopenKeyfileTakeover } = await import("./recovery.js");
      if (!(await reopenKeyfileTakeover(state.username))) toast(tr("Unlock the webapp first"), "err");
    });
    return;
  }
  if (!state.ownReplace && shouldRenderRecoveryReview(state.pendingRePair, isAdminDevice(getSession()))) {
    document.getElementById("reject-recovery-btn")?.addEventListener("click", async () => {
      const { inlineConfirm } = await import("../lib/modal.js");
      const ok = await inlineConfirm({ title: VETO_CONFIRM_TITLE, message: VETO_CONFIRM_MESSAGE, okLabel: tr("Reject recovery"), danger: true });
      if (!ok) return;
      try {
        const session = getSession();
        await submitRecoveryVeto({ username: state.username, pending: state.pendingRePair.pending, adminRootSeed: session.adminRootSeed, adminGrantKey: await adminGrantKey(session) });
        toast(tr("Recovery rejected"));
        await renderTrustedDevices();
      } catch (e) {
        toast(e?.message ?? tr("Couldn't reject the recovery"), "err");
      }
    });
    return;
  }
  if (!shouldRenderBanner(state.pendingRePair)) return;
  document.getElementById("finalize-replace-btn")?.addEventListener("click", () => {
    finalizePendingReplace().catch((e) => toast(e?.message ?? tr("Finalize failed"), "err"));
  });
}

async function finalizePendingReplace() {
  const session = getSession();
  if (!session.umk || !session.username) {
    toast(tr("Unlock the webapp first"), "err");
    return;
  }
  const phase = openPhaseToast(tr("Finalize replace"));
  try {
    phase.update("installing", tr("Installing new identity…"));
    const out = await completeReplaceDeviceCeremony({
      username: session.username,
      // The finalization is signed by the key being installed — the
      // next rotation slot after the one this device is signing with.
      umk: session.umk,
      newVersion: currentIrkVersion() + 1,
    });
    // Bump the local IRK slot so subsequent signs use the rotated key.
    setCurrentIrkVersion(currentIrkVersion() + 1);
    await unlockSession(session.umk, session.username);
    phase.update("done", tr("Replace complete."));
    toast(tr("Replace complete."));
    state.pendingRePair = null;
    await renderTrustedDevices();
  } catch (e) {
    phase.update("error", e?.message ?? tr("Couldn't finalize"));
    toast(e?.message ?? tr("Finalize failed"), "err");
  } finally {
    phase.dismissAfter(3500);
  }
}

/** Lightweight phased-progress UI. Mirrors the iOS Phase enums — we
 *  render the latest phase as a sticky note above the device list. */
function openPhaseToast(action) {
  const root = $("trusted-devices-list");
  let bar = document.getElementById("ceremony-phase-bar");
  if (!bar) {
    bar = document.createElement("div");
    bar.id = "ceremony-phase-bar";
    bar.className = "card mt-2";
    bar.setAttribute("aria-live", "polite");
    if (root && root.parentElement) {
      root.parentElement.insertBefore(bar, root);
    } else {
      document.body.appendChild(bar);
    }
  }
  const setText = (phase, message) => {
    bar.innerHTML = `<div class="weight-600">${escapeHtml(action)}</div>
      <p class="note small" data-phase="${escapeHtml(phase)}">${escapeHtml(message)}</p>`;
  };
  setText("idle", tr("Starting…"));
  return {
    update: setText,
    dismissAfter(ms) {
      setTimeout(() => { bar.remove(); }, ms);
    },
  };
}

export function initTrustedDevicesView() {
  document.addEventListener("flagship:view-shown", (ev) => {
    if (ev.detail?.id === "view-trusted-devices") {
      renderTrustedDevices().catch(() => {});
    }
  });
  $("trusted-devices-back")?.addEventListener("click", () => show("view-settings-tab"));
  // Phase 3b — cross-device QR pairing: the admin generates a pairing QR
  // and seals the account keys to a freshly-scanned-in collaborator
  // device (which joins QUARANTINED for 14 days).
  $("trusted-devices-add")?.addEventListener("click", async () => {
    if (!isAdminDevice(getSession()) && !getSession().credential) return toast(ADD_DEVICE_ADMIN_ONLY, "err");
    try {
      const { enterAddDevice } = await import("./add-device.js");
      await enterAddDevice();
    } catch (e) {
      console.error(e);
      toast(humanError(e), "err");
    }
  });
}

// Public re-render hook for tests and integration code that wants to
// pump the view without a router event.
export { renderTrustedDevices };
