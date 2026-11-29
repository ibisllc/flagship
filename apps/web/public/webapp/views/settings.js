import {
  notificationPermission,
  pushServiceLabel,
  pushServiceOf,
  subscribeToWebPush,
  unsubscribeFromWebPush,
  webPushSupported,
} from "../lib/push.js";
import { applyPushSetting, pushNotificationsEnabled } from "../lib/pushSetting.js";
import { $, registerView, show } from "../lib/router.js";
import { getSession, ensureUsername, lockSession } from "../lib/state.js";
import { escapeHtml } from "../lib/util.js";
import { toast } from "../lib/toast.js";
import { humanError } from "../lib/humanError.js";
import {
  loadProviders,
  addProvider,
  removeProvider,
  setActive,
  setRelay,
  setDefaultModel,
  credentialFor,
  PROMO_ID,
} from "../providers.js";
import { boxClient } from "../lib/api.js";
import { fetchInferenceCatalog, initialChoice, loadModelMenu, mountModelMenu } from "../lib/modelMenu.js";
import { relayCaption } from "../lib/aiRelay.js";
import {
  BUILT_IN_LABEL,
  CARD_NOTE,
  PROVIDER_SUBTITLE,
  PROVIDER_TITLE,
  fetchFreeAiStatus,
  freeAiEntryView,
} from "../lib/freeAi.js";
import { renderActiveProviderChip, stopRenewals } from "./home.js";
import { handleReset } from "./unlock.js";
import { enterRecovery } from "./recovery.js";
import { hasAdminRoot, resetDevice } from "../keystore.js";
import { setSubtitle } from "../lib/router.js";
import { remove as profileRemove } from "../lib/profilesStore.js";
import { hasCloudRecovery } from "../lib/recovery.js";
import { hasPin } from "../lib/pinLock.js";
import { lockToPin, startSetPin } from "./pinLock.js";
import {
  signOut as signOutTier,
  signOutConfirmCopy,
} from "../lib/sessionTiers.js";
import { resolveAccount } from "../lib/accountResolve.js";
import { accountDeletePolicy } from "../lib/accountDeletion.js";
import { enterAccountDelete, removeDemoFromBrowser } from "./account-delete.js";
import { getActiveProfile } from "../lib/profiles.js";
import { isDemoProfile } from "../lib/demoAccount.js";
import { get as profileGet } from "../lib/profilesStore.js";
import { holdsAdminKey, removeWarning, saveKeyFirst, signOutWarning } from "../lib/adminKeyWarning.js";

import { tr } from "../lib/i18n.js";
import { keyIcon, moreHorizontalIcon } from "../lib/icons.js";
registerView("view-settings");

function maskKey(k) {
  if (!k) return "";
  if (k.length < 12) return "••••";
  return k.slice(0, 4) + "••••" + k.slice(-4);
}

export { refreshPushStatus };

// Module-level cache of the recovery-enrollment state, consulted by the
// gated session buttons' click handlers. Fail-closed: false until a
// successful probe proves recovery is enrolled.
let sessionRecoveryEnrolled = false;

/** Grey out the recovery-gated session buttons ("Sign out" +
 *  "Remove this device") until cloud recovery is enrolled. The buttons
 *  stay tappable while greyed — a tap surfaces a toast (see the click
 *  wiring in initSettingsView) instead of running the destructive path.
 *  Best-effort + async; defaults to the safe (not-enrolled ⇒ greyed)
 *  framing on any failure. */
export async function refreshSessionGates() {
  // A demo holds no account key, so there is nothing for recovery to
  // protect: its session buttons just remove it from this browser.
  const demo = isDemoProfile(getActiveProfile());
  let enrolled = false;
  if (!demo) {
    try {
      enrolled = await hasCloudRecovery(getSession().username);
    } catch {
      enrolled = false;
    }
  }
  sessionRecoveryEnrolled = enrolled;
  for (const id of ["settings-signout", "settings-reset"]) {
    $(id)?.classList.toggle("gated", !enrolled && !demo);
  }
  // "Change PIN" only appears once a PIN is set (tier-1 PIN lock).
  let pinSet = false;
  try {
    pinSet = await hasPin();
  } catch {
    pinSet = false;
  }
  $("settings-pin-change")?.classList.toggle("hidden", !pinSet);
}

export async function renderProviders() {
  void refreshPushStatus();
  void refreshSessionGates();
  const session = getSession();
  const list = $("providers-list");
  list.innerHTML = "";
  if (!session.umk) {
    list.innerHTML = `<div class="card placeholder">${tr("unlock first")}</div>`;
    return;
  }
  const stored = await loadProviders(session.umk);
  void renderFreeAiCard(
    stored.activeId === PROMO_ID || !stored.entries.some((e) => e.id === stored.activeId),
    stored.flagshipDefaultModel,
  );

  for (const e of stored.entries) {
    const isActive = stored.activeId === e.id;
    const tail = maskKey(e.apiKey);
    const name = keyRowName(e);
    const moreId = `key-more-${escapeHtml(e.id)}`;
    const card = document.createElement("div");
    // One compact row (icon, name, masked key, default tag, actions); the
    // key's relay switch and default model open under it from the ⋯ button.
    card.className = `card mt-2 provider-entry key-row${isActive ? " is-active" : ""}`;
    card.innerHTML = `
      <div class="key-row-main">
        <span class="icon key-row-icon" aria-hidden="true">${keyIcon}</span>
        <div class="key-row-text">
          <div class="key-row-name">${escapeHtml(name)}</div>
          <div class="key-row-tail mono">${escapeHtml(tail)}</div>
        </div>
        ${isActive ? `<span class="key-row-tag">${tr("Default")}</span>` : ""}
        <button class="icon-button" data-action="more" aria-expanded="false" aria-controls="${moreId}" aria-label="${tr("Options for {0}", escapeHtml(name))}">${moreHorizontalIcon}</button>
      </div>
      <div class="key-row-more" id="${moreId}" hidden>
        ${defaultModelSlot(`data-default-model-for="${escapeHtml(e.id)}"`)}
        <label class="inline-check mt-1">
          <input type="checkbox" role="switch" data-action="relay" data-id="${escapeHtml(e.id)}"${e.relay !== false ? " checked" : ""} />
          <span class="faint-sm">${escapeHtml(relayCaption(e.relay !== false))}</span>
        </label>
        <div class="btn-row-sm mt-2">
          ${isActive ? "" : `<button class="secondary" data-action="set-active" data-id="${escapeHtml(e.id)}">${tr("Make default")}</button>`}
          <button class="danger" data-action="remove" data-id="${escapeHtml(e.id)}">${tr("Delete key")}</button>
        </div>
      </div>
    `;
    list.appendChild(card);
    mountEntryDefaultModel(card.querySelector("[data-default-model-for]"), e);
  }

  list.querySelectorAll('[data-action="more"]').forEach((b) => {
    b.addEventListener("click", () => {
      const panel = document.getElementById(b.getAttribute("aria-controls"));
      if (!panel) return;
      const open = panel.hidden;
      panel.hidden = !open;
      b.setAttribute("aria-expanded", String(open));
    });
  });
  list.querySelectorAll('[data-action="set-active"]').forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await setActive(getSession().umk, b.getAttribute("data-id"));
        await renderProviders();
        await renderActiveProviderChip();
        toast(tr("Active provider updated"));
      } catch (e) {
        toast(e.message, "err");
      }
    });
  });
  list.querySelectorAll('[data-action="relay"]').forEach((input) => {
    input.addEventListener("change", async () => {
      try {
        await setRelay(getSession().umk, input.getAttribute("data-id"), input.checked);
      } catch (e) {
        toast(e.message, "err");
      }
      await renderProviders();
    });
  });
  list.querySelectorAll('[data-action="remove"]').forEach((b) => {
    b.addEventListener("click", async () => {
      const { inlineConfirm } = await import("../lib/modal.js");
      const ok = await inlineConfirm({
        title: tr("Delete this key?"),
        message: tr("The API key for this provider will be deleted from this device."),
        okLabel: tr("Delete"),
        danger: true,
      });
      if (!ok) return;
      try {
        await removeProvider(getSession().umk, b.getAttribute("data-id"));
        await renderProviders();
        await renderActiveProviderChip();
      } catch (e) {
        toast(e.message, "err");
      }
    });
  });
}

/** A saved key's name in its row: its label, with the provider when the label
 *  doesn't already say it. */
export function keyRowName(e) {
  const label = String(e.label ?? "").trim();
  const provider = String(e.provider ?? "").trim();
  if (!label || label.toLowerCase() === provider.toLowerCase()) return provider;
  return `${label} · ${provider}`;
}

export const DEFAULT_MODEL_LABEL = tr("Default model");

/** Where a provider's default-model menu goes. Exported for tests. */
export function defaultModelSlot(attrs) {
  return `<div class="settings-default-model"><span class="faint-sm">${DEFAULT_MODEL_LABEL}</span><div ${attrs}></div></div>`;
}

const saveDefault = (id) => async (choice) => {
  const session = getSession();
  if (!session.umk) return toast(tr("Unlock first"), "err");
  try {
    await setDefaultModel(session.umk, id, { model: choice.model, effort: choice.effort });
  } catch (e) {
    toast(humanError(e), "err");
  }
};

// A saved key's list comes from the current box (the key is used for that one
// call), so it's read only when the menu is opened.
function mountEntryDefaultModel(host, entry) {
  if (!host) return;
  mountModelMenu(host, {
    load: () => loadModelMenu(credentialFor(entry), (path, init) => boxClient().fetch(path, init)),
    choice: { model: entry.defaultModel ?? null, effort: entry.defaultEffort ?? null },
    onChange: saveDefault(entry.id),
  });
}

async function mountFlagshipDefaultModel(saved) {
  const host = $("free-ai-default-model");
  if (!host) return;
  const catalog = await fetchInferenceCatalog();
  if (!catalog) {
    host.closest(".settings-default-model")?.classList.add("hidden");
    return;
  }
  const menu = { kind: "flagship", catalog };
  mountModelMenu(host, {
    menu,
    choice: initialChoice(menu, { model: saved }),
    effort: false,
    onChange: saveDefault(PROMO_ID),
  });
}

/**
 * The built-in Flagship Inference entry, always first in the providers list:
 * no remove; "use" makes it the default when it can be used; otherwise the
 * reason and, where it helps, the way to your own key. Exported for tests.
 */
export function freeAiCardHtml(status, { isActive = false } = {}) {
  const view = freeAiEntryView(status);
  return `
    <div class="row row-top" role="group" aria-label="${escapeHtml(BUILT_IN_LABEL)}">
      <div>
        <div class="weight-600">${escapeHtml(PROVIDER_TITLE)} <span class="pill">${tr("built-in")}</span></div>
        <div class="faint-sm mt-1">${escapeHtml(PROVIDER_SUBTITLE)}</div>
        <div class="note mt-1${view.usable ? "" : " warn"}" id="free-ai-line">${escapeHtml(view.text)}</div>
        ${view.usable && isActive ? `<div class="faint-sm mt-1">${escapeHtml(CARD_NOTE)}</div>` : ""}
        ${view.usable ? defaultModelSlot('id="free-ai-default-model"') : ""}
      </div>
      ${view.usable
          ? `<div class="btn-row-sm"><button class="${isActive ? "" : "secondary"}" id="free-ai-use" aria-label="${tr("Use {0}", escapeHtml(PROVIDER_TITLE))}">${isActive ? "active" : "use"}</button></div>`
          : ""}
    </div>
    ${!view.usable && view.offerOwnKey ? `<button id="free-ai-add-key" class="full-width mt-2">${tr("Add your own key")}</button>` : ""}
  `;
}

// The Flagship Inference entry: what's left this week and in the starter
// reserve, or why it can't be used now. Always shown, ended included.
async function renderFreeAiCard(isActive, savedDefault) {
  const el = $("free-ai-card");
  if (!el) return;
  const status = await fetchFreeAiStatus();
  const shownActive = isActive && freeAiEntryView(status).usable;
  const html = freeAiCardHtml(status, { isActive: shownActive });
  el.className = `card mt-2 provider-entry${shownActive ? " is-active" : ""}`;
  el.innerHTML = html;
  void mountFlagshipDefaultModel(savedDefault);
  $("free-ai-add-key")?.addEventListener("click", () => handleAddProvider());
  $("free-ai-use")?.addEventListener("click", async () => {
    try {
      await setActive(getSession().umk, PROMO_ID);
      await renderProviders();
      await renderActiveProviderChip();
      toast(tr("Active provider updated"));
    } catch (e) {
      toast(e.message, "err");
    }
  });
}

async function handleAddProvider() {
  $("add-provider-form").classList.remove("hidden");
}

async function handleSaveProvider() {
  const session = getSession();
  if (!session.umk) return toast(tr("Unlock first"), "err");
  const provider = $("np-provider").value;
  const label = $("np-label").value.trim();
  const apiKey = $("np-key").value;
  const baseUrl = $("np-base").value.trim();
  const defaultModel = $("np-model").value.trim();
  const relay = $("np-relay") ? $("np-relay").checked : true;
  if (!label) return toast(tr("Label required"), "err");
  if (!apiKey) return toast(tr("Api key required"), "err");
  try {
    await addProvider(session.umk, {
      provider,
      label,
      apiKey,
      baseUrl: baseUrl || undefined,
      defaultModel: defaultModel || undefined,
      relay,
    });
  } catch (e) {
    return toast(e.message, "err");
  }
  $("np-label").value = "";
  $("np-key").value = "";
  $("np-base").value = "";
  $("np-model").value = "";
  if ($("np-relay")) $("np-relay").checked = true;
  $("add-provider-form").classList.add("hidden");
  await renderProviders();
  toast(tr("Provider saved"));
}

async function refreshPushStatus() {
  const pill = $("push-status");
  const enableBtn = $("push-enable");
  const sw = $("push-switch");
  if (!pill || !enableBtn) return;
  const on = pushNotificationsEnabled();
  if (sw) sw.checked = on;
  if (!webPushSupported()) {
    pill.textContent = on ? "unsupported" : "off";
    enableBtn.style.display = "none";
    return;
  }
  const perm = notificationPermission();
  let active = false;
  let endpoint = null;
  try {
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    active = !!sub && perm === "granted";
    endpoint = sub?.endpoint ?? null;
  } catch {
    active = false;
  }
  // Which service carries this browser's notifications; while it is Google, the Google-free choices.
  const service = on && active && endpoint ? pushServiceOf(endpoint) : null;
  $("push-service-row")?.classList.toggle("hidden", !service);
  if ($("push-service")) $("push-service").textContent = service ? pushServiceLabel(service) : "";
  $("push-google-out")?.classList.toggle("hidden", service !== "google");
  pill.textContent = !on ? "off" : active ? "on" : perm === "denied" ? "blocked" : tr("not allowed yet");
  // On, but this browser isn't subscribed (never allowed, or allowed before
  // the switch existed): offer the permission prompt, which needs a tap.
  enableBtn.style.display = on && !active && perm !== "denied" ? "" : "none";
}

/** The switch: off revokes this browser's push registration and tells every
 *  box to stop sending alerts; on registers again and tells them to send. */
async function runPushSwitch() {
  const sw = $("push-switch");
  if (!sw) return;
  const enabled = sw.checked;
  sw.disabled = true;
  try {
    if (enabled) await ensureUsername();
    const r = await applyPushSetting(enabled, {
      subscribe: subscribeToWebPush,
      unsubscribe: unsubscribeFromWebPush,
    });
    if (r.pushError) {
      toast(
        enabled
          ? tr("Your servers will send alerts again, but this browser couldn't turn on notifications: {0}", r.pushError.message ?? r.pushError)
          : tr("This browser couldn't drop its notifications: {0}", r.pushError.message ?? r.pushError),
        "err",
      );
    } else if (r.failed.length > 0) {
      toast(tr("Saved. {0} server(s) couldn't be reached and will be updated next time.", r.failed.length), "ok");
    } else {
      toast(enabled ? tr("Push notifications on") : tr("Push notifications off"), "ok");
    }
  } catch (e) {
    toast(humanError(e), "err");
  } finally {
    sw.disabled = false;
    void refreshPushStatus();
  }
}

async function runEnablePush() {
  const btn = $("push-enable");
  if (btn) {
    btn.disabled = true;
    btn.textContent = tr("Requesting…");
  }
  try {
    await ensureUsername();
    await subscribeToWebPush();
    toast(tr("Notifications enabled"), "ok");
  } catch (e) {
    toast(tr("Enable failed: {0}", e.message ?? e), "err");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = tr("Allow browser notifications");
    }
    void refreshPushStatus();
  }
}

/** Tier 2 — SIGN OUT. Erase this device's local key material WITHOUT a
 *  server-side revoke, gated on cloud-recovery enrollment. With recovery
 *  enrolled the same key comes back via passkey (instant re-pair); without
 *  it the wipe would orphan the only copy of the key, so #52 BLOCKS it:
 *  the confirm carries no destructive proceed — its primary action routes
 *  into recovery enrollment instead, and signOutTier itself re-refuses
 *  the wipe (fail-closed) even if this UI gate is bypassed. */
/** This device holds the account's admin key (in memory or sealed on disk). */
function deviceHoldsAdminKey() {
  return holdsAdminKey({ session: getSession(), hasAdminRootRecord: () => hasAdminRoot() });
}

/**
 * On an admin device, say in plain words that this removes the admin key you
 * sign in to your servers with, and offer to save a backup first (docs/
 * account-gone.md). Resolves true only when the person chose to go on.
 * @param {"sign-out" | "remove"} kind
 */
async function confirmAdminKeyLoss(kind) {
  const warning = kind === "sign-out" ? signOutWarning(!!profileGet("keyBackupAt")) : removeWarning();
  const { inlineChoice } = await import("../lib/modal.js");
  const picked = await inlineChoice(warning);
  if (picked === "save") {
    await saveKeyFirst({
      session: getSession(),
      backupKey: async () => {
        const { runKeyfileExportCeremony } = await import("./recovery.js");
        return runKeyfileExportCeremony();
      },
      notify: (text) => toast(text),
    });
    return false;
  }
  return picked === "go";
}

async function handleSignOut() {
  const username = getSession().username;
  // Best-effort recovery probe (network). On any failure we fall back to
  // NOT-enrolled — fail-closed: the sign-out is blocked rather than
  // risking a wipe of the only key (Tier-1 Lock stays available offline).
  let enrolled = false;
  try {
    enrolled = await hasCloudRecovery(username);
  } catch {
    enrolled = false;
  }
  const copy = signOutConfirmCopy(enrolled);
  if (!copy.blocked && (await deviceHoldsAdminKey())) {
    // The admin key is the way out if .com ever stops recognising the account.
    if (!(await confirmAdminKeyLoss("sign-out"))) return;
  } else {
    const { inlineConfirm } = await import("../lib/modal.js");
    const ok = await inlineConfirm({
      title: copy.title,
      message: copy.message,
      okLabel: copy.okLabel,
      danger: copy.danger,
    });
    if (!ok) return;
    if (copy.blocked) {
      // #52 — no recovery: the OK is "Set up recovery", never a wipe.
      enterRecovery();
      return;
    }
  }
  const res = await signOutTier({
    hasCloudRecovery: enrolled,
    resetDevice,
    lockSession,
    profileRemove,
    stopRenewals,
    show,
    setSubtitle,
  });
  if (res?.blocked) return;
  toast(tr("Signed out"));
}

/** A recovery-gated session button (Tier-2 sign-out / Tier-3 remove) was
 *  tapped while greyed (no cloud recovery enrolled). Decide between the two
 *  no-recovery outcomes:
 *    - LAST device  → this removal is account DEATH; route into the full
 *                     deletion ceremony (typed-username + confirm) instead of
 *                     silently blocking.
 *    - other device → the key survives elsewhere; nudge the user to set up
 *                     recovery (the existing guidance), no ceremony.
 *  Best-effort + fail-closed: any resolve failure (network / unknown count)
 *  treats it as the last device, so a no-recovery wipe never bypasses the
 *  ceremony. */
async function handleNoRecoveryGatedTap() {
  const username = getSession().username;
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
  // "normal" (another device exists) or "exempt" (demo) — the destructive
  // wipe still needs recovery to be safe here, so keep the guidance nudge.
  toast(tr("Set up account recovery to use this."), "warn");
}

export function initSettingsView() {
  $("settings-back")?.addEventListener("click", async () => {
    show("view-settings-tab");
    await renderActiveProviderChip();
  });
  // Tier 1 — LOCK WITH PIN. First time (no PIN set) walks through setup
  // (new + confirm); afterwards it locks straight to the PIN screen.
  $("settings-pin-lock")?.addEventListener("click", async () => {
    let pinSet = false;
    try {
      pinSet = await hasPin();
    } catch {
      pinSet = false;
    }
    if (pinSet) lockToPin();
    else startSetPin({ mode: "set" });
  });
  // "Change PIN" requires the current PIN, then a new one (handled in the
  // set/change view). Visible only when a PIN is already set.
  $("settings-pin-change")?.addEventListener("click", () => startSetPin({ mode: "change" }));
  // "Sign out" (tier 2) is recovery-gated: greyed until cloud
  // recovery is enrolled, and a tap-while-greyed surfaces a toast instead
  // of running the key wipe.
  $("settings-signout")?.addEventListener("click", () => {
    if (isDemoProfile(getActiveProfile())) {
      removeDemoFromBrowser().catch((e) => {
        console.error("demo removal failed", e);
        toast(humanError(e), "err");
      });
      return;
    }
    if (!sessionRecoveryEnrolled) {
      // No recovery: a last-device sign-out is account death → ceremony.
      handleNoRecoveryGatedTap().catch((e) => {
        console.error("no-recovery sign-out gate failed", e);
        toast(humanError(e), "err");
      });
      return;
    }
    handleSignOut().catch((e) => {
      console.error("sign-out failed", e);
      toast(humanError(e), "err");
    });
  });
  // Tier 3 — REMOVE THIS DEVICE (danger zone). Same recovery gate: removing
  // this device wipes the only local copy of the key, so it stays greyed +
  // toasts until recovery is enrolled.
  $("settings-reset")?.addEventListener("click", () => {
    if (isDemoProfile(getActiveProfile())) {
      removeDemoFromBrowser().catch((e) => {
        console.error("demo removal failed", e);
        toast(humanError(e), "err");
      });
      return;
    }
    if (!sessionRecoveryEnrolled) {
      // No recovery: removing the last device is account death → ceremony.
      handleNoRecoveryGatedTap().catch((e) => {
        console.error("no-recovery remove gate failed", e);
        toast(humanError(e), "err");
      });
      return;
    }
    void (async () => {
      if ((await deviceHoldsAdminKey()) && !(await confirmAdminKeyLoss("remove"))) return;
      handleReset();
    })().catch((e) => {
      console.error("remove this device failed", e);
      toast(humanError(e), "err");
    });
  });
  $("push-switch")?.addEventListener("change", () => void runPushSwitch());
  $("push-enable")?.addEventListener("click", runEnablePush);
  // Refresh once on init; repeated renders are kicked from the
  // chip-settings click handler in home.js (it dispatches into
  // renderProviders, which we extend below).
  void refreshPushStatus();
  $("add-provider-go")?.addEventListener("click", handleAddProvider);
  $("np-save")?.addEventListener("click", handleSaveProvider);
  $("np-cancel")?.addEventListener("click", () =>
    $("add-provider-form").classList.add("hidden"),
  );
}
