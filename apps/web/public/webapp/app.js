// Flagship webapp — entry point.
//
// All view logic lives in `views/<name>.js`. This file:
//   1. Imports each view module (each registers itself with the
//      router via registerView() on load).
//   2. Calls each view's init function to bind DOM event listeners.
//   3. Decides which view to show based on the keystore state.
//
// Sensitive material (UMK seed, IRK private key) is held only in
// `lib/state.js`'s closure — never on `window`, never logged.

import "./lib/frameGuard.js";
import { aboutVersionLine, MARKETPLACE_ENABLED } from "./lib/buildInfo.js";
import {
  bootstrapNewIdentity,
  hasWrappedUmk,
  resetDevice,
  setActiveKeystoreProfile,
  unlockUmk,
} from "./keystore.js";
import { setSubtitle, show, $, registerView, setViewTab, currentViewId, setAccountGate } from "./lib/router.js";
import { toast } from "./lib/toast.js";
import { STORAGE_FULL_ALERT } from "./lib/appStorage.js";
import { humanError } from "./lib/humanError.js";
import {
  initOperationsBar,
  refreshOperationsBar,
  setOperationsBarUnlockedResolver,
} from "./lib/operationsBar.js";
import {
  AI_CHAT_SW_MESSAGE,
  aiChatDeepLink,
  startAiChatAlertPoll,
  makeAiChatNotifier,
} from "./lib/aiChatAlerts.js";
import { currentPodFqdn, getPodBaseUrl } from "./lib/api.js";
import { installComFetchGuard } from "./lib/comFetch.js";
import { initNoticeUi } from "./lib/noticeUi.js";
import { initAbuseNoticeUi } from "./lib/abuseNoticeUi.js";
import { initAccountGoneUi } from "./lib/accountGoneUi.js";
import { startSecurityNoticePoller } from "./lib/securityNotice.js";
import { initSliverUi } from "./lib/sliverUi.js";
import { applyCompanionUiRestrictions, installCompanionUiRestrictions, isCompanionProfile } from "./lib/companionGuard.js";
import { applyDemoSettingsRestrictions, isDemoProfile } from "./lib/demoAccount.js";
import { liveSync } from "./lib/liveSync.js";
import { secondStepWatch } from "./lib/secondStepWatch.js";
import { autoPairFromSnapshot } from "./lib/autoPair.js";
import { preferLeaderAsCurrent } from "./lib/appPlacement.js";
import { refreshServerTrust, serverTrust } from "./lib/serverTrust.js";
import {
  initTrustSliver,
  setTrustSliverTapHandler,
  setTrustSliverUnlockedResolver,
  renderTrustSliver,
} from "./lib/trustSliver.js";
import { grantTrustException, loadAndApplyExceptions } from "./lib/trustOverride.js";
import { updateRelayTrustFromPods } from "./lib/relayTrust.js";
import { inlinePrompt } from "./lib/modal.js";
import { verifyPin, hasPin } from "./lib/pinLock.js";
import {
  activityIcon,
  packageIcon,
  serverIcon,
  settingsIcon,
  sparklesIcon,
  shieldIcon,
  keyIcon,
  usersIcon,
  monitorIcon,
  userIcon,
  hardDriveIcon,
  chevronRightIcon,
  alertCircleIcon,
  downloadIcon,
  scanIcon,
  flagIcon,
} from "./lib/icons.js";
import { getSession, isSignedIn, setCredentialSession, unlockDemoSession } from "./lib/state.js";
import { credentialIsLocked, hasCredential, openCredentialSession } from "./lib/browserSession.js";
import { canChangeAccountName } from "./lib/accountRename.js";
import { dispatchInitialView } from "./lib/deepLink.js";
import { resolveAccount, resumeDemoAccount } from "./lib/accountResolve.js";
import { addProfile, getActiveProfile } from "./lib/profiles.js";
import { initBootstrapView } from "./views/bootstrap.js";
import { initUnlockView } from "./views/unlock.js";
import { initPinViews } from "./views/pinLock.js";
import { initHomeView, enterHome } from "./views/home.js";
import { initSettingsView, refreshSessionGates, renderProviders } from "./views/settings.js";
import { initPodPairView, enterPodPair } from "./views/pod-pair.js";
import { initServerDetailView, enterServerDetail } from "./views/server-detail.js";
import { remoteLandingFqdn } from "./lib/companionDockStart.js";
import { initSharedServerView } from "./views/shared-server.js";
import { initShareAcceptView } from "./views/share-accept.js";
import { stashShareLinkFromLocation } from "./lib/serverShares.js";
import { initServicesListView, enterServicesList } from "./views/services-list.js";
import { initServiceDetailView } from "./views/service-detail.js";
import { initAppAccessView } from "./views/app-access.js";
import { initAppDbView } from "./views/app-db.js";
import { startAccessAlerts } from "./lib/accessAlerts.js";
import { startChatAlerts } from "./lib/chatAlerts.js";
import { startBrowserGrantAlerts } from "./lib/browserGrantAlerts.js";
import { canSyncPushSetting, startPushSettingSync } from "./lib/pushSetting.js";
import { canRenewServing, startServingRenewal } from "./lib/servingAuthority.js";
import { unsubscribeFromWebPush } from "./lib/push.js";
import { initServiceAccessView } from "./views/service-access.js";
import { initInviteRedeemView, enterInviteRedeem } from "./views/invite-redeem.js";
import { inviteContextFromLocation } from "./lib/serviceInvite.js";
import { initPairedSessionsView, enterPairedSessions } from "./views/paired-sessions.js";
import { initSecuredSessionsView, enterSecuredSessions } from "./views/secured-sessions.js";
import { initAccessAuthorizeView } from "./views/access-authorize.js";
import { initPeerBackupView, enterPeerBackup } from "./views/peer-backup.js";
import { initCompanionDockView, enterCompanionDock } from "./views/companion-dock.js";
import {
  initCompanionDockStartView,
  enterCompanionDockStart,
} from "./views/companion-dock-start.js";
import { isRemoteSurface } from "./lib/apex.js";
import {
  initCompanionRequestsView,
  enterCompanionRequests,
  refreshBadgeOnce as refreshCompanionRequestsBadge,
} from "./views/companion-requests.js";
import { initPlanView, enterPlan } from "./views/plan.js";
import { takeShopReturn } from "./lib/plan.js";
import { stashVoucherLinkFromLocation } from "./lib/voucherLink.js";
import { stashNameGrantFromLocation } from "./lib/chooseName.js";
import { initMarketplaceView, enterMarketplace } from "./views/marketplace.js";
import { initDeveloperView, enterDeveloper } from "./views/developer.js";
import { initVibeCodeView, enterVibeCode, openVibeCodeSessionById } from "./views/vibe-code.js";
import { initServiceEnvView, enterServiceEnv } from "./views/service-env.js";
import { initBuildSourceView, enterBuildSource } from "./views/build-source.js";
import { initBuildKeyView } from "./views/build-key.js";
import { initBuildGitView } from "./views/build-git.js";
import { initBuildMcpView } from "./views/build-mcp.js";
import { initBuildJournalView } from "./views/build-journal.js";
import { initEditServiceView } from "./views/edit-service.js";
import { initRecoveryView, enterRecovery } from "./views/recovery.js";
import { initAccountDeleteView, enterAccountDelete } from "./views/account-delete.js";
import { initInstallProgressView, enterInstallProgress } from "./views/install-progress.js";
import { initBrowserViewerView } from "./views/browser-viewer.js";
import { initCreateServerView } from "./views/create-server.js";
import { initActivityView, renderActivity } from "./views/activity.js";
import { initAccountAuditView } from "./views/account-audit.js";
import { initBootApprovalView, enterBootApproval } from "./views/boot-approval.js";
import { initPendingServerView, enterPendingServer } from "./views/pending-server.js";
import { initTrustedDevicesView } from "./views/trusted-devices.js";
import { initAccountSecurityView } from "./views/account-security.js";
import { initQuantumSafetyView } from "./views/quantum-safety.js";
import { initOrgsView } from "./views/orgs.js";
import { initLocalAiView } from "./views/local-ai.js";
import { initAddDeviceView } from "./views/add-device.js";
import { initPermissionGate } from "./lib/permissionGate.js";
import { initJoinView, enterJoin } from "./views/join.js";
import { initProfilesView, enterProfiles, renderProfiles, setProfileSwitchHandler } from "./views/profiles.js";
import { initMessagesView, enterMessages, enterYourPage } from "./views/messages.js";
import { initThreadView } from "./views/thread.js";
import { initCallsView } from "./views/calls.js";
import { initVoiciSignInView } from "./views/voici-sign-in.js";
import { joinLinkFromLocation } from "./lib/enrolJoin.js";
import {
  migrateLegacy as migrateProfilesStore,
  cleanupLegacyKeys as cleanupProfilesLegacyKeys,
  set as profileSet,
} from "./lib/profilesStore.js";
import { retireExpiredCompanionProfiles } from "./lib/companionReceiver.js";

import { tr } from "./lib/i18n.js";
import { installAdminRootBinding } from "./lib/adminSigning.js";
// The app (every tab, the sidebar, Settings) is for a signed-in account only: an account key open in this browser,
// or a remote session the phone opened. Without one, an app view falls back to the lock screen when this browser
// holds an account, else the welcome page.
setAccountGate({
  signedIn: () => isSignedIn() || isCompanionProfile(),
  fallback: () => (getActiveProfile() && !isCompanionProfile() ? "view-unlock" : "view-bootstrap"),
});

// Register the tab-bar landing sections (#23). They have no per-view
// module — the tab bar simply toggles them.
registerView("view-settings-tab", { tab: "settings" });
// Static App-group sub-screens (no view module of their own).
registerView("view-appearance", { tab: "settings" });
registerView("view-privacy", { tab: "settings" });
registerView("view-about", { tab: "settings" });

// Sub-views inherit a parent tab so the tab bar lights up the right
// entry when the user drills into a detail screen. Centralised here
// (instead of per-view) so the IA map lives in one file.
// Set once the leader has been made the current server this load.
let leaderMadeCurrent = false;

const SUB_VIEW_TABS = {
  "view-home": "home",
  "view-server-detail": "home",
  "view-local-ai": "home",
  "view-pod-pair": "home",
  "view-create-server": "home",
  "view-services-list": "apps",
  "view-service-detail": "apps",
  "view-service-access": "apps",
  "view-app-access": "apps",
  "view-app-db": "apps",
  "view-marketplace": "apps",
  "view-developer": "apps",
  "view-vibe-code": "apps",
  "view-build-source": "apps",
  "view-build-key": "apps",
  "view-build-git": "apps",
  "view-build-mcp": "apps",
  "view-build-journal": "apps",
  "view-edit-service": "apps",
  "view-edit-describe": "apps",
  "view-service-env": "apps",
  "view-browser-viewer": "apps",
  "view-messages": "messages",
  "view-thread": "messages",
  "view-voici-sign-in": "messages",
  "view-org-join": "settings",
  "view-signed-in-sites": "messages",
  "view-calls": "messages",
  "view-install-progress": "activity",
  "view-account-audit": "activity",
  "view-settings": "settings",
  "view-account-security": "settings",
  "view-quantum-safety": "settings",
  "view-orgs": "settings",
  "view-add-device": "settings",
  "view-recovery": "settings",
  "view-post-recovery": "settings",
  "view-paired-sessions": "settings",
  "view-secured-sessions": "settings",
  "view-access-authorize": "settings",
  "view-peer-backup": "settings",
  "view-companion-dock": "settings",
  "view-companion-requests": "settings",
  "view-profiles": "settings",
  "view-plan": "settings",
  // Settings sub-screens that previously left the tab bar dark.
  "view-trusted-devices": "settings",
  "view-account-delete": "settings",
  "view-appearance": "settings",
  "view-privacy": "settings",
  "view-about": "settings",
  // Reached from the Activity tab's audit-log "see all".
  "view-audit-log": "activity",
};

async function enterActivityTab() {
  show("view-activity");
}

// Settings-tab row icon map (data-row-icon → SVG body). Stamped once on
// first entry so the grouped rows carry their teal icon squares + chevrons.
const SETTINGS_ROW_ICONS = {
  providers: sparklesIcon,
  security: shieldIcon,
  push: activityIcon,
  plan: flagIcon,
  recovery: keyIcon,
  backupkey: downloadIcon,
  devices: usersIcon,
  sessions: monitorIcon,
  scan: scanIcon,
  secured: shieldIcon,
  backup: hardDriveIcon,
  dock: monitorIcon,
  requests: usersIcon,
  profiles: userIcon,
  page: userIcon,
  appearance: monitorIcon,
  privacy: shieldIcon,
  about: alertCircleIcon,
  chevron: chevronRightIcon,
};

/** Populate the Settings account name + stamp the row icon squares. */
function decorateSettingsTab() {
  const hero = $("settings-profile-hero");
  if (hero) {
    let username = "";
    try { username = getSession().username || ""; } catch { /* locked */ }
    hero.className = "fs-settings-account-name";
    hero.textContent = username ? `@${username.replace(/^@/, "")}` : "";
  }
  // Stamp the row icon squares + chevrons once.
  for (const span of document.querySelectorAll("#view-settings-tab [data-row-icon]")) {
    if (span.dataset.iconWired === "1") continue;
    const k = span.getAttribute("data-row-icon");
    if (k && SETTINGS_ROW_ICONS[k]) {
      span.innerHTML = SETTINGS_ROW_ICONS[k];
      span.dataset.iconWired = "1";
    }
  }
}

async function enterSettingsTab() {
  show("view-settings-tab");
  decorateSettingsTab();
  applyDemoSettingsRestrictions(isDemoProfile(getActiveProfile()));
  // "Change your account name": admin devices only, behind the release switch (lib/accountRename.js).
  let session = null;
  try { session = getSession(); } catch { /* locked */ }
  $("settings-tab-account-name")?.classList.toggle("hidden", !canChangeAccountName({ session, demo: isDemoProfile(getActiveProfile()) }));
  void refreshSessionGates();
  // P14 Phase 2 — refresh the companion-requests badge on Settings entry.
  // Best-effort; an older daemon (503) leaves the badge at 0.
  refreshCompanionRequestsBadge().catch(() => { /* swallow */ });
}

function wireTabBar() {
  // Lucide icons rendered into the tab strip — matches the existing
  // home-grid decoration pattern so colour cascades on hover/active.
  const map = {
    home: serverIcon,
    apps: packageIcon,
    messages: userIcon,
    activity: activityIcon,
    settings: settingsIcon,
  };
  for (const span of document.querySelectorAll("[data-tab-icon]")) {
    const k = span.getAttribute("data-tab-icon");
    if (k && map[k]) span.innerHTML = map[k];
  }
  const go = async (tab) => {
    try {
      if (tab === "home") await enterHome();
      else if (tab === "apps") await enterServicesList();
      else if (tab === "messages") await enterMessages();
      else if (tab === "activity") await enterActivityTab();
      else if (tab === "settings") await enterSettingsTab();
    } catch (e) {
      console.error("tab switch failed", e);
      toast(humanError(e), "err");
    }
  };
  for (const btn of document.querySelectorAll("[data-tab-target]")) {
    btn.addEventListener("click", () => go(btn.getAttribute("data-tab-target")));
  }
}

function wireSettingsTabEntries() {
  const wire = (id, fn) =>
    $(id)?.addEventListener("click", () => Promise.resolve(fn()).catch((e) => { console.error(e); toast(humanError(e), "err"); }));
  // Account stack
  wire("settings-tab-providers", async () => {
    show("view-settings");
    await renderProviders();
  });
  wire("settings-tab-push", async () => {
    show("view-settings");
    await renderProviders();
    document.querySelector("#push-switch")?.scrollIntoView({ behavior: "smooth", block: "center" });
  });
  // Plan: the account's data usage, the plan, the prepaid voucher balance and the shop (docs/payments-privacy-and-rails.md).
  wire("settings-tab-plan", enterPlan);
  wire("settings-tab-recovery", enterRecovery);
  // "Back up account key" reuses the Recovery screen's `.flagshipkey`
  // export ceremony — jump there and focus the backup button.
  wire("settings-tab-backup-key", async () => {
    await enterRecovery();
    document.querySelector("#recovery-keyfile-export")?.scrollIntoView({ behavior: "smooth", block: "center" });
  });
  wire("settings-tab-trusted-devices", () => show("view-trusted-devices"));
  wire("settings-tab-account-security", () => show("view-account-security"));
  wire("settings-tab-quantum-safety", () => show("view-quantum-safety"));
  wire("settings-tab-account-name", async () => {
    const { enterChangeAccountName } = await import("./views/choose-name.js");
    if (await enterChangeAccountName()) decorateSettingsTab();
  });
  wire("settings-tab-orgs", () => show("view-orgs"));
  wire("settings-tab-join-account", async () => {
    const { openScanOrLink } = await import("./views/join.js");
    await openScanOrLink();
  });
  wire("settings-tab-sessions", enterPairedSessions);
  wire("settings-tab-secured-sessions", enterSecuredSessions);
  wire("settings-tab-peer-backup", enterPeerBackup);
  wire("settings-tab-companion-dock", enterCompanionDock);
  wire("settings-tab-companion-requests", enterCompanionRequests);
  wire("settings-tab-profiles", enterProfiles);
  wire("settings-tab-page", enterYourPage);
  // App group — static informational sub-screens.
  wire("settings-tab-appearance", () => show("view-appearance"));
  wire("settings-tab-privacy", () => show("view-privacy"));
  wire("settings-tab-about", () => show("view-about"));
  wire("appearance-back", () => show("view-settings-tab"));
  wire("privacy-back", () => show("view-settings-tab"));
  wire("about-back", () => show("view-settings-tab"));
  const aboutVersion = $("about-version");
  if (aboutVersion) aboutVersion.textContent = aboutVersionLine();
  // Danger zone — Delete account. "Remove this device" (settings-reset) and
  // the session buttons are wired in views/settings.js.
  wire("settings-tab-account-delete", enterAccountDelete);
}

function wireActivityEntries() {
  const wire = (id, fn) =>
    $(id)?.addEventListener("click", () => Promise.resolve(fn()).catch((e) => { console.error(e); toast(humanError(e), "err"); }));
  wire("activity-open-install-progress", enterInstallProgress);
}

function wireServicesTabEntries() {
  const wire = (id, fn) =>
    $(id)?.addEventListener("click", () => Promise.resolve(fn()).catch((e) => { console.error(e); toast(humanError(e), "err"); }));
  wire("services-list-open-vibe-code", enterBuildSource);
  if (!MARKETPLACE_ENABLED) return;
  for (const el of document.querySelectorAll("[data-marketplace]")) el.classList.remove("hidden");
  wire("services-list-open-marketplace", enterMarketplace);
  wire("services-list-open-developer", enterDeveloper);
}

/** #91 — true iff we're paired to a box (so the AI-chat poll has somewhere to
 *  drain from). Swallows the not-paired case so the poll's `active` gate is a
 *  cheap boolean. */
function getPodBaseUrlSafe() {
  try {
    return getPodBaseUrl();
  } catch {
    return "";
  }
}

/**
 * #91 — raise a LOCAL notification for a paused AI build. Prefers the service
 * worker's `showNotification` so a tap routes through the SW's
 * `notificationclick` (DEEP_LINK → the build chat); falls back to an inline
 * `Notification` whose onclick opens the chat directly. Fully best-effort:
 * no permission / no support is a silent no-op (the operations sliver already
 * carries the signal). Never the pass/fail path — it's a courtesy wake.
 * @param {{title:string, body:string, tag:string, sessionId:string, server?:string}} n
 */
/** "An app on this server is full": once per app per session, a toast and a notification that open its page. */
function makeStorageFullPresenter() {
  const seen = new Set();
  return (a) => {
    const key = `${a.server || ""}|${a.serviceId}`;
    if (seen.has(key)) return;
    seen.add(key);
    const open = () => void import("./views/service-detail.js").then((m) => m.enterServiceDetail(a.serviceId, { server: a.server || "" }));
    toast(STORAGE_FULL_ALERT, "err");
    try {
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        const n = new Notification("Flagship", { body: STORAGE_FULL_ALERT, tag: `flagship-storage-${key}`, icon: "/icon.svg" });
        n.onclick = () => {
          window.focus();
          open();
        };
      }
    } catch {
      /* the toast already said it */
    }
  };
}

function showAiChatNotification(n) {
  try {
    if (typeof Notification === "undefined" || Notification.permission !== "granted") {
      return;
    }
    const data = {
      kind: "ai-chat-needs-you",
      sessionId: n.sessionId,
      deepLink: aiChatDeepLink(n),
    };
    if ("serviceWorker" in navigator && navigator.serviceWorker.ready) {
      navigator.serviceWorker.ready
        .then((reg) => reg.showNotification(n.title, {
          body: n.body,
          tag: n.tag,
          renotify: true,
          icon: "/icon.svg",
          data,
        }))
        .catch(() => { /* fall through is not possible post-await; best-effort */ });
      return;
    }
    const notif = new Notification(n.title, { body: n.body, tag: n.tag, icon: "/icon.svg" });
    notif.onclick = () => {
      try {
        window.focus();
      } catch { /* ignore */ }
      void openVibeCodeSessionById(n.sessionId, { server: n.server || "" });
      notif.close();
    };
  } catch {
    /* notifications are a courtesy — never let one break the poll */
  }
}

/**
 * The biometric/PIN-gated per-cert override. Tapping a red trust-sliver line
 * runs this: the browser has no biometric, so the gate is the tier-1 PIN
 * (lib/pinLock.js) — proves the owner is present, like Face ID on native.
 * On success it signs + persists + propagates a cert-hash-scoped
 * TrustException; calls then resume for that cert, but the red line STAYS
 * (now flagged "accepted") so the degraded state remains visible.
 */
async function runTrustOverride(certHash) {
  let session;
  try { session = getSession(); } catch { session = null; }
  if (!session?.umk) {
    toast(tr("Unlock first to accept a certificate."), "err");
    return;
  }
  const cert = serverTrust.failingCerts().find((c) => c.certHash === certHash);
  if (!cert) return;
  if (cert.overridden) {
    toast(tr("You already accepted this certificate on this device."));
    return;
  }
  // Gate: require the PIN when one is set; otherwise a deliberate typed
  // confirmation (the owner is already unlocked, so this is the present-owner
  // check the native biometric provides).
  const pinSet = await hasPin().catch(() => false);
  if (pinSet) {
    const pin = await inlinePrompt({
      title: tr("Accept this certificate?"),
      message:
        tr("Someone may be intercepting your connection. Only accept if you understand the risk. Enter your PIN to confirm."),
      type: "password",
      okLabel: tr("Accept"),
      validate: async (v) => ((await verifyPin(v)) ? "" : tr("Incorrect PIN")),
    });
    if (pin === null) return; // cancelled
  } else {
    const ok = await inlinePrompt({
      title: tr("Accept this certificate?"),
      message:
        tr("Someone may be intercepting your connection. Only accept if you understand the risk. Type ACCEPT to confirm."),
      okLabel: tr("Accept"),
      validate: (v) => (v.trim().toUpperCase() === "ACCEPT" ? "" : tr("Type \"ACCEPT\" to confirm")),
    });
    if (ok === null) return;
  }
  let username = "";
  try { username = session.username || ""; } catch { /* none */ }
  try {
    await grantTrustException(
      { umk: session.umk, certClass: cert.certClass, certHash: cert.certHash, username },
      {},
    );
    toast(tr("Certificate accepted on this device."));
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }
}

/**
 * GYM-ONLY adoption seam (docs/gym-recipe-to-hetzner.md). Lets the live gym
 * webapp e2e load an account that owns a freshly-provisioned gym box DIRECTLY
 * into the session — the same session-population path the real recovery uses
 * (`bootstrapFromExistingSeed` + `unlockSession`), minus the WebAuthn/grace
 * ceremony the browser can't drive in a headless harness. The box is owned by
 * `deriveIRK(umkSeed)`, so the session that results genuinely OWNS it and owner
 * ops execute for real.
 *
 * Gated hard to the gym control host (`*.gym.flagshipserver.com`): on prod this
 * hook is NEVER installed, so there is no test backdoor in production. Lives on
 * the `gym` branch only (never main).
 *
 * Usage from the harness:
 *   await page.evaluate((p) => window.__gymAdopt(p),
 *     { umkSeedHex, username });
 */
function installGymAdoptSeam() {
  let host = "";
  try {
    host = controlHostForGymGate();
  } catch {
    return;
  }
  // Match the gym apex host (`gym.flagshipserver.com`) OR any sub-origin of it,
  // but NEVER prod (`flagshipserver.com`). `web.` is already stripped above.
  if (!/(^|\.)gym\.flagshipserver\.com$/.test(host)) return; // PROD: no seam.
  window.__gymAdopt = async ({ umkSeedHex, username }) => {
    const hex = String(umkSeedHex || "");
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error("umkSeedHex must be 64 hex chars");
    const seed = new Uint8Array(hex.match(/.{2}/g).map((b) => parseInt(b, 16)));
    const keystore = await import("./keystore.js");
    const { unlockSession } = await import("./lib/state.js");
    const { addProfile } = await import("./lib/profiles.js");
    // Clean restore: drop any existing identity, point the keystore at this
    // account, then wrap the seed under a throwaway local passphrase.
    if (await keystore.hasWrappedUmk()) await keystore.resetDevice();
    keystore.setActiveKeystoreProfile(username);
    await keystore.persistSeedForProfile(seed, username, "gym-adopt-local-pass");
    try { addProfile({ cloudName: username, kind: "admin" }); } catch { /* best-effort */ }
    await unlockSession(seed, username);
    setSubtitle(username);
    show("view-home");
    await enterHome();
    return { ok: true, username };
  };
}

/** Bare control apex host for the gym gate (no scheme), via lib/apex. */
function controlHostForGymGate() {
  try {
    const loc = globalThis.location;
    return new URL(loc.origin).host.replace(/^web\./, "");
  } catch {
    return "";
  }
}

async function boot() {
  // GYM-ONLY (never prod): expose the live-e2e account adoption seam.
  try { installGymAdoptSeam(); } catch { /* best-effort */ }
  // Maintainer-trust enforcement: install the global .com fetch guard BEFORE
  // any backend call so that, the moment a verdict flips untrusted, every
  // .com call short-circuits — no matter which lib makes it. (No verdict yet ⇒
  // trusted, so this never bricks a normal boot.) The blessing probe is exempt.
  try { installComFetchGuard(); } catch { /* best-effort */ }
  try { installCompanionUiRestrictions(); } catch { /* best-effort */ }
  // Maintainer-signed notices (docs/security-notices.md): a banner for a
  // maintenance or update notice, the "Update required" lock for a security
  // reason. Mounted before anything else can render, on every surface; it
  // fails open, so a failure here never stops the app.
  try { initNoticeUi(); startSecurityNoticePoller(); } catch { /* best-effort */ }
  try { initAbuseNoticeUi(); } catch { /* best-effort */ }
  // The security sliver (N14): one row per active issue and the answer to a waiting publisher key.
  try { initSliverUi(); } catch { /* best-effort */ }
  // "This account was removed" (docs/account-gone.md): when .com says this
  // browser's own account no longer exists, a full-screen state takes over.
  try { initAccountGoneUi(); } catch { /* best-effort */ }
  // Account key changes (docs/account-key-rotation.md): finish one this browser started, take one another
  // admin device made, keep the receive key published. Loaded on demand; never blocks the start.
  void import("./lib/accountKeyUpkeep.js").then((m) => m.initAccountKeyUpkeep()).catch(() => {});
  void import("./views/rotateAccountKey.js").then((m) => m.initAccountKeyBanner()).catch(() => {});
  // Back from a Stripe purchase (?shop=stripe|cancel, lib/plan.js): note it for after the unlock, tidy the address bar.
  let shopBack = null;
  try { shopBack = takeShopReturn(); } catch { /* best-effort */ }
  // A "Load into Flagship" voucher link (/app/vouchers#v=…): kept for after the unlock, off the address bar.
  try { stashVoucherLinkFromLocation(); } catch { /* best-effort */ }
  // A name the owner set aside (/app/choose-name#n=&g=&e=, lib/chooseName.js): kept for the sign-up or the unlock.
  try { stashNameGrantFromLocation(); } catch { /* best-effort */ }
  // P12 — auto-migrate legacy single-profile localStorage into the new
  // per-profile namespace. Idempotent; gated by `flagship.profiles.migrated.v2`.
  try { migrateProfilesStore(); } catch { /* swallow — best-effort */ }
  // P12 hard cut-over — sweep legacy flat keys that the per-profile store
  // has fully superseded. Safe to run every boot; idempotent (gated by
  // `flagship.profiles.legacy.cleaned.v2`). Excludes device-wide-or-pre-
  // profile slots (wizardState, username) which keep their legacy mirror.
  try { cleanupProfilesLegacyKeys(); } catch { /* swallow — best-effort */ }
  try { retireExpiredCompanionProfiles(); } catch { /* best-effort */ }
  initBootstrapView();
  initUnlockView();
  initPinViews();
  initHomeView({
    onSettings: async () => {
      show("view-settings");
      await renderProviders();
    },
  });
  installAdminRootBinding();
  initSettingsView();
  initPodPairView();
  initServerDetailView();
  initSharedServerView();
  initShareAcceptView();
  initServicesListView();
  initServiceDetailView();
  initServiceAccessView();
  initAppAccessView();
  initAppDbView();
  initInviteRedeemView();
  initPairedSessionsView();
  initSecuredSessionsView();
  initAccessAuthorizeView();
  initPeerBackupView();
  initCompanionDockView();
  initCompanionDockStartView({
    // Land on the server the phone connected this browser to (W19: the keyless Home was empty).
    onComplete: async (persisted) => {
      setSubtitle(tr("companion"));
      applyCompanionUiRestrictions();
      const fqdn = remoteLandingFqdn(persisted);
      if (fqdn) await enterServerDetail(fqdn);
      else await enterHome();
    },
  });
  initCompanionRequestsView();
  initTrustedDevicesView();
  initAccountSecurityView();
  initQuantumSafetyView();
  initOrgsView();
  initLocalAiView();
  initAddDeviceView();
  initPermissionGate();
  initJoinView();
  initPlanView();
  initMarketplaceView();
  initDeveloperView();
  initVibeCodeView();
  initBuildSourceView();
  initBuildKeyView();
  initBuildGitView();
  initBuildMcpView();
  initBuildJournalView();
  initEditServiceView();
  initServiceEnvView();
  initRecoveryView();
  initAccountDeleteView();
  // post-recovery is owned by another worker; init it best-effort so
  // the shell loads cleanly whether or not it's on disk yet.
  try {
    const mod = await import("./views/post-recovery.js");
    mod.initPostRecoveryView?.();
  } catch { /* not shipped yet — fine */ }
  initInstallProgressView();
  initBrowserViewerView();
  initCreateServerView();
  initActivityView();
  initAccountAuditView();
  initBootApprovalView();
  initPendingServerView();
  initProfilesView();
  initMessagesView();
  initThreadView();
  initCallsView();
  initVoiciSignInView();
  // When the user flips profiles, re-render the surfaces that read per-
  // profile state so the new active cloud's view is what they see.
  setProfileSwitchHandler(() => {
    try { renderProfiles(); } catch { /* swallow */ }
    // Home + Settings render lazily on enter — the profile switch only needs
    // to re-render the Profiles view itself; entering home/settings later
    // picks up the new active cloud automatically through profilesStore.
  });

  // Home-tab → in-tab nav (the legacy home-grid is gone; what remains
  // is the session-row button "open-pod-pair").
  const wire = (id, fn) =>
    $(id)?.addEventListener("click", () => Promise.resolve(fn()).catch((e) => { console.error(e); toast(humanError(e), "err"); }));
  wire("open-pod-pair", enterPodPair);

  // Tag every sub-view with its parent tab — `setViewTab` requires
  // the view to be registered first, which init*View() above guarantees.
  for (const [id, tab] of Object.entries(SUB_VIEW_TABS)) setViewTab(id, tab);

  wireTabBar();
  wireSettingsTabEntries();
  wireActivityEntries();
  wireServicesTabEntries();

  // On remote.<apex> the whole origin IS the remote surface, so every entry
  // path lands on the "start a remote session" view — there is nothing else
  // here to open.
  //
  // The HOST is the only trigger; a `/dock` path is deliberately NOT one.
  // Keying off the path would let the ceremony run on the owner webapp's
  // origin, which is exactly the storage isolation the webapp./remote. split
  // exists to enforce. The old `web./dock` bookmark is handled where it
  // belongs — a 308 in the Worker, before any shell loads.
  if (isRemoteSurface()) {
    enterCompanionDockStart();
    return;
  }

  // Shared lock predicate for the top slivers — true once the app is past the
  // pre-paired / locked surfaces, so neither the teal ops bar nor the red trust
  // sliver slides in over the bootstrap/unlock/PIN screens (iOS hide-under-lock).
  const sliversUnlocked = () => {
    const v = currentViewId();
    return (
      v !== "view-bootstrap" &&
      v !== "view-unlock" &&
      v !== "view-pin-unlock" &&
      v !== "view-pin-set" &&
      v !== "view-wizard" &&
      v != null
    );
  };

  // Global operations sliver (WhatsApp-style active-operations bar). It reads
  // lib/activeOperations.js (fed by Home's pod sync + the vibe-code build
  // lifecycle) and pins a teal strip the shell slides down to reveal.
  setOperationsBarUnlockedResolver(sliversUnlocked);
  initOperationsBar();

  // #91 — AI-chat alerts: a foreground long-poll that drains the box's
  // phone-pollable AlertInbox (GET /api/phone/alerts), surfaces a paused AI
  // build in the operations sliver, and raises an app-initiated LOCAL
  // notification. Gated on `sliversUnlocked` (so nothing shows over the lock)
  // and only drains once paired to a box. The notifier prefers the service
  // worker's showNotification (a tap then routes via the SW's notificationclick
  // DEEP_LINK), falling back to an inline Notification whose onclick opens the
  // chat. Best-effort throughout — a .com/box outage can never wedge the app.
  const aiChatPoll = startAiChatAlertPoll({
    active: () => sliversUnlocked() && !!getPodBaseUrlSafe(),
    notify: makeAiChatNotifier({ show: showAiChatNotification }),
    // The alerts come from the current server: the chat opens there.
    server: () => currentPodFqdn(),
    open: (a) => void openVibeCodeSessionById(a.serviceId, { server: a.server || "" }),
    storageFull: makeStorageFullPresenter(),
  });
  // The box wakes the owner with a content-free `generic` push when a build
  // needs them; tapping it drains the inbox now and lands on that chat, in an
  // open tab (the service worker's message) or a tab it opened (`?wake=1`).
  try {
    navigator.serviceWorker?.addEventListener("message", (ev) => {
      if (ev.data?.type === AI_CHAT_SW_MESSAGE) void aiChatPoll.wake();
    });
  } catch {
    /* no service worker */
  }
  if (new URLSearchParams(location.search).has("wake")) void aiChatPoll.wake();

  // "<App> wants to reach <host>" (docs/ai-privacy-and-staging.md §3a): fetch
  // the box's pending access requests on load, focus, a notification click and
  // the screens socket's access-request event, and ask about each in a sheet.
  // Never over the lock, never on a companion, never with Push notifications off.
  startAccessAlerts({ isUnlocked: sliversUnlocked });
  // App chat requests from other owners' apps (lib/chatAlerts.js), on the same triggers.
  startChatAlerts({ isUnlocked: sliversUnlocked });
  // An app's request for browser access beyond its manifest (lib/browserGrantAlerts.js), the same way.
  startBrowserGrantAlerts({ isUnlocked: sliversUnlocked });

  // The Push notifications switch (same doc, "Turning alerts off"): on load
  // and on every return to the foreground, tell each box whether to send
  // alerts, and with the switch off drop any push registration left over.
  startPushSettingSync({
    isActive: () => canSyncPushSetting(sliversUnlocked),
    unsubscribe: unsubscribeFromWebPush,
  });

  // The serving time limit (docs/architecture-v2/serving-wiring.md §4): on an
  // admin device, every open of the app signs a fresh lease for each server
  // whose policy is finite, with this device's renewal key. Silent; nothing
  // under an indefinite policy.
  startServingRenewal({ isActive: () => canRenewServing(sliversUnlocked) });

  // ── Maintainer-trust enforcement (docs/maintainer-trust-enforcement.md) ──
  // The persistent ALARMING-RED top sliver: one non-dismissible line per
  // failing cert while the control-server blessing is broken. It pins ABOVE
  // the teal ops bar and pushes the whole shell down. Tapping a line runs the
  // biometric/PIN-gated per-cert override. Hidden under the lock — same as the
  // ops bar + iOS's GlobalTrustBar — so a degraded-trust banner never shows
  // through the lock screen.
  setTrustSliverUnlockedResolver(sliversUnlocked);
  initTrustSliver();
  setTrustSliverTapHandler((certHash) => runTrustOverride(certHash));

  // ── LiveSync — the single app-scope live-update canal ──
  // ONE long-poll loop against /api/users/:u/stream feeds the SHARED state the
  // views read (Home's pod inventory + the Box Request Inbox), collapsing the
  // many separate foreground pollers into one held request. It runs app-scope,
  // across every tab (home, install checklist, server-detail) — NOT scoped to
  // one screen. The singleton self-gates: its `active` check pauses the loop
  // while the tab is hidden or no user is signed in, and resumes with an
  // immediate request on focus / sign-in. It falls back to a plain /pods poll
  // when /stream is down, so behavior never degrades below today's. We `start()`
  // it once here; a `visibilitychange` re-`start()` makes the resume snappy
  // (the loop also self-recovers within the fallback cadence regardless).
  liveSync.start();
  document.addEventListener("visibilitychange", () => liveSync.start());

  // ── Auto-pair (Slice B) ──
  // Pairing a control device with a box you already own is not sensitive, so
  // it should be automatic: on every /pods snapshot, self-provision a per-box
  // BFF session token for each LIVE pod that lacks one (the browser already
  // holds the IRK). Idempotent + race-safe; a locked session no-ops. Manual
  // paste (pod-pair) stays as the fallback for a brand-new pod URL not in /pods.
  liveSync.subscribe((snap) => {
    void Promise.resolve(autoPairFromSnapshot(snap)).catch(() => {}).then(() => {
      // docs/app-placement.md §1: the leader is the current server once it's
      // online and paired here. Once per load, so a server the owner switches
      // to afterwards stays put.
      if (!leaderMadeCurrent) leaderMadeCurrent = preferLeaderAsCurrent(snap?.pods ?? []);
    });
  });

  // ── Per-cert relay-trust aggregation (maintainer-trust Layer 3) ──
  // On every /pods snapshot, re-verify each box's STK-signed box-trust-status
  // verdict and aggregate the untrusted ones BY failing relay cert-hash into
  // the shared trust store — ONE red sliver line + ONE override per DISTINCT
  // faulty relay authority (not per box). This is a WARNING + override source
  // that does NOT hard-halt .com I/O (unlike the control-CA class); the box
  // keeps relaying once an owner exception covers it.
  liveSync.subscribe((snap) => { void updateRelayTrustFromPods(snap.pods); });

  // A new server's second approval ("Authorize device to join your cloud") comes about 80 s after the first: when it
  // shows in the inbox, bring the approvals back with a line saying so (lib/secondStepWatch.js).
  liveSync.subscribe((snap) => {
    for (const server of secondStepWatch.arrived(snap?.pods ?? [])) {
      toast(tr("One more approval for {0}: authorize it to join your cloud.", server));
      void enterBootApproval().catch(() => {});
    }
  });

  // Re-evaluate BOTH slivers' visibility on every navigation: the lock surfaces
  // hide them; unlocking back into the app reveals any running operations / a
  // still-failing trust line.
  document.addEventListener("flagship:view-shown", () => {
    refreshOperationsBar();
    renderTrustSliver();
  });
  // Fetch + verify the control-server blessing (CLIENT clock; a network error
  // is NOT a verdict), then re-apply any accepted exceptions so one acceptance
  // per cert holds fleet-wide. Best-effort + non-blocking — boot never waits
  // on it, and a .com outage can't brick the app.
  void (async () => {
    let username = "";
    try { username = getSession().username || ""; } catch { /* locked */ }
    try { await refreshServerTrust(); } catch { /* no verdict on error */ }
    try { await loadAndApplyExceptions(username); } catch { /* best-effort */ }
  })();

  // The voucher shop with no account (?shop=buy, or back from Stripe for a signed-out order): no unlock, no
  // account, nothing that names one (docs/anonymous-vouchers.md "Voucher links").
  try {
    const { wantsVoucherShop, enterVoucherShop } = await import("./views/voucher-shop.js");
    if (wantsVoucherShop(location, history, shopBack)) {
      setSubtitle(tr("vouchers"));
      await enterVoucherShop(shopBack);
      return;
    }
  } catch (e) {
    console.error(e);
  }

  // Service-access friend deep-link: a /invite#<secret> landing (served from
  // the BOX origin) routes straight into the redeem flow, BEFORE the normal
  // unlock/first-run dispatch (docs/service-access-gating.md). The redeem view
  // itself drives the unlock / account-setup detour when the friend isn't
  // ready, and dispatchInitialView() resumes it once they have their key. The
  // secret lives only in the URL fragment — it is never sent to .com.
  const inviteCtx = inviteContextFromLocation();
  if (inviteCtx) {
    setSubtitle(tr("invite"));
    // The v2 fragment also carries the author AID + inviteId (for the friend's
    // per-author contact identity + the manual-approve acceptance) — pass them.
    await enterInviteRedeem(inviteCtx.secret, inviteCtx.boxBaseUrl ?? undefined, {
      authorAID: inviteCtx.authorAID,
      inviteId: inviteCtx.inviteId,
      serviceRef: inviteCtx.serviceRef,
    });
    return;
  }

  // A /share#s=…&k=… link waits in memory until the account is unlocked;
  // dispatchInitialView opens it then (docs/share-a-server.md §5.1).
  stashShareLinkFromLocation();

  // Phase 3b — cross-device QR pairing: a /join?sid=&pk= deep-link routes
  // straight into the add-profile pairing receiver, BEFORE the normal
  // unlock/first-run dispatch. It adds a NEW profile (it never clobbers
  // an existing one), so it runs whether or not this browser already
  // holds an identity.
  const joinLink = joinLinkFromLocation();
  if (joinLink) {
    setSubtitle(tr("join"));
    enterJoin(joinLink);
    return;
  }

  // Demo usernames are public, passwordless capabilities. Their local key is
  // wrapped only to reuse the ordinary keystore shape, so a reload must never
  // strand the tester on the real-account passphrase screen. This also repairs
  // v19-and-earlier demo rows whose random wrap passphrase was discarded.
  const demoProfile = getActiveProfile();
  if (demoProfile?.demoServer) {
    try {
      const resumed = await resumeDemoAccount(demoProfile, {
        unlockUmk,
        unlockSession: unlockDemoSession,
        resolveAccount,
        resetDevice,
        bootstrapNewIdentity,
        setActiveKeystoreProfile,
        addProfile,
        dispatchInitialView,
        setUsername: (username) => profileSet("username", username),
      });
      if (resumed.resumed) {
        if (resumed.repaired) toast(tr("Demo session refreshed"), "ok");
        return;
      }
    } catch (e) {
      console.error("demo resume failed", e);
      toast(tr("Couldn't reopen the demo session. Check your connection and reload."), "err");
    }
  }

  // A real account: this browser profile's own credential is the session (Q01 P14). No passphrase: its seeds sit under
  // a non-extractable key; a PIN, when set, is the lock.
  const credProfile = getActiveProfile();
  if (credProfile?.accountId && (await hasCredential(credProfile.accountId).catch(() => false))) {
    if (await credentialIsLocked(credProfile.accountId).catch(() => false)) {
      setSubtitle(tr("locked"));
      show("view-pin-unlock");
      return;
    }
    try {
      setCredentialSession(await openCredentialSession({ accountId: credProfile.accountId, username: credProfile.cloudName }));
      await dispatchInitialView();
    } catch (e) {
      console.error("credential session failed", e);
      toast(credentialSessionText(e), "err");
      show("view-bootstrap");
    }
    return;
  }

  if (getActiveProfile()?.demoServer && (await hasWrappedUmk())) {
    setSubtitle(tr("locked"));
    // Prefer the PIN screen when a PIN is set; the passphrase remains
    // reachable from there via "Unlock with passphrase instead".
    let pinSet = false;
    try {
      pinSet = await hasPin();
    } catch {
      pinSet = false;
    }
    show(pinSet ? "view-pin-unlock" : "view-unlock");
  } else {
    setSubtitle(tr("first run"));
    show("view-bootstrap");
  }
}

/** Why this browser's credential could not open. */
function credentialSessionText(e) {
  if (e?.code === "credential-revoked") return tr("This browser was removed from your account. Enrol it again from your recovery window or an admin phone.");
  return humanError(e);
}

boot().catch((e) => {
  console.error("boot failed", e);
  setSubtitle(tr("startup failed"));
  toast(humanError(e), "err");
});
