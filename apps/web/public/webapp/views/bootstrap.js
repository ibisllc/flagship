import {
  bootstrapNewIdentity,
  bootstrapFromExistingSeed,
  deriveIrkFromSeed,
  deriveIrkVersioned,
  signWithIrkVersioned,
  setActiveKeystoreProfile,
  signWithIrk,
  bytesToHex,
  persistSeedForProfile,
  adoptProfileKeys,
  resetDevice,
} from "../keystore.js";
import { humanError } from "../lib/humanError.js";
import { failureText, rateLimitedError } from "../lib/rateLimited.js";
import { $, registerView, currentViewId, show } from "../lib/router.js";
import { markVoiciIntroPending } from "../lib/voiciIntro.js";
import { dispatchInitialView } from "../lib/deepLink.js";
import { inlineConfirm, inlinePrompt, inlineSuggestUsername } from "../lib/modal.js";
import {
  adminKeyImportFailed,
  forgetAdminKeyImport,
  recoverFromCloud,
  retryAdminKeyImport,
  takeAdminKeyRecoveryNotStarted,
  takeRecoveryProof,
} from "../lib/recovery.js";
import { rememberFormerDeviceId, settleOwnDevice } from "../lib/recoveredDevice.js";
import {
  activateDemoAccount,
  classifyResolution,
  resolveAccount,
} from "../lib/accountResolve.js";
import { accessOptions } from "../lib/accountAccess.js";
import { CONNECT_BAD_LINK, readConnectField } from "../lib/connectAccount.js";
import { loginRealAccount } from "../lib/loginTakeover.js";
import { openAccount } from "../lib/openAccount.js";
import { addProfile, getActiveProfile, loadProfiles } from "../lib/profiles.js";
import { unlockSession, getSession, lockSession } from "../lib/state.js";
import { controlApex } from "../lib/apex.js";
import { toast } from "../lib/toast.js";
import { escapeHtml } from "../lib/util.js";
import { set as profileSet } from "../lib/profilesStore.js";

import { tr } from "../lib/i18n.js";
import { isValidName, nameProblemText, voiciNameProblem } from "../lib/nameRules.js";
import { forgetNameGrant, peekNameGrant, saveNameChoice } from "../lib/chooseName.js";
import { finishChosenName, inlineChooseOwnName } from "./choose-name.js";
registerView("view-bootstrap");
registerView("view-keyfile-signin");


// Sign-up no longer takes a typed name — naming is random-by-default
// (docs/naming-recovery-and-name-change.md §4): a custom name is a paid change,
// offered right at sign-up as "Choose your own account name" (views/choose-name.js). So the cover has TWO actions: "Create your account" (→ random handle)
// and "Connect to an existing account", one page holding both ways back in:
// the account name (sign in) and a pairing code (join), as on iOS and Android.

/** The sentence for a typed account name that can't be one (docs/voici-namespace-spec.md D12). */
export function nameRuleError(raw) {
  return nameProblemText(voiciNameProblem(raw) ?? "characters");
}

function setFieldError(id, text) {
  const el = $(id);
  if (!el) return;
  el.textContent = text || "";
  el.classList.toggle("hidden", !text);
}

/** Welcome ↔ the connect page (both live in view-bootstrap). */
function showConnectPanel(open) {
  $("bootstrap-welcome")?.classList.toggle("hidden", open);
  $("bootstrap-connect-panel")?.classList.toggle("hidden", !open);
  setFieldError("connect-name-error", "");
  setFieldError("connect-scan-error", "");
  if (open) {
    void import("../qrScanner.js")
      .then(({ hasBarcodeDetector }) => $("connect-scan")?.classList.toggle("hidden", !hasBarcodeDetector()))
      .catch(() => {});
    $("bootstrap-username")?.focus();
  } else {
    hideAccess();
    stopConnectScan();
  }
}

/** A scanned code joins when it is a pairing link (or bare `sid=…&pk=…`). */
async function handleScanned(text) {
  const r = readConnectField(text);
  if (r.action !== "join") return setFieldError("connect-scan-error", r.action === "error" ? r.error : CONNECT_BAD_LINK);
  setFieldError("connect-scan-error", "");
  stopConnectScan();
  const { enterJoin } = await import("./join.js");
  return enterJoin(r.link);
}

function stopConnectScan() {
  const video = $("connect-scan-video");
  const stream = video?.srcObject;
  stream?.getTracks?.().forEach((t) => t.stop());
  if (video) {
    video.srcObject = null;
    video.classList.add("hidden");
  }
}

async function scanPairingCode() {
  const btn = $("connect-scan");
  const video = $("connect-scan-video");
  if (!btn || !video) return;
  btn.disabled = true;
  btn.textContent = tr("Scanning…");
  video.classList.remove("hidden");
  setFieldError("connect-scan-error", "");
  try {
    const { scanWithCamera } = await import("../qrScanner.js");
    const raw = String(await scanWithCamera(video, { timeoutMs: 30_000 }));
    await handleScanned(raw);
  } catch {
    setFieldError("connect-scan-error", tr("Couldn't scan. Paste the pairing link instead."));
  } finally {
    stopConnectScan();
    btn.disabled = false;
    btn.textContent = tr("Scan a code");
  }
}

/** SIGN IN: resolve the typed username and branch on what the account IS —
 *  never a dead 404/"taken". Unknown → "no account by that name" (NOT sign-up;
 *  sign-up is the separate random path). Taken → the credential access options.
 *  A pairing link (or bare code) in the same field joins instead. */
async function handleContinue() {
  const field = readConnectField($("bootstrap-username")?.value);
  if (field.action === "join") {
    setFieldError("connect-name-error", "");
    const { enterJoin } = await import("./join.js");
    return enterJoin(field.link);
  }
  if (field.action === "error") return setFieldError("connect-name-error", field.error);
  const raw = field.action === "sign-in" ? field.name : "";
  if (!isValidName(raw)) {
    const error = nameRuleError(raw);
    setFieldError("connect-name-error", error);
    return toast(error, "err");
  }
  setFieldError("connect-name-error", "");
  hideAccess();
  let resolution;
  try {
    resolution = await resolveAccount(raw);
  } catch (e) {
    return toast(failureText(e, tr("Couldn't reach the directory: ")), "err");
  }
  switch (classifyResolution(resolution)) {
    case "demo":
      return joinDemo(resolution);
    case "unknown":
      return showNoSuchAccount(raw);
    default:
      return showAccessOptions(resolution); // taken → credential access options
  }
}

/** A miss is a STATE, not a 404 — clear guidance, and a nudge to create. */
async function showNoSuchAccount(username) {
  await inlineConfirm({
    title: tr("No account by that name"),
    message: tr("We couldn't find an account called \"{0}\". Check the spelling, or create a new account (you'll get a free random handle).", username),
    okLabel: tr("OK"),
    cancelLabel: tr("Back"),
  });
}

/** A throwaway per-sign-up device id, just for the regenerate throttle (the
 *  real IRK isn't the rate-limit key — see docs/username-suggestion-queue.md). */
function newSuggestDeviceKey() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

/** Ask the server for ONE random handle. Returns `{ name, retryAfterMs }`, or
 *  `{ throttled: true, retryAfterMs }` when regenerating too fast. */
async function fetchSuggestion(deviceKey) {
  const r = await fetch(`${controlApex()}/api/username/suggest`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ deviceKey }),
    cache: "no-store",
  });
  const body = await r.json().catch(() => ({}));
  const limited = rateLimitedError(r.status, body, r.headers?.get?.("retry-after"));
  if (limited) throw limited;
  if (r.status === 429) {
    return { throttled: true, retryAfterMs: Number(body.retryAfterMs) || 3000 };
  }
  if (!r.ok || typeof body.name !== "string") {
    throw new Error(`couldn't get a handle (HTTP ${r.status})`);
  }
  return { name: body.name, retryAfterMs: Number(body.retryAfterMs) || 2000 };
}

/** Sign-up cancelled before an account was opened: drop the key it just made,
 *  so this browser is back at the cover rather than holding a key that
 *  belongs to no account. */
async function abandonNewKey() {
  try {
    await resetDevice();
  } catch {
    /* nothing stored */
  }
  lockSession();
}

/** CREATE ACCOUNT: a free, random, dashless handle. Passphrase → device key →
 *  fetch candidates → shuffle/accept → claim that EXACT name (no free-text edit,
 *  so a custom name stays a paid change) → Home, where the voi.ci intro is the one
 *  onboarding step and cloud recovery / a backup file are reminders (owner,
 *  2026-11-21: no backup page after creating an account). */
async function createAccount() {
  const pass = await inlinePrompt({
    title: tr("Create your account"),
    message:
      tr("Choose a passphrase (8+ chars). It encrypts your key in this browser — flagshipserver.com never sees it."),
    placeholder: tr("Passphrase"),
    type: "password",
    validate: (v) => (!v || v.length < 8 ? "8+ characters" : null),
  });
  if (!pass) return;
  const confirm = await inlinePrompt({
    title: tr("Confirm passphrase"),
    message: tr("Type it again."),
    placeholder: tr("Passphrase"),
    type: "password",
    validate: (v) => (v !== pass ? tr("passphrases don't match") : null),
  });
  if (confirm == null) return;

  let seed;
  try {
    seed = await bootstrapNewIdentity(pass);
    await unlockSession(seed);
  } catch (e) {
    console.error(e);
    return toast(humanError(e), "err");
  }

  // Hand them ONE random handle + a (rate-limited) regenerate button. No
  // free-text field — a custom name is the paid name-change.
  const deviceKey = newSuggestDeviceKey();
  let first;
  try {
    first = await fetchSuggestion(deviceKey);
  } catch (e) {
    return toast(failureText(e), "err");
  }
  // Or "Choose your own account name" (views/choose-name.js): the account still opens under the suggestion, and is
  // renamed to the chosen name right after (lib/chooseName.js).
  let chosen = first.name;
  let wanted = null;
  let retryAfterMs = first.retryAfterMs;
  // Opened from a link where the owner set a name aside (lib/chooseName.js parseNameGrantLink): that name first.
  const grant = peekNameGrant();
  if (grant) wanted = await inlineChooseOwnName({ initialName: grant.name, setAside: true, free: grant.paid, grant });
  while (!wanted) {
    const pick = await inlineSuggestUsername({
      initialName: chosen,
      retryAfterMs,
      fetchNext: () => fetchSuggestion(deviceKey),
      allowChooseOwn: true,
    });
    if (!pick) return abandonNewKey(); // cancelled
    if (typeof pick === "string") {
      chosen = pick;
      wanted = null;
      break;
    }
    chosen = pick.suggested;
    retryAfterMs = 0;
    wanted = await inlineChooseOwnName({ initialName: "", grant });
  }
  const shownName = wanted?.name ?? chosen;

  const suggestedAccountName = shownName.split("-")
    .map((part) => part ? part[0].toUpperCase() + part.slice(1) : part)
    .join(" ");
  const accountDisplayName = await inlinePrompt({
    title: tr("Name this account"),
    message: tr("This private name appears above @{0} and is never used in links.", shownName),
    placeholder: tr("Account name"),
    initial: suggestedAccountName,
    validate: (v) => (!v?.trim() ? tr("Enter an account name") : null),
  });
  if (!accountDisplayName) return abandonNewKey();
  const deviceDisplayName = await inlinePrompt({
    title: tr("Name this device"),
    message: tr("This private name applies only inside this Flagship account."),
    placeholder: tr("This browser"),
    initial: tr("This browser"),
    validate: (v) => (!v?.trim() ? tr("Enter a device name") : null),
  });
  if (!deviceDisplayName) return abandonNewKey();

  // Claim that EXACT name (idempotent, IRK-signed). No editable field, so a
  // free custom name is impossible — that's the paid name-change.
  try {
    const session = getSession();
    // Before the account exists: nothing may bind its keys to the suggested name meanwhile (lib/adminSigning.js).
    const grantNow = grant && wanted?.name === grant.name ? grant : null;
    if (wanted) saveNameChoice({ suggested: chosen, wanted: wanted.name, method: wanted.method, grant: grantNow, stage: "quote" });
    const opened = await openAccount(chosen, {
      session,
      signWithIrk,
      bytesToHex,
      setUsername: (u) => {
        try { profileSet("username", u); } catch { /* swallow */ }
        session.username = u;
      },
      adoptProfileKeys,
      // Asked only when there is no key to carry onto the profile.
      prompt: inlinePrompt,
      persistSeedForProfile,
      addProfile,
      accountDisplayName,
      deviceDisplayName,
    });
    let finalName = chosen;
    if (wanted) {
      const done = await finishChosenName({
        suggested: chosen, wanted: wanted.name, method: wanted.method, code: wanted.code, grant: grantNow,
        stage: "quote", deviceId: opened.deviceId, oldGrantId: opened.grantId,
      });
      if (done.redirected) return; // off to the card payment; the choice resumes after the unlock
      finalName = done.name;
    } else {
      toast(tr("Account created — {0}", chosen), "ok");
    }
    // A set-aside name is offered once, at this sign-up (taken or not).
    if (grant) forgetNameGrant();
    // A new account only: Home shows the voi.ci intro once, right away.
    markVoiciIntroPending(finalName);
    try {
      const { enterHome } = await import("./home.js");
      await enterHome();
    } catch {
      await dispatchInitialView();
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }
}

/** TAKEN name → render all four access pathways (enabled/disabled+explained)
 *  inline, and route the pick to its existing flow. This is the fix for the
 *  old dead-end: entering your own name now offers recovery, not "try another". */
function showAccessOptions(resolution) {
  const host = $("bootstrap-access");
  if (!host) return;
  lastResolution = resolution;
  const opts = accessOptions(resolution);
  host.innerHTML =
    `<p class="note">${tr("\"<strong>{0}</strong>\" already exists — that's an account. How do you want to get back in?", escapeHtml(resolution.username))}</p>` +
    opts
      .map(
        (o) => `
      <button class="full-width mt-2${o.enabled ? "" : " secondary"}" data-access="${o.id}"${o.enabled ? "" : " disabled"}>
        ${escapeHtml(o.label)}
      </button>
      <p class="note muted-sm">${escapeHtml(o.enabled ? o.sublabel : o.disabledReason || o.sublabel)}</p>`,
      )
      .join("");
  host.classList.remove("hidden");
  for (const btn of host.querySelectorAll("[data-access]:not([disabled])")) {
    btn.addEventListener("click", () =>
      dispatchAccess(btn.getAttribute("data-access"), resolution),
    );
  }
}

function hideAccess() {
  lastResolution = null;
  const host = $("bootstrap-access");
  if (host) {
    host.classList.add("hidden");
    host.innerHTML = "";
  }
}

// The account the connect page last showed the ways back into, so Back from the key-file page lands on them again.
let lastResolution = null;

/** The connect page (in view-bootstrap), as it was: the typed name and its ways back in. */
export function enterConnect() {
  const resolution = lastResolution;
  show("view-bootstrap");
  showConnectPanel(true);
  if (resolution) showAccessOptions(resolution);
}

/** The key-file sign-in: one drop zone for the backup key file. Back returns to the connect page. */
export function enterKeyfileSignIn() {
  show("view-keyfile-signin");
}

/** The one file a drop or the picker hands over, or null. */
export function pickedKeyFile(list) {
  return list && list.length ? list[0] : null;
}

async function importKeyFile(file) {
  if (!file) return;
  const { runKeyfileImport } = await import("./recovery.js");
  await runKeyfileImport(file);
}

function initKeyfileSignIn() {
  $("keyfile-signin-back")?.addEventListener("click", enterConnect);
  const input = $("keyfile-signin-input");
  input?.addEventListener("change", (ev) => {
    const f = pickedKeyFile(ev.target.files);
    ev.target.value = "";
    void importKeyFile(f).catch((e) => toast(humanError(e), "err"));
  });
  const zone = $("keyfile-signin-drop");
  if (!zone) return;
  const over = (on) => (e) => {
    e.preventDefault();
    zone.classList.toggle("is-dragover", on);
  };
  zone.addEventListener("dragenter", over(true));
  zone.addEventListener("dragover", over(true));
  zone.addEventListener("dragleave", over(false));
  zone.addEventListener("drop", (e) => {
    over(false)(e);
    void importKeyFile(pickedKeyFile(e.dataTransfer?.files)).catch((err) => toast(humanError(err), "err"));
  });
}

/** Route a chosen access pathway to its existing flow. */
async function dispatchAccess(id, resolution) {
  switch (id) {
    case "recover":
      // The credentialed login state machine (cloud-recovery unwrap). There is
      // no no-credential fallback — naming is self-custody.
      return recoverRealAccount(resolution);
    case "keyfile":
      // Its own page, not Settings' recovery screen: Back must return here, never into the app.
      return enterKeyfileSignIn();
    case "scan": {
      // Joining by code is on this same page: the field takes the link, Scan a code reads it.
      const input = $("bootstrap-username");
      input?.scrollIntoView?.({ block: "center", behavior: "smooth" });
      input?.focus();
      return;
    }
  }
}

/** Demo = special-case recovery whose crypto checks are no-ops: knowing
 *  the username is the entire capability. No passkey, no recovery popup,
 *  no passphrase prompts — just attach a fresh device and open the
 *  sandbox. */
async function joinDemo(resolution) {
  try {
    await activateDemoAccount(resolution, {
      bootstrapNewIdentity,
      setActiveKeystoreProfile,
      unlockSession,
      addProfile,
      dispatchInitialView,
      setUsername: (u) => profileSet("username", u),
    });
    toast(tr("Joined {0}", resolution.username), "ok");
  } catch (e) {
    toast(tr("Couldn't open the demo: {0}", e.message ?? e), "err");
  }
}

/** Phase 3 — the real-account (single/multi) login state machine. Drives
 *  the credentialed JOIN off the resolution:
 *    - recovery.present == false → a clean inline STATE (not a 404).
 *    - single → cloud-recovery unwrap → 7-day-grace TAKEOVER → re-pair
 *               initiated → this device gets a fresh opaque deviceId.
 *    - multi  → unwrap + a recovery TOTP / recovery code (the Worker
 *               REQUIRES it for account_type=multi) → 24h-grace TAKEOVER.
 *  (Real WebAuthn-PRF: `recoverFromCloud` is the recovery sub-origin
 *  popup flow. Grace countdown/completion/push/quarantine are
 *  Phase 4.) */
async function recoverRealAccount(resolution) {
  const username = resolution.username;
  try {
    const result = await loginRealAccount(resolution, {
      showState: (state) =>
        inlineConfirm({
          title: state.title,
          message: state.message,
          okLabel: tr("OK"),
          cancelLabel: tr("Back"),
        }),
      confirm: (opts) => inlineConfirm(opts),
      prompt: (opts) => inlinePrompt(opts),
      takeoverDeps: {
        recoverFromCloud,
        // `.com`'s attestation that the unwrap above cleared the
        // recovery passphrase gate. The re-pair initiate is refused
        // without a credential, and on a single-device account this is
        // the one the user has.
        takeRecoveryProof,
        // The registered-key proof (we hold the recovered seed), sent
        // alongside it — see runTakeover.
        signWithIrk,
        // Multi-profile keying: point the keystore at the account being
        // taken over BEFORE the recovered seed is wrapped, so it lands
        // under that account's own record (never clobbers another profile).
        setActiveKeystoreProfile,
        bootstrapFromExistingSeed,
        unlockSession,
        deriveIrkFromSeed,
        deriveIrkVersioned,
        signWithIrkVersioned,
        // The key `.com` holds now, found among every client's derivation of the
        // recovered seed (an Android- or iOS-made account doesn't hold the web v1).
        // No answer: runTakeover keeps the web v1, and `.com` still checks it.
        resolveRegisteredIrk: async (seed, u) => {
          const { fetchRegisteredIrkPub, findRegisteredIrk } = await import("../lib/irkLineage.js");
          const pub = await fetchRegisteredIrkPub(u, { baseUrl: controlApex() }).catch(() => null);
          return pub ? findRegisteredIrk(seed, pub) : null;
        },
        // The id this browser held for the account before stays evidence: the device settle adopts it if its
        // entry is still live, instead of registering another device (docs/multi-device.md "A recovered device").
        rememberFormerDevice: (u) => rememberFormerDeviceId(u, loadProfiles().profiles.find((p) => p.cloudName === u)?.deviceId),
        addProfile: (profile) => addProfile(profile),
        dispatchInitialView,
        setUsername: (u) => profileSet("username", u),
      },
    });
    if (result.outcome === "takeover") {
      toast(tr("Taking over {0} — you're now the admin device", username), "ok");
      await settleOwnDevice({ session: getSession(), profile: getActiveProfile() }).catch(() => null);
      await reportAdminKeyImport();
    }
  } catch (e) {
    toast(failureText(e, tr("Couldn't take over {0}: ", username)), "err");
  }
}

/** A recovery that brought the admin key back but couldn't store it says so, and offers to try again. */
export async function reportAdminKeyImport(deps = {}) {
  const confirm = deps.confirm ?? inlineConfirm;
  const retry = deps.retry ?? retryAdminKeyImport;
  while ((deps.failed ?? adminKeyImportFailed)()) {
    const again = await confirm({
      title: tr("Your admin key wasn't restored"),
      message: tr("Your account is back, but this browser couldn't store your admin key from cloud recovery. Until it does, it can't add devices or servers or change admin settings."),
      okLabel: tr("Try again"),
      cancelLabel: tr("Later"),
    });
    if (!again) {
      (deps.forget ?? forgetAdminKeyImport)();
      toast(tr("Your admin key stays in cloud recovery. Recover this account again to bring it to this browser."), "warn");
      return "later";
    }
    if (await retry()) {
      toast(tr("Admin key restored."), "ok");
      return "restored";
    }
  }
  if ((deps.notStarted ?? takeAdminKeyRecoveryNotStarted)()) {
    toast(tr("Asking for your admin key didn't start. Open Trusted devices to ask again."), "warn");
    return "not-started";
  }
  return "none";
}

export function initBootstrapView() {
  initKeyfileSignIn();
  $("bootstrap-create")?.addEventListener("click", createAccount);
  $("bootstrap-connect")?.addEventListener("click", () => showConnectPanel(true));
  $("connect-back")?.addEventListener("click", () => showConnectPanel(false));
  $("bootstrap-continue")?.addEventListener("click", handleContinue);
  $("bootstrap-username")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      handleContinue();
    }
  });
  $("bootstrap-username")?.addEventListener("input", () => setFieldError("connect-name-error", ""));
  $("connect-scan")?.addEventListener("click", scanPairingCode);
  // Every arrival on the cover (boot, sign-out, a new profile) starts at the
  // two choices; leaving it stops the camera.
  document.addEventListener("flagship:view-shown", (e) => {
    if (e.detail?.id === "view-bootstrap") showConnectPanel(false);
    else if (currentViewId() !== "view-bootstrap") stopConnectScan();
    // Settings → Profiles → Add a profile: Cancel goes back while this cover is up; leaving it ends the add.
    // The key-file page is part of the cover: its Back returns here, still adding.
    if (e.detail?.id !== "view-bootstrap" && e.detail?.id !== "view-keyfile-signin") delete document.body.dataset.addingProfile;
    $("bootstrap-cancel-add")?.classList.toggle("hidden", document.body.dataset.addingProfile !== "1");
  });
  $("bootstrap-cancel-add")?.addEventListener("click", () => show("view-profiles"));
}
