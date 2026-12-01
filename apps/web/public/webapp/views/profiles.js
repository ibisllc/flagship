// P12 — Profiles screen. Mirrors apps/mobile/ios/Sources/FlagshipUI/Screens/
// ProfilesScreen.swift: one row per cloud this browser is bound to, ACTIVE
// badge on the selected one, tap to switch. "Add a profile" (always shown)
// opens the welcome page (sign in, create, or join by code) with a Cancel back
// here; each of those flows ends by adding the profile and making it active,
// and this one stays.
//
// State source: lib/profiles.js (existing W3 profile list) + lib/profilesStore.js
// (per-profile slot the rest of the webapp now reads from). Switching the
// active profile flips BOTH so the keystore / state.js / home banner /
// recovery wiring all re-render against the new cloud.
//
// Pods don't carry across profiles — each cloud is a separate identity.

import { $, registerView, show } from "../lib/router.js";
import { humanError } from "../lib/humanError.js";
import { toast } from "../lib/toast.js";
import { escapeHtml } from "../lib/util.js";
import { loadProfiles, setActiveProfile } from "../lib/profiles.js";
import {
  ensureProfile,
  getActiveCloudName,
  setActiveCloudName,
} from "../lib/profilesStore.js";

import { tr } from "../lib/i18n.js";
registerView("view-profiles");

/** Refresh hook the host can override (app.js wires this to a re-render of
 *  the surfaces that read per-profile state — home + settings). Default is a
 *  no-op so test imports don't crash before app.js boot. */
let onProfileSwitch = () => {};

export function setProfileSwitchHandler(fn) {
  onProfileSwitch = typeof fn === "function" ? fn : (() => {});
}

function addProfileMarkup() {
  return `
    <div class="card" data-testid="profiles-add-card">
      <p class="weight-600">${tr("Add a profile")}</p>
      <p class="note">${tr("Sign in to another account, create one, or join one with a code.")}</p>
      <button id="profiles-add" class="secondary full-width mt-2" data-testid="profiles-add">${tr("Add a profile")}</button>
    </div>
  `;
}

/** The welcome page, marked as adding a profile so it offers Cancel (views/bootstrap.js). */
export function startAddProfile(doc = document) {
  doc.body.dataset.addingProfile = "1";
  show("view-bootstrap");
}

function wireAdd() {
  $("profiles-add")?.addEventListener("click", () => startAddProfile());
}

function renderEmpty(root) {
  root.innerHTML = `
    <div class="card">
      <h3>${tr("No profiles yet")}</h3>
    </div>
    ${addProfileMarkup()}
  `;
  wireAdd();
}

// Rows are keyed by the PUBLIC handle. A chosen account name is ciphertext
// server-side and can only be read with that account's key, so a locked
// profile genuinely has no name to show — `@handle` is the honest label.
// The active profile fills its name in afterwards, once the directory is
// fetched and decrypted in memory (see `decorateActiveRow`).
function rowMarkup(profile, active) {
  const isActive = profile.cloudName === active;
  return `
    <div class="card profiles-row${isActive ? " profiles-row-active" : ""}" data-cloud="${escapeHtml(profile.cloudName)}">
      <div class="row row-top">
        <div>
          <div class="weight-600" data-profile-name>@${escapeHtml(profile.cloudName)}</div>
          <div class="muted-sm" data-profile-handle hidden>@${escapeHtml(profile.cloudName)}</div>
        </div>
        ${isActive
          ? `<span class="pill ok">${tr("ACTIVE")}</span>`
          : `<button class="secondary" data-action="switch" data-cloud="${escapeHtml(profile.cloudName)}">${tr("Switch")}</button>`}
      </div>
    </div>
  `;
}

/** Fill the active row's name from the DECRYPTED directory, if this browser
 *  currently holds the account key. Best-effort and non-blocking: a locked
 *  or offline account simply keeps showing its handle. */
async function decorateActiveRow(root, active) {
  if (!active) return;
  const row = [...root.querySelectorAll(".profiles-row")]
    .find((el) => el.getAttribute("data-cloud") === active);
  if (!row) return;
  try {
    const { fetchDecryptedDirectory } = await import("../lib/accountDirectory.js");
    const directory = await fetchDecryptedDirectory();
    const name = directory?.accountDisplayName;
    if (!name) return;
    const nameEl = row.querySelector("[data-profile-name]");
    const handleEl = row.querySelector("[data-profile-handle]");
    if (nameEl) nameEl.textContent = name;
    if (handleEl) handleEl.hidden = false;
  } catch {
    /* locked, offline, or not yet provisioned — the handle stands alone */
  }
}

export function renderProfiles() {
  const root = $("profiles-content");
  if (!root) return;
  const { profiles } = loadProfiles();
  // The store's active pointer is the source of truth; lib/profiles.js mirrors.
  const active = getActiveCloudName() ?? null;

  if (!profiles || profiles.length === 0) {
    renderEmpty(root);
    return;
  }

  root.innerHTML = `
    <p class="note">
      ${tr("One browser, multiple clouds. Each profile is a separate cloud (personal, family, work) with its own root key. Pods don't carry across profiles.")}
    </p>
    ${profiles.map((p) => rowMarkup(p, active)).join("")}
    ${addProfileMarkup()}
  `;
  wireAdd();

  void decorateActiveRow(root, active);

  for (const btn of root.querySelectorAll('[data-action="switch"]')) {
    btn.addEventListener("click", (e) => {
      const target = (e.currentTarget instanceof HTMLElement)
        ? e.currentTarget.getAttribute("data-cloud")
        : null;
      if (!target) return;
      void switchTo(target);
    });
  }
}

async function switchTo(cloudName) {
  try {
    ensureProfile(cloudName);
    setActiveProfile(cloudName);
    setActiveCloudName(cloudName);
    toast(tr("Switched to {0}", cloudName));
    renderProfiles();
    try { onProfileSwitch(cloudName); } catch { /* swallow */ }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }
}

export function initProfilesView() {
  $("profiles-back")?.addEventListener("click", () => show("view-settings-tab"));
  $("profiles-refresh")?.addEventListener("click", () => {
    try { renderProfiles(); } catch (e) { console.error(e); toast(humanError(e), "err"); }
  });
}

export async function enterProfiles() {
  show("view-profiles");
  renderProfiles();
}
