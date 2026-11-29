// The Social tab's Profile (docs/social-tab.md §1.2, §1.3; docs/voici-and-messages.md §2, §5): the page drawn the way
// voi.ci draws it, in its theme, and edited in place. Photo, name and bio each have a pencil; links have Edit links;
// posts have New post and their own menu; Social options (behind the title row's ⋯) holds the theme, the link, Accept
// messages, the visitor-side settings and Turn off social features. Every edit is a draft; one bar shows only while something is
// unpublished ("3 changes not published · Publish"). Any device of the account edits; only an admin device signs the
// page, so on any other device the bar says it is waiting for one and the changes go to it as sealed drafts.
//
// F: the webapp makes no link cards (its CSP reaches only Flagship's own hosts, and a site's page can't be read
// cross-origin), so its posts carry their links with `card: null`; a card made on a phone can still be removed here.
// Links are reordered with Up and Down buttons rather than dragged.
//
// Every value reaches the page through properties (textContent, value, src), never markup.

import { $ } from "../lib/router.js";
import { toast } from "../lib/toast.js";
import { escapeHtml } from "../lib/util.js";
import { formatWhen } from "../lib/dateFormat.js";
import { buildOverlay, ensureHost, inlineAlert, inlineChoice, inlineConfirm } from "../lib/modal.js";
import { getActiveProfile } from "../lib/profiles.js";
import { emitWorld, visitorName, world } from "../lib/voiciWorld.js";
import {
  checkVoiciLinkUrl,
  findVoiciLinks,
  hex,
  parseVoiciProfile,
  prepareVoiciText,
  VOICI_THEMES,
  voiciLinkSite,
  voiciUrlHost,
  VOICI_PROFILE_MAX_LINKS,
  VOICI_POST_MAX_LINKS,
} from "../lib/voiciProtocol.js";
import { loadCallSettings, makeDraftOp, postsNewestFirst, publishVoiciPage, saveCallHours, voiciPageUrl } from "../lib/voiciOwner.js";
import {
  addPageOp,
  avatarProblemText,
  basePage,
  canPublishPage,
  editorModel,
  pageBusy,
  pageUsername,
  profileOp,
  publishPending,
  removePage,
  useEditedAvatar,
} from "../lib/voiciPageControl.js";
import { decodeForEditing } from "../lib/voiciImage.js";
import { openPhotoEditor } from "./photo-editor.js";
import { avatarUrl, displayUrl } from "./page-header.js";
import { copyIcon, moreHorizontalIcon, pencilCircleIcon, plusIcon, sendIcon, userIcon, xIcon } from "../lib/icons.js";
import { VOICI_ACCEPT_NOTE, VOICI_NOT_PUBLISHED, VOICI_RULES_TEXT, VOICI_RULES_TITLE, VOICI_WAITING_ADMIN, voiciErrorText, voiciTextProblem } from "../lib/voiciCopy.js";

import { dateLocale, tr, trn } from "../lib/i18n.js";
import { parseVoiciCallHours } from "../lib/voiciCallSettings.js";
import { browserTimeZone, callHoursFields, callHoursValue } from "../lib/voiciCallOut.js";
import { VOICI_COMMENTS_ENABLED } from "../lib/buildInfo.js";
import { allowCommentsChoice, blockCommenter, deleteComment, loadPageMeta, loadPostComments, postOwnerComment, rememberAllowComments, repostPost } from "../lib/voiciCommentsOwner.js";

const isAdmin = () => canPublishPage();
const deviceId = () => getActiveProfile()?.deviceId || "webapp";

/** The field open for editing ("name" | "bio" | null), what is typed in it, and the sentence under it. */
const edit = { field: null, name: "", bio: "", note: "" };

export { editorModel };

function pendingLabel() {
  return isAdmin() ? VOICI_NOT_PUBLISHED() : VOICI_WAITING_ADMIN();
}

export function themeName(t) {
  return t === "ink" ? tr("Ink") : t === "sea" ? tr("Sea") : tr("Classic");
}

/** The open field applied to the page's profile. */
function editedProfile(m = editorModel()) {
  const p = m.merged.profile;
  if (edit.field === "name") return { ...p, displayName: edit.name.trim() };
  if (edit.field === "bio") return { ...p, bio: edit.bio.trim() };
  return p;
}

/** The open field differs from the page: it counts as one change until Done or Publish records it. */
export function fieldChanged(m = editorModel()) {
  return edit.field !== null && JSON.stringify(editedProfile(m)) !== JSON.stringify(m.merged.profile);
}

/** How many changes the bar counts: the drafts, plus the open field when it is changed and no profile draft waits. */
export function unpublishedCount(m = editorModel()) {
  return m.pendingCount + (fieldChanged(m) && !m.profilePending ? 1 : 0);
}

/** The bar's line: how many changes wait (admin devices), or that they wait for an admin device. */
export function publishBarText(count, admin, publishing = false) {
  if (publishing) return tr("Publishing your page…");
  if (!count) return "";
  return admin ? trn(count, "{0} change not published", "{0} changes not published") : VOICI_WAITING_ADMIN();
}

/** The edited profile as a valid profile, or the sentence saying why it isn't one. */
export function profileFromForm(f) {
  const name = prepareVoiciText("displayName", f.displayName);
  if (!name.ok) return { error: f.displayName.trim() ? voiciTextProblem(name.code, 64) : tr("Add a display name.") };
  const bio = prepareVoiciText("bio", f.bio);
  if (!bio.ok) return { error: voiciTextProblem(bio.code, 280) };
  const links = [];
  for (const l of f.links) {
    if (!l.url && !l.label) continue;
    if (checkVoiciLinkUrl(l.url, true)) return { error: tr("{0} isn't a link that can go on your page. Use an https:// address.", l.url || "…") };
    const label = prepareVoiciText("linkLabel", l.label || voiciUrlHost(l.url) || "");
    if (!label.ok) return { error: voiciTextProblem(label.code, 40) };
    links.push({ url: l.url, label: label.text, site: l.url.startsWith("mailto:") ? null : voiciLinkSite(l.url) });
  }
  if (links.filter((l) => l.url.startsWith("mailto:")).length > 1) return { error: tr("A page can have one email link.") };
  const profile = parseVoiciProfile({ v: 1, displayName: name.text, bio: bio.text, avatar: f.avatar ?? null, theme: f.theme, links });
  return profile ? { profile } : { error: tr("That profile can't be published.") };
}

/**
 * Records the open field, with `patch` applied, as one profile draft. False when a field is refused: the field stays
 * open with the sentence under it.
 */
export async function commitProfile(patch = {}, images = []) {
  const m = editorModel();
  const r = profileFromForm({ ...editedProfile(m), ...patch });
  if (r.error) {
    edit.note = r.error;
    renderProfile();
    return false;
  }
  edit.note = "";
  edit.field = null;
  renderProfile();
  if (JSON.stringify(r.profile) !== JSON.stringify(m.merged.profile)) await addPageOp(profileOp(r.profile, images));
  else emitWorld();
  return true;
}

/** Publish from the bar: the open field first, then every draft (the make-public steps first on a new page). */
async function publishFromBar() {
  if (edit.field && !(await commitProfile())) return;
  await publishPending();
}

// ── render ────────────────────────────────────────────────────────────────

function pencilButton(id, label) {
  return `<button type="button" class="vp-pencil" id="${id}" aria-label="${escapeHtml(label)}"><span class="icon" aria-hidden="true">${pencilCircleIcon}</span></button>`;
}

function nameHtml(m) {
  if (edit.field === "name") {
    return `<div class="vp-edit-row">
        <label class="visually-hidden" for="page-display-name">${escapeHtml(tr("Display name"))}</label>
        <input id="page-display-name" class="vp-input vp-input-name" maxlength="64" autocomplete="off" spellcheck="false" placeholder="${escapeHtml(pageUsername())}" />
        <button type="button" class="vp-done" id="page-edit-done">${escapeHtml(tr("Done"))}</button>
      </div>`;
  }
  return `<div class="vp-line"><h3 class="vp-name" data-testid="page-name-text"></h3>${edit.field ? "" : pencilButton("page-edit-name", tr("Edit display name"))}</div>`;
}

function bioHtml(m) {
  if (edit.field === "bio") {
    return `<div class="vp-edit-col">
        <label class="visually-hidden" for="page-bio">${escapeHtml(tr("Bio"))}</label>
        <textarea id="page-bio" class="vp-input" rows="3"></textarea>
        <div class="vp-edit-foot"><span class="vp-muted" id="page-bio-count"></span><button type="button" class="vp-done" id="page-edit-done">${escapeHtml(tr("Done"))}</button></div>
      </div>`;
  }
  const empty = !m.merged.profile.bio;
  return `<div class="vp-line"><p class="vp-bio${empty ? " vp-muted" : ""}" data-testid="page-bio-text"></p>${edit.field ? "" : pencilButton("page-edit-bio", tr("Edit bio"))}</div>`;
}

function linksHtml(links) {
  return links
    .map(
      (l, i) => `<div class="vp-link" data-link="${i}">
        <span class="vp-link-icon" aria-hidden="true">${l.url.startsWith("mailto:") ? "@" : "↗"}</span>
        <span class="vp-link-body"><span class="vp-link-label" data-link-label></span><span class="vp-link-host mono" data-link-host></span></span>
      </div>`,
    )
    .join("");
}

// `.com`'s answer beside the page (§15.5, §15.1): "quoted by" per post and the current name of each referenced page.
const pageMeta = { quotedBy: new Map(), refNames: new Map(), at: 0, loading: false };
const PAGE_META_TTL_MS = 60_000;

function refreshPageMeta() {
  if (!VOICI_COMMENTS_ENABLED || !world.page || pageMeta.loading || Date.now() - pageMeta.at < PAGE_META_TTL_MS) return;
  pageMeta.loading = true;
  void loadPageMeta(pageUsername())
    .then((m) => {
      const changed = JSON.stringify([...m.quotedBy, ...m.refNames]) !== JSON.stringify([...pageMeta.quotedBy, ...pageMeta.refNames]);
      Object.assign(pageMeta, m, { at: Date.now() });
      if (changed) renderProfile();
    })
    .finally(() => {
      pageMeta.loading = false;
    });
}

/** The name the original's page has now (it may have been renamed since the post was written). */
const refUser = (ref) => pageMeta.refNames.get(ref.pageId) ?? ref.u;

function postHtml(p, { pending = false, removing = false } = {}) {
  const quoted = !pending && !removing ? (pageMeta.quotedBy.get(p.id) ?? 0) : 0;
  const label = removing ? tr("Removal not published yet") : pending ? pendingLabel() : "";
  return `
    <article class="vp-post${pending || removing ? " is-pending" : ""}" data-post="${escapeHtml(p.id)}" data-testid="${pending || removing ? "page-post-pending" : "page-post"}">
      <div class="vp-post-head">
        <span class="vp-muted mono">${escapeHtml(formatWhen(p.createdAt))}</span>
        ${label ? `<span class="vp-muted" data-post-pending>${escapeHtml(label)}</span>` : ""}
        ${removing ? "" : `<button type="button" class="vp-icon-btn" data-post-menu="${escapeHtml(p.id)}" aria-label="${escapeHtml(tr("Post options"))}"><span class="icon" aria-hidden="true">${moreHorizontalIcon}</span></button>`}
      </div>
      ${p.repost ? `<p class="vp-muted" data-post-ref>${escapeHtml(tr("Reposted from voi.ci/{0}", refUser(p.repost)))}</p>` : ""}
      <p class="vp-post-text" data-post-text></p>
      ${p.quote ? `<p class="vp-muted" data-post-ref>${escapeHtml(tr("Quoting voi.ci/{0}", refUser(p.quote)))}</p>` : ""}
      ${p.links
        .filter((l) => l.card)
        .map((l) => `<div class="vp-card"><span class="vp-card-title">${escapeHtml(l.card.title)}</span><span class="vp-muted mono">${escapeHtml(l.card.site || voiciUrlHost(l.url) || "")}</span></div>`)
        .join("")}
      ${quoted ? `<p class="vp-muted" data-post-quoted>${escapeHtml(trn(quoted, "Quoted by {0} post", "Quoted by {0} posts"))}</p>` : ""}
    </article>`;
}

/** Draws the Profile into `#social-profile` (and the bar), keeping the field being typed in. */
export function renderProfile() {
  const root = $("social-profile");
  if (!root) return;
  const typing = edit.field && document.activeElement && root.contains(document.activeElement) && /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName);
  if (typing) {
    const n = root.querySelector("[data-profile-note]");
    if (n) {
      n.textContent = edit.note;
      n.classList.toggle("hidden", !edit.note);
    }
    renderBar();
    return;
  }
  const m = editorModel();
  const p = m.merged.profile;
  const posts = postsNewestFirst(m.merged.chunks);
  refreshPageMeta();
  const photoLabel = p.avatar ? tr("Change photo") : tr("Add photo");
  root.innerHTML = `
    <div class="vp" data-page-theme="${escapeHtml(p.theme)}" data-testid="social-profile">
      <div class="vp-box vp-head${m.profilePending ? " is-pending" : ""}" data-testid="social-profile-box">
        <div class="vp-photo">
          ${avatarUrl(p.avatar) ? `<img class="vp-avatar" id="page-avatar-img" alt="" />` : `<span class="vp-avatar vp-avatar-empty icon" aria-hidden="true">${userIcon}</span>`}
          <button type="button" class="vp-pencil vp-photo-pencil" id="page-edit-photo" aria-label="${escapeHtml(photoLabel)}"><span class="icon" aria-hidden="true">${pencilCircleIcon}</span></button>
          <input type="file" id="page-photo" accept="image/*" hidden />
          <input type="file" id="page-photo-camera" accept="image/*" capture="user" hidden />
        </div>
        ${nameHtml(m)}
        ${bioHtml(m)}
        <p class="vp-err${edit.note ? "" : " hidden"}" data-profile-note role="alert"></p>
        ${m.profilePending ? `<p class="vp-muted" data-testid="page-pending-note">${escapeHtml(pendingLabel())}</p>` : ""}
        <div class="vp-links">${linksHtml(p.links)}</div>
        <button type="button" class="vp-text-btn" id="page-edit-links"><span class="icon" aria-hidden="true">${pencilCircleIcon}</span>${escapeHtml(p.links.length ? tr("Edit links") : tr("Add link"))}</button>
      </div>
      <div class="vp-box vp-posts" data-testid="social-posts">
      <div class="vp-posts-head">
        <h3 class="vp-label mono">${escapeHtml(tr("Posts"))}</h3>
        <button type="button" class="vp-fill-btn" id="page-new-post-open"><span class="icon" aria-hidden="true">${plusIcon}</span>${escapeHtml(tr("New post"))}</button>
      </div>
      ${!posts.length && !m.removing.length ? `<p class="vp-muted vp-empty">${escapeHtml(tr("No posts yet."))}</p>` : ""}
      ${m.removing.map((x) => postHtml(x, { removing: true })).join("")}
      ${posts.map((x) => postHtml(x, { pending: m.pendingPosts.has(x.id) })).join("")}
      </div>
    </div>`;

  const nameText = root.querySelector("[data-testid=page-name-text]");
  if (nameText) nameText.textContent = p.displayName || pageUsername();
  const bioText = root.querySelector("[data-testid=page-bio-text]");
  if (bioText) bioText.textContent = p.bio || tr("Add a short bio");
  const note = root.querySelector("[data-profile-note]");
  note.textContent = edit.note;
  if (avatarUrl(p.avatar)) $("page-avatar-img").src = avatarUrl(p.avatar);
  p.links.forEach((l, i) => {
    const row = root.querySelector(`[data-link="${i}"]`);
    row.querySelector("[data-link-label]").textContent = l.label;
    row.querySelector("[data-link-host]").textContent = l.url.startsWith("mailto:") ? l.url.slice(7) : voiciUrlHost(l.url) ?? "";
  });
  root.querySelectorAll("[data-post-text]").forEach((el) => {
    const id = el.closest("[data-post]").getAttribute("data-post");
    const post = [...m.merged.chunks.flat(), ...basePage().chunks.flat()].find((x) => x.id === id);
    el.textContent = post?.text ?? "";
  });
  wireProfile(root);
  renderBar(m);
}

function wireProfile(root) {
  const name = $("page-display-name");
  if (name) {
    name.value = edit.name;
    name.addEventListener("input", () => {
      edit.name = name.value;
      renderBar();
    });
    name.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        void commitProfile();
      } else if (ev.key === "Escape") {
        edit.field = null;
        edit.note = "";
        renderProfile();
      }
    });
    queueMicrotask(() => name.focus({ preventScroll: true }));
  }
  const bio = $("page-bio");
  if (bio) {
    bio.value = edit.bio;
    const count = () => ($("page-bio-count").textContent = `${[...bio.value.normalize("NFC")].length} / 280`);
    count();
    bio.addEventListener("input", () => {
      edit.bio = bio.value;
      count();
      renderBar();
    });
    queueMicrotask(() => bio.focus({ preventScroll: true }));
  }
  $("page-edit-done")?.addEventListener("click", () => void commitProfile());
  $("page-edit-name")?.addEventListener("click", () => beginEdit("name"));
  $("page-edit-bio")?.addEventListener("click", () => beginEdit("bio"));
  $("page-edit-photo").addEventListener("click", () => void photoMenu());
  for (const id of ["page-photo", "page-photo-camera"]) {
    $(id).addEventListener("change", (ev) => {
      const file = ev.target.files?.[0];
      ev.target.value = "";
      void pickPhoto(file);
    });
  }
  $("page-edit-links").addEventListener("click", () => openLinksSheet());
  $("page-new-post-open").addEventListener("click", () => openPostSheet(null));
  root.querySelectorAll("[data-post-menu]").forEach((b) => b.addEventListener("click", () => void postMenu(b.getAttribute("data-post-menu"))));
}

function beginEdit(field) {
  const p = editorModel().merged.profile;
  edit.field = field;
  edit.name = p.displayName;
  edit.bio = p.bio;
  edit.note = "";
  renderProfile();
}

// ── the publish bar ───────────────────────────────────────────────────────

/** The bar above the tab bar, only while something is unpublished; it spins while the page is signed. */
export function renderBar(m = editorModel()) {
  const slot = $("pe-bar-slot");
  if (!slot) return;
  if ($("social-profile")?.classList.contains("hidden") && !pageBusy()) {
    slot.replaceChildren();
    return;
  }
  const admin = isAdmin();
  const publishing = pageBusy();
  const text = publishBarText(unpublishedCount(m), admin, publishing);
  if (!text) {
    slot.replaceChildren();
    return;
  }
  slot.innerHTML = `<div class="pe-bar" data-testid="pe-publish-bar" role="region" aria-label="${escapeHtml(tr("Changes"))}">
      <span class="pe-bar-text" data-testid="pe-bar-text" aria-live="polite"></span>
      ${admin ? `<button type="button" id="pe-publish"${publishing ? ` disabled aria-busy="true"` : ""}>${publishing ? `<span class="spinner" aria-hidden="true"></span>` : escapeHtml(tr("Publish"))}</button>` : ""}
    </div>`;
  slot.querySelector("[data-testid=pe-bar-text]").textContent = text;
  $("pe-publish")?.addEventListener("click", () => void publishFromBar());
}

// ── photo, links, posts ───────────────────────────────────────────────────

// A phone's browser offers the camera through `capture`; a computer's file picker has no camera, so only a touch
// screen gets "Take photo". Library and files are the same picker in a browser.
const canTakePhoto = () => typeof matchMedia === "function" && matchMedia("(pointer: coarse)").matches;

async function photoMenu() {
  const p = editorModel().merged.profile;
  if (!p.avatar && !canTakePhoto()) return void $("page-photo").click();
  const choices = [];
  if (p.avatar) choices.push({ id: "remove", label: tr("Remove photo"), secondary: true, danger: true });
  if (canTakePhoto()) choices.push({ id: "camera", label: tr("Take photo"), secondary: true });
  choices.push({ id: "change", label: tr("Choose a photo") });
  const pick = await inlineChoice({ title: p.avatar ? tr("Change photo") : tr("Add photo"), choices });
  if (pick === "change") $("page-photo").click();
  else if (pick === "camera") $("page-photo-camera").click();
  else if (pick === "remove") await commitProfile({ avatar: null });
}

async function pickPhoto(file) {
  if (!file) return;
  try {
    const img = await decodeForEditing(file);
    const edit = await openPhotoEditor(img);
    if (!edit) return;
    const { sha, bytes } = await useEditedAvatar(img, edit);
    // The photo rides in the draft, so it survives a reload and reaches the other devices.
    await commitProfile({ avatar: sha }, [bytes]);
  } catch (e) {
    toast(avatarProblemText(e), "err");
  }
}

/** A sheet over the tab: a title, Done, and the body `build` fills. Escape, a tap outside and Done close it. */
function openSheet({ title, testid, build, onClose }) {
  const host = ensureHost();
  const overlay = buildOverlay();
  overlay.innerHTML = `
    <div class="modal-card vp-sheet" role="document" data-testid="${testid}">
      <div class="vp-sheet-head">
        <h3 class="modal-title"></h3>
        <button type="button" class="secondary" data-sheet-done>${escapeHtml(tr("Done"))}</button>
      </div>
      <div data-sheet-body></div>
    </div>`;
  overlay.querySelector(".modal-title").textContent = title;
  host.appendChild(overlay);
  document.body.classList.add("modal-open");
  const onKey = (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      close();
    }
  };
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    overlay.remove();
    document.body.classList.remove("modal-open");
    document.removeEventListener("keydown", onKey);
    onClose?.();
  }
  overlay.querySelector("[data-sheet-done]").addEventListener("click", close);
  overlay.addEventListener("click", (ev) => {
    if (ev.target === overlay) close();
  });
  document.addEventListener("keydown", onKey);
  build(overlay.querySelector("[data-sheet-body]"), close);
  queueMicrotask(() => overlay.querySelector("[data-sheet-done]")?.focus({ preventScroll: true }));
  return close;
}

/** Edit links: reorder, remove, add (at most VOICI_PROFILE_MAX_LINKS). Recorded as one draft when it closes. */
function openLinksSheet() {
  const links = structuredClone(editorModel().merged.profile.links);
  const start = JSON.stringify(links);
  openSheet({
    title: tr("Links"),
    testid: "page-links-sheet",
    onClose: () => {
      if (JSON.stringify(links) !== start) void commitProfile({ links });
    },
    build: (body) => {
      const draw = () => {
        body.innerHTML = `
          <div class="fs-group" data-links-list>
            ${links
              .map(
                (l, i) => `<div class="fs-row vp-link-edit" data-link-row="${i}">
                  <span class="fs-row-body"><span class="fs-row-title" data-l></span><span class="fs-row-subtitle mono" data-h></span></span>
                  <button type="button" class="ghost" data-up="${i}" aria-label="${escapeHtml(tr("Move up"))}"${i === 0 ? " disabled" : ""}>↑</button>
                  <button type="button" class="ghost" data-down="${i}" aria-label="${escapeHtml(tr("Move down"))}"${i === links.length - 1 ? " disabled" : ""}>↓</button>
                  <button type="button" class="ghost" data-remove="${i}" aria-label="${escapeHtml(tr("Remove"))}"><span class="icon" aria-hidden="true">${xIcon}</span></button>
                </div>`,
              )
              .join("")}
          </div>
          ${
            links.length < VOICI_PROFILE_MAX_LINKS
              ? `<div class="stack-sm mt-3" data-add-form>
              <h4>${escapeHtml(tr("Add link"))}</h4>
              <label for="link-label">${escapeHtml(tr("Label"))}</label>
              <input id="link-label" maxlength="40" />
              <label for="link-url">${escapeHtml(tr("Link address"))}</label>
              <input id="link-url" inputmode="url" placeholder="https://" />
              <p class="pe-error hidden" id="link-problem" role="alert"></p>
              <button type="button" class="secondary" id="link-add">${escapeHtml(tr("Add"))}</button>
            </div>`
              : ""
          }`;
        links.forEach((l, i) => {
          const row = body.querySelector(`[data-link-row="${i}"]`);
          row.querySelector("[data-l]").textContent = l.label;
          row.querySelector("[data-h]").textContent = l.url.startsWith("mailto:") ? l.url.slice(7) : voiciUrlHost(l.url) ?? "";
        });
        const move = (i, d) => {
          const [l] = links.splice(i, 1);
          links.splice(i + d, 0, l);
          draw();
        };
        body.querySelectorAll("[data-up]").forEach((b) => b.addEventListener("click", () => move(Number(b.getAttribute("data-up")), -1)));
        body.querySelectorAll("[data-down]").forEach((b) => b.addEventListener("click", () => move(Number(b.getAttribute("data-down")), 1)));
        body.querySelectorAll("[data-remove]").forEach((b) =>
          b.addEventListener("click", () => {
            links.splice(Number(b.getAttribute("data-remove")), 1);
            draw();
          }),
        );
        body.querySelector("#link-add")?.addEventListener("click", () => {
          const url = body.querySelector("#link-url").value.trim();
          const mailto = url.startsWith("mailto:");
          const label = prepareVoiciText("linkLabel", body.querySelector("#link-label").value.trim() || voiciUrlHost(url) || "");
          const problem = checkVoiciLinkUrl(url, true)
            ? tr("{0} isn't a link that can go on your page. Use an https:// address.", url || "…")
            : mailto && links.some((l) => l.url.startsWith("mailto:"))
              ? tr("A page can have one email link.")
              : !label.ok
                ? tr("Give the link a short label (40 characters at most).")
                : "";
          if (problem) {
            const el = body.querySelector("#link-problem");
            el.textContent = problem;
            el.classList.remove("hidden");
            return;
          }
          links.push({ url, label: label.text, site: mailto ? null : voiciLinkSite(url) });
          draw();
        });
      };
      draw();
    },
  });
}

function postFrom(text, prev, allowComments = false) {
  const links = findVoiciLinks(text)
    .filter((l) => !checkVoiciLinkUrl(l.url))
    .slice(0, VOICI_POST_MAX_LINKS)
    .map((l) => ({ url: l.url, card: prev?.links.find((x) => x.url === l.url)?.card ?? null }));
  const now = Date.now();
  const post = { id: prev?.id ?? hex(crypto.getRandomValues(new Uint8Array(16))), createdAt: prev?.createdAt ?? now, editedAt: prev ? now : null, text, links };
  // Comments and quotes (docs/voici-and-messages.md §15.1): the switch, and a quote's original, carry over an edit.
  if (VOICI_COMMENTS_ENABLED ? allowComments : prev?.comments === 1) post.comments = 1;
  if (prev?.quote) post.quote = prev.quote;
  return post;
}

/** The "Allow comments" switch under a composer, from this device's last choice (or the post's own). */
function allowCommentsHtml(on) {
  if (!VOICI_COMMENTS_ENABLED) return "";
  return `<label class="pe-toggle mt-2"><input type="checkbox" id="post-allow-comments"${on ? " checked" : ""}> <span>${escapeHtml(tr("Allow comments"))}</span></label>`;
}

function findPost(id) {
  return editorModel().merged.chunks.flat().find((p) => p.id === id) ?? null;
}

/** New post, or a post's Edit: the text (2,000 characters) and Add post / Save. */
function openPostSheet(prev) {
  openSheet({
    title: prev ? tr("Edit post") : tr("New post"),
    testid: "page-post-sheet",
    build: (body, close) => {
      body.innerHTML = `
        <label class="visually-hidden" for="post-text">${escapeHtml(tr("Write a post"))}</label>
        <textarea id="post-text" rows="6" placeholder="${escapeHtml(tr("Write a post"))}"></textarea>
        ${allowCommentsHtml(prev ? prev.comments === 1 : allowCommentsChoice())}
        <p class="pe-error hidden" id="post-problem" role="alert"></p>
        <button type="button" class="mt-2 full-width" id="post-save">${escapeHtml(prev ? tr("Save") : tr("Add post"))}</button>`;
      const ta = body.querySelector("#post-text");
      ta.value = prev?.text ?? "";
      queueMicrotask(() => ta.focus({ preventScroll: true }));
      body.querySelector("#post-save").addEventListener("click", async () => {
        const p = prepareVoiciText("postText", ta.value);
        if (!p.ok) {
          const el = body.querySelector("#post-problem");
          el.textContent = voiciTextProblem(p.code, 2000);
          el.classList.remove("hidden");
          return;
        }
        const allow = body.querySelector("#post-allow-comments")?.checked ?? false;
        if (VOICI_COMMENTS_ENABLED) rememberAllowComments(allow);
        close();
        await addPageOp(makeDraftOp(prev ? "post-edit" : "post-add", { post: postFrom(p.text, prev, allow) }, { deviceId: deviceId() }));
      });
    },
  });
}

async function postMenu(id) {
  const post = findPost(id);
  if (!post) return;
  const choices = post.repost ? [] : [{ id: "edit", label: tr("Edit"), secondary: true }];
  if (VOICI_COMMENTS_ENABLED && world.page && (post.comments === 1 || post.quote)) choices.unshift({ id: "comments", label: tr("Comments"), secondary: true });
  if (post.links.some((l) => l.card)) choices.push({ id: "cards", label: tr("Remove link cards"), secondary: true });
  choices.push({ id: "delete", label: tr("Delete"), danger: true });
  const pick = await inlineChoice({ title: tr("Post options"), choices });
  if (pick === "comments") openCommentsSheet(post);
  else if (pick === "edit") openPostSheet(post);
  else if (pick === "cards") {
    const next = { ...post, editedAt: Date.now(), links: post.links.map((l) => ({ url: l.url, card: null })) };
    await addPageOp(makeDraftOp("post-edit", { post: next }, { deviceId: deviceId() }));
  } else if (pick === "delete") {
    const ok = await inlineConfirm({ title: tr("Delete this post?"), message: tr("It's removed from your page when the change is published."), okLabel: tr("Delete"), danger: true });
    if (ok) await addPageOp(makeDraftOp("post-delete", { postId: id }, { deviceId: deviceId() }));
  }
}

/** Why the owner's own comment didn't go. */
function ownerCommentProblem(code) {
  if (code === "too-short" || code === "too-long" || code === "bidi" || code === "control" || code === "bom" || code === "edge-invisible" || code === "surrogate") return voiciTextProblem(code, 1000);
  if (code === "rate-limited") return tr("Too many comments. Try again later.");
  return tr("Couldn't send your comment. Try again.");
}

/** A post's comments as visitors see them, each with Delete and Block author (§15.3), and the owner's own composer. */
function openCommentsSheet(post) {
  openSheet({
    title: tr("Comments"),
    testid: "page-comments-sheet",
    build: (body) => {
      const draw = async () => {
        body.innerHTML = `<p class="vp-muted">${escapeHtml(tr("Loading comments…"))}</p>`;
        let got;
        try {
          got = await loadPostComments(world.page, post.id);
        } catch {
          body.innerHTML = `<p class="vp-muted">${escapeHtml(tr("Couldn't load the comments."))}</p>`;
          return;
        }
        if (got.removed) {
          body.innerHTML = `<p class="vp-muted">${escapeHtml(tr("Flagship removed this post for breaking the rules."))}</p>`;
          return;
        }
        const quoted = got.quotedBy ? `<p class="vp-muted">${escapeHtml(trn(got.quotedBy, "Quoted by {0} post", "Quoted by {0} posts"))}</p>` : "";
        // The owner comments too, as the page's name, where the post takes comments.
        const compose =
          post.comments === 1
            ? `<label class="visually-hidden" for="owner-comment">${escapeHtml(tr("Write a comment"))}</label>
               <textarea id="owner-comment" rows="2" placeholder="${escapeHtml(tr("Write a comment"))}" data-testid="page-owner-comment"></textarea>
               <p class="pe-error hidden" id="owner-comment-problem" role="alert"></p>
               <button type="button" class="mt-2" id="owner-comment-send">${escapeHtml(tr("Comment"))}</button>`
            : "";
        const name = (c) => (c.owner ? editorModel().merged.profile.displayName || pageUsername() : visitorName(c.from));
        body.innerHTML = `${quoted}${
          got.items.length
            ? `<ol class="vp-comments">${got.items
                .map(
                  (c, i) => `<li class="vp-comment" data-comment="${i}">
              <p class="vp-muted"><strong>${escapeHtml(name(c))}</strong>${c.owner ? ` · ${escapeHtml(tr("Author"))}` : ""} · ${escapeHtml(formatWhen(c.sentAt))}</p>
              <p class="vp-post-text" data-comment-text></p>
              <div class="row gap-2"><button type="button" class="secondary" data-comment-delete="${i}">${escapeHtml(tr("Delete"))}</button>${c.owner ? "" : `<button type="button" class="danger" data-comment-block="${i}">${escapeHtml(tr("Block author"))}</button>`}</div>
            </li>`,
                )
                .join("")}</ol>`
            : `<p class="vp-muted">${escapeHtml(tr("No comments yet."))}</p>`
        }${compose}`;
        body.querySelectorAll("[data-comment]").forEach((li) => {
          li.querySelector("[data-comment-text]").textContent = got.items[Number(li.getAttribute("data-comment"))].text;
        });
        body.querySelector("#owner-comment-send")?.addEventListener("click", async (ev) => {
          const btn = ev.currentTarget;
          const problem = body.querySelector("#owner-comment-problem");
          btn.disabled = true;
          try {
            await postOwnerComment(world.page, post.id, body.querySelector("#owner-comment").value);
            await draw();
          } catch (e) {
            problem.textContent = ownerCommentProblem(e?.code);
            problem.classList.remove("hidden");
            btn.disabled = false;
          }
        });
        body.querySelectorAll("[data-comment-delete]").forEach((b) =>
          b.addEventListener("click", async () => {
            const c = got.items[Number(b.getAttribute("data-comment-delete"))];
            if (!(await inlineConfirm({ title: tr("Delete this comment?"), message: tr("It's removed from your page for everyone."), okLabel: tr("Delete"), danger: true }))) return;
            try {
              await deleteComment(world.page, post.id, c.msgId);
              await draw();
            } catch {
              toast(tr("Couldn't delete the comment. Try again."), "err");
            }
          }),
        );
        body.querySelectorAll("[data-comment-block]").forEach((b) =>
          b.addEventListener("click", async () => {
            const c = got.items[Number(b.getAttribute("data-comment-block"))];
            const ok = await inlineConfirm({
              title: tr("Block {0}?", visitorName(c.from)),
              message: tr("They can't comment on your posts or message you, and this comment is removed."),
              okLabel: tr("Block"),
              danger: true,
            });
            if (!ok) return;
            try {
              await blockCommenter(world.page, post.id, c);
              await draw();
            } catch {
              toast(tr("Couldn't block them. Try again."), "err");
            }
          }),
        );
      };
      void draw();
    },
  });
}

/** A repost or quote from a voi.ci link (§15.7): a repost adds the original as it is; a quote adds the owner's text. */
export function openRepostSheet(link) {
  const quote = link.kind === "quote";
  openSheet({
    title: quote ? tr("Quote post") : tr("Repost"),
    testid: "page-repost-sheet",
    build: (body, close) => {
      body.innerHTML = `
        <p class="vp-muted">${escapeHtml(tr("From voi.ci/{0}", link.ref.u))}</p>
        ${quote ? `<label class="visually-hidden" for="quote-text">${escapeHtml(tr("Write a post"))}</label><textarea id="quote-text" rows="5" placeholder="${escapeHtml(tr("Write a post"))}"></textarea>${allowCommentsHtml(allowCommentsChoice())}` : `<p>${escapeHtml(tr("It appears on your page as it is on theirs, with their comments."))}</p>`}
        <p class="pe-error hidden" id="repost-problem" role="alert"></p>
        <button type="button" class="mt-2 full-width" id="repost-save">${escapeHtml(quote ? tr("Add post") : tr("Repost"))}</button>`;
      body.querySelector("#repost-save").addEventListener("click", async () => {
        let post;
        if (quote) {
          const p = prepareVoiciText("postText", body.querySelector("#quote-text").value);
          if (!p.ok) {
            const el = body.querySelector("#repost-problem");
            el.textContent = voiciTextProblem(p.code, 2000);
            el.classList.remove("hidden");
            return;
          }
          const allow = body.querySelector("#post-allow-comments")?.checked ?? false;
          rememberAllowComments(allow);
          const draft = postFrom(p.text, null, allow);
          post = repostPost(link, { text: draft.text, links: draft.links, allowComments: allow, id: draft.id, now: draft.createdAt });
        } else post = repostPost(link);
        close();
        await addPageOp(makeDraftOp("post-add", { post }, { deviceId: deviceId() }));
      });
    },
  });
}

// ── Social options ──────────────────────────────────────────────────────────

async function copyLink() {
  try {
    await navigator.clipboard.writeText(voiciPageUrl(pageUsername()));
    toast(tr("Link copied."));
  } catch {
    toast(voiciPageUrl(pageUsername()));
  }
}

async function shareLink() {
  const url = voiciPageUrl(pageUsername());
  if (navigator.share) {
    try {
      await navigator.share({ url });
    } catch {
      /* cancelled: nothing to do */
    }
    return;
  }
  await copyLink();
}

/** Behind the title row's ⋯: the theme, the link, Accept messages, the visitor-side settings and Turn off social features. */
export function openPageOptions() {
  let redraw = () => {};
  openSheet({
    title: tr("Social options"),
    testid: "page-options-sheet",
    build: (body, close) => {
      redraw = () => {
        const m = editorModel();
        const admin = isAdmin();
        const on = Boolean(world.page);
        const canRotate = admin && on;
        body.innerHTML = `
          <h4>${escapeHtml(tr("Theme"))}</h4>
          <div class="vp-themes" role="radiogroup" aria-label="${escapeHtml(tr("Theme"))}">
            ${VOICI_THEMES.map((t) => `<button type="button" role="radio" class="vp vp-swatch" data-page-theme="${t}" data-theme-pick="${t}" aria-checked="${m.merged.profile.theme === t}">${escapeHtml(themeName(t))}</button>`).join("")}
          </div>
          ${
            on
              ? `<div class="fs-group mt-3">
              <button type="button" class="fs-row" id="page-copy-link"><span class="fs-row-icon icon" aria-hidden="true">${copyIcon}</span><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Copy link"))}</span></span></button>
              <button type="button" class="fs-row" id="page-share"><span class="fs-row-icon icon" aria-hidden="true">${sendIcon}</span><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Share"))}</span></span></button>
            </div>
            <p class="note mono" data-testid="page-options-url"></p>`
              : ""
          }
          <div class="fs-group mt-3${m.acceptsPending ? " is-pending" : ""}">
            <div class="fs-row">
              <span class="fs-row-body"><span class="fs-row-title" id="page-accepts-label">${escapeHtml(tr("Accept messages"))}</span>
              ${m.acceptsPending ? `<span class="fs-row-subtitle" data-testid="accepts-pending">${escapeHtml(pendingLabel())}</span>` : ""}</span>
              <button type="button" role="switch" class="fs-switch" id="page-accepts" aria-labelledby="page-accepts-label" aria-checked="${Boolean(m.merged.acceptsMessages)}"><span class="fs-switch-thumb" aria-hidden="true"></span></button>
            </div>
          </div>
          <p class="note">${escapeHtml(VOICI_ACCEPT_NOTE())}</p>
          ${
            on
              ? `<div class="fs-group mt-3">
            <div class="fs-row">
              <span class="fs-row-body"><span class="fs-row-title" id="page-search-label">${escapeHtml(tr("Show in search engines"))}</span>
              ${admin ? "" : `<span class="fs-row-subtitle" data-testid="page-search-admin-only">${escapeHtml(tr("Only an admin device can change this"))}</span>`}</span>
              <button type="button" role="switch" class="fs-switch" id="page-search" data-testid="page-search" aria-labelledby="page-search-label" aria-checked="${world.page?.index?.showInSearch === 1}"${admin ? "" : " disabled"}><span class="fs-switch-thumb" aria-hidden="true"></span></button>
            </div>
          </div>
          <p class="note" data-testid="page-search-note">${escapeHtml(tr("When this is off, search engines are asked not to list your page. Anyone with the link can still open it."))}</p>`
              : ""
          }
          <div class="fs-group mt-3">
            <button type="button" class="fs-row" id="page-signed-in-sites"><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Websites you're signed in to"))}</span></span></button>
            ${admin && on ? `<button type="button" class="fs-row" id="page-calls" data-testid="page-calls"><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Calls"))}</span></span></button>` : ""}
            ${canRotate ? `<button type="button" class="fs-row" id="page-rotate"><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Rotate inbox key"))}</span></span></button>` : ""}
            <button type="button" class="fs-row" id="page-rules"><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(VOICI_RULES_TITLE())}</span></span></button>
          </div>
          ${canRotate ? `<p class="note">${escapeHtml(tr("New messages are sealed to a new key. This device keeps reading the old ones."))}</p>` : ""}
          ${admin && on ? `<div class="fs-group mt-3"><button type="button" class="fs-row fs-row-danger" id="page-remove"><span class="fs-row-body"><span class="fs-row-title">${escapeHtml(tr("Turn off social features"))}</span></span></button></div>` : ""}`;
        const url = body.querySelector("[data-testid=page-options-url]");
        if (url) url.textContent = displayUrl();
        body.querySelectorAll("[data-theme-pick]").forEach((b) =>
          b.addEventListener("click", async () => {
            await commitProfile({ theme: b.getAttribute("data-theme-pick") });
            redraw();
          }),
        );
        body.querySelector("#page-copy-link")?.addEventListener("click", () => void copyLink());
        body.querySelector("#page-share")?.addEventListener("click", () => void shareLink());
        body.querySelector("#page-accepts").addEventListener("click", async (ev) => {
          const want = ev.currentTarget.getAttribute("aria-checked") !== "true";
          await addPageOp(makeDraftOp("accept-messages", { accepts: want ? 1 : 0 }, { deviceId: deviceId() }));
          redraw();
        });
        body.querySelector("#page-search")?.addEventListener("click", async (ev) => {
          const btn = ev.currentTarget;
          if (!admin || btn.disabled) return;
          const want = btn.getAttribute("aria-checked") !== "true";
          btn.disabled = true;
          try {
            await setShowInSearch(want);
          } finally {
            redraw();
          }
        });
        body.querySelector("#page-signed-in-sites").addEventListener("click", () => {
          close();
          void import("./messages.js").then((mod) => mod.enterSignedInSites());
        });
        body.querySelector("#page-rotate")?.addEventListener("click", () => void rotateInbox());
        body.querySelector("#page-calls")?.addEventListener("click", () => {
          close();
          void openCallsSheet();
        });
        body.querySelector("#page-rules").addEventListener("click", () => void inlineAlert({ title: VOICI_RULES_TITLE(), message: VOICI_RULES_TEXT() }));
        body.querySelector("#page-remove")?.addEventListener("click", () => {
          close();
          void removePage({ socialOff: true });
        });
      };
      redraw();
    },
  });
}

/**
 * "Show in search engines" (owner decision 2026-11-17): a publish of its own by an admin device, like the calls
 * setting; every later publish keeps it. Off = voi.ci asks search engines not to list the page.
 */
export async function setShowInSearch(on, deps = {}) {
  if (!world.page || (world.page.index?.showInSearch === 1) === on) return true;
  try {
    world.page = await publishVoiciPage({ ops: [], search: on }, { published: world.page, ...deps });
    emitWorld();
    toast(tr("Saved."));
    return true;
  } catch (e) {
    toast(voiciErrorText(e), "err");
    return false;
  }
}

// ── calls: who can call and the hours (docs/voici-calls.md; admin devices publish them in the page index) ──

// The same two modes as iOS and Android (owner, 2026-11-20). An index that says "accepted" or "signed-in" shows as
// callback; the owner's next save writes it.
const CALLS_FROM_CHOICES = () => [
  ["anyone", tr("Anyone on the internet")],
  ["callback", tr("People who let you call them back")],
];

function weekdayNames() {
  // 2027-01-04 is a Monday; the browser's formatter names the days in the app's language.
  const f = new Intl.DateTimeFormat(dateLocale(), { weekday: "short", timeZone: "UTC" });
  return Array.from({ length: 7 }, (_, i) => f.format(new Date(Date.UTC(2027, 0, 4 + i))));
}

function timeZones(current) {
  let zones = [];
  try {
    zones = Intl.supportedValuesOf("timeZone");
  } catch {
    zones = [];
  }
  return [...new Set([current, browserTimeZone(), "UTC", ...zones])];
}

async function openCallsSheet() {
  const idx = world.page?.index ?? {};
  // The hours stay on the owner's devices (sealed and synced; option c): never in the page, so no server sees the zone.
  let synced = null;
  try {
    synced = await loadCallSettings();
  } catch {
    synced = null;
  }
  const state = { on: idx.acceptsCalls === 1, from: idx.callsFrom === "anyone" ? "anyone" : "callback", hours: callHoursFields(synced?.settings.hours ?? null) };
  openSheet({
    title: tr("Calls"),
    testid: "page-calls-sheet",
    build: (body, close) => {
      const days = weekdayNames();
      body.innerHTML = `
        <div class="fs-group">
          <div class="fs-row">
            <span class="fs-row-body"><span class="fs-row-title" id="calls-on-label">${escapeHtml(tr("Accept calls"))}</span></span>
            <button type="button" role="switch" class="fs-switch" id="calls-on" aria-labelledby="calls-on-label" aria-checked="${state.on}"><span class="fs-switch-thumb" aria-hidden="true"></span></button>
          </div>
        </div>
        <h4 class="mt-3">${escapeHtml(tr("Who can call"))}</h4>
        <div class="stack-sm" role="radiogroup" aria-label="${escapeHtml(tr("Who can call"))}">
          ${CALLS_FROM_CHOICES().map(([v, label]) => `<label class="row"><input type="radio" name="calls-from" value="${v}" ${state.from === v ? "checked" : ""}> <span>${escapeHtml(label)}</span></label>`).join("")}
        </div>
        <div class="fs-group mt-3">
          <div class="fs-row">
            <span class="fs-row-body"><span class="fs-row-title" id="calls-hours-label">${escapeHtml(tr("Set business hours"))}</span></span>
            <button type="button" role="switch" class="fs-switch" id="calls-hours" aria-labelledby="calls-hours-label" aria-checked="${state.hours.on}"><span class="fs-switch-thumb" aria-hidden="true"></span></button>
          </div>
        </div>
        <div id="calls-hours-fields" class="stack-sm mt-2"${state.hours.on ? "" : " hidden"}>
          <div class="row" role="group" aria-label="${escapeHtml(tr("Days"))}">
            ${days.map((d, i) => `<label><input type="checkbox" data-call-day="${i}" ${state.hours.days[i] ? "checked" : ""}> ${escapeHtml(d)}</label>`).join(" ")}
          </div>
          <label class="row">${escapeHtml(tr("From"))} <input type="time" id="calls-from-time" value="${escapeHtml(state.hours.from)}"></label>
          <label class="row">${escapeHtml(tr("To"))} <input type="time" id="calls-to-time" value="${escapeHtml(state.hours.to)}"></label>
          <label class="row">${escapeHtml(tr("Time zone"))} <select id="calls-zone">${timeZones(state.hours.zone).map((z) => `<option value="${escapeHtml(z)}"${z === state.hours.zone ? " selected" : ""}>${escapeHtml(z)}</option>`).join("")}</select></label>
          <p class="note">${escapeHtml(tr("Outside these hours your phones don't ring and the call shows as missed. Only your devices know the hours."))}</p>
        </div>
        <p class="note" id="calls-error" hidden></p>
        <button type="button" class="primary full-width mt-3" id="calls-save">${escapeHtml(tr("Save"))}</button>`;
      const sw = (id) => body.querySelector(id);
      sw("#calls-on").addEventListener("click", (e) => e.currentTarget.setAttribute("aria-checked", String(e.currentTarget.getAttribute("aria-checked") !== "true")));
      sw("#calls-hours").addEventListener("click", (e) => {
        const on = e.currentTarget.getAttribute("aria-checked") !== "true";
        e.currentTarget.setAttribute("aria-checked", String(on));
        sw("#calls-hours-fields").hidden = !on;
      });
      sw("#calls-save").addEventListener("click", async () => {
        const acceptsCalls = sw("#calls-on").getAttribute("aria-checked") === "true";
        const callsFrom = body.querySelector("input[name=calls-from]:checked")?.value ?? "callback";
        let callHours = null;
        if (sw("#calls-hours").getAttribute("aria-checked") === "true") {
          callHours = callHoursValue([...body.querySelectorAll("[data-call-day]")].map((b) => b.checked), sw("#calls-from-time").value, sw("#calls-to-time").value, sw("#calls-zone").value);
          if (!parseVoiciCallHours(callHours)) {
            const err = sw("#calls-error");
            err.hidden = false;
            err.textContent = tr("These hours don't work. Pick at least one day and different start and end times.");
            return;
          }
        }
        sw("#calls-save").disabled = true;
        try {
          await saveCallHours(callHours, synced ? { current: synced } : {});
          if (acceptsCalls !== (idx.acceptsCalls === 1) || (acceptsCalls && callsFrom !== idx.callsFrom)) {
            world.page = await publishVoiciPage({ ops: [], calls: { acceptsCalls, callsFrom } }, { published: world.page });
          }
          emitWorld();
          toast(tr("Saved."));
          close();
        } catch (e) {
          sw("#calls-save").disabled = false;
          toast(voiciErrorText(e), "err");
        }
      });
    },
  });
}

async function rotateInbox() {
  const ok = await inlineConfirm({ title: tr("Rotate your inbox key?"), message: tr("Your page is published again with the new key."), okLabel: tr("Rotate") });
  if (!ok || !world.page) return;
  try {
    world.page = await publishVoiciPage({ ops: [], rotate: true }, { published: world.page });
    emitWorld();
    toast(tr("Inbox key rotated."));
  } catch (e) {
    toast(voiciErrorText(e), "err");
  }
}

export const isEditingField = () => edit.field !== null;

export function resetProfileEdit() {
  edit.field = null;
  edit.note = "";
}
