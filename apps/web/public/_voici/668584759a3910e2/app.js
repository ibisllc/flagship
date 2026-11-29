// voi.ci: the public page of a Flagship account (docs/voici-and-messages.md §4). Static and open source; the same
// shell for every page. It fetches the signed index and the account's keys, verifies the signature in this browser,
// then each piece against the hash the index names, and only then shows anything. Any failure shows one sentence
// and nothing from the index.

import * as lib from "./flagship-web/index.js";
import { routeOf, siteConfig } from "./config.js";
import { h } from "./dom.js";
import { initLocale, locale, t } from "./i18n.js";
import { openMessages } from "./messages.js";
import { openCall, openHandoffCall, watchRings } from "./call.js";
import { footer, postForHash, postAnchors, renderPage, renderState } from "./page.js";
import { openReport } from "./report.js";
import { commentsPanel, refCard } from "./comments.js";

const doc = document;
const win = window;
const root = doc.getElementById("app");
const P = lib.protocol;

let rerender = () => {};
let storePromise = null;
const store = () => (storePromise ??= lib.openIndexedDbStore());

let toastTimer = 0;
/** A short line at the bottom of the screen, read out politely. */
function toast(text) {
  doc.querySelector(".toast")?.remove();
  const el = h(doc, "div", { class: "toast", role: "status" }, text);
  doc.body.appendChild(el);
  win.clearTimeout(toastTimer);
  toastTimer = win.setTimeout(() => el.remove(), 2200);
}

/** A post's link: the system share sheet where there is one, else the clipboard. */
async function sharePostLink(url) {
  const nav = win.navigator;
  if (typeof nav.share === "function") {
    try {
      await nav.share({ url });
      return;
    } catch (e) {
      if (e?.name === "AbortError") return;
    }
  }
  try {
    await nav.clipboard.writeText(url);
    toast(t("Link copied"));
  } catch {
    toast(t("Couldn't copy the link."));
  }
}

function reloadAction() {
  return { label: t("Reload"), run: () => win.location.reload() };
}

function stateFooter(cfg) {
  return footer(doc, { apex: cfg?.apex ?? "flagshipserver.com", host: cfg?.host ?? "voi.ci" });
}

function showState(cfg, s) {
  doc.title = "voi.ci";
  renderState(doc, root, { ...s, footer: stateFooter(cfg) });
}

const FAILURES = {
  "not-found": (u) => ({ icon: "globe", title: t("There's no page here."), body: t("voi.ci/{0} hasn't published a page.", u) }),
  "rolled-back": () => ({ title: t("This page is out of date."), body: t("You've seen a newer version of it. Reload to get it."), action: reloadAction() }),
  unavailable: () => ({ title: t("Couldn't load this page."), body: t("Check your connection and try again."), action: reloadAction() }),
};

function failure(cfg, code, username) {
  rerender = () =>
    showState(
      cfg,
      FAILURES[code]?.(username) ?? { title: t("This page couldn't be checked."), body: t("What arrived doesn't match what its owner signed, so nothing of it is shown."), action: reloadAction() },
    );
  rerender();
}

async function blobUrlOf(bytes) {
  return bytes ? URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" })) : null;
}

async function showPage(cfg, username, handoff = null) {
  renderState(doc, root, { kind: "loading" });
  const r = await lib.loadVoiciPage({ username, filesBase: cfg.files, apiBase: cfg.apiBase, services: cfg.services });
  if (!r.ok) return failure(cfg, r.code, username);
  const { index, reader } = r;
  const profile = await reader.profile();
  if (!profile) return failure(cfg, "bad-piece", username);
  const avatarUrl = profile.avatar ? await blobUrlOf(await reader.image(profile.avatar)) : null;
  if (profile.avatar && !avatarUrl) return failure(cfg, "bad-piece", username);

  const images = new Map();
  const posts = [];
  // Where each post came from (chunk and its hash), for the reposts it may become (§15.1); and what `.com` says beside
  // the index: posts Flagship took down (never shown) and whether comments are on.
  const chunkOf = new Map();
  const metaP = lib.fetchVoiciPageMeta({ apiBase: cfg.apiBase, username });
  let next = reader.chunkCount() - 1;
  // Older chunks only the owner's phone holds (§2.7a): when neither `.com`'s cache nor the phone has one, the page says
  // so and offers Try again; it is not a failure of the page.
  let olderOffline = false;
  const loadChunk = async () => {
    while (next >= 0) {
      const r = await reader.chunkResult(next);
      if (!r.ok && r.code === "phone-offline") {
        olderOffline = true;
        return true;
      }
      olderOffline = false;
      const c = r.ok ? r.chunk : null;
      next -= 1;
      if (!c) return false;
      const shas = [...new Set(c.posts.flatMap((p) => p.links.map((l) => l.card?.image).filter(Boolean)))];
      const urls = await Promise.all(shas.map(async (s) => [s, await blobUrlOf(await reader.image(s))]));
      for (const [s, u] of urls) if (u) images.set(s, u);
      const sha = lib.pieceRef(index, `chunk-${next + 1}`)?.sha256 ?? null;
      for (const p of c.posts) if (sha) chunkOf.set(p.id, { chunk: next + 1, sha256: sha });
      posts.push(...[...c.posts].reverse());
      if (c.posts.length) return true;
    }
    return true;
  };
  if (!(await loadChunk())) return failure(cfg, "bad-piece", username);

  const page = { username, index, profile, avatarUrl };
  doc.documentElement.setAttribute("data-theme", profile.theme);
  const ctx = () => ({ doc, win, cfg, lib, store: null, page });
  const withStore = async (fn) => fn({ ...ctx(), store: await store() });
  const meta = await metaP;
  const socialStore = await store();
  const social = meta.comments
    ? {
        commentsPanel: (post, open) => commentsPanel({ ...ctx(), store: socialStore }, post, open),
        refCard: (ref) => refCard({ ...ctx(), store: socialStore, refNames: meta.refNames }, ref),
        refOf: (post) => {
          const at = chunkOf.get(post.id);
          return at ? { u: username, pageId: index.pageId, postId: post.id, chunk: at.chunk, sha256: at.sha256 } : null;
        },
        repostHref: (ref, kind) => lib.repostLink({ apex: cfg.apex, username: meta.refNames?.get(ref.pageId) ?? ref.u, pageId: ref.pageId, postId: ref.postId, chunk: ref.chunk, sha256: ref.sha256, kind }),
      }
    : null;
  rerender = () => {
    doc.title = `${profile.displayName} · voi.ci`;
    renderPage(doc, root, {
      ...page,
      host: cfg.host,
      apex: cfg.apex,
      posts,
      hasOlder: next >= 0 && !olderOffline,
      olderOffline: olderOffline ? profile.displayName : null,
      onOlderRetry: async () => {
        reader.forgetChunk(next);
        if (!(await loadChunk())) return failure(cfg, "bad-piece", username);
        rerender();
      },
      cardImageUrl: (sha) => images.get(sha) ?? null,
      removedPosts: meta.removedPosts,
      social,
      lib: P,
      onMessage: () => withStore(openMessages),
      onCall: () => withStore(openCall),
      onReport: () => withStore(openReport),
      onOlder: async () => {
        if (!(await loadChunk())) return failure(cfg, "bad-piece", username);
        rerender();
      },
      onPostLink: (anchor) => sharePostLink(`https://${cfg.host}/${username}#${anchor}`),
      win,
    });
  };
  rerender();
  // voi.ci/<user>#p-<id>: load older chunks until the post is here (or none are left), then bring it into view.
  const goToHash = async () => {
    if (!/^#p-/.test(win.location.hash)) return;
    let post = postForHash(win.location.hash, posts);
    while (!post && next >= 0 && !olderOffline) {
      if (!(await loadChunk())) return failure(cfg, "bad-piece", username);
      rerender();
      post = postForHash(win.location.hash, posts);
    }
    const el = post ? doc.getElementById(postAnchors(posts).get(post.id)) : null;
    if (!el) return;
    el.scrollIntoView({ block: "start" });
    el.classList.add("is-target");
    win.setTimeout(() => el.classList.remove("is-target"), 1800);
  };
  goToHash().catch(() => {});
  win.addEventListener("hashchange", () => void goToHash().catch(() => {}));
  if (handoff) withStore((c) => openHandoffCall(c, handoff));
  // This browser allowed the owner to ring it back: the open tab rings when they do.
  withStore(async (c) => {
    if (!(await lib.ringBackAttached(c.store, index.pageId))) return;
    const s = await lib.loadVoiciSession(c.store, index.pageId, { origin: cfg.origin });
    if (s) watchRings(c, s);
  });
}

function showAbout(cfg) {
  const build = doc.querySelector('meta[name="voici-build"]')?.getAttribute("content") ?? "";
  const dir = /^[0-9a-f]{64}$/.test(build) ? build.slice(0, 16) : null;
  doc.title = t("About voi.ci");
  rerender = () =>
    renderState(doc, root, {
      icon: "lock",
      title: t("About voi.ci"),
      body: t("voi.ci shows the public pages of Flagship accounts. Your browser checks every page against its owner's signature before showing it. The site is open source, and every file of this build is listed with its SHA-256 in its manifest."),
      footer: h(
        doc,
        "div",
        { class: "about" },
        h(doc, "p", { class: "label" }, t("This build")),
        h(doc, "p", { class: "mono-value" }, build || "dev"),
        dir ? h(doc, "a", { class: "inline-link", href: `${win.location.origin.startsWith("https://") ? win.location.origin : "https://voi.ci"}/-/${dir}/MANIFEST.json` }, t("Manifest")) : null,
        h(doc, "a", { class: "inline-link", href: `https://${cfg.apex}/abuse#voici` }, t("Report abuse")),
        stateFooter(cfg),
      ),
    });
  rerender();
}

function main() {
  initLocale();
  doc.documentElement.setAttribute("lang", locale());
  // A call the visitor's Flagship app handed to this tab: the fragment holds a pipe secret, so it leaves the address
  // bar before anything else runs.
  const handoff = lib.takeVoiciCallHandoffFragment(win);
  const cfg = siteConfig(win.location, doc);
  const route = routeOf(win.location.pathname, doc.querySelector('meta[name="voici-status"]')?.getAttribute("content") ?? null);
  if (!cfg) {
    rerender = () => showState(null, { title: t("This page couldn't be checked."), body: t("This copy of the site isn't running on voi.ci.") });
    return rerender();
  }
  if (route.view === "about") return showAbout(cfg);
  if (route.view === "missing") {
    rerender = () => showState(cfg, { icon: "globe", title: t("There's no page here."), body: t("Check the address and try again.") });
    return rerender();
  }
  if (route.view === "gone") {
    rerender = () => showState(cfg, { icon: "globe", title: t("This link was removed."), body: t("It doesn't lead anywhere any more. Ask whoever shared it for a new one.") });
    return rerender();
  }
  showPage(cfg, route.username, handoff).catch(() => failure(cfg, "bad-piece", route.username));
}

main();
