// Comments and reposts on a page (docs/voici-and-messages.md §15): a post's comments, shown only once each verifies
// under the page's owner key, oldest first; writing one (signed in to this page, as the name it knows the visitor
// by); Report on every comment; Follow comments by Web Push; Repost and Quote open the visitor's Flagship app; a
// repost's or quote's card is read from the original's own signed page.

import { h, replace } from "./dom.js";
import { icon } from "./icons.js";
import { formatDate, t } from "./i18n.js";
import { visitorName, showSignIn } from "./messages.js";
import { REPORT_REASONS } from "./report.js";
import { closeSheet, openSheet } from "./sheet.js";

function commentRefusal(code, retryAfterSec) {
  if (code === "comments-off") return t("Comments are closed on this post.");
  if (code === "no-post") return t("This post was removed.");
  if (code === "rate-limited" && retryAfterSec) return t("Too many comments. Try again in about {0} minutes.", Math.max(1, Math.ceil(retryAfterSec / 60)));
  if (code === "rate-limited" || code === "page-busy") return t("Too many comments. Try again later.");
  if (code === "too-long") return t("Keep your comment under 1,000 characters.");
  if (code === "too-short") return t("Write something first.");
  if (code === "revoked" || code === "bad-delegation" || code === "bad-attestation") return t("Your sign-in to this page ended. Sign in again.");
  if (code === "not-nfc" || code === "control" || code === "bidi" || code === "bom" || code === "surrogate" || code === "edge-invisible") return t("Your comment has characters that can't be sent.");
  return t("Couldn't send your comment. Try again.");
}

/** The comments of one post, opened under it. ctx = the page context; post = the post; open = it takes comments. */
export function commentsPanel(ctx, post, open) {
  const { doc, lib, cfg, page } = ctx;
  const box = h(doc, "div", { class: "comments", "data-comments": post.id });
  const list = h(doc, "ol", { class: "comment-list" });
  const status = h(doc, "p", { class: "muted comment-status", role: "status" }, t("Loading comments…"));
  const meta = h(doc, "p", { class: "muted comment-meta" });
  const composer = h(doc, "div", { class: "comment-compose" });
  replace(box, meta, list, status, composer);
  const mine = [];
  let next = "";
  let more = false;

  const row = (c, sending = false) =>
    h(
      doc,
      "li",
      { class: sending ? "comment is-sending" : "comment" },
      h(
        doc,
        "p",
        { class: "comment-head" },
        h(doc, "span", { class: "comment-author" }, c.owner ? page.profile.displayName : visitorName(lib, c.from)),
        c.owner ? h(doc, "span", { class: "tag" }, t("Author")) : null,
        h(doc, "time", { datetime: new Date(c.sentAt).toISOString() }, formatDate(c.sentAt)),
        sending ? h(doc, "span", { class: "tag tag-pending" }, t("Sending")) : null,
        sending
          ? null
          : h(doc, "button", { class: "comment-report", type: "button", "aria-label": t("Report this comment"), title: t("Report this comment"), on: { click: () => openCommentReport(ctx, post, c) } }, icon(doc, "flag", "icon icon-sm")),
      ),
      h(doc, "p", { class: "comment-text" }, c.text),
    );

  async function load() {
    const r = await lib.fetchVoiciComments({ apiBase: cfg.apiBase, pageId: page.index.pageId, postId: post.id, ownerSignPub: page.index.ownerSignPub, since: next });
    if (!r.ok) {
      replace(status, t("Couldn't load the comments."), " ", h(doc, "button", { class: "inline-link", type: "button", on: { click: () => void load() } }, t("Try again")));
      return;
    }
    if (r.removed) {
      replace(box, h(doc, "p", { class: "muted" }, t("This post was removed.")));
      return;
    }
    for (const c of r.items) {
      const i = mine.findIndex((m) => m.msgId === c.msgId);
      if (i >= 0) mine.splice(i, 1);
      list.appendChild(row(c));
    }
    for (const m of mine) list.appendChild(row(m, true));
    next = r.next;
    more = r.more;
    meta.textContent = r.quotedBy ? t("Quoted by {0}", r.quotedBy) : "";
    if (more) replace(status, h(doc, "button", { class: "btn btn-secondary btn-wide", type: "button", on: { click: () => void load() } }, t("Show more comments")));
    else replace(status, list.childElementCount ? "" : t("No comments yet."));
    await renderComposer();
  }

  async function renderComposer() {
    if (!open) {
      replace(composer, h(doc, "p", { class: "muted" }, t("Comments are closed on this post.")));
      return;
    }
    const session = await lib.loadVoiciSession(ctx.store, page.index.pageId, { origin: cfg.origin });
    if (!session) {
      replace(
        composer,
        h(
          doc,
          "button",
          {
            class: "btn btn-secondary",
            type: "button",
            on: { click: () => showSignIn(ctx, undefined, { lede: t("To comment on {0}'s posts, approve this sign-in in your Flagship app.", page.profile.displayName), then: () => void renderComposer() }) },
          },
          t("Sign in to comment"),
        ),
      );
      return;
    }
    const input = h(doc, "textarea", { class: "input comment-input", rows: 2, maxlength: 4000, "aria-label": t("Write a comment") , placeholder: t("Write a comment") });
    const error = h(doc, "p", { class: "form-error", role: "alert", hidden: true });
    const send = h(doc, "button", { class: "btn btn-primary", type: "submit" }, t("Comment"));
    const follow = (await lib.commentAlertsOn(ctx.store, page.index.pageId, post.id))
      ? h(doc, "p", { class: "fine" }, t("You get an alert when someone comments here."))
      : lib.replyAlertsSupported(ctx.win)
        ? h(doc, "button", { class: "inline-link", type: "button", on: { click: () => void followComments(session, follow) } }, t("Get an alert for new comments"))
        : null;
    replace(
      composer,
      h(
        doc,
        "form",
        { class: "comment-form", on: { submit: (e) => (e.preventDefault(), void submit()) } },
        input,
        error,
        h(doc, "p", { class: "fine" }, t("You comment as {0}, the name this page knows you by. Everyone who can see this page can read it.", visitorName(lib, session.pseudonymPub))),
        h(doc, "div", { class: "comment-actions" }, follow, send),
      ),
    );
    async function submit() {
      error.hidden = true;
      let env;
      try {
        env = await lib.buildVoiciComment(session, { postId: post.id, text: input.value });
      } catch (e) {
        error.textContent = commentRefusal(e?.code);
        error.hidden = false;
        return;
      }
      send.disabled = true;
      try {
        const r = await lib.sendVoiciComment(env, post.id, { apiBase: cfg.apiBase });
        if (!r.ok) {
          error.textContent = commentRefusal(r.code, r.retryAfterSec);
          error.hidden = false;
          return;
        }
        const c = { msgId: env.msgId, from: env.from, text: input.value.normalize("NFC"), sentAt: env.sentAt };
        mine.push(c);
        list.appendChild(row(c, true));
        replace(status, "");
        input.value = "";
      } finally {
        send.disabled = false;
      }
    }
  }

  async function followComments(session, el) {
    const r = await lib.enableCommentAlerts({
      session,
      postId: post.id,
      apiBase: cfg.apiBase,
      store: ctx.store,
      notice: { title: "voi.ci", body: t("New comments on voi.ci.") },
      win: ctx.win,
    });
    replace(el, r.ok ? t("You get an alert when someone comments here.") : r.code === "denied" ? t("Alerts are blocked for voi.ci in this browser.") : t("Couldn't turn on alerts. Try again."));
  }

  void load();
  return box;
}

function openCommentReport(ctx, post, c) {
  const { doc, lib, cfg, page } = ctx;
  const sheet = openSheet(doc, { title: t("Report this comment") });
  const radios = REPORT_REASONS().map(([value, label], i) =>
    h(doc, "label", { class: "choice" }, h(doc, "input", { type: "radio", name: "reason", value, checked: i === 0 }), h(doc, "span", {}, label)),
  );
  const note = h(doc, "textarea", { class: "input", rows: 3, maxlength: 1000, id: "comment-report-note", placeholder: t("What's wrong? (optional)") });
  const error = h(doc, "p", { class: "form-error", role: "alert", hidden: true });
  const submit = h(doc, "button", { class: "btn btn-primary", type: "submit" }, t("Send report"));
  const form = h(
    doc,
    "form",
    { class: "report-form", on: { submit: (e) => (e.preventDefault(), void send()) } },
    h(doc, "fieldset", { class: "choices" }, h(doc, "legend", { class: "label" }, t("Why are you reporting it?")), radios),
    h(doc, "label", { class: "label", for: "comment-report-note" }, t("Note")),
    note,
    error,
    h(doc, "p", { class: "fine" }, h(doc, "a", { class: "inline-link", href: `https://${cfg.apex}/abuse#voici` }, t("Report abuse"))),
    h(doc, "div", { class: "sheet-actions" }, h(doc, "button", { class: "btn btn-secondary", type: "button", on: { click: closeSheet } }, t("Cancel")), submit),
  );
  replace(sheet.body, form);
  async function send() {
    const reason = form.querySelector('input[name="reason"]:checked')?.getAttribute("value") ?? "other";
    const n = lib.protocol.prepareVoiciText("reportNote", note.value);
    if (!n.ok) {
      error.textContent = n.code === "too-long" ? t("Keep the note under 500 characters.") : t("The note has characters that can't be sent.");
      error.hidden = false;
      return;
    }
    submit.disabled = true;
    try {
      const session = await lib.loadVoiciSession(ctx.store, page.index.pageId, { origin: cfg.origin });
      const body = await lib.buildCommentReport({ pageId: page.index.pageId, postId: post.id, msgId: c.msgId, reason, note: n.text, session });
      const r = await lib.postPageReport(body, { apiBase: cfg.apiBase });
      if (!r.ok) {
        error.textContent = r.code === "rate-limited" ? t("Too many reports from your network. Try again later.") : t("Couldn't send the report. Try again.");
        error.hidden = false;
        return;
      }
      replace(
        sheet.body,
        h(
          doc,
          "div",
          { class: "done" },
          h(doc, "div", { class: "state-icon" }, icon(doc, "check")),
          h(doc, "p", { class: "lede" }, t("Thanks. Flagship will look at this comment.")),
          h(doc, "button", { class: "btn btn-secondary", type: "button", on: { click: closeSheet } }, t("Close")),
        ),
      );
    } finally {
      submit.disabled = false;
    }
  }
}

const refPages = new Map();

/** The name the original's page has now: `.com`'s answer beside this page (its pageId survives a rename, §15.1), else the ref's. */
const refName = (ctx, ref) => ctx.refNames?.get(ref.pageId) ?? ref.u;

/** The original post a repost or quote names, read from its own signed page: {post, displayName, u} | {removed} | {failed}. */
async function loadRef(ctx, ref) {
  const { lib, cfg } = ctx;
  const u = refName(ctx, ref);
  let p = refPages.get(u);
  if (!p) {
    p = (async () => {
      const r = await lib.loadVoiciPage({ username: u, filesBase: cfg.files, apiBase: cfg.apiBase, services: cfg.services });
      if (!r.ok) return r.code === "not-found" ? { gone: true } : { failed: true };
      const [profile, meta] = await Promise.all([r.reader.profile(), lib.fetchVoiciPageMeta({ apiBase: cfg.apiBase, username: u })]);
      return { index: r.index, reader: r.reader, profile, removed: meta.removedPosts };
    })().catch(() => ({ failed: true }));
    refPages.set(u, p);
  }
  const page = await p;
  if (page.failed) {
    refPages.delete(u);
    return { failed: true };
  }
  // The signed index must name the ref's pageId: a name someone else took after a rename shows "removed", never their post.
  if (page.gone || page.index.pageId !== ref.pageId || page.removed.has(ref.postId)) return { removed: true };
  const c = await page.reader.chunkResult(ref.chunk);
  if (!c.ok) return c.code === "phone-offline" ? { failed: true } : { removed: true };
  const post = c.chunk.posts.find((x) => x.id === ref.postId);
  return post ? { post, displayName: page.profile?.displayName ?? u, u } : { removed: true };
}

/** The card of a repost's or quote's original: filled in once its page is checked. */
export function refCard(ctx, ref) {
  const { doc, cfg } = ctx;
  const el = h(doc, "div", { class: "ref-card is-loading" }, h(doc, "p", { class: "muted" }, t("Loading…")));
  const fill = async () => {
    const r = await loadRef(ctx, ref);
    if (r.removed) {
      replace(el, h(doc, "p", { class: "muted" }, t("This post was removed.")));
      el.className = "ref-card is-removed";
      return;
    }
    if (r.failed) {
      replace(el, h(doc, "p", { class: "muted" }, t("Couldn't load this post.")), " ", h(doc, "button", { class: "inline-link", type: "button", on: { click: () => void fill() } }, t("Try again")));
      el.className = "ref-card";
      return;
    }
    el.className = "ref-card";
    replace(
      el,
      h(
        doc,
        "a",
        { class: "ref-link", href: `https://${cfg.host}/${r.u}#p-${ref.postId.slice(0, 12)}` },
        h(doc, "p", { class: "ref-head" }, h(doc, "span", { class: "ref-name" }, r.displayName), h(doc, "span", { class: "ref-handle" }, `${cfg.host}/${r.u}`), h(doc, "time", {}, formatDate(r.post.createdAt))),
        h(doc, "p", { class: "ref-text" }, r.post.text),
      ),
    );
  };
  void fill();
  return el;
}
