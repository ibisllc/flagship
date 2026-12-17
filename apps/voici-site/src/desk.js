// The caller's side of an organization's helpdesk page (docs/voici-helpdesk.md §5): the page before a call, the wait
// in the queue, and the call with the slides and forms the agent shows. Rendering only: nothing here reaches the
// network, and no shipped page imports it yet.

import { h, replace } from "./dom.js";
import { icon } from "./icons.js";
import { t } from "./i18n.js";

const button = (doc, cls, label, onClick, extra = {}) => h(doc, "button", { class: cls, type: "button", on: { click: onClick }, ...extra }, label);

const round = (doc, name, label, cls, onClick) =>
  h(doc, "button", { class: `desk-round ${cls}`, type: "button", "aria-label": label, title: label, on: { click: onClick } }, icon(doc, name));

/** Seconds as m:ss. */
export const clockText = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

function field(doc, f, values, suggested, agent, onInput) {
  const id = `desk-${f.id}`;
  if (f.kind === "consent") {
    // Never prefilled: only the caller ticks it.
    return h(doc, "label", { class: "desk-consent", for: id },
      h(doc, "input", { id, type: "checkbox", on: { change: (e) => onInput(f.id, e.target.checked ? "yes" : "") } }),
      h(doc, "span", {}, f.label));
  }
  const offered = suggested[f.id] !== undefined && values[f.id] === undefined;
  return h(doc, "div", { class: offered ? "desk-field is-suggested" : "desk-field" },
    h(doc, "label", { for: id }, f.label),
    h(doc, "input", {
      id,
      type: "text",
      inputmode: f.kind === "phone" ? "tel" : "text",
      value: values[f.id] ?? suggested[f.id] ?? "",
      on: { input: (e) => onInput(f.id, e.target.value) },
    }),
    offered ? h(doc, "p", { class: "desk-hint" }, t("{0} filled this in. Check it before you send.", agent)) : null);
}

export function renderSlide(doc, slide, { values = {}, suggested = {}, agent = "", onInput = () => {}, onSubmit = () => {} } = {}) {
  const head = h(doc, "h2", {}, slide.title);
  const card = (...children) => h(doc, "article", { class: `desk-slide desk-slide-${slide.layout}` }, ...children);
  switch (slide.layout) {
    case "cover":
    case "picture":
      return card(h(doc, "div", { class: "desk-art", "aria-hidden": "true" }), h(doc, "div", { class: "desk-slide-text" }, head, h(doc, "p", {}, slide.body)));
    case "list":
      return card(h(doc, "div", { class: "desk-slide-text" }, head, h(doc, "ol", { class: "desk-points" }, slide.bullets.map((b) => h(doc, "li", {}, b)))));
    case "form":
      return card(h(doc, "form", { class: "desk-slide-text", on: { submit: (e) => { e.preventDefault(); onSubmit(); } } },
        head,
        slide.fields.map((f) => field(doc, f, values, suggested, agent, onInput)),
        h(doc, "button", { class: "desk-primary", type: "submit" }, t("Send to {0}", agent))));
    default:
      return card(h(doc, "div", { class: "desk-slide-text desk-centered" }, head, h(doc, "p", {}, slide.body)));
  }
}

function header(doc, org) {
  return h(doc, "header", { class: "desk-head" },
    h(doc, "span", { class: "desk-avatar", "aria-hidden": "true" }, org.name.slice(0, 1)),
    h(doc, "h1", {}, org.name),
    h(doc, "p", {}, org.bio));
}

/** A slideshow the visitor flips through on their own. */
function browse(doc, deck, index, onIndex) {
  if (!deck.length) return null;
  const at = Math.min(Math.max(index, 0), deck.length - 1);
  return h(doc, "section", { class: "desk-browse" },
    renderSlide(doc, deck[at]),
    h(doc, "nav", { class: "desk-pager" },
      button(doc, "desk-step", t("Previous"), () => onIndex(at - 1), { disabled: at === 0 }),
      h(doc, "span", { class: "desk-count" }, `${at + 1} / ${deck.length}`),
      button(doc, "desk-step", t("Next"), () => onIndex(at + 1), { disabled: at === deck.length - 1 })));
}

function landing(doc, s, on) {
  // Forms are filled with someone on the line, so browsing alone skips them.
  const deck = s.deck.filter((x) => x.layout !== "form");
  return h(doc, "main", { class: "desk-page" },
    header(doc, s.org),
    s.open
      ? button(doc, "desk-primary desk-call", [icon(doc, "call"), t("Call us")], on.call)
      : h(doc, "p", { class: "desk-closed" }, t("Closed now. We open at {0}.", s.opensAt)),
    s.open ? h(doc, "p", { class: "desk-hint desk-centered" }, t("Free, from this page. No account needed.")) : null,
    browse(doc, deck, s.index ?? 0, on.index));
}

function waiting(doc, s, on) {
  const deck = s.deck.filter((x) => x.layout !== "form");
  return h(doc, "main", { class: "desk-page" },
    h(doc, "section", { class: "desk-wait", role: "status" },
      h(doc, "p", { class: "desk-wait-org" }, s.org.name),
      h(doc, "h1", {}, s.ahead === 0 ? t("You're next") : t("People ahead of you: {0}", s.ahead)),
      h(doc, "p", { class: "desk-hint" }, t("Keep this page open. About {0} min.", s.minutes))),
    browse(doc, deck, s.index ?? 0, on.index),
    h(doc, "div", { class: "desk-foot" },
      button(doc, "desk-secondary", t("Leave a message instead"), on.message),
      button(doc, "desk-link", t("Cancel call"), on.hangUp)));
}

function inCall(doc, s, on) {
  const slide = s.deck.find((x) => x.id === s.slideId) ?? s.deck[0];
  return h(doc, "main", { class: "desk-page desk-in-call" },
    h(doc, "header", { class: "desk-bar" },
      h(doc, "div", {}, h(doc, "strong", {}, s.agent), h(doc, "span", { class: "desk-hint" }, `${s.org.name} · ${clockText(s.seconds)}`)),
      h(doc, "div", { class: "desk-video" }, s.video ?? h(doc, "span", { "aria-hidden": "true" }, s.agent.slice(0, 1)))),
    h(doc, "section", { class: "desk-stage" },
      s.sent && slide.layout === "form"
        ? h(doc, "div", { class: "desk-sent", role: "status" }, icon(doc, "check"), h(doc, "h2", {}, t("Sent to {0}", s.agent)))
        : renderSlide(doc, slide, { values: s.values, suggested: s.suggested, agent: s.agent, onInput: on.input, onSubmit: on.submit })),
    h(doc, "footer", { class: "desk-controls" },
      round(doc, s.micOn === false ? "micOff" : "mic", s.micOn === false ? t("Unmute") : t("Mute"), "", on.mic),
      round(doc, s.cameraOn ? "video" : "videoOff", s.cameraOn ? t("Turn camera off") : t("Turn camera on"), "", on.camera),
      round(doc, "call", t("Hang up"), "is-end", on.hangUp)));
}

const VIEWS = { landing, waiting, call: inCall };

/** Draws `state.view` ("landing", "waiting" or "call") into `root`. */
export function renderDesk(root, state, on = {}) {
  replace(root, VIEWS[state.view](root.ownerDocument, state, on));
}
