// The caller's side of an organization's helpdesk page (docs/voici-helpdesk.md §5): the page before a call, the wait
// in the queue (held on the page, or left for a text with a link), and the call with the slides and forms the agent shows. Rendering only: nothing here reaches the
// network, and no shipped page imports it yet.

import { h, replace } from "./dom.js";
import { icon } from "./icons.js";
import { locale, t } from "./i18n.js";

const button = (doc, cls, label, onClick, extra = {}) => h(doc, "button", { class: cls, type: "button", on: { click: onClick }, ...extra }, label);

const control = (doc, name, label, cls, onClick) =>
  h(doc, "button", { class: `desk-control ${cls}`, type: "button", on: { click: onClick } },
    h(doc, "span", { class: "desk-round" }, icon(doc, name)),
    h(doc, "span", {}, label));

export const initials = (name) =>
  name.split(/[\s-]+/).map((w) => w.match(/[\p{L}\p{N}]/u)?.[0] ?? "").slice(0, 2).join("").toUpperCase() || "?";

/** Where the caller is in the queue, as a sentence; `ahead` counts the people before them. */
function place(ahead) {
  if (ahead === 0) return t("You're next in line.");
  const n = ahead + 1;
  switch (new Intl.PluralRules("en", { type: "ordinal" }).select(n)) {
    case "one": return t("You are {0}st in line.", n);
    case "two": return t("You are {0}nd in line.", n);
    case "few": return t("You are {0}rd in line.", n);
    default: return t("You are {0}th in line.", n);
  }
}

function languageSwitch(doc, on) {
  return h(doc, "nav", { class: "desk-lang", "aria-label": t("Language") },
    [["en", "EN"], ["fr", "FR"]].map(([code, label]) =>
      button(doc, "desk-lang-choice", label, () => on.language(code), { "aria-pressed": String(locale() === code), lang: code })));
}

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

export function renderSlide(doc, slide, { brand = "", values = {}, suggested = {}, agent = "", onInput = () => {}, onSubmit = () => {} } = {}) {
  const head = h(doc, "h2", {}, slide.title);
  const card = (...children) => h(doc, "article", { class: `desk-slide desk-slide-${slide.layout}` }, ...children);
  switch (slide.layout) {
    case "cover":
    case "picture": {
      if (slide.image) return card(h(doc, "img", { class: "desk-art", src: slide.image, alt: "" }), h(doc, "div", { class: "desk-slide-text" }, head, h(doc, "p", {}, slide.body)));
      return card(
        h(doc, "div", { class: "desk-brand" }, h(doc, "span", { "aria-hidden": "true" }, initials(brand)), head),
        h(doc, "div", { class: "desk-slide-text" }, h(doc, "p", {}, slide.body)));
    }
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
    org.logo ? h(doc, "img", { class: "desk-avatar", src: org.logo, alt: "" }) : h(doc, "span", { class: "desk-avatar", "aria-hidden": "true" }, initials(org.name)),
    h(doc, "h1", {}, org.name),
    h(doc, "p", {}, org.bio));
}

/** A slideshow the visitor flips through on their own. */
function browse(doc, brand, deck, index, onIndex) {
  if (!deck.length) return null;
  const at = Math.min(Math.max(index, 0), deck.length - 1);
  return h(doc, "section", { class: "desk-browse" },
    renderSlide(doc, deck[at], { brand }),
    h(doc, "nav", { class: "desk-pager" },
      button(doc, "desk-step", t("Previous"), () => onIndex(at - 1), { disabled: at === 0 }),
      h(doc, "span", { class: "desk-count" }, `${at + 1} / ${deck.length}`),
      button(doc, "desk-step", t("Next"), () => onIndex(at + 1), { disabled: at === deck.length - 1 })));
}

const notice = (doc, s) => (s.notice ? h(doc, "p", { class: "desk-closed", role: "alert" }, s.notice) : null);

function landing(doc, s, on) {
  // Forms are filled with someone on the line, so browsing alone skips them.
  const deck = s.deck.filter((x) => x.layout !== "form");
  return h(doc, "main", { class: "desk-page" },
    languageSwitch(doc, on),
    header(doc, s.org),
    notice(doc, s),
    s.open
      ? button(doc, "desk-primary desk-call", [icon(doc, "call"), t("Call us")], on.call)
      : s.unavailable ? (s.notice ? null : h(doc, "p", { class: "desk-closed" }, t("Calls aren't available for this company right now.")))
      : h(doc, "p", { class: "desk-closed" }, s.opensAt ? t("Closed now. We open at {0}.", s.opensAt) : t("Closed now. Please try again during opening hours.")),
    s.open ? h(doc, "p", { class: "desk-hint desk-centered" }, t("No call charges. Uses your mobile data. No account needed.")) : null,
    browse(doc, s.org.name, deck, s.index ?? 0, on.index));
}

/** Holding is the default: the place is kept while the tune plays. */
function waiting(doc, s, on) {
  const deck = s.deck.filter((x) => x.layout !== "form");
  return h(doc, "main", { class: "desk-page" },
    languageSwitch(doc, on),
    h(doc, "section", { class: "desk-wait", role: "status" },
      h(doc, "p", { class: "desk-wait-org" }, s.org.name),
      h(doc, "h1", {}, s.ahead === undefined ? t("Joining the line…") : place(s.ahead)),
      s.minutes === undefined ? null : h(doc, "p", {}, s.minutes <= 1 ? t("About a minute.") : t("About {0} minutes.", s.minutes)),
      s.staffed === false ? h(doc, "p", {}, t("No one has started work yet. Your place is kept.")) : null),
    h(doc, "div", { class: "desk-hold" },
      button(doc, "desk-step desk-music", [icon(doc, "speaker"), s.music ? t("Mute music") : t("Play music")], on.music, { "aria-pressed": String(!s.music) }),
      h(doc, "p", { class: "desk-hint desk-centered" }, t("Keep this page open. If you switch apps or lock your phone, the music may stop and you may lose your place."))),
    browse(doc, s.org.name, deck, s.index ?? 0, on.index),
    h(doc, "div", { class: "desk-foot" },
      s.alerts === false ? null : button(doc, "desk-secondary", t("Text me when it's my turn"), on.askText),
      button(doc, "desk-link", t("Cancel call"), on.hangUp)));
}

/** The other way to wait: leave a number, close the page, come back by the link in a text. */
function textMe(doc, s, on) {
  return h(doc, "main", { class: "desk-page" },
    languageSwitch(doc, on),
    h(doc, "section", { class: "desk-wait" },
      h(doc, "p", { class: "desk-wait-org" }, s.org.name),
      h(doc, "h1", {}, t("Text me when it's my turn"))),
    h(doc, "ul", { class: "desk-steps" },
      h(doc, "li", {}, t("We text you a link when your turn is close.")),
      h(doc, "li", {}, t("You have 5 minutes to use it. It puts you first in line.")),
      h(doc, "li", {}, t("No one will call you."))),
    notice(doc, s),
    h(doc, "form", { class: "desk-ask", on: { submit: (e) => { e.preventDefault(); on.textMe(e.target.querySelector("#desk-number").value, e.target.querySelector("textarea").value, e.target.querySelector("#desk-code").value); } } },
      h(doc, "div", { class: "desk-numbers" },
        h(doc, "div", { class: "desk-field" },
          h(doc, "label", { for: "desk-code" }, t("Country code")),
          h(doc, "input", { id: "desk-code", type: "tel", autocomplete: "tel-country-code", value: s.smsCountry ?? "+237", required: true })),
        h(doc, "div", { class: "desk-field" },
          h(doc, "label", { for: "desk-number" }, t("Your phone number")),
          h(doc, "input", { id: "desk-number", type: "tel", autocomplete: "tel-national", required: true }))),
      h(doc, "div", { class: "desk-field" },
        h(doc, "label", { for: "desk-note" }, t("What is it about? (optional)")),
        h(doc, "textarea", { id: "desk-note", rows: "2" }),
        h(doc, "p", { class: "desk-hint" }, t("Only {0} can read it.", s.org.name))),
      h(doc, "p", { class: "desk-hint" }, t("We delete your number once the text is sent. The SMS company and phone networks keep their own records.")),
      h(doc, "button", { class: "desk-primary", type: "submit" }, t("Text me the link")),
      button(doc, "desk-secondary", t("Keep waiting here"), on.keepWaiting)));
}

function texted(doc, s, on) {
  return h(doc, "main", { class: "desk-page" },
    languageSwitch(doc, on),
    h(doc, "section", { class: "desk-wait desk-middle", role: "status" },
      h(doc, "span", { class: "desk-done", "aria-hidden": "true" }, icon(doc, "check")),
      h(doc, "h1", {}, t("We'll text you")),
      h(doc, "p", {}, t("We will send a link to {0} when your turn is close. You can close this page.", s.number)),
      h(doc, "p", {}, t("Open it within 5 minutes to go first in line. No one will call you.")),
      h(doc, "p", { class: "desk-hint" }, t("The Flagship app keeps your history and gets you served faster. You don't need it."))));
}

/** Where the link in the text leads. */
function turn(doc, s, on) {
  const expired = s.secondsLeft <= 0;
  return h(doc, "main", { class: "desk-page" },
    languageSwitch(doc, on),
    h(doc, "section", { class: "desk-wait desk-middle" },
      h(doc, "p", { class: "desk-wait-org" }, s.org.name),
      h(doc, "h1", { role: "status" }, expired ? t("This link has expired") : t("It's your turn")),
      h(doc, "p", {}, expired ? t("Call again to join the line.") : t("Tap within {0} to go first in line.", clockText(s.secondsLeft)))),
    h(doc, "div", { class: "desk-foot" },
      button(doc, "desk-primary desk-call", [icon(doc, "call"), t("Call us")], expired ? on.call : on.useLink)));
}

function inCall(doc, s, on) {
  const at = s.deck.find((x) => x.id === s.slideId) ?? s.deck[0];
  // Once the form is away the caller goes back to what they were being shown.
  const done = s.sent && at.layout === "form";
  const slide = done ? (s.deck.find((x) => x.id === s.returnSlideId) ?? s.deck[0]) : at;
  const video = s.video ?? (s.cameraOn ? h(doc, "span", { "aria-hidden": "true" }, initials(s.agent)) : null);
  return h(doc, "main", { class: "desk-page desk-in-call" },
    h(doc, "header", { class: "desk-bar" },
      h(doc, "div", {}, h(doc, "strong", {}, s.agent), h(doc, "span", { class: "desk-hint" }, `${s.org.name} · ${clockText(s.seconds)}`)),
      video ? h(doc, "div", { class: "desk-video" }, video) : null),
    done
      ? h(doc, "p", { class: "desk-sent", role: "status" }, icon(doc, "check"), t("{0} has your details. Keep talking.", s.agent))
      : h(doc, "p", { class: "desk-showing" }, t("{0} is showing you this", s.agent)),
    h(doc, "section", { class: "desk-stage" },
      renderSlide(doc, slide, { brand: s.org.name, values: s.values, suggested: s.suggested, agent: s.agent, onInput: on.input, onSubmit: on.submit })),
    h(doc, "footer", { class: "desk-controls" },
      control(doc, s.micOn === false ? "micOff" : "mic", s.micOn === false ? t("Muted") : t("Mute"), s.micOn === false ? "is-on" : "", on.mic),
      control(doc, s.cameraOn ? "video" : "videoOff", s.cameraOn ? t("Camera") : t("Camera off"), "", on.camera),
      control(doc, "call", t("Hang up"), "is-end", on.hangUp)));
}

/** A rep took the call. `line` is null when this page has no way to carry voice. */
function answered(doc, s, on) {
  return h(doc, "main", { class: "desk-page" },
    h(doc, "section", { class: "desk-wait desk-middle", role: "status" },
      h(doc, "p", { class: "desk-wait-org" }, s.org.name),
      h(doc, "h1", {}, t("{0} picked up", s.agent)),
      h(doc, "p", {}, s.line === "connected" ? t("You are connected. Talk now.") : s.line === "connecting" ? t("Connecting…") : t("Voice is not connected yet."))),
    s.line ? h(doc, "footer", { class: "desk-controls" },
      control(doc, s.micOn === false ? "micOff" : "mic", s.micOn === false ? t("Muted") : t("Mute"), s.micOn === false ? "is-on" : "", on.mic),
      control(doc, "call", t("Hang up"), "is-end", on.hangUp)) : null);
}

const VIEWS = { landing, waiting, textMe, texted, turn, answered, call: inCall };

/** Draws `state.view` (a key of VIEWS) into `root`. */
export function renderDesk(root, state, on = {}) {
  replace(root, VIEWS[state.view](root.ownerDocument, state, on));
}
