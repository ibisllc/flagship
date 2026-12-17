// The helpdesk page's calls to the voi.ci Worker (apps/voici-desk), and the wiring of those answers into the caller's
// flow. The crypto comes from flagship-web and is passed in, as is `fetch`. No shipped page imports this yet.

import { createDeskFlow } from "./deskFlow.js";
import { renderDesk } from "./desk.js";
import { locale, t } from "./i18n.js";

export const POLL_MS = 2000;
const NOTE_PURPOSE = "flagship/desk-note/v1";

const utf8 = (s) => new TextEncoder().encode(s);
const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
const base64url = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** A number as typed, in international form: one without a "+" or "00" is in the country `code`. */
export function phoneNumber(typed, code = "+237") {
  const n = typed.replace(/[\s().-]/g, "");
  if (n.startsWith("+")) return n;
  if (n.startsWith("00")) return `+${n.slice(2)}`;
  // Most countries write a leading 0 that is dropped abroad; Italy keeps it.
  const local = code === "+39" ? n : n.replace(/^0/, "");
  return `${code.replace(/[^+\d]/g, "")}${local}`;
}

export function createDeskApi({ fetch, account, solvePow, seal, now = Date.now }) {
  const post = async (op, body = {}) => {
    const r = await fetch(`/api/desk/${account}/${op}`, { method: "POST", body: JSON.stringify(body) });
    return { ok: r.ok, status: r.status, body: await r.json().catch(() => ({})) };
  };
  return {
    page: () => post("page"),
    async join() {
      const page = await post("page");
      if (!page.ok) return page;
      const { challenge } = page.body;
      return post("join", { challenge, nonce: await solvePow(challenge) });
    },
    offer: (ticket, offer) => post("offer", { ticket, ...offer }),
    status: (ticket) => post("status", { ticket }),
    /** `note` is sealed here, so only the desk can read it. */
    async alert({ ticket, callId, inboxPubHex, number, note, code }) {
      const sealed = note.trim()
        ? base64url(seal(fromHex(inboxPubHex), { purpose: NOTE_PURPOSE, senderKeyId: new Uint8Array(32), issuedAt: now() }, [utf8(account), utf8(callId)], utf8(note.trim().slice(0, 1000))))
        : undefined;
      return post("alert", { ticket, number: phoneNumber(number, code), language: locale(), ...(sealed ? { note: sealed } : {}) });
    },
    leave: (ticket) => post("leave", { ticket }),
    link: (code) => post("link", { code }),
  };
}

const failures = () => ({
  "queue-full": t("The line is full. Try again in a few minutes."),
  closed: t("Closed now. Please try again during opening hours."),
  "calls-unavailable": t("Calls aren't available for this company right now."),
  "place-lost": t("You lost your place in line. Call again to join."),
  "bad-number": t("We can't text that number. Check it and try again."),
  "abroad-texts-full": t("We can't text numbers from other countries right now. Wait here, or try again tomorrow."),
  "too-many-texts": t("We can't text that number. Check it and try again."),
});
const failure = (code) => failures()[code] ?? t("That didn't work. Check your connection and try again.");

/** What the views need, from the page the Worker serves. */
export function pageState(p) {
  return {
    org: { name: p.displayName, bio: p.content?.bio ?? "" },
    // Comment threads for an organization's page are not built: only a slideshow is shown.
    deck: p.content?.layout === "slideshow" ? p.content.deck : [],
    theme: p.content?.theme ?? "classic",
    open: p.open,
    unavailable: p.available === false,
    alerts: p.alerts,
    inboxPubHex: p.inboxPubHex,
    smsCountry: p.smsCountry,
  };
}

/** Runs the page for one company. `code` is the fragment of the text's link, if the page was opened from it. */
export async function startDeskPage({ root, api, tune, code = "", createCall = null, render = renderDesk, timers = globalThis }) {
  const first = await api.page();
  if (!first.ok) return null;
  let ticket = null;
  let callId = null;
  let poll = null;
  const stopPoll = () => {
    timers.clearInterval(poll);
    poll = null;
  };
  let voice = null;
  const dropVoice = () => {
    voice?.stop();
    voice = null;
  };
  const toLanding = (notice) => {
    stopPoll();
    dropVoice();
    ticket = null;
    flow.quiet();
    flow.update({ view: "landing", notice });
  };
  // The offer goes up as soon as there is a place in line, so whoever rings can answer at once.
  const offerVoice = async () => {
    if (!createCall) return;
    const asked = ticket;
    const mine = createCall((line) => mine === voice && flow.state.view === "answered" && (line === "failed" ? toLanding(t("The call couldn't connect. Check your connection and try again.")) : flow.update({ line })));
    voice = mine;
    let offer;
    try {
      offer = await mine.prepare();
    } catch {
      api.leave(asked);
      return toLanding(t("Allow the microphone so you can talk, then call again."));
    }
    // Hung up while the browser was asking.
    if (mine !== voice || !offer) return mine.stop();
    const r = await api.offer(asked, offer).catch(() => ({ ok: false }));
    if (!r.ok && mine === voice) toLanding(failure(r.body?.error));
  };
  const shut = (errorCode) => (errorCode === "closed" || errorCode === "calls-unavailable" ? { open: false, unavailable: errorCode === "calls-unavailable" } : {});
  const lose = (status, errorCode) => {
    stopPoll();
    dropVoice();
    ticket = null;
    flow.quiet();
    flow.update({ view: "landing", notice: failure(errorCode), ...shut(errorCode) });
  };
  const take = (body) => {
    ticket = body.ticket ?? ticket;
    callId = body.callId ?? callId;
    if (body.state === "holding") flow.update({ ahead: body.ahead, staffed: body.staffed, alerts: body.alerts });
  };
  const check = async () => {
    if (!ticket) return;
    const asked = ticket;
    const r = await api.status(asked).catch(() => null);
    if (!r || asked !== ticket) return;
    if (!r.ok) {
      if (r.status !== 410) return;
      return flow.state.view === "answered" ? toLanding(t("Call ended")) : lose(r.status, r.body.error);
    }
    if (r.body.state !== "answered") return take(r.body);
    if (flow.state.view === "answered") return;
    flow.quiet();
    flow.update({ view: "answered", agent: r.body.desk.name, line: voice ? "connecting" : null, micOn: true });
    if (!voice) return stopPoll();
    // Still asking, to learn when the rep hangs up.
    const ok = await voice.accept({ answer: r.body.answer, desk: r.body.desk, callId }).catch(() => false);
    if (!ok && flow.state.view === "answered") {
      api.leave(asked);
      toLanding(t("The call couldn't connect. Check your connection and try again."));
    }
  };
  const follow = () => {
    stopPoll();
    poll = timers.setInterval(check, POLL_MS);
  };

  const backend = {
    async call() {
      flow.update({ ahead: undefined, notice: null });
      const r = await api.join().catch(() => ({ ok: false, body: {} }));
      if (!r.ok) return lose(r.status, r.body.error);
      // Cancelled while the work was being done.
      if (flow.state.view !== "waiting") return api.leave(r.body.ticket);
      take(r.body);
      follow();
      await offerVoice();
    },
    mute: (muted) => voice?.setMuted(muted),
    async textMe(number, note, code) {
      if (!ticket) return false;
      const r = await api.alert({ ticket, callId, inboxPubHex: flow.state.inboxPubHex, number, note, code }).catch(() => ({ ok: false, body: {} }));
      if (!r.ok && Object.keys(shut(r.body.error)).length) {
        lose(r.status, r.body.error);
        return false;
      }
      if (!r.ok) {
        flow.update({ notice: failure(r.body.error) });
        return false;
      }
      stopPoll();
      dropVoice();
      ticket = null;
      return true;
    },
    async hangUp() {
      stopPoll();
      dropVoice();
      const gone = ticket;
      ticket = null;
      if (gone) await api.leave(gone);
    },
    async useLink() {
      const r = await api.link(code).catch(() => ({ ok: false, body: {} }));
      if (!r.ok) {
        flow.quiet();
        if (Object.keys(shut(r.body.error)).length) return lose(r.status, r.body.error);
        return flow.update({ view: "turn", secondsLeft: 0 });
      }
      take(r.body);
      follow();
      await offerVoice();
    },
  };
  if (root.ownerDocument) root.ownerDocument.documentElement.dataset.theme = first.body.content?.theme ?? "classic";
  const flow = createDeskFlow({ root, tune, backend, render, timers, state: pageState(first.body) });
  if (code) flow.on.link();
  return flow;
}
