// What the caller's taps do on the helpdesk page: the wait with its tune, the optional text when it's their turn,
// and the link in that text. `backend` does the real work; only mocks of it exist so far, and no shipped page
// imports this yet.

import { renderDesk } from "./desk.js";
import { initLocale } from "./i18n.js";

export const LINK_SECONDS = 5 * 60;

export function createDeskFlow({ root, state, tune, backend = {}, render = renderDesk, timers = globalThis }) {
  let s = { view: "landing", ...state };
  let timer = null;
  const set = (patch) => {
    s = { ...s, ...patch };
    render(root, s, on);
  };
  const quiet = () => {
    tune.stop();
    timers.clearInterval(timer);
    timer = null;
  };
  const playMusic = () => tune.play().then((playing) => {
    if (s.view === "waiting") set({ music: playing });
  });
  const on = {
    language: (code) => {
      initLocale({ languages: [code] });
      set({});
    },
    index: (index) => set({ index }),
    call: () => {
      quiet();
      set({ view: "waiting", music: true });
      playMusic();
      backend.call?.();
    },
    music: () => {
      if (!s.music) return playMusic();
      tune.stop();
      set({ music: false });
    },
    askText: () => set({ view: "textMe" }),
    keepWaiting: () => set({ view: "waiting" }),
    textMe: (number, note, code) => {
      const done = () => {
        quiet();
        set({ view: "texted", number, notice: null });
      };
      const asked = backend.textMe?.(number, note, code);
      // A refusal keeps the form (and the tune); the backend says why.
      if (asked?.then) asked.then((ok) => ok !== false && done());
      else done();
    },
    hangUp: () => {
      quiet();
      backend.hangUp?.();
      set({ view: "landing" });
    },
    useLink: () => {
      quiet();
      backend.useLink?.();
      set({ view: "waiting", ahead: 0, minutes: 1, music: true });
      playMusic();
    },
    /** A person picked up: the tune stops. */
    answered: (patch) => {
      quiet();
      set({ ...patch, view: "call" });
    },
    /** The page was opened from the text's link. */
    link: (secondsLeft = LINK_SECONDS) => {
      quiet();
      set({ view: "turn", secondsLeft });
      timer = timers.setInterval(() => {
        const left = s.secondsLeft - 1;
        if (left <= 0) quiet();
        set({ secondsLeft: Math.max(0, left) });
      }, 1000);
    },
    mic: () => {
      set({ micOn: s.micOn === false });
      backend.mute?.(s.micOn === false);
    },
    camera: () => set({ cameraOn: !s.cameraOn }),
    input: (id, value) => {
      s = { ...s, values: { ...s.values, [id]: value } };
    },
    submit: () => set({ sent: true }),
  };
  tune.prepare();
  render(root, s, on);
  return { on, update: set, quiet, get state() { return s; } };
}
