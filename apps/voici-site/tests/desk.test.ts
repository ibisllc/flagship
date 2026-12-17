// The helpdesk caller's flow: holding with the tune, the optional text, and the page its link opens.
import { describe, expect, it, vi } from "vitest";
import { createDeskFlow, LINK_SECONDS } from "../src/deskFlow.js";
import { createHoldTune, renderHoldTune, TUNE_SECONDS, wav } from "../src/holdTune.js";

function fakeTune(playing = true) {
  return { prepare: vi.fn(), play: vi.fn(() => Promise.resolve(playing)), stop: vi.fn() };
}

function start(tune = fakeTune(), backend = {}) {
  let tick = () => {};
  const timers = { setInterval: (fn: () => void) => { tick = fn; return 1; }, clearInterval: () => { tick = () => {}; } };
  const flow = createDeskFlow({ root: {}, state: { ahead: 2, minutes: 3 }, tune, backend, render: () => {}, timers });
  return { flow, tune, tick: () => tick() };
}

describe("desk flow", () => {
  it("plays the tune from the Call tap, and the caller can mute it and keep their place", async () => {
    const { flow, tune } = start();
    expect(tune.prepare).toHaveBeenCalled();
    expect(tune.play).not.toHaveBeenCalled();
    flow.on.call();
    expect(tune.play).toHaveBeenCalledTimes(1);
    expect(flow.state).toMatchObject({ view: "waiting", music: true });
    flow.on.music();
    expect(flow.state).toMatchObject({ view: "waiting", music: false });
    flow.on.music();
    await Promise.resolve();
    expect(flow.state.music).toBe(true);
  });

  it("offers the music button as off when the browser refuses to play", async () => {
    const { flow } = start(fakeTune(false));
    flow.on.call();
    await Promise.resolve();
    expect(flow.state.music).toBe(false);
  });

  it("keeps the tune playing while the text is being asked for, and stops it once the number is sent", () => {
    const textMe = vi.fn();
    const { flow, tune } = start(fakeTune(), { textMe });
    flow.on.call();
    tune.stop.mockClear();
    flow.on.askText();
    expect(tune.stop).not.toHaveBeenCalled();
    flow.on.textMe("677123456", "SIM card", "+237");
    expect(tune.stop).toHaveBeenCalled();
    expect(textMe).toHaveBeenCalledWith("677123456", "SIM card", "+237");
    expect(flow.state).toMatchObject({ view: "texted", number: "677123456" });
  });

  it("counts the link down to expired, or puts the caller first in line", () => {
    const useLink = vi.fn();
    const { flow, tick } = start(fakeTune(), { useLink });
    flow.on.link(2);
    tick();
    expect(flow.state).toMatchObject({ view: "turn", secondsLeft: 1 });
    tick();
    tick();
    expect(flow.state.secondsLeft).toBe(0);
    flow.on.link();
    expect(flow.state.secondsLeft).toBe(LINK_SECONDS);
    flow.on.useLink();
    expect(useLink).toHaveBeenCalled();
    expect(flow.state).toMatchObject({ view: "waiting", ahead: 0 });
  });

  it("stops the tune when a person answers", () => {
    const { flow, tune } = start();
    flow.on.call();
    tune.stop.mockClear();
    flow.on.answered({ slideId: "cover" });
    expect(tune.stop).toHaveBeenCalled();
    expect(flow.state.view).toBe("call");
  });
});

describe("hold tune", () => {
  class Ctx {
    static notes: number[] = [];
    destination = {};
    constructor(public channels: number, public length: number, public sampleRate: number) {}
    createOscillator() {
      return { type: "", frequency: { value: 0 }, connect: () => {}, start: () => {}, stop: (at: number) => Ctx.notes.push(at) };
    }
    createGain() {
      return { gain: { setValueAtTime: () => {}, linearRampToValueAtTime: () => {}, exponentialRampToValueAtTime: () => {} }, connect: () => {} };
    }
    startRendering() {
      return Promise.resolve({ getChannelData: () => new Float32Array(this.length) });
    }
  }

  it("ends every note inside the loop", async () => {
    Ctx.notes = [];
    await renderHoldTune(Ctx);
    expect(Ctx.notes.length).toBeGreaterThan(10);
    expect(Math.max(...Ctx.notes)).toBeLessThanOrEqual(TUNE_SECONDS);
  });

  it("writes a playable mono WAV", () => {
    const bytes = new Uint8Array(wav(new Float32Array([0, 1, -1]), 8000));
    expect(String.fromCharCode(...bytes.slice(0, 4))).toBe("RIFF");
    expect(bytes.length).toBe(50);
    expect(new DataView(bytes.buffer).getInt16(46, true)).toBe(32767);
  });

  it("loops one audio element, and does not claim to play before it is ready", async () => {
    const played: { loop: boolean }[] = [];
    class FakeAudio {
      loop = false;
      currentTime = 3;
      play() { played.push(this); return Promise.resolve(); }
      pause() {}
    }
    const tune = createHoldTune({ OfflineAudioContext: Ctx, Audio: FakeAudio, Blob, URL: { createObjectURL: () => "blob:x" } });
    expect(await tune.play()).toBe(false);
    await tune.prepare();
    expect(await tune.play()).toBe(true);
    expect(played[0]!.loop).toBe(true);
    tune.stop();
  });
});
