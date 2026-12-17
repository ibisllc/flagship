// The waiting tune: our own few bars, synthesised with WebAudio in the caller's browser, so there is no audio file
// and nothing licensed. It is rendered once to a WAV and looped in an <audio> element rather than played live:
// iOS Safari suspends an AudioContext when the page leaves the screen and silences it with the ringer switch.

export const TUNE_SECONDS = 9.6;
const RATE = 22050;
const BEAT = 0.4;
// [beat, MIDI note, beats]; every note has died away before the loop's end, so the seam is silent.
const NOTES = [
  [0, 48, 6], [0, 64, 2], [1, 67, 2], [2, 72, 2], [3.5, 69, 2],
  [6, 53, 6], [6, 65, 2], [7, 69, 2], [8, 72, 2], [9.5, 67, 2],
  [12, 45, 6], [12, 64, 2], [13, 69, 2], [14, 72, 2], [15.5, 71, 2],
  [18, 43, 5], [18, 62, 2], [19, 67, 2], [20, 71, 2], [21.5, 67, 1.5],
];

const hz = (midi) => 440 * 2 ** ((midi - 69) / 12);

export async function renderHoldTune(OfflineCtx) {
  const ctx = new OfflineCtx(1, Math.round(RATE * TUNE_SECONDS), RATE);
  for (const [beat, midi, beats] of NOTES) {
    const at = beat * BEAT;
    const end = at + beats * BEAT;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = midi < 60 ? "triangle" : "sine";
    osc.frequency.value = hz(midi);
    gain.gain.setValueAtTime(0, at);
    gain.gain.linearRampToValueAtTime(midi < 60 ? 0.12 : 0.18, at + 0.04);
    gain.gain.exponentialRampToValueAtTime(0.0001, end);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(at);
    osc.stop(end);
  }
  return (await ctx.startRendering()).getChannelData(0);
}

/** 16-bit mono PCM in a WAV container. */
export function wav(samples, rate = RATE) {
  const view = new DataView(new ArrayBuffer(44 + samples.length * 2));
  const tag = (at, s) => [...s].forEach((c, i) => view.setUint8(at + i, c.charCodeAt(0)));
  tag(0, "RIFF");
  view.setUint32(4, 36 + samples.length * 2, true);
  tag(8, "WAVEfmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, rate, true);
  view.setUint32(28, rate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  tag(36, "data");
  view.setUint32(40, samples.length * 2, true);
  samples.forEach((s, i) => view.setInt16(44 + i * 2, Math.round(Math.max(-1, Math.min(1, s)) * 32767), true));
  return view.buffer;
}

/**
 * `prepare` renders the tune ahead of time, so `play` can run inside the Call tap: a phone browser starts sound
 * only from a tap. `play` resolves false when the browser refused or the tune isn't ready.
 */
export function createHoldTune(win = globalThis) {
  let audio = null;
  let preparing = null;
  return {
    prepare() {
      preparing ??= renderHoldTune(win.OfflineAudioContext).then((samples) => {
        audio = new win.Audio(win.URL.createObjectURL(new win.Blob([wav(samples)], { type: "audio/wav" })));
        audio.loop = true;
      }).catch(() => undefined);
      return preparing;
    },
    play() {
      if (!audio) return Promise.resolve(false);
      return Promise.resolve(audio.play()).then(() => true, () => false);
    },
    stop() {
      if (!audio) return;
      audio.pause();
      audio.currentTime = 0;
    },
  };
}
