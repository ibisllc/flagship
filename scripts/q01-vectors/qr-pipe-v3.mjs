// Generator of packages/protocol/test-vectors/qr-pipe-v3 (pq-suites.md §34.1-§34.3; P06).
// Run: npx tsx scripts/q01-vectors.mjs --write qr-pipe-v3   (tsx: it imports the TypeScript sources)
// Readers: packages/protocol/tests/qrPipeV3Vectors.test.ts, apps/web/tests/webappQrPipeV3.test.ts, Swift
// QrPipeV3VectorTests, Kotlin QrPipeV3VectorsTest. Studio (P10) adds its readers.
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
  QR_CHANNELS,
  QR_SESSION_MS,
  QrDisplayer,
  QrPipeError,
  QrScanner,
  QrSecureChannel,
  b64u,
  parseQrV3,
  qrCommit,
  qrKeys,
  qrNonce,
  qrScannerAccept,
  qrUrlV3,
} from "../../packages/protocol/src/qrPipeV3.ts";
import { canonicalJson } from "../../packages/protocol/src/webEnvelope.ts";

const hex = (b) => Buffer.from(b).toString("hex");
const APEX = "flagshipserver.com";
// An order-8 point of Curve25519 (u-coordinate), small order: an X-Wing key whose X25519 half is invalid.
const SMALL_ORDER_X25519 = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

function code(f) {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof QrPipeError) return e.code;
    throw e;
  }
}

export async function generate({ fx, now }) {
  const ekSeed = fx("qr-pipe-v3/ek");
  const sid = fx("qr-pipe-v3/sid").subarray(0, 16);
  const eseed = (c) => Buffer.concat([fx(`${c}/eseed`), fx(`${c}/eseed-2`)]);
  const cases = [];
  const add = (c) => cases.push(c);

  // commit and URL, one per channel
  for (const channel of QR_CHANNELS) {
    const d = new QrDisplayer(channel, { ekSeed, sid });
    const path = channel === "enrol" ? "join" : channel;
    add({
      name: `commit-${channel}`,
      kind: "commit",
      input: { channel, ekPub: hex(d.ekPub), sid: hex(sid), apex: APEX, path },
      expect: "ok",
      output: { commit: hex(qrCommit(channel, d.ekPub)), url: qrUrlV3(APEX, path, d.qr()) },
    });
  }

  // parse
  const enrolD = new QrDisplayer("enrol", { ekSeed, sid });
  const url = enrolD.url(APEX);
  const parse = (name, link, expect) => {
    const got = code(() => parseQrV3(link));
    if (got !== expect) throw new Error(`parse ${name}: got ${got}, want ${expect}`);
    const out = expect === "ok" ? (() => { const q = parseQrV3(link); return { channel: q.channel, sid: hex(q.sid), commit: hex(q.commit) }; })() : undefined;
    add({ name, kind: "parse", input: { link }, expect, ...(out ? { output: out } : {}) });
  };
  const frag = url.slice(url.indexOf("#") + 1);
  const base = `https://${APEX}/join#`;
  parse("parse-ok", url, "ok");
  parse("parse-fields-reordered", base + frag.split("&").reverse().join("&"), "ok");
  parse("parse-v2", url.replace("v=3", "v=2"), "unsupported-version");
  parse("parse-unknown-channel", url.replace("c=enrol", "c=pairing"), "unsupported-version");
  parse("parse-missing-k", base + frag.split("&").filter((p) => !p.startsWith("k=")).join("&"), "bad-encoding");
  parse("parse-extra-field", url + "&x=1", "bad-encoding");
  parse("parse-repeated-field", url + "&v=3", "bad-encoding");
  parse("parse-short-sid", url.replace(`s=${b64u(sid)}`, `s=${b64u(sid.subarray(0, 15))}`), "bad-encoding");
  parse("parse-padded-commit", url + "=", "bad-encoding");
  parse("parse-standard-base64", url.replace(/k=([^&]*)/, (_, k) => `k=${k.replaceAll("-", "+").replaceAll("_", "/")}${k.includes("-") || k.includes("_") ? "" : "+"}`), "bad-encoding");

  // full sessions
  const session = (name, channel, messages) => {
    const d = new QrDisplayer(channel, { ekSeed, sid });
    const reveal = d.reveal();
    const s = qrScannerAccept(d.qr(), reveal, { eseed: eseed(name) });
    const kd = d.acceptEncap(s.encap);
    if (hex(kd.T) !== hex(s.keys.T) || kd.sas !== s.keys.sas) throw new Error(`session ${name}: keys differ`);
    const D = new QrSecureChannel(kd, "displayer");
    const S = new QrSecureChannel(s.keys, "scanner");
    const ss = ml_kem768_x25519.decapsulate(Buffer.from(s.encap.ct, "base64url"), ekSeed);
    const frames = messages.map(([from, object]) => {
      const frame = (from === "D" ? D : S).seal(object);
      const back = (from === "D" ? S : D).open(frame);
      if (canonicalJson(back) !== canonicalJson(object)) throw new Error(`session ${name}: round trip`);
      return { from, object, frame };
    });
    add({
      name,
      kind: "session",
      input: { channel, sid: hex(sid), ekSeed: hex(ekSeed), eseed: hex(eseed(name)), qr: d.url(APEX, channel === "enrol" ? "join" : channel) },
      expect: "ok",
      output: {
        reveal,
        encap: s.encap,
        ss: hex(ss),
        T: hex(kd.T),
        kDS: hex(kd.kDS),
        kSD: hex(kd.kSD),
        sas: kd.sas,
        messages: frames,
      },
    });
    return { kd, frames };
  };
  const enrolSession = session("session-enrol", "enrol", [
    ["S", { t: "hello", n: 1 }],
    ["D", { t: "hello", n: 1 }],
    ["D", { t: "second", list: [1, 2, 3] }],
    ["S", { t: "second", text: "Grüße" }],
  ]);
  session("session-remote", "remote", [["D", { t: "ticket", id: "00" }]]);

  // reveal checks (scanner)
  const reveal = (name, revealFrame, expect) => {
    const got = code(() => qrScannerAccept(enrolD.qr(), revealFrame, { eseed: eseed(name) }));
    if (got !== expect) throw new Error(`reveal ${name}: got ${got}, want ${expect}`);
    add({ name, kind: "reveal", input: { qr: url, reveal: revealFrame }, expect, ...(expect === "ok" ? { output: {} } : {}) });
  };
  reveal("reveal-ok", enrolD.reveal(), "ok");
  const other = new QrDisplayer("enrol", { ekSeed: fx("qr-pipe-v3/other-ek"), sid });
  reveal("reveal-other-key", other.reveal(), "qr-commit-mismatch");
  {
    // A key whose X25519 half is small order, under a QR that commits to exactly that key: the commitment passes and
    // the key check refuses it.
    const bad = Buffer.concat([Buffer.from(enrolD.ekPub.subarray(0, 1184)), Buffer.from(SMALL_ORDER_X25519, "hex")]);
    const badQr = { channel: "enrol", sid, commit: qrCommit("enrol", bad) };
    const got = code(() => qrScannerAccept(badQr, { t: "reveal", ek: b64u(bad) }, { eseed: eseed("reveal-small-order") }));
    if (got !== "bad-public-key") throw new Error(`reveal small order: ${got}`);
    add({ name: "reveal-small-order-key", kind: "reveal", input: { qr: qrUrlV3(APEX, "join", badQr), reveal: { t: "reveal", ek: b64u(bad) } }, expect: "bad-public-key" });
  }
  reveal("reveal-wrong-type", { t: "encap", ek: b64u(enrolD.ekPub) }, "bad-encoding");
  reveal("reveal-extra-field", { ...enrolD.reveal(), x: 1 }, "bad-encoding");

  // a relay that substitutes the encapsulation: D and S end with different SAS
  {
    const name = "substituted-encapsulation";
    const d = new QrDisplayer("enrol", { ekSeed, sid });
    const s = qrScannerAccept(d.qr(), d.reveal(), { eseed: eseed(`${name}/scanner`) });
    const relay = qrScannerAccept(d.qr(), d.reveal(), { eseed: eseed(`${name}/relay`) });
    const kd = d.acceptEncap(relay.encap);
    if (kd.sas === s.keys.sas) throw new Error("substitution: SAS collided");
    add({
      name,
      kind: "substitution",
      input: { qr: url, ekSeed: hex(ekSeed), scannerEseed: hex(eseed(`${name}/scanner`)), relayEseed: hex(eseed(`${name}/relay`)) },
      expect: "ok",
      output: { sasDisplayer: kd.sas, sasScanner: s.keys.sas, scannerEncap: s.encap, relayEncap: relay.encap },
    });
  }

  // the encrypted leg (opened in order by the named side; the expect is the answer to the last frame)
  const keysOf = (k) => ({ T: k.T, kDS: Uint8Array.from(k.kDS), kSD: Uint8Array.from(k.kSD), sas: k.sas });
  const leg = (name, role, frames, expect) => {
    const ch = new QrSecureChannel(keysOf(enrolSession.kd), role);
    let got = "ok";
    for (const f of frames) {
      got = code(() => ch.open(f));
      if (got !== "ok") break;
    }
    if (got !== expect) throw new Error(`open ${name}: got ${got}, want ${expect}`);
    add({ name, kind: "open", input: { session: "session-enrol", role, frames }, expect, ...(expect === "ok" ? { output: {} } : {}) });
  };
  const fr = enrolSession.frames;
  const fromS = fr.filter((f) => f.from === "S").map((f) => f.frame);
  const fromD = fr.filter((f) => f.from === "D").map((f) => f.frame);
  leg("open-in-order", "displayer", fromS, "ok");
  leg("open-repeated-frame", "displayer", [fromS[0], fromS[0]], "decrypt-failed");
  leg("open-out-of-order", "displayer", [fromS[1]], "decrypt-failed");
  leg("open-wrong-direction", "displayer", [fromD[0]], "decrypt-failed");
  {
    const c = Buffer.from(fromS[0].c, "base64url");
    c[3] ^= 1;
    leg("open-tampered", "displayer", [{ t: "box", c: b64u(c) }], "decrypt-failed");
  }
  leg("open-not-a-box", "scanner", [{ t: "reveal", ek: fromD[0].c }], "bad-encoding");

  // R2 session rules (§34.3, R-6). Each rule is a fixed scenario every port replays by name; the expect is the answer to
  // its last step. `at` values are ms after `now`; the displayer shows the QR (and the scanner scans it) at `now`.
  const rule = (name, about, expect, run) => {
    const got = code(run);
    if (got !== expect) throw new Error(`rule ${name}: got ${got}, want ${expect}`);
    add({ name, kind: "rule", input: { rule: name, about, session: "session-enrol" }, expect, ...(expect === "ok" ? { output: {} } : {}) });
  };
  const live = () => {
    const d = new QrDisplayer("enrol", { ekSeed, sid, now });
    const sc = new QrScanner(d.qr(), { now });
    const s = sc.accept(d.reveal(), now, { eseed: eseed("session-enrol") });
    return { d, sc, s };
  };
  rule("rule-encap-at-deadline", "the displayer decapsulates at now + 600000 (the last moment of the session)", "ok", () => {
    const { d, s } = live();
    d.acceptEncap(s.encap, now + QR_SESSION_MS);
  });
  rule("rule-encap-after-deadline", "the displayer decapsulates at now + 600001", "expired", () => {
    const { d, s } = live();
    d.acceptEncap(s.encap, now + QR_SESSION_MS + 1);
  });
  rule("rule-scan-after-deadline", "the scanner checks the reveal at now + 600001", "expired", () => {
    const d = new QrDisplayer("enrol", { ekSeed, sid, now });
    new QrScanner(d.qr(), { now }).accept(d.reveal(), now + QR_SESSION_MS + 1, { eseed: eseed("session-enrol") });
  });
  rule("rule-second-scan", "the scanner accepts the reveal, then is offered it again", "session-closed", () => {
    const { d, sc } = live();
    sc.accept(d.reveal(), now, { eseed: eseed("session-enrol") });
  });
  rule("rule-scan-after-mismatch", "the scanner refuses another key's reveal (qr-commit-mismatch), then is offered the right one", "session-closed", () => {
    const d = new QrDisplayer("enrol", { ekSeed, sid, now });
    const sc = new QrScanner(d.qr(), { now });
    if (code(() => sc.accept(other.reveal(), now, { eseed: eseed("session-enrol") })) !== "qr-commit-mismatch") throw new Error("mismatch first");
    sc.accept(d.reveal(), now, { eseed: eseed("session-enrol") });
  });
  rule("rule-encap-abort", "the displayer receives {t: abort} instead of the encapsulation, then the real one", "decrypt-failed", () => {
    const { d, s } = live();
    if (code(() => d.acceptEncap({ t: "abort" }, now)) !== "session-closed") throw new Error("abort first");
    d.acceptEncap(s.encap, now);
  });
  rule("rule-channel-abort", "the displayer's channel receives {t: abort}, then the scanner's first frame", "session-closed", () => {
    const { d, s } = live();
    const D = new QrSecureChannel(d.acceptEncap(s.encap, now), "displayer", { now: () => now });
    if (code(() => D.open({ t: "abort" })) !== "session-closed") throw new Error("abort first");
    D.open(enrolSession.frames.find((f) => f.from === "S").frame);
  });
  rule("rule-after-failed-frame", "the displayer's channel opens a tampered first frame (decrypt-failed), then the real one", "session-closed", () => {
    const { d, s } = live();
    const D = new QrSecureChannel(d.acceptEncap(s.encap, now), "displayer", { now: () => now });
    const f = enrolSession.frames.find((x) => x.from === "S").frame;
    const c = Buffer.from(f.c, "base64url");
    c[3] ^= 1;
    if (code(() => D.open({ t: "box", c: b64u(c) })) !== "decrypt-failed") throw new Error("tampered first");
    D.open(f);
  });
  rule("rule-local-abort", "the displayer's channel aborts (a No on the SAS), then seals a message", "session-closed", () => {
    const { d, s } = live();
    const D = new QrSecureChannel(d.acceptEncap(s.encap, now), "displayer", { now: () => now });
    D.abort();
    D.seal({ t: "hello", n: 1 });
  });
  rule("rule-second-channel", "a second channel is opened from the same key set", "session-closed", () => {
    const { d, s } = live();
    const k = d.acceptEncap(s.encap, now);
    new QrSecureChannel(k, "displayer", { now: () => now });
    new QrSecureChannel(k, "displayer", { now: () => now });
  });
  rule("rule-channel-after-deadline", "the scanner's channel seals at now + 600001", "expired", () => {
    const { s } = live();
    new QrSecureChannel(s.keys, "scanner", { now: () => now + QR_SESSION_MS + 1 }).seal({ t: "hello", n: 1 });
  });

  // counters (§34.3 R2): the nonce for a counter; at 2^64 − 1 the session ends
  for (const [name, counter] of [["counter-0", 0n], ["counter-1", 1n], ["counter-max-minus-1", (1n << 64n) - 2n], ["counter-max", (1n << 64n) - 1n]]) {
    const got = code(() => qrNonce(counter));
    add({ name, kind: "counter", input: { counter: counter.toString() }, expect: got, ...(got === "ok" ? { output: { nonce: hex(qrNonce(counter)) } } : {}) });
  }

  // the keys are a pure function of (channel, sid, ekPub, ct, ss): a reader may check qrKeys directly
  {
    const k = qrKeys("enrol", sid, enrolD.ekPub, Buffer.from(cases.find((c) => c.name === "session-enrol").output.encap.ct, "base64url"), Buffer.from(cases.find((c) => c.name === "session-enrol").output.ss, "hex"));
    if (hex(k.T) !== hex(enrolSession.kd.T)) throw new Error("qrKeys");
  }

  return {
    set: "qr-pipe-v3",
    spec: "pq-suites.md §34.1-§34.3",
    generator: "scripts/q01-vectors/qr-pipe-v3.mjs",
    about:
      "QR pipe v3: commitment and link per channel (kind commit), link parsing (kind parse), a full session from the " +
      "displayer's X-Wing seed and the scanner's 64-byte encapsulation seed with T, direction keys, SAS and sealed " +
      "messages in order (kind session; each message's frame is what its sender seals with counter = its index among " +
      "that sender's messages), the scanner's checks of the reveal (kind reveal: commitment first, then the key), a " +
      "relay that substitutes the encapsulation (kind substitution: the two SAS differ), and opening frames in order " +
      "(kind open: frames from the named session, opened by input.role; the expect is the answer to the last frame), the " +
      "R2 session rules (kind rule: a fixed scenario per name, replayed by every port, described in input.about; the " +
      "QR is shown and scanned at `now`, deadline now + 600000), and the nonce per counter (kind counter: the decimal " +
      "counter; at 2^64 - 1 the session ends, session-closed).",
    now,
    fixtures: { apex: APEX, ekSeed: hex(ekSeed), ekPub: hex(enrolD.ekPub), sid: hex(sid) },
    cases,
  };
}
