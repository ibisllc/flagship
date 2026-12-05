// The TypeScript reader of test-vectors/qr-pipe-v3 (pq-suites.md §34.1-§34.3). The webapp, Swift and Kotlin read the same file.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { QR_SESSION_MS, QrDisplayer, QrPipeError, QrScanner, QrSecureChannel, b64u, parseQrV3, qrCommit, qrKeys, qrNonce, qrScannerAccept, qrUrlV3, unb64u } from "../src/qrPipeV3.js";
import { hexToBytes } from "../src/webEnvelope.js";

const ROOT = resolve(__dirname, "../../..");
const V = JSON.parse(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/qr-pipe-v3/vectors.json"), "utf8"));
const h = (b: Uint8Array) => Buffer.from(b).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof QrPipeError) return e.code;
    throw e;
  }
};
const byName = (n: string) => V.cases.find((c: { name: string }) => c.name === n);

/** The §34.3 R2 session rules, replayed by name from the session-enrol inputs (QR shown and scanned at `now`). */
function runRule(name: string): string {
  const sess = byName("session-enrol");
  const now = V.now as number;
  const ekSeed = hexToBytes(sess.input.ekSeed);
  const eseed = hexToBytes(sess.input.eseed);
  const qr = parseQrV3(sess.input.qr);
  const firstFromS = sess.output.messages.find((m: { from: string }) => m.from === "S").frame;
  const live = () => {
    const d = new QrDisplayer("enrol", { ekSeed, sid: qr.sid, now });
    const sc = new QrScanner(d.qr(), { now });
    return { d, sc, s: sc.accept(d.reveal(), now, { eseed }) };
  };
  const channel = () => {
    const { d, s } = live();
    return new QrSecureChannel(d.acceptEncap(s.encap, now), "displayer", { now: () => now });
  };
  return code(() => {
    switch (name) {
      case "rule-encap-at-deadline": {
        const { d, s } = live();
        return d.acceptEncap(s.encap, now + QR_SESSION_MS);
      }
      case "rule-encap-after-deadline": {
        const { d, s } = live();
        return d.acceptEncap(s.encap, now + QR_SESSION_MS + 1);
      }
      case "rule-scan-after-deadline": {
        const d = new QrDisplayer("enrol", { ekSeed, sid: qr.sid, now });
        return new QrScanner(d.qr(), { now }).accept(d.reveal(), now + QR_SESSION_MS + 1, { eseed });
      }
      case "rule-second-scan": {
        const { d, sc } = live();
        return sc.accept(d.reveal(), now, { eseed });
      }
      case "rule-scan-after-mismatch": {
        const d = new QrDisplayer("enrol", { ekSeed, sid: qr.sid, now });
        const other = new QrDisplayer("enrol", { sid: qr.sid, now });
        const sc = new QrScanner(d.qr(), { now });
        expect(code(() => sc.accept(other.reveal(), now, { eseed }))).toBe("qr-commit-mismatch");
        return sc.accept(d.reveal(), now, { eseed });
      }
      case "rule-encap-abort": {
        const { d, s } = live();
        expect(code(() => d.acceptEncap({ t: "abort" }, now))).toBe("session-closed");
        return d.acceptEncap(s.encap, now);
      }
      case "rule-channel-abort": {
        const D = channel();
        expect(code(() => D.open({ t: "abort" }))).toBe("session-closed");
        return D.open(firstFromS);
      }
      case "rule-after-failed-frame": {
        const D = channel();
        const c = Buffer.from(firstFromS.c, "base64url");
        c[3] ^= 1;
        expect(code(() => D.open({ t: "box", c: b64u(c) }))).toBe("decrypt-failed");
        return D.open(firstFromS);
      }
      case "rule-local-abort": {
        const D = channel();
        D.abort();
        return D.seal({ t: "hello", n: 1 });
      }
      case "rule-second-channel": {
        const { d, s } = live();
        const k = d.acceptEncap(s.encap, now);
        new QrSecureChannel(k, "displayer");
        return new QrSecureChannel(k, "displayer");
      }
      case "rule-channel-after-deadline": {
        const { s } = live();
        return new QrSecureChannel(s.keys, "scanner", { now: () => now + QR_SESSION_MS + 1 }).seal({ t: "hello", n: 1 });
      }
      default:
        throw new Error(`unknown rule ${name}`);
    }
  });
}

describe("qr-pipe-v3 vectors", () => {
  it("are what the generator writes", async () => {
    const reg = await import("../../../scripts/q01-vectors.mjs");
    const gen = await import("../../../scripts/q01-vectors/qr-pipe-v3.mjs");
    const fresh = reg.sortKeys(await gen.generate({ fixtures: reg.fixtures(), fx: reg.fx, now: reg.NOW, caseRandom: reg.caseRandom }));
    expect(JSON.stringify(fresh, null, 2) + "\n").toBe(readFileSync(resolve(ROOT, "packages/protocol/test-vectors/qr-pipe-v3/vectors.json"), "utf8"));
  }, 60_000);

  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "commit") {
        expect(h(qrCommit(i.channel, hexToBytes(i.ekPub)))).toBe(c.output.commit);
        expect(qrUrlV3(i.apex, i.path, { channel: i.channel, sid: hexToBytes(i.sid), commit: hexToBytes(c.output.commit) })).toBe(c.output.url);
      } else if (c.kind === "parse") {
        expect(code(() => parseQrV3(i.link))).toBe(c.expect);
        if (c.expect === "ok") {
          const q = parseQrV3(i.link);
          expect({ channel: q.channel, sid: h(q.sid), commit: h(q.commit) }).toEqual(c.output);
        }
      } else if (c.kind === "session") {
        const d = new QrDisplayer(i.channel, { ekSeed: hexToBytes(i.ekSeed), sid: hexToBytes(i.sid) });
        expect(d.reveal()).toEqual(c.output.reveal);
        const s = qrScannerAccept(parseQrV3(i.qr), c.output.reveal, { eseed: hexToBytes(i.eseed) });
        expect(s.encap).toEqual(c.output.encap);
        const kd = d.acceptEncap(s.encap);
        for (const k of [kd, s.keys]) expect({ T: h(k.T), kDS: h(k.kDS), kSD: h(k.kSD), sas: k.sas }).toEqual({ T: c.output.T, kDS: c.output.kDS, kSD: c.output.kSD, sas: c.output.sas });
        const k2 = qrKeys(i.channel, hexToBytes(i.sid), d.ekPub, unb64u(c.output.encap.ct), hexToBytes(c.output.ss));
        expect(h(k2.T)).toBe(c.output.T);
        const D = new QrSecureChannel(kd, "displayer");
        const S = new QrSecureChannel(s.keys, "scanner");
        for (const m of c.output.messages) {
          expect((m.from === "D" ? D : S).seal(m.object)).toEqual(m.frame);
          expect((m.from === "D" ? S : D).open(m.frame)).toEqual(m.object);
        }
      } else if (c.kind === "reveal") {
        expect(code(() => qrScannerAccept(parseQrV3(i.qr), i.reveal))).toBe(c.expect);
      } else if (c.kind === "substitution") {
        const q = parseQrV3(i.qr);
        const d = new QrDisplayer(q.channel, { ekSeed: hexToBytes(i.ekSeed), sid: q.sid });
        const s = qrScannerAccept(q, d.reveal(), { eseed: hexToBytes(i.scannerEseed) });
        const relay = qrScannerAccept(q, d.reveal(), { eseed: hexToBytes(i.relayEseed) });
        expect(s.encap).toEqual(c.output.scannerEncap);
        expect(relay.encap).toEqual(c.output.relayEncap);
        const kd = d.acceptEncap(relay.encap);
        expect(kd.sas).toBe(c.output.sasDisplayer);
        expect(s.keys.sas).toBe(c.output.sasScanner);
        expect(kd.sas).not.toBe(s.keys.sas);
      } else if (c.kind === "open") {
        const sess = byName(i.session);
        const keys = { T: hexToBytes(sess.output.T), kDS: hexToBytes(sess.output.kDS), kSD: hexToBytes(sess.output.kSD), sas: sess.output.sas };
        const ch = new QrSecureChannel(keys, i.role);
        let got = "ok";
        for (const f of i.frames) {
          got = code(() => ch.open(f));
          if (got !== "ok") break;
        }
        expect(got).toBe(c.expect);
      } else if (c.kind === "rule") {
        expect(runRule(i.rule)).toBe(c.expect);
      } else if (c.kind === "counter") {
        expect(code(() => qrNonce(BigInt(i.counter)))).toBe(c.expect);
        if (c.expect === "ok") expect(h(qrNonce(BigInt(i.counter)))).toBe(c.output.nonce);
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }

  it("SAS-gated frames leave only after confirmSas; close erases the keys", () => {
    const d = new QrDisplayer("enrol");
    const s = qrScannerAccept(d.qr(), d.reveal());
    const k = d.acceptEncap(s.encap);
    const D = new QrSecureChannel(k, "displayer");
    expect(() => D.seal({ t: "x" }, { afterSas: true })).toThrow(/SAS/);
    D.confirmSas();
    expect(D.seal({ t: "x" }, { afterSas: true }).t).toBe("box");
    D.close();
    expect(k.kDS.every((b) => b === 0) && k.kSD.every((b) => b === 0)).toBe(true);
  });

  it("a displayer key decapsulates once", () => {
    const d = new QrDisplayer("enrol");
    const s = qrScannerAccept(d.qr(), d.reveal());
    expect(d.acceptEncap(s.encap).sas).toBe(s.keys.sas);
    expect(code(() => d.acceptEncap(s.encap))).toBe("decrypt-failed");
  });
});
