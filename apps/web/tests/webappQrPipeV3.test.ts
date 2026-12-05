// The webapp's QR pipe v3 port (public/webapp/lib/qrPipeV3.js) against packages/protocol/test-vectors/qr-pipe-v3
// (pq-suites.md §34.1-§34.3).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { QrDisplayer, QrPipeError, QrSecureChannel, parseQrV3, qrCommit, qrKeys, qrScannerAccept, qrUrlV3, unb64u } from "../public/webapp/lib/qrPipeV3.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/qr-pipe-v3/vectors.json"), "utf8"));
const b = (x: string) => Uint8Array.from(Buffer.from(x, "hex"));
const h = (x: Uint8Array) => Buffer.from(x).toString("hex");
const code = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    if (e instanceof QrPipeError) return (e as QrPipeError & { code: string }).code;
    throw e;
  }
};
const byName = (n: string) => V.cases.find((c: { name: string }) => c.name === n);

describe("qr-pipe-v3 vectors (webapp)", () => {
  for (const c of V.cases) {
    it(`${c.kind}: ${c.name} → ${c.expect}`, () => {
      const i = c.input;
      if (c.kind === "commit") {
        expect(h(qrCommit(i.channel, b(i.ekPub)))).toBe(c.output.commit);
        expect(qrUrlV3(i.apex, i.path, { channel: i.channel, sid: b(i.sid), commit: b(c.output.commit) })).toBe(c.output.url);
      } else if (c.kind === "parse") {
        expect(code(() => parseQrV3(i.link))).toBe(c.expect);
        if (c.expect === "ok") {
          const q = parseQrV3(i.link);
          expect({ channel: q.channel, sid: h(q.sid), commit: h(q.commit) }).toEqual(c.output);
        }
      } else if (c.kind === "session") {
        const d = new QrDisplayer(i.channel, { ekSeed: b(i.ekSeed), sid: b(i.sid) });
        expect(d.reveal()).toEqual(c.output.reveal);
        const s = qrScannerAccept(parseQrV3(i.qr), c.output.reveal, { eseed: b(i.eseed) });
        expect(s.encap).toEqual(c.output.encap);
        const kd = d.acceptEncap(s.encap);
        for (const k of [kd, s.keys]) expect({ T: h(k.T), kDS: h(k.kDS), kSD: h(k.kSD), sas: k.sas }).toEqual({ T: c.output.T, kDS: c.output.kDS, kSD: c.output.kSD, sas: c.output.sas });
        const k2 = qrKeys(i.channel, b(i.sid), d.ekPub, unb64u(c.output.encap.ct), b(c.output.ss));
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
        const d = new QrDisplayer(q.channel, { ekSeed: b(i.ekSeed), sid: q.sid });
        const s = qrScannerAccept(q, d.reveal(), { eseed: b(i.scannerEseed) });
        const relay = qrScannerAccept(q, d.reveal(), { eseed: b(i.relayEseed) });
        expect(s.encap).toEqual(c.output.scannerEncap);
        expect(relay.encap).toEqual(c.output.relayEncap);
        const kd = d.acceptEncap(relay.encap);
        expect(kd.sas).toBe(c.output.sasDisplayer);
        expect(s.keys.sas).toBe(c.output.sasScanner);
        expect(kd.sas).not.toBe(s.keys.sas);
      } else if (c.kind === "open") {
        const sess = byName(i.session);
        const keys = { T: b(sess.output.T), kDS: b(sess.output.kDS), kSD: b(sess.output.kSD), sas: sess.output.sas };
        const ch = new QrSecureChannel(keys, i.role);
        let got = "ok";
        for (const f of i.frames) {
          got = code(() => ch.open(f));
          if (got !== "ok") break;
        }
        expect(got).toBe(c.expect);
      } else {
        throw new Error(`unknown kind ${c.kind}`);
      }
    });
  }

  it("a displayer key decapsulates once", () => {
    const d = new QrDisplayer("enrol");
    const s = qrScannerAccept(d.qr(), d.reveal());
    expect(d.acceptEncap(s.encap).sas).toBe(s.keys.sas);
    expect(code(() => d.acceptEncap(s.encap))).toBe("decrypt-failed");
  });
});
