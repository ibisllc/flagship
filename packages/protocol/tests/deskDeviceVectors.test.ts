import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  canonicalCertificateOrder,
  canonicalDeskDevice,
  canonicalDeskDeviceRevocation,
  canonicalOrgPageContent,
  canonicalOrgPage,
  openDeskNote,
  orgPageBodyBytes,
  parseOrgPageBody,
  canonicalRouteClaim,
  checkRouteClaim,
  deskHostname,
  parseDeskName,
} from "../src/index.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "..", "test-vectors", "desk-device", "vectors.json"), "utf8"));
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const APEX = "flagship.services";

describe("desk device vectors", () => {
  it("canonical bytes", () => {
    expect(dec(canonicalDeskDevice(V.record.fields))).toBe(V.record.canonical);
    expect(dec(canonicalDeskDeviceRevocation(V.revocation.fields))).toBe(V.revocation.canonical);
    expect(dec(canonicalOrgPageContent(V.pageContent.fields))).toBe(V.pageContent.canonical);
    expect(dec(canonicalOrgPage(V.page.fields))).toBe(V.page.canonical);
    expect(dec(orgPageBodyBytes(parseOrgPageBody(V.pageBody.body)!))).toBe(V.pageBody.canonical);
  });

  it("opens the sealed note, and only for its call", () => {
    const n = V.note;
    const seed = Buffer.from(n.inboxSeedHex, "hex");
    const sealed = Buffer.from(n.sealedBase64Url, "base64url");
    expect(openDeskNote(seed, n.account, n.callId, sealed)).toBe(n.text);
    expect(() => openDeskNote(seed, n.account, "00".repeat(16), sealed)).toThrow();
  });

  it("refuses unsorted or repeated queues and a control character in the name", () => {
    for (const queues of [["general", "billing"], ["a", "a"], [], ["x|y"]]) {
      expect(() => canonicalDeskDevice({ ...V.record.fields, queues })).toThrow();
    }
    expect(() => canonicalDeskDevice({ ...V.record.fields, name: "a\nb" })).toThrow();
  });
});

describe("desk names", () => {
  const { desk, account, expected } = V.hostname;

  it("is `<device>.desk.<org>.<apex>`", () => {
    expect(deskHostname(desk, account, APEX)).toBe(expected);
    expect(parseDeskName(expected.toUpperCase(), APEX)).toEqual({ device: desk, account });
    expect(() => deskHostname("nothex", account, APEX)).toThrow();
  });

  it("keeps everything under `desk.<org>` for desk phones", () => {
    expect(parseDeskName(`evil.desk.${account}.${APEX}`, APEX)).toEqual({ device: null, account });
    expect(parseDeskName(`a.${desk}.desk.${account}.${APEX}`, APEX)).toEqual({ device: null, account });
    for (const other of [`${account}.${APEX}`, `desk.${account}.${APEX}`, `home.${account}.${APEX}`, `${desk}.desk.${account}.example.com`]) {
      expect(parseDeskName(other, APEX)).toBeNull();
    }
  });

  it("a route claim is for the session's own desk name", () => {
    const claim = { account, phoneRoutePub: "2c".repeat(32), hostname: expected, generation: 1, sessionNonce: "ab".repeat(16), issuedAt: 1_800_000_000_000 };
    expect(dec(canonicalRouteClaim(claim))).toContain(expected);
    const base = { claim, signature: "00".repeat(64), apex: APEX, account, sessionNonce: claim.sessionNonce, generation: 1, now: claim.issuedAt };
    const code = (o: object) => {
      const r = checkRouteClaim({ ...base, ...o });
      return r.ok ? "ok" : r.code;
    };
    expect(code({ desk })).toBe("bad-signature");
    expect(code({})).toBe("wrong-hostname");
    expect(code({ desk: "ff".repeat(8) })).toBe("wrong-hostname");
  });

  it("a desk certificate order carries no registration generation", () => {
    const order = { class: "desk" as const, device: "2c".repeat(32), regGen: 0, csrSha256: "ab".repeat(32), requestId: "cd".repeat(16), issuedAt: 5 };
    expect(dec(canonicalCertificateOrder(order))).toContain("|desk|");
  });
});
