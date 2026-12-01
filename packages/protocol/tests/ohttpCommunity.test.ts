import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  communityHealthBytes,
  communityListBytes,
  communityRegistrationBytes,
  communityRelayId,
  communityRelayUrlOk,
  parseOhttpPublicConfig,
  pickCommunityRelays,
  relayUrlsWithCommunity,
  signCommunityHealth,
  signCommunityRegistration,
  verifyCommunityHealth,
  verifyCommunityList,
  verifyCommunityRegistration,
} from "../src/index.js";

const v = JSON.parse(readFileSync(join(__dirname, "..", "test-vectors", "ohttp", "community.json"), "utf8"));
const bytes = (h: string) => Uint8Array.from(h.match(/../g)!.map((x: string) => parseInt(x, 16)));
const td = new TextDecoder();
const opPriv = bytes(v.operator.seedHex);
const apex = v.controlApex as string;

describe("community relay vectors", () => {
  it("registration bytes, signature and id", () => {
    expect(td.decode(communityRegistrationBytes(v.registration.fields))).toBe(v.registration.bytes);
    expect(signCommunityRegistration(v.registration.fields, opPriv).sig).toBe(v.registration.sig);
    expect(communityRelayId(v.registration.fields.url)).toBe(v.registration.relayId);
    const body = { ...v.registration.fields, sig: v.registration.sig };
    expect(verifyCommunityRegistration(body, { controlApex: apex, now: v.registration.fields.issuedAt })).toMatchObject({ ok: true });
  });

  it("health bytes and answer", () => {
    const f = v.health.fields;
    expect(td.decode(communityHealthBytes(f.url, f.challenge, f.gateway, f.policy, f.at))).toBe(v.health.bytes);
    expect(signCommunityHealth(f, opPriv)).toEqual(v.health.answer);
    const want = { url: f.url, challenge: f.challenge, gateway: f.gateway, operatorKey: v.operator.publicKey, now: f.at };
    expect(verifyCommunityHealth(v.health.answer, want)).toEqual({ ok: true });
    expect(verifyCommunityHealth(v.health.answer, { ...want, challenge: "other" })).toEqual({ ok: false, code: "bad-signature" });
    expect(verifyCommunityHealth(v.health.answer, { ...want, gateway: "https://elsewhere.example/" })).toEqual({ ok: false, code: "wrong-gateway" });
    expect(verifyCommunityHealth(v.health.answer, { ...want, now: f.at + 10 * 60_000 })).toEqual({ ok: false, code: "stale" });
  });

  it("list bytes and every check", () => {
    const l = v.list.signed;
    expect(td.decode(communityListBytes(l.issuedAt, l.expiresAt, l.relays))).toBe(v.list.bytes);
    for (const c of v.listChecks) {
      const got = verifyCommunityList(c.list, { caKeys: c.caKeys, now: c.now, controlApex: apex });
      expect(got !== null, c.name).toBe(c.ok);
    }
  });

  it("picks", () => {
    for (const c of v.picks.cases) expect(pickCommunityRelays(v.picks.relays, c.seedHex, c.now)).toEqual(c.picked);
  });

  it("urls", () => {
    for (const c of v.urls) expect(communityRelayUrlOk(c.url, apex), c.url).toBe(c.ok);
  });
});

describe("community relays", () => {
  const reg = v.registration.fields;
  const now = reg.issuedAt;
  const signed = (over: Record<string, unknown>) => {
    const r = { ...reg, ...over };
    return { ...r, sig: signCommunityRegistration(r as never, opPriv).sig };
  };

  it("refuses bad registrations", () => {
    const check = (b: unknown, t = now) => verifyCommunityRegistration(b, { controlApex: apex, now: t });
    expect(check(signed({ url: "https://relay.workers.dev/" }))).toEqual({ ok: false, code: "bad-url" });
    expect(check(signed({ policy: "flagship/ohttp-relay-policy/v0" }))).toEqual({ ok: false, code: "bad-policy" });
    expect(check(signed({ contact: "a|b" }))).toEqual({ ok: false, code: "bad-contact" });
    expect(check(signed({}), now + 20 * 60_000)).toEqual({ ok: false, code: "stale" });
    expect(check({ ...reg, sig: v.registration.sig, contact: "someone else" })).toEqual({ ok: false, code: "bad-signature" });
    expect(check({ ...reg, operatorKey: "01" + "00".repeat(31), sig: v.registration.sig })).toEqual({ ok: false, code: "bad-key" });
    expect(check(signed({ contact: undefined }))).toMatchObject({ ok: false });
    const noContact = { ...reg, contact: "" };
    expect(check({ ...noContact, sig: signCommunityRegistration(noContact, opPriv).sig })).toMatchObject({ ok: true });
  });

  it("the pick takes distinct operators and stays the same all week", () => {
    const relays = v.picks.relays;
    const seed = "77".repeat(32);
    const t = v.picks.cases[0].now;
    const a = pickCommunityRelays(relays, seed, t);
    expect(a).toHaveLength(2);
    const ops = a.map((u: string) => relays.find((r: { url: string }) => r.url === u).operatorKey);
    expect(new Set(ops).size).toBe(2);
    const weekStart = Math.floor(t / (7 * 86_400_000)) * 7 * 86_400_000;
    expect(pickCommunityRelays(relays, seed, weekStart)).toEqual(a);
    expect(pickCommunityRelays(relays, seed, weekStart + 7 * 86_400_000 - 1)).toEqual(a);
    expect(pickCommunityRelays(relays, "zz", t)).toEqual([]);
    expect(pickCommunityRelays([], seed, t)).toEqual([]);
  });

  it("weights steer the pick", () => {
    const relays = [
      { url: "https://heavy.example/", operatorKey: "aa".repeat(32), weight: 10 },
      { url: "https://light.example/", operatorKey: "bb".repeat(32), weight: 1 },
    ];
    let heavy = 0;
    for (let i = 0; i < 400; i++) {
      const seed = i.toString(16).padStart(64, "0");
      if (pickCommunityRelays(relays, seed, 0, 1)[0] === "https://heavy.example/") heavy++;
    }
    expect(heavy).toBeGreaterThan(320);
    expect(heavy).toBeLessThan(400);
  });

  it("relayUrlsWithCommunity puts the pick first and falls back to the listed relays on any failure", () => {
    const listed = [{ url: "https://relay.oblivious.network/flagship", operator: "Oblivious Network", interim: false }];
    const cfg = { relays: listed, community: v.list.signed };
    const ok = { caKeys: [v.ca.publicKey], seedHex: "00".repeat(32), now: v.picks.cases[0].now, controlApex: apex };
    expect(relayUrlsWithCommunity(cfg, ok)).toEqual([...v.picks.cases[0].picked, listed[0]!.url]);
    expect(relayUrlsWithCommunity(cfg, { ...ok, caKeys: [] })).toEqual([listed[0]!.url]);
    expect(relayUrlsWithCommunity(cfg, { ...ok, seedHex: null })).toEqual([listed[0]!.url]);
    expect(relayUrlsWithCommunity(cfg, { ...ok, now: v.list.signed.expiresAt + 1 })).toEqual([listed[0]!.url]);
    expect(relayUrlsWithCommunity({ relays: listed }, ok)).toEqual([listed[0]!.url]);
  });

  it("the public config keeps the community list for the client to verify", () => {
    const key = JSON.parse(readFileSync(join(__dirname, "..", "test-vectors", "ohttp", "spend-route.json"), "utf8"));
    const keyHex = JSON.stringify(key).match(/"keyConfigHex"\s*:\s*"([0-9a-f]+)"/)?.[1];
    expect(keyHex).toBeTruthy();
    const c = parseOhttpPublicConfig({ v: 1, keyConfigHex: keyHex, relays: [], community: v.list.signed }, apex);
    expect(c.community).toEqual(v.list.signed);
    expect(parseOhttpPublicConfig({ v: 1, keyConfigHex: keyHex, relays: [] }, apex).community).toBeUndefined();
  });
});
