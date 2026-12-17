/** Adding a rep's phone and waking it: `.com`'s real handlers, and the ring the helpdesk Worker asks for. */
import { generateKeyPairSync } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  handleOrgDeskJoin,
  handleOrgDeskJoinList,
  handleOrgDeskPush,
  handleOrgDeskPut,
  handleOrgDeskRevoke,
  handleOrgDeskStatus,
} from "@flagship/control-plane";
import {
  canonicalDeskDevice,
  canonicalDeskDeviceRevocation,
  canonicalDeskInboxKey,
  canonicalDeskJoin,
  canonicalDeskPush,
  canonicalDeskStatus,
  hybridSealKeygen,
  solveVoiciCallPow,
} from "@flagship/protocol";
import { deskAuthority } from "../../com/src/deskAuthority.js";
import { COMPANY, ORG, makeWorld } from "./harness.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = new Uint8Array(32).fill(7);
const deskPub = hex(ed25519.getPublicKey(seed));
const kemPub = hex(hybridSealKeygen(new Uint8Array(32).fill(8)).publicKey);
const desk = "7".repeat(16);
const sign = (m: Uint8Array) => hex(ed25519.sign(m, seed));

async function setup() {
  let at = Date.parse("2027-01-04T09:00:00Z");
  const w = await makeWorld({ clock: () => at });
  const join = () => {
    const request = { orgId: ORG, desk, deskPub, kemPub, name: "Marie", issuedAt: at };
    return handleOrgDeskJoin(w.orgDeps, ORG, { request, signature: sign(canonicalDeskJoin(request)) });
  };
  const status = () => {
    const request = { orgId: ORG, desk, issuedAt: at };
    return handleOrgDeskStatus(w.orgDeps, ORG, desk, { request, signature: sign(canonicalDeskStatus(request)) });
  };
  const enrol = () => {
    const record = { orgId: ORG, account: COMPANY, desk, repId: "7".repeat(32), deskPub, kemPub, name: "Marie", queues: ["main"], oarVersion: 1, issuedAt: at, expiresAt: at + 1e9 };
    return handleOrgDeskPut(w.orgDeps, ORG, { record, approvals: [w.approve(canonicalDeskDevice(record))] });
  };
  const push = (token: string) => {
    const request = { orgId: ORG, desk, platform: "fcm" as const, token, issuedAt: at };
    return handleOrgDeskPush(w.orgDeps, ORG, desk, { request, signature: sign(canonicalDeskPush(request)) });
  };
  const ring = (env: Record<string, unknown> = {}) =>
    deskAuthority.fetch(new Request("https://com/desk/ring", { method: "POST", body: JSON.stringify({ account: COMPANY, desk }) }), { DB: w.comDb, ...env });
  return { w, join, status, enrol, push, ring, tick: (ms: number) => (at += ms), at: () => at };
}

afterEach(() => vi.unstubAllGlobals());

describe("adding a rep's phone", () => {
  it("lists the request, adds the phone, and tells it so", async () => {
    const t = await setup();
    expect((await t.status()).status).toBe(404);
    expect((await t.join()).status).toBe(200);
    expect(((await handleOrgDeskJoinList(t.w.orgDeps, ORG)).body as { requests: unknown[] }).requests).toHaveLength(1);
    expect((await t.enrol()).status).toBe(200);
    const got = await t.status();
    expect(got.body).toMatchObject({ account: COMPANY, repId: "7".repeat(32), name: "Marie" });
    expect(((await handleOrgDeskJoinList(t.w.orgDeps, ORG)).body as { requests: unknown[] }).requests).toHaveLength(0);
  });

  it("refuses a request another key signed, and forgets one after an hour", async () => {
    const t = await setup();
    const request = { orgId: ORG, desk, deskPub, kemPub, name: "Marie", issuedAt: t.at() };
    const forged = hex(ed25519.sign(canonicalDeskJoin(request), new Uint8Array(32).fill(1)));
    expect((await handleOrgDeskJoin(t.w.orgDeps, ORG, { request, signature: forged })).status).toBe(400);
    await t.join();
    t.tick(61 * 60_000);
    expect(((await handleOrgDeskJoinList(t.w.orgDeps, ORG)).body as { requests: unknown[] }).requests).toHaveLength(0);
  });

  it("refuses a status or push registration another key signed", async () => {
    const t = await setup();
    await t.enrol();
    const other = new Uint8Array(32).fill(1);
    const status = { orgId: ORG, desk, issuedAt: t.at() };
    const push = { orgId: ORG, desk, platform: "fcm" as const, token: "device-token", issuedAt: t.at() };
    const forged = (m: Uint8Array) => hex(ed25519.sign(m, other));
    expect((await handleOrgDeskStatus(t.w.orgDeps, ORG, desk, { request: status, signature: forged(canonicalDeskStatus(status)) })).status).toBe(403);
    expect((await handleOrgDeskPush(t.w.orgDeps, ORG, desk, { request: push, signature: forged(canonicalDeskPush(push)) })).status).toBe(403);
  });

  it("rings the registered token with nothing but the category, until the phone is removed", async () => {
    const t = await setup();
    await t.enrol();
    expect((await t.ring()).status).toBe(404);
    expect((await t.push("device-token")).status).toBe(200);
    expect((await t.ring()).status).toBe(503);

    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
    const sent: { url: string; body: string }[] = [];
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
      sent.push({ url, body: String(init?.body) });
      return { ok: true, status: 200, json: async () => ({ access_token: "a", expires_in: 3600 }), text: async () => "" };
    });
    const env = { FCM_PROJECT_ID: "p", FCM_SERVICE_ACCOUNT_JSON: JSON.stringify({ client_email: "a@b", private_key: privateKey, token_uri: "https://oauth2.example/token" }) };
    expect((await t.ring(env)).status).toBe(204);
    const message = JSON.parse(sent.at(-1)!.body).message;
    expect(message.token).toBe("device-token");
    expect(message.data).toEqual({ category: "desk-ring", sealed: "" });
    expect(message.android.priority).toBe("HIGH");

    const revocation = { orgId: ORG, desk, oarVersion: 1, issuedAt: t.at() };
    expect((await handleOrgDeskRevoke(t.w.orgDeps, ORG, desk, { revocation, approvals: [t.w.approve(canonicalDeskDeviceRevocation(revocation))] })).status).toBe(200);
    expect((await t.ring(env)).status).toBe(404);
    expect((await t.status()).status).toBe(404);
  });
});

describe("the queue", () => {
  it("asks .com to ring the desk it picks", async () => {
    let at = Date.parse("2027-01-04T09:00:00Z");
    const w = await makeWorld({ clock: () => at });
    const rings: string[] = [];
    const com = w.env.COM;
    w.env.COM = {
      fetch: async (r: Request) => {
        if (!r.url.endsWith("/desk/ring")) return com.fetch(r);
        rings.push(((await r.json()) as { desk: string }).desk);
        return new Response(null, { status: 204 });
      },
    };
    await w.shift(w.phones[0]!, "in");
    const { challenge } = (await w.post("page", {}, "10.9.9.9")).body as { challenge: string };
    expect((await w.post("join", { challenge, nonce: solveVoiciCallPow(challenge)! })).status).toBe(200);
    expect(rings).toEqual([w.phones[0]!.desk]);
  });
});

describe("a new company", () => {
  it("can seal the inbox key under its genesis record", () => {
    const delivery = { orgId: ORG, desk, sealed: "A".repeat(120), oarVersion: 0, issuedAt: 1 };
    expect(() => canonicalDeskInboxKey(delivery)).not.toThrow();
  });
});
