/**
 * A co-manager who changed their account key moves the share to the key the new one gives
 * (docs/account-key-rotation.md "Other owners' servers"): the box takes a rollover signed by the old key, the new key
 * and a rollover key `.com` attested, drops the old key's sessions, and refuses the old key from then on; it refuses
 * a forged, one-sided, replayed or forked rollover.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  deriveIRK,
  deriveShareMemberKey,
  deriveShareRolloverKey,
  ed,
  ROLLOVER_KEY_ATTESTATION_TTL_MS,
  signAccountKeyAttestation,
  signServerShareAccept,
  signServerShareGrant,
  signServerShareLeave,
  signServerShareSession,
  signShareMemberRollover,
  verifyRolloverAttestation,
  verifyServerShareGrant,
  verifyServerShareRevoke,
  type Keypair,
  type ServerShareGrant,
  type ShareMemberRollover,
} from "@flagship/protocol";
import { authorizeSensitiveOrder } from "../../src/adminAuthorityLocal.js";
import { journalRolloversAttested } from "../../src/shares/memberRollover.js";
import { ActivityLog } from "../../src/shares/activityLog.js";
import { ShareStore, memberKey } from "../../src/shares/shareStore.js";
import { ShareSessionStore, buildShares } from "../../src/shares/sharesHttp.js";
import type { HttpRequest, HttpResponse } from "../../src/runtime.js";
import { adminProof, TEST_CA, testCaChain, testVerifyAcceptAdmin } from "./acceptAdminFixture.js";

const BOX = "home.harry.flagship.services";
const SHARE = "cd".repeat(16);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const owner = deriveIRK({ seed: new Uint8Array(32).fill(42) });
const oldUmk = { seed: new Uint8Array(32).fill(31) };
const newUmk = { seed: new Uint8Array(32).fill(32) };
const thirdUmk = { seed: new Uint8Array(32).fill(33) };
const oldMember = deriveShareMemberKey(oldUmk, SHARE);
const newMember = deriveShareMemberKey(newUmk, SHARE);
let clock = 1_800_000_000_000;
const now = () => clock;
const auth = { ownerIrkPub: owner.publicKey, username: "harry" };

function req(method: string, path: string, token: string | null, body?: unknown): HttpRequest {
  return { method, path, headers: token ? { "x-flagship-session": token } : {}, body: body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body)) };
}
const parse = (r: HttpResponse | null) => ({ status: r!.status, body: JSON.parse(String(r!.body)) as Record<string, any> });

function setup(dir: string | null = null) {
  const store = new ShareStore(dir ? join(dir, "shares.json") : null, {
    serverDomain: BOX,
    verifyOwnerGrant: (g, sig) => authorizeSensitiveOrder({ ...auth, order: g, signature: sig, verify: verifyServerShareGrant }),
    verifyAcceptAdmin: testVerifyAcceptAdmin(now),
    now,
  });
  const sessions = new ShareSessionStore(null, now);
  const activity = new ActivityLog(null, now);
  const shares = buildShares({
    serverDomain: BOX,
    store,
    sessions,
    activity,
    verifyOwnerRevoke: (r, sig) => authorizeSensitiveOrder({ ...auth, order: r, signature: sig, verify: verifyServerShareRevoke }),
    verifyRolloverAttestation: (x) => verifyRolloverAttestation(x, testCaChain, now()),
    now,
    log: () => {},
  });
  return { store, sessions, activity, shares, http: (r: HttpRequest) => shares.handlePublic(r) };
}

async function share(x: ReturnType<typeof setup>, o: Partial<ServerShareGrant> = {}) {
  const accept = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(oldMember.publicKey), acceptedAt: clock };
  const g: ServerShareGrant = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(oldMember.publicKey), level: "manage", unlockAtBoot: false, seeAppData: false, label: "Sam", issuedAt: clock, ...o };
  const r = await x.store.put(g, hex(signServerShareGrant(g, owner)), accept, hex(signServerShareAccept(accept, oldMember)), adminProof(accept));
  expect(r.ok).toBe(true);
}

function rollover(o: { from?: Keypair; to?: Keypair; toUmk?: { seed: Uint8Array }; issuedAt?: number; attestKey?: string; ca?: Keypair; rk?: Keypair } = {}) {
  const from = o.from ?? oldMember;
  const toUmk = o.toUmk ?? newUmk;
  const to = o.to ?? deriveShareMemberKey(toUmk, SHARE);
  const rk = o.rk ?? deriveShareRolloverKey(toUmk, BOX, SHARE);
  const issuedAt = o.issuedAt ?? clock;
  const r: ShareMemberRollover = { serverDomain: BOX, shareId: SHARE, oldMemberPubHex: hex(from.publicKey), newMemberPubHex: hex(to.publicKey), rolloverKeyPubHex: hex(rk.publicKey), issuedAt };
  const att = signAccountKeyAttestation(
    { keyKind: "rollover", keyPubHex: o.attestKey ?? hex(rk.publicKey), issuedAt: issuedAt - 1000, expiresAt: issuedAt - 1000 + ROLLOVER_KEY_ATTESTATION_TTL_MS },
    o.ca ?? TEST_CA,
  );
  return signShareMemberRollover(r, { old: from, new: to, rollover: rk }, att);
}

async function signIn(x: ReturnType<typeof setup>, k: Keypair) {
  const n = parse(await x.http(req("GET", "/api/shares/nonce", null)));
  const session = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(k.publicKey), nonceHex: n.body.nonce as string, issuedAt: clock };
  return parse(await x.http(req("POST", "/api/shares/session", null, { session, signature: hex(signServerShareSession(session, k)) })));
}

const post = (x: ReturnType<typeof setup>, body: unknown) => x.http(req("POST", "/api/shares/rollover", null, { rollover: body })).then(parse);

describe("share member rollover", () => {
  it("moves the share to the new key, ends the old key's sessions and refuses the old key after", async () => {
    const x = setup();
    await share(x);
    const before = await signIn(x, oldMember);
    expect(before.status).toBe(200);
    const r = await post(x, rollover());
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, applied: true, memberPubHex: hex(newMember.publicKey) });
    expect(x.sessions.lookup(before.body.token)).toBeNull();
    expect((await signIn(x, oldMember)).body.code).toBe("not-shared");
    expect((await signIn(x, newMember)).status).toBe(200);
    expect(x.activity.recent(10, undefined).some((e) => e.action === "share.key-moved")).toBe(true);
    // A leave by the old key no longer ends the share.
    const leave = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(oldMember.publicKey), issuedAt: clock };
    expect(parse(await x.http(req("POST", "/api/shares/leave", null, { leave, signature: hex(signServerShareLeave(leave, oldMember)) }))).status).toBe(403);
    expect(x.store.get(SHARE)).not.toBeNull();
  });

  it("shows the owner the moves, so the owner's app can seal the start-up copy again to the new key", async () => {
    const x = setup();
    await share(x);
    const signed = rollover();
    await post(x, signed);
    const list = parse(await x.shares.handleOwner("/api/screens/shares", "GET", req("GET", "/api/screens/shares", null)));
    expect(list.body.shares[0]).toMatchObject({ memberPubHex: hex(newMember.publicKey), rollovers: [signed] });
  });

  it("answers the same rollover again with applied:false, and refuses a fork from the old key", async () => {
    const x = setup();
    await share(x);
    const signed = rollover();
    expect((await post(x, signed)).body.applied).toBe(true);
    const again = await post(x, signed);
    expect(again.status).toBe(200);
    expect(again.body.applied).toBe(false);
    // A second move from the old key (a removed device trying its own key) is refused: the first one in wins.
    const fork = await post(x, rollover({ toUmk: thirdUmk }));
    expect(fork.status).toBe(409);
    expect(fork.body.code).toBe("already-moved");
    expect(memberKey(x.store.get(SHARE)!)).toBe(hex(newMember.publicKey));
  });

  it("refuses a rollover signed by only one side, or forged without an attested rollover key", async () => {
    const x = setup();
    await share(x);
    const signed = rollover();
    expect((await post(x, { ...signed, newSignature: signed.oldSignature })).body.code).toBe("new-signature");
    expect((await post(x, { ...signed, oldSignature: signed.newSignature })).body.code).toBe("old-signature");
    expect((await post(x, { ...signed, rolloverSignature: signed.newSignature })).body.code).toBe("rollover-signature");
    // A removed device: it holds the old key and makes its own new key and rollover key, but `.com` attested neither.
    const evil: Keypair = { privateKey: new Uint8Array(32).fill(0xee), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xee)) };
    const evilRk: Keypair = { privateKey: new Uint8Array(32).fill(0xef), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xef)) };
    expect((await post(x, rollover({ to: evil, rk: evilRk, attestKey: hex(deriveShareRolloverKey(newUmk, BOX, SHARE).publicKey) }))).body.code).toBe("attestation-key");
    const rogueCa: Keypair = { privateKey: new Uint8Array(32).fill(0xdd), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xdd)) };
    expect((await post(x, rollover({ to: evil, rk: evilRk, ca: rogueCa }))).status).toBe(403);
    // Too old for the attestation, or a share this box doesn't hold.
    clock += ROLLOVER_KEY_ATTESTATION_TTL_MS + 1;
    expect((await post(x, signed)).status).toBe(403);
    clock -= ROLLOVER_KEY_ATTESTATION_TTL_MS + 1;
    expect((await post(x, { ...signed, rollover: { ...signed.rollover, shareId: "ef".repeat(16) } })).status).toBe(404);
    expect(memberKey(x.store.get(SHARE)!)).toBe(hex(oldMember.publicKey));
  });

  it("keeps the move across a restart, takes the owner's later grant naming either key, and chains a second move", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rollover-"));
    const x = setup(dir);
    await share(x);
    expect((await post(x, rollover())).body.applied).toBe(true);
    const y = setup(dir);
    expect(await y.store.load()).toEqual({ dropped: 0 });
    expect(memberKey(y.store.get(SHARE)!)).toBe(hex(newMember.publicKey));
    clock += 1000;
    for (const k of [oldMember, newMember]) {
      clock += 1;
      const g: ServerShareGrant = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(k.publicKey), level: "view", unlockAtBoot: false, seeAppData: false, label: "Sam", issuedAt: clock };
      const put = await y.store.put(g, hex(signServerShareGrant(g, owner)));
      expect(put.ok).toBe(true);
      expect(memberKey(y.store.get(SHARE)!)).toBe(hex(newMember.publicKey));
    }
    const second = await post(y, rollover({ from: newMember, toUmk: thirdUmk }));
    expect(second.body.applied).toBe(true);
    const z = setup(dir);
    expect(await z.store.load()).toEqual({ dropped: 0 });
    expect(memberKey(z.store.get(SHARE)!)).toBe(hex(deriveShareMemberKey(thirdUmk, SHARE).publicKey));
    // A file edit that drops a signature from the chain loses the share.
    const { readFileSync, writeFileSync } = await import("node:fs");
    const f = JSON.parse(readFileSync(join(dir, "shares.json"), "utf8"));
    f.active[0].rollovers[0].newSignature = f.active[0].rollovers[0].oldSignature;
    writeFileSync(join(dir, "shares.json"), JSON.stringify(f));
    expect(await setup(dir).store.load()).toEqual({ dropped: 1 });
  });

  it("checks a journal entry's rollovers against `.com`'s word at the rollover's own time", () => {
    const signed = rollover();
    const g = { serverDomain: BOX, shareId: SHARE, memberPubHex: hex(oldMember.publicKey), level: "manage", unlockAtBoot: false, seeAppData: false, label: "Sam", issuedAt: clock };
    const entry = { kind: "share" as const, grant: g, signature: "00".repeat(64), rollovers: [signed as unknown as Record<string, unknown>] };
    expect(journalRolloversAttested(entry, testCaChain, clock + 60 * 24 * 3600_000)).toBe(true);
    const rogue = rollover({ ca: { privateKey: new Uint8Array(32).fill(0xdd), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xdd)) } });
    expect(journalRolloversAttested({ ...entry, rollovers: [rogue as unknown as Record<string, unknown>] }, testCaChain)).toBe(false);
    expect(journalRolloversAttested({ ...entry, rollovers: [] }, null)).toBe(true);
  });
});
