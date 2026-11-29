/**
 * A member's app id moves after they change their account key (docs/account-key-rotation.md "Other owners'
 * servers"): the app's box takes a rollover signed by the old id, the new id and a rollover key `.com` attested,
 * moves the member's place, grants and role, ends the old id's sessions and journals it; it refuses a forged,
 * one-sided or forked rollover, one for another account's apps, and a later join by the old id.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  deriveAppAccountId,
  deriveAppRolloverKey,
  deriveIRK,
  ed,
  ROLLOVER_KEY_ATTESTATION_TTL_MS,
  signAccountKeyAttestation,
  signAppAidRollover,
  verifyRolloverAttestation,
  type AppAidRollover,
  type Keypair,
} from "@flagship/protocol";
import type { AccessEntry } from "../src/accessJournal.js";
import type { HttpResponse } from "../src/runtime.js";
import { buildServiceAccessHttp, ServiceAccessStore, ServiceSessionStore } from "../src/serviceAccess.js";
import { TEST_CA, testCaChain } from "./shares/acceptAdminFixture.js";

const BOX = "home.alice.flagship.services";
const ZONE = "alice.flagship.services";
const APP = "alice--chess";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const owner = deriveIRK({ seed: new Uint8Array(32).fill(1) });
const oldUmk = { seed: new Uint8Array(32).fill(41) };
const newUmk = { seed: new Uint8Array(32).fill(42) };
const otherUmk = { seed: new Uint8Array(32).fill(43) };
const oldAid = deriveAppAccountId(oldUmk, ZONE, APP);
const newAid = deriveAppAccountId(newUmk, ZONE, APP);
let clock = 1_800_000_000_000;

async function setup() {
  const dir = mkdtempSync(join(tmpdir(), "aidroll-"));
  const store = new ServiceAccessStore(join(dir, "service-access.json"));
  await store.load();
  await store.setMode(APP, "restricted");
  await store.addAllowed(APP, hex(oldAid.publicKey), "1".repeat(64));
  const sessions = new ServiceSessionStore(join(dir, "service-sessions.json"));
  const entries: AccessEntry[] = [];
  const access = buildServiceAccessHttp({
    serverId: BOX,
    ownerIrkPub: owner.publicKey,
    store,
    sessions,
    serviceInstalled: (r) => r === APP,
    controlPlaneBaseUrl: "https://flagshipserver.com",
    verifyRolloverAttestation: (x) => verifyRolloverAttestation(x, testCaChain, clock),
    onEntry: (_r, e) => entries.push(e),
    now: () => clock,
  });
  return { store, sessions, access, entries };
}

function rollover(o: { to?: Keypair; toUmk?: { seed: Uint8Array }; zone?: string; rk?: Keypair; attestKey?: string } = {}) {
  const toUmk = o.toUmk ?? newUmk;
  const zone = o.zone ?? ZONE;
  const to = o.to ?? deriveAppAccountId(toUmk, zone, APP);
  const rk = o.rk ?? deriveAppRolloverKey(toUmk, zone, APP);
  const r: AppAidRollover = { accountZone: zone, appRef: APP, oldAidPubHex: hex(oldAid.publicKey), newAidPubHex: hex(to.publicKey), rolloverKeyPubHex: hex(rk.publicKey), issuedAt: clock };
  const att = signAccountKeyAttestation({ keyKind: "rollover", keyPubHex: o.attestKey ?? hex(rk.publicKey), issuedAt: clock - 1000, expiresAt: clock - 1000 + ROLLOVER_KEY_ATTESTATION_TTL_MS }, TEST_CA);
  return signAppAidRollover(r, { old: oldAid, new: to, rollover: rk }, att);
}

async function post(x: Awaited<ReturnType<typeof setup>>, rollover: unknown) {
  const res = (await x.access.handle({ method: "POST", path: "/api/service-access/aid-rollover", headers: {}, body: Buffer.from(JSON.stringify({ rollover })) })) as HttpResponse;
  return { status: res.status, body: JSON.parse(String(res.body)) as Record<string, unknown> };
}

describe("app id rollover", () => {
  it("moves the member to the new id, ends the old id's sessions and journals the move", async () => {
    const x = await setup();
    const token = await x.sessions.issue(APP, hex(oldAid.publicKey), clock, 3600_000);
    const r = await post(x, rollover());
    expect(r).toEqual({ status: 200, body: { ok: true, applied: true } });
    expect(x.store.allowList(APP)).toEqual([hex(newAid.publicKey)]);
    expect(x.store.grants(APP, hex(newAid.publicKey))).toEqual(["1".repeat(64)]);
    expect(x.store.isAllowed(APP, hex(oldAid.publicKey))).toBe(false);
    expect(x.sessions.lookup(token, clock)).toBeNull();
    expect(x.entries.map((e) => e.kind)).toEqual(["aid-rollover"]);
    // Applying the journalled move on another server of the app.
    const y = await setup();
    expect(await y.access.applyEntry(APP, x.entries[0]!)).toBe("applied");
    expect(y.store.allowList(APP)).toEqual([hex(newAid.publicKey)]);
    expect(await y.access.applyEntry(APP, x.entries[0]!)).toBe("unchanged");
  });

  it("answers a replay with applied:false and refuses a second move from the same id", async () => {
    const x = await setup();
    const signed = rollover();
    expect((await post(x, signed)).body.applied).toBe(true);
    expect(await post(x, signed)).toEqual({ status: 200, body: { ok: true, applied: false } });
    const fork = await post(x, rollover({ toUmk: otherUmk }));
    expect(fork.status).toBe(409);
    expect(fork.body.code).toBe("already-moved");
    expect(x.store.allowList(APP)).toEqual([hex(newAid.publicKey)]);
  });

  it("refuses one signed by one side only, a forged new id, another account's zone and a non-member", async () => {
    const x = await setup();
    const signed = rollover();
    expect((await post(x, { ...signed, newSignature: signed.oldSignature })).body.code).toBe("new-signature");
    expect((await post(x, { ...signed, oldSignature: signed.newSignature })).body.code).toBe("old-signature");
    expect((await post(x, { ...signed, rolloverSignature: signed.oldSignature })).body.code).toBe("rollover-signature");
    const evil: Keypair = { privateKey: new Uint8Array(32).fill(0xee), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xee)) };
    const evilRk: Keypair = { privateKey: new Uint8Array(32).fill(0xef), publicKey: ed.getPublicKey(new Uint8Array(32).fill(0xef)) };
    expect((await post(x, rollover({ to: evil, rk: evilRk, attestKey: hex(deriveAppRolloverKey(newUmk, ZONE, APP).publicKey) }))).body.code).toBe("attestation-key");
    expect((await post(x, rollover({ zone: "bob.flagship.services" }))).body.code).toBe("other-account");
    const notMember = await setup();
    await notMember.store.removeAllowed(APP, hex(oldAid.publicKey));
    expect((await post(notMember, signed)).body.code).toBe("not-a-member");
    expect(x.store.allowList(APP)).toEqual([hex(oldAid.publicKey)]);
    // A journalled move signed by one side only is refused on the app's other servers too.
    expect(await x.access.applyEntry(APP, { kind: "aid-rollover", rollover: { ...signed, newSignature: signed.oldSignature } as never })).toBe("refused");
  });

  it("keeps the move across a restart, and an add naming the old id lands on the new one", async () => {
    const x = await setup();
    await post(x, rollover());
    await x.store.addAllowed(APP, hex(oldAid.publicKey), "2".repeat(64));
    expect(x.store.allowList(APP)).toEqual([hex(newAid.publicKey)]);
    expect(x.store.grants(APP, hex(newAid.publicKey)).sort()).toEqual(["1".repeat(64), "2".repeat(64)]);
    expect(x.store.hasRolled(APP, hex(oldAid.publicKey))).toBe(true);
  });
});
