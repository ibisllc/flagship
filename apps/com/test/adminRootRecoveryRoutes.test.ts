/**
 * Recovering the admin key after its device is lost (docs/account-key-rotation.md "Lost the device that held the
 * admin key") through the Worker's routes and the real D1 schema (migration 0166): a request with the recovery proof
 * waits, the admin root vetoes it, the asker cancels and asks again, and nothing is released before the wait is over.
 */
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import {
  ed,
  signAdminRootRecoveryCancel,
  signAdminRootRecoveryRelease,
  signAdminRootRecoveryRequest,
  signAdminRootRecoveryVeto,
} from "@flagship/protocol";
import { mintRecoveryProof, recoveryRecordBinding } from "../../../packages/control-plane/src/recoveryProof.js";

const ORIGIN = "https://flagshipserver.com";
const SECRET = "r".repeat(64);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (n: number) => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const IRK = kp(9);
const ROOT = kp(0x31);
const ASKER = kp(0x32);
const OTHER = kp(0x33);
const FETCH_HASH = await recoveryRecordBinding(Buffer.from("umk").toString("base64"));

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  await storage.usernames.put({ username: "carol", irkPubHex: hex(IRK.publicKey), adminRootPubHex: hex(ROOT.publicKey), claimedAt: 1 });
  await storage.webauthnRecovery.upsert({
    username: "carol",
    credentialIdHex: "cc".repeat(16),
    wrappedUmkB64: Buffer.from("umk").toString("base64"),
    wrappedAdminRootB64: Buffer.from("root").toString("base64"),
    irkPubHex: hex(IRK.publicKey),
    passkey: { coseHex: "aa".repeat(32), alg: -8 },
    createdAt: 1,
    updatedAt: 1,
  });
  const env = { DB: sqlite as unknown as D1Database, FLAGSHIP_RECOVERY_PROOF_SECRET: SECRET } as ControlPlaneEnv;
  return { env, storage, close: () => sqlite.close() };
}

const call = async (env: ControlPlaneEnv, method: string, path: string, body?: unknown) => {
  const r = await tryControlPlane(new Request(`${ORIGIN}${path}`, { method, headers: { "content-type": "application/json" }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }), env);
  return { status: r!.status, body: (await r!.json()) as Record<string, any> };
};

async function ask(env: ControlPlaneEnv, k = ASKER) {
  const request = { username: "carol", requestPubHex: hex(k.publicKey), adminRootPubHex: hex(ROOT.publicKey), issuedAt: Date.now() };
  const token = (await mintRecoveryProof({ username: "carol", recordBindingHex: FETCH_HASH }, SECRET)).token;
  return call(env, "POST", "/api/users/carol/admin-root-recovery", { request, signature: signAdminRootRecoveryRequest(request, k), recoveryProof: { token } });
}

describe("admin-key recovery (routes, D1)", () => {
  it("asks, waits, is vetoed by the admin root, and the vetoed key can't ask again at once", async () => {
    const w = await setup();
    try {
      expect((await call(w.env, "GET", "/api/users/carol/admin-root-recovery")).body.recovery).toBeNull();
      const started = await ask(w.env);
      expect(started.status).toBe(200);
      const rec = (await call(w.env, "GET", "/api/users/carol/admin-root-recovery")).body.recovery;
      expect(rec).toMatchObject({ requestPubHex: hex(ASKER.publicKey), state: "waiting" });
      const rel = { username: "carol", requestPubHex: hex(ASKER.publicKey), initiatedAt: rec.initiatedAt, issuedAt: Date.now() };
      const early = await call(w.env, "POST", "/api/users/carol/admin-root-recovery/release", { release: rel, signature: signAdminRootRecoveryRelease(rel, ASKER) });
      expect([early.status, early.body.code]).toEqual([425, "admin-key-recovery-waiting"]);
      expect(early.body.wrappedAdminRoot).toBeUndefined();
      const v = { username: "carol", requestPubHex: rec.requestPubHex, initiatedAt: rec.initiatedAt, completesAt: rec.completesAt, vetoerPubHex: hex(ROOT.publicKey), issuedAt: Date.now() };
      expect((await call(w.env, "POST", "/api/users/carol/admin-root-recovery/veto", { veto: v, signature: signAdminRootRecoveryVeto(v, ROOT) })).body).toMatchObject({ vetoed: true });
      expect((await call(w.env, "GET", "/api/users/carol/admin-root-recovery")).body.recovery.state).toBe("vetoed");
      expect((await ask(w.env)).body.code).toBe("admin-key-recovery-vetoed-recently");
      expect((await ask(w.env, OTHER)).body).toMatchObject({ started: true });
    } finally {
      w.close();
    }
  });

  it("the asker cancels and may ask again", async () => {
    const w = await setup();
    try {
      await ask(w.env);
      const c = { username: "carol", requestPubHex: hex(ASKER.publicKey), issuedAt: Date.now() };
      expect((await call(w.env, "POST", "/api/users/carol/admin-root-recovery/cancel", { cancel: c, signature: signAdminRootRecoveryCancel(c, ASKER) })).body).toMatchObject({ cancelled: true });
      expect((await ask(w.env)).body).toMatchObject({ started: true, recovery: { state: "waiting" } });
    } finally {
      w.close();
    }
  });
});
