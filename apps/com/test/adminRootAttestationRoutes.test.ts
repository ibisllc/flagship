/**
 * The account key's statement of the admin root (docs/account-key-rotation.md "Pinning the admin
 * root later") through the Worker's routes and the real D1 schema (migration 0165): an admin device
 * publishes it, `/api/username/:u` serves it while it names the account's current keys.
 */
import { describe, expect, it } from "vitest";
import { tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { ed, signAdminRootAttestation, verifyAdminRootAttestation, parseSignedAdminRootAttestation } from "@flagship/protocol";

const ORIGIN = "https://flagshipserver.com";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const IRK = new Uint8Array(32).fill(9);
const ROOT = new Uint8Array(32).fill(0x31);
const OTHER = new Uint8Array(32).fill(0x41);

async function setup() {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  await storage.usernames.put({ username: "carol", irkPubHex: hex(ed.getPublicKey(IRK)), adminRootPubHex: hex(ed.getPublicKey(ROOT)), claimedAt: 1 });
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database };
  return { env, storage, close: () => sqlite.close() };
}

const call = async (env: ControlPlaneEnv, method: string, path: string, body?: unknown) => {
  const r = await tryControlPlane(new Request(`${ORIGIN}${path}`, { method, headers: { "content-type": "application/json" }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }), env);
  return { status: r!.status, body: (await r!.json()) as Record<string, unknown> };
};

const att = (root: Uint8Array, over: Record<string, unknown> = {}) => ({
  username: "carol", keyEpoch: 0, irkPubHex: hex(ed.getPublicKey(IRK)), adminRootPubHex: hex(ed.getPublicKey(root)), issuedAt: Date.now() - 1_000, ...over,
});

describe("admin-root attestation (routes, D1)", () => {
  it("stores the account's statement, serves it, and a device checks it under its own account key", async () => {
    const w = await setup();
    try {
      expect((await call(w.env, "GET", "/api/username/carol")).body.adminRootAttestation).toBeNull();
      const signed = signAdminRootAttestation(att(ROOT), IRK, ROOT);
      expect(await call(w.env, "PUT", "/api/users/carol/admin-root-attestation", signed)).toMatchObject({ status: 200, body: { stored: true } });
      const served = parseSignedAdminRootAttestation((await call(w.env, "GET", "/api/username/carol")).body.adminRootAttestation);
      expect(served).not.toBeNull();
      expect(verifyAdminRootAttestation(served!, { username: "carol", keyEpoch: 0, irkPubHex: hex(ed.getPublicKey(IRK)) })).toBe(hex(ed.getPublicKey(ROOT)));
      // An older one does not replace it.
      const older = signAdminRootAttestation(att(ROOT, { issuedAt: 5 }), IRK, ROOT);
      expect(await call(w.env, "PUT", "/api/users/carol/admin-root-attestation", older)).toMatchObject({ status: 200, body: { stored: false } });
    } finally {
      w.close();
    }
  });

  it("refuses another root, another account key, a wrong epoch and another account", async () => {
    const w = await setup();
    try {
      const put = (b: unknown, u = "carol") => call(w.env, "PUT", `/api/users/${u}/admin-root-attestation`, b);
      expect((await put(signAdminRootAttestation(att(OTHER), IRK, OTHER))).status).toBe(403);
      expect((await put(signAdminRootAttestation(att(ROOT, { irkPubHex: hex(ed.getPublicKey(OTHER)) }), OTHER, ROOT))).status).toBe(403);
      expect((await put(signAdminRootAttestation(att(ROOT, { keyEpoch: 1 }), IRK, ROOT))).status).toBe(403);
      expect((await put(signAdminRootAttestation(att(ROOT), IRK, ROOT), "dave")).status).toBe(404);
      expect((await put({ attestation: att(ROOT), irkSignatureHex: "00", adminRootSignatureHex: "00" })).status).toBe(400);
      expect((await call(w.env, "GET", "/api/username/carol")).body.adminRootAttestation).toBeNull();
    } finally {
      w.close();
    }
  });

  it("stops serving it once the account key changes", async () => {
    const w = await setup();
    try {
      await call(w.env, "PUT", "/api/users/carol/admin-root-attestation", signAdminRootAttestation(att(ROOT), IRK, ROOT));
      await w.storage.usernames.swapIrkPub("carol", hex(ed.getPublicKey(IRK)), hex(ed.getPublicKey(OTHER)), Date.now());
      expect((await call(w.env, "GET", "/api/username/carol")).body.adminRootAttestation).toBeNull();
    } finally {
      w.close();
    }
  });
});
