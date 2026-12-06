// Admins by grant, the later admin-root pin and old backups after a change of account key
// (docs/account-key-rotation.md): the webapp's grant check, the sensitive signer's grant path, the
// attestation upkeep, and opening a backup's account slot with a retired account key.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as P from "@flagship/protocol";
import { adminGrantVerifies, isAdminByGrant } from "../public/webapp/lib/adminByGrant.js";
import { makeSensitiveSigner } from "../public/webapp/lib/adminRoot.js";
import * as C from "../public/webapp/lib/accountKeyChange.js";
import { deviceGrantCanonicalBytes } from "../public/webapp/lib/adminByGrant.js";
import { openWithAccountKeys, parseBackupFile } from "../public/webapp/lib/serverBackupFormat.js";
import { accountBackupRecipient } from "../public/webapp/lib/accountBackupRecipient.js";
import { sealBackupFileV3, sealBackupWrap, serializeBackupFileV3 } from "../public/webapp/lib/serverBackupV3.js";
import { ed25519 } from "../public/webapp/vendor/noble-post-quantum/pq-seal.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const pub = (s: Uint8Array) => hex(ed25519.getPublicKey(s));
const U = "alice";
const ROOT = seed(2);
const DEVICE = seed(3);
const IRK = seed(4);

function grant(signer: Uint8Array, over: Record<string, unknown> = {}) {
  const g = {
    grantId: "g-1", username: U, deviceId: "a".repeat(32), devicePubHex: pub(DEVICE), scopes: ["admin", "view-directory"],
    issuedAt: 1, expiresAt: Date.now() + 86_400_000, signerRoot: "admin-root", revokedAt: null, ...over,
  };
  return { ...g, signatureHex: hex(ed25519.sign(deviceGrantCanonicalBytes(g), signer)) };
}

let store: Map<string, string>;
beforeEach(() => {
  store = new Map();
  (globalThis as any).localStorage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => store.set(k, String(v)), removeItem: (k: string) => store.delete(k) };
});
afterEach(() => {
  delete (globalThis as any).localStorage;
});

describe("admin grant check", () => {
  const ctx = { accountId: U, devicePubHex: pub(DEVICE), rootHex: pub(ROOT) };
  it("takes an admin-root-signed admin grant for this device's key only", () => {
    expect(adminGrantVerifies(grant(ROOT), ctx)).toBe(true);
    expect(adminGrantVerifies(grant(seed(9)), ctx)).toBe(false);
    expect(adminGrantVerifies(grant(ROOT, { scopes: ["view-directory"] }), ctx)).toBe(false);
    expect(adminGrantVerifies(grant(ROOT, { signerRoot: "membership" }), ctx)).toBe(false);
    expect(adminGrantVerifies(grant(ROOT, { devicePubHex: pub(seed(8)) }), ctx)).toBe(false);
    expect(adminGrantVerifies(grant(ROOT, { expiresAt: 5 }), ctx)).toBe(false);
    expect(adminGrantVerifies(grant(ROOT), { ...ctx, accountId: "bob" })).toBe(false);
  });

  it("counts a kept grant only under the pinned admin root", () => {
    store.set(`flagship.adminGrant.${U}`, JSON.stringify({ grantId: "g-1", devicePubHex: pub(DEVICE), rootHex: pub(ROOT), expiresAt: Date.now() + 1000 }));
    expect(isAdminByGrant({ accountId: U })).toBe(false);
    store.set(`flagship.adminRootPin.${U}`, pub(ROOT));
    expect(isAdminByGrant({ accountId: U })).toBe(true);
    store.set(`flagship.adminRootPin.${U}`, pub(seed(9)));
    expect(isAdminByGrant({ accountId: U })).toBe(false);
  });
});

describe("the sensitive signer's grant path", () => {
  it("signs an admin order with the device key, and anything else with the account key", async () => {
    const legacy = async () => new Uint8Array([1]);
    const sign = makeSensitiveSigner(null, legacy, { adminGrantKey: async () => ({ pubHex: pub(DEVICE), sign: async (b: Uint8Array) => ed25519.sign(b, DEVICE) }) });
    const order = new TextEncoder().encode("flagship/server-order/v1|alice|x");
    const sig = await sign(new Uint8Array(32), order);
    expect(ed25519.verify(sig, order, ed25519.getPublicKey(DEVICE))).toBe(true);
    expect(await sign(new Uint8Array(32), new TextEncoder().encode("flagship/device-endpoint-claim/v1|x"))).toEqual(new Uint8Array([1]));
    const noGrant = makeSensitiveSigner(null, legacy, { adminGrantKey: async () => null });
    expect(await noGrant(new Uint8Array(32), order)).toEqual(new Uint8Array([1]));
  });
});

describe("the later admin-root pin", () => {
  const account = (attestation: unknown) => ({ irkPub: pub(IRK), adminRootPub: pub(ROOT), keyEpoch: 0, adminRootAttestation: attestation });
  const signed = () => P.signAdminRootAttestation({ username: U, keyEpoch: 0, irkPubHex: pub(IRK), adminRootPubHex: pub(ROOT), issuedAt: 5 }, IRK, ROOT);
  const session = (adminRootSeed: Uint8Array | null = null) => ({ umk: seed(1), irk: { publicKey: ed25519.getPublicKey(IRK) }, adminRootSeed });

  it("pins the root the account key vouches for, never one it does not", async () => {
    const deps = { fetchAccountKeys: async () => account(signed()) };
    expect(await C.upkeepAdminRootPin({ session: session(), profile: { accountId: U } }, deps)).toBe("pinned-now");
    expect(C.pinnedAdminRoot(U)).toBe(pub(ROOT));
    store.clear();
    const forged = P.signAdminRootAttestation({ username: U, keyEpoch: 0, irkPubHex: pub(IRK), adminRootPubHex: pub(seed(9)), issuedAt: 5 }, seed(7), seed(9));
    const lying = { fetchAccountKeys: async () => ({ ...account({ ...forged, attestation: { ...forged.attestation, irkPubHex: pub(IRK) } }), adminRootPub: pub(seed(9)) }) };
    expect(await C.upkeepAdminRootPin({ session: session(), profile: { accountId: U } }, lying)).toBe("unpinned");
    expect(C.pinnedAdminRoot(U)).toBeNull();
  });

  it("an admin browser publishes the statement once when `.com` lacks it", async () => {
    const puts: unknown[] = [];
    const deps = {
      fetchAccountKeys: async () => account(null),
      adminRootPubHex: async () => pub(ROOT),
      signWithIrk: async (_u: Uint8Array, b: Uint8Array) => ed25519.sign(b, IRK),
      signWithAdminRoot: async (_s: unknown, b: Uint8Array) => ed25519.sign(b, ROOT),
      baseUrl: "https://flagshipserver.com",
      fetch: async (_url: string, init: { body: string }) => { puts.push(JSON.parse(init.body)); return { ok: true }; },
    };
    const s = session(seed(2));
    expect(await C.upkeepAdminRootPin({ session: s, profile: { accountId: U } }, deps)).toBe("published");
    const body = P.parseSignedAdminRootAttestation(puts[0]);
    expect(P.verifyAdminRootAttestation(body!, { username: U, keyEpoch: 0, irkPubHex: pub(IRK) })).toBe(pub(ROOT));
    expect(await C.upkeepAdminRootPin({ session: s, profile: { accountId: U } }, deps)).toBe("skipped");
    expect(puts).toHaveLength(1);
  });
});

describe("old backups after a change of account key", () => {
  it("opens the account wrap with a retired account key, newest first", () => {
    const ids = { accountId: "ab".repeat(16), serverId: "51".repeat(32), archiveId: "00112233445566778899aabbccddeeff" };
    const ck = seed(0x5a);
    const oldUmk = seed(0x31);
    const newUmk = seed(0x32);
    const rec = accountBackupRecipient(oldUmk);
    const wrap = sealBackupWrap({ ...ids, role: "account", recipientId: rec.keyId, recipientPub: Uint8Array.from(Buffer.from(rec.xwingPub, "hex")), contentKey: ck, issuedAt: 1792000000000 });
    const body = { createdAt: 1792000000000, server: { name: "home", domain: "home.harry.flagship.services", bootUnlockMode: "approve", diskEncryption: "luks" }, apps: [], left: [], includes: [], excludes: [], data: { fileName: "x.flagship-data", bytes: 100, sha256: "ab".repeat(32), frameBytes: 1048576 } };
    const file = parseBackupFile(serializeBackupFileV3(sealBackupFileV3({ ...ids, contentKey: ck, slots: [wrap], body, nonce: new Uint8Array(12).fill(7) })));
    expect(openWithAccountKeys(file, [newUmk], ids.accountId)).toBeNull();
    const opened = openWithAccountKeys(file, [newUmk, oldUmk], ids.accountId);
    expect(opened?.via).toBe("account");
    expect(opened?.body).toEqual(body);
    expect(hex(opened.contentKey)).toBe(hex(ck));
  });
});
