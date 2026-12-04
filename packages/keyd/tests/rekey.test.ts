import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  hybridSealKeygen,
  sealToBox,
  buildCgkRekey,
  buildSwkRekey,
  canonicalAccountKeyRotation,
  deriveServiceSecret,
  ed,
  openLlmPayload,
  sealLlmPayload,
  signAdminRootRotation,
  type AccountKeyRotation,
} from "@flagship/protocol";
import { KeydClient, fileKeyStore } from "../src/index.js";
import { CGK, KEM_SEED, SEED, SWK, startInProcess } from "./helpers.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const FQDN = "home.alice.flagship.services";
void SEED;
/** The box's receive key (boxKem.ts): re-keys and deliveries are hybrid-sealed to it. */
const BOX_KEM = hybridSealKeygen(KEM_SEED).publicKey;
const kp = (b: number) => {
  const privateKey = new Uint8Array(32).fill(b);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const ROOT = kp(0x61);
const ROOT2 = kp(0x62);
const IRK0 = kp(0x63);
const IRK1 = kp(0x64);
const IRK2 = kp(0x65);
const AID = kp(0x66);

function hop(from: number, oldIrk: Uint8Array, newIrk: Uint8Array, root: typeof ROOT, signer = root): { kind: "account-key-rotation"; canonical: string; signatureHex: string } {
  const r: AccountKeyRotation = {
    username: "alice", fromEpoch: from, toEpoch: from + 1, oldIrkPubHex: hex(oldIrk), newIrkPubHex: hex(newIrk), newIrkScheme: "web",
    oldAidPubHex: hex(AID.publicKey), newAidPubHex: hex(AID.publicKey), adminRootPubHex: hex(root.publicKey), removedDeviceIds: [],
    keptDevicesDigestHex: "00".repeat(32), recoveryRecordDigestHex: null, nonceHex: "ab".repeat(16), issuedAt: 1_000 + from,
  };
  const bytes = canonicalAccountKeyRotation(r);
  return { kind: "account-key-rotation", canonical: new TextDecoder().decode(bytes), signatureHex: hex(ed.sign(bytes, signer.privateKey)) };
}

function rootRotation(oldRoot: typeof ROOT, newRoot: typeof ROOT) {
  const r = { username: "alice", oldAdminRootPub: oldRoot.publicKey, newAdminRootPub: newRoot.publicKey, issuedAt: 900 };
  return {
    kind: "admin-root-rotation" as const,
    canonical: `flagship/admin-root-rotation/v1|alice|${hex(oldRoot.publicKey)}|${hex(newRoot.publicKey)}|900`,
    signatureHex: hex(signAdminRootRotation(r, oldRoot)),
  };
}

async function withKeyd(fn: (c: KeydClient, dir: string) => Promise<void>, init = {}) {
  const dir = mkdtempSync(join(tmpdir(), "keyd-rekey-"));
  const k = await startInProcess({
    owner: { irkPubHex: hex(IRK0.publicKey), serverFqdn: FQDN, adminRootPubHex: hex(ROOT.publicKey) },
    ownerKeyPath: join(dir, "owner-key.json"),
    store: fileKeyStore(dir),
    ...init,
  }, { rateLimits: { "*": { perSecond: 1000, burst: 1000 } } });
  const c = new KeydClient({ socketPath: k.sock, component: "test" });
  await c.connect();
  try {
    await fn(c, dir);
  } finally {
    c.close();
    await k.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("keyd follows an account-key change", () => {
  it("moves the IRK and the root only on evidence it checks", async () => {
    await withKeyd(async (c, dir) => {
      // A hop signed by another key is refused; nothing moves.
      await expect(c.call("owner.rotate", { events: [hop(0, IRK0.publicKey, IRK1.publicKey, ROOT, ROOT2)] })).rejects.toMatchObject({ code: "forbidden" });
      // The root rotates, then the hop under the new root moves the IRK.
      const out = await c.call("owner.rotate", { events: [rootRotation(ROOT, ROOT2), hop(0, IRK0.publicKey, IRK1.publicKey, ROOT2)] });
      expect(out).toMatchObject({ irkPubHex: hex(IRK1.publicKey), adminRootPubHex: hex(ROOT2.publicKey), epoch: 1, moved: true });
      // Replaying the same lane again changes nothing; a later hop continues it.
      expect(await c.call("owner.rotate", { events: [rootRotation(ROOT, ROOT2), hop(0, IRK0.publicKey, IRK1.publicKey, ROOT2)] })).toMatchObject({ moved: false, epoch: 1 });
      expect(await c.call("owner.rotate", { events: [hop(1, IRK1.publicKey, IRK2.publicKey, ROOT2)] })).toMatchObject({ epoch: 2, irkPubHex: hex(IRK2.publicKey) });
      // A hop that skips an epoch is refused.
      await expect(c.call("owner.rotate", { events: [hop(5, IRK2.publicKey, IRK0.publicKey, ROOT2)] })).rejects.toMatchObject({ code: "forbidden" });
      expect(JSON.parse(readFileSync(join(dir, "owner-key.json"), "utf8"))).toMatchObject({ irkPubHex: hex(IRK2.publicKey), epoch: 2 });
    });
  });

  it("replaces the CGK once per epoch under the admin root, and the SWK on top of the key it holds", async () => {
    await withKeyd(async (c, dir) => {
      const newCgk = new Uint8Array(32).fill(0x71);
      const newSwk = new Uint8Array(32).fill(0x72);
      const cgkArgs = (e: number, signer = ROOT) => {
        const r = buildCgkRekey({ serverDomain: FQDN, toEpoch: e, cgk: newCgk, boxKemPub: BOX_KEM, issuedAt: 5, adminRoot: signer });
        return { serverDomain: r.rekey.serverDomain, toEpoch: e, sealed: r.rekey.sealedHex, issuedAt: 5, signature: r.signatureHex };
      };
      // Not before keyd followed the change.
      await expect(c.call("rekey.cgk", cgkArgs(1))).rejects.toMatchObject({ code: "forbidden" });
      await c.call("owner.rotate", { events: [hop(0, IRK0.publicKey, IRK1.publicKey, ROOT)] });
      await expect(c.call("rekey.cgk", cgkArgs(1, ROOT2))).rejects.toMatchObject({ code: "forbidden", message: "the admin root did not sign this re-key for this box" });
      await expect(c.call("rekey.cgk", cgkArgs(2))).rejects.toMatchObject({ code: "forbidden", message: "the re-key is not for the account key keyd holds" });
      expect(await c.call("rekey.cgk", cgkArgs(1))).toEqual({ stored: true });
      expect(await c.call("rekey.cgk", cgkArgs(1))).toEqual({ stored: false, already: true });
      expect(readFileSync(join(dir, "cgk.key"), "utf8").trim()).toBe(hex(newCgk));

      const before = sealLlmPayload(new TextEncoder().encode("old"), SWK);
      const secretBefore = await c.call("swk.deriveServiceSecret", { serviceId: "notes" });
      const swkArgs = (oldSwk: Uint8Array) => {
        const r = buildSwkRekey({ serverDomain: FQDN, toEpoch: 1, oldSwk, newSwk, boxKemPub: BOX_KEM, issuedAt: 6, adminRoot: ROOT });
        if (r.kind !== "swk-rekey") throw new Error("kind");
        return { serverDomain: FQDN, toEpoch: 1, oldSwkCommit: r.rekey.oldSwkCommitHex, sealed: r.rekey.sealedHex, issuedAt: 6, signature: r.signatureHex };
      };
      await expect(c.call("rekey.swk", swkArgs(new Uint8Array(32).fill(9)))).rejects.toMatchObject({ message: "the re-key does not replace the SWK this box holds" });
      expect(await c.call("rekey.swk", swkArgs(SWK))).toEqual({ stored: true });
      // Retrying the same re-key after it applied is harmless.
      expect(await c.call("rekey.swk", swkArgs(SWK))).toEqual({ stored: false, already: true });
      // New seals use the new key; what was sealed before still opens; member ids keep the first SWK.
      const sealed = (await c.call("swk.seal", { pt: hex(new TextEncoder().encode("new")) })) as { ciphertext: string; nonce: string };
      expect(new TextDecoder().decode(openLlmPayload({ ciphertext: unhex(sealed.ciphertext), nonce: unhex(sealed.nonce) }, newSwk))).toBe("new");
      const opened = (await c.call("swk.open", { ciphertext: hex(before.ciphertext), nonce: hex(before.nonce) })) as { pt: string };
      expect(new TextDecoder().decode(unhex(opened.pt))).toBe("old");
      expect(await c.call("swk.deriveServiceSecret", { serviceId: "notes" })).toEqual(secretBefore);
      expect((secretBefore as { secret: string }).secret).toBe(hex(deriveServiceSecret(SWK, "notes")));
      expect(readFileSync(join(dir, "swk-retired.key"), "utf8").trim()).toBe(hex(SWK));
      expect(JSON.parse(readFileSync(join(dir, "owner-key.json"), "utf8")).slots).toEqual({ cgk: 1, swk: 1 });
    }, {});
  });

  it("reads the followed owner key back after a restart, and takes deliveries under it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keyd-rekey-"));
    const owner = { irkPubHex: hex(IRK0.publicKey), serverFqdn: FQDN, adminRootPubHex: hex(ROOT.publicKey) };
    const path = join(dir, "owner-key.json");
    try {
      const first = await startInProcess({ owner, ownerKeyPath: path });
      const c = new KeydClient({ socketPath: first.sock, component: "test" });
      await c.connect();
      await c.call("owner.rotate", { events: [hop(0, IRK0.publicKey, IRK1.publicKey, ROOT)] });
      c.close();
      await first.stop();
      expect(existsSync(path)).toBe(true);
      // After a restart the ceremony's anchor (the old IRK) is overridden: an old-IRK delivery is refused.
      const second = await startInProcess({ owner, ownerKeyPath: path, swk: undefined, cgk: undefined });
      const c2 = new KeydClient({ socketPath: second.sock, component: "test" });
      await c2.connect();
      const sealed = sealToBox({ boxKemPub: BOX_KEM, purpose: "flagship/cgk-delivery/v2", serverDomain: FQDN, plaintext: CGK, issuedAt: 7 });
      const delivery = (signer: Uint8Array) => {
        const msg = new TextEncoder().encode(`flagship/cgk-delivery/v2|${FQDN}|${hex(sealed)}|7`);
        return { sealed: hex(sealed), serverDomain: FQDN, issuedAt: 7, signature: hex(ed.sign(msg, signer)) };
      };
      await expect(c2.call("provision.cgk", delivery(IRK0.privateKey))).rejects.toMatchObject({ code: "forbidden" });
      expect(await c2.call("provision.cgk", delivery(IRK1.privateKey))).toEqual({ stored: true });
      c2.close();
      await second.stop();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
