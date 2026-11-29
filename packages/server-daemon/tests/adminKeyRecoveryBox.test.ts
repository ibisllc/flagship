/**
 * A box after the admin key was recovered from the passkey escrow (docs/account-key-rotation.md "Lost the device that
 * held the admin key"). The recovering device holds the same root the lost one did, signs its rotation to a new root,
 * and the box re-pins only along that chain: from then on the old root (which the lost device still holds) orders
 * nothing, a rotation the old root signs afterwards forks off and is not followed, and the new root is obeyed.
 */
import { describe, expect, it } from "vitest";
import { ed, signAdminRootRotation, signServerShareRevoke, verifyServerShareRevoke, type Keypair } from "@flagship/protocol";
import { applyRotationChain, claimAdminRootRotations, type AdminRootPin, type RotationChainEntry } from "../src/adminRootRotationConsumer.js";
import { authorizeSensitiveOrder } from "../src/adminAuthorityLocal.js";

const USER = "alice";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (n: number): Keypair => {
  const privateKey = new Uint8Array(32).fill(n);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const irk = kp(1);
const oldRoot = kp(2);
// What the escrow gives back: the same seed the lost device holds.
const recovered: Keypair = { privateKey: new Uint8Array(oldRoot.privateKey), publicKey: ed.getPublicKey(oldRoot.privateKey) };
const newRoot = kp(3);
const thiefRoot = kp(4);

function hop(seq: number, from: Keypair, to: Keypair, signer: Keypair, issuedAt: number): RotationChainEntry {
  const sig = signAdminRootRotation({ username: USER, oldAdminRootPub: from.publicKey, newAdminRootPub: to.publicKey, issuedAt }, signer);
  return { seq, oldAdminRootPub: hex(from.publicKey), newAdminRootPub: hex(to.publicKey), issuedAt, signatureHex: hex(sig) };
}

function order(signer: Keypair, issuedAt: number) {
  const revoke = { serverDomain: "home.alice.flagship.services", shareId: "ab".repeat(16), issuedAt };
  return { revoke, signature: signServerShareRevoke(revoke, signer) };
}

function obeys(pin: Uint8Array, signer: Keypair) {
  const o = order(signer, 10);
  return authorizeSensitiveOrder({
    ownerIrkPub: irk.publicKey,
    adminRootPub: pin,
    username: USER,
    order: o.revoke,
    signature: o.signature,
    verify: verifyServerShareRevoke,
    activeGrants: [],
    now: 20,
  });
}

describe("a box after an admin-key recovery", () => {
  it("follows the recovered root's rotation, then refuses the old root and obeys the new one", async () => {
    const lane = [hop(1, oldRoot, newRoot, recovered, 1000)];
    let pin: AdminRootPin | null = null;
    let restarts = 0;
    const out = await claimAdminRootRotations({
      username: USER,
      seedAdminRootHex: hex(oldRoot.publicKey),
      controlPlaneBaseUrl: "https://flagshipserver.com",
      pinStore: { read: async () => pin, write: async (p) => { pin = p; } },
      restart: () => { restarts += 1; },
      fetchImpl: (async () => ({ ok: true, status: 200, json: async () => ({ username: USER, rotations: lane }) })) as unknown as typeof fetch,
      now: () => 5000,
    });
    expect(out).toMatchObject({ rotated: true, to: hex(newRoot.publicKey) });
    expect(restarts).toBe(1);
    const pinned = Buffer.from(pin!.adminRootPubHex, "hex");

    expect(obeys(oldRoot.publicKey, oldRoot)).toBe(true);
    expect(obeys(pinned, oldRoot)).toBe(false);
    expect(obeys(pinned, newRoot)).toBe(true);
  });

  it("a rotation the old root signs after the recovery forks off the chain and is not followed", () => {
    const chain = [hop(1, oldRoot, newRoot, recovered, 1000), hop(2, oldRoot, thiefRoot, oldRoot, 2000)];
    const r = applyRotationChain({ pinnedHex: hex(oldRoot.publicKey), username: USER, chain });
    expect(r.pinnedHex).toBe(hex(newRoot.publicKey));
    // From the new pin the thief's statement does not chain at all.
    expect(applyRotationChain({ pinnedHex: hex(newRoot.publicKey), username: USER, chain: [hop(2, oldRoot, thiefRoot, oldRoot, 2000)] }).pinnedHex).toBe(hex(newRoot.publicKey));
  });
});
