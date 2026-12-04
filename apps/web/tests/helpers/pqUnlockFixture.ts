// Boot unlock v2 stand-ins for the webapp's lease and unlock tests (pq-suites.md §19): a boot key, its lease key and
// the account key's hybrid signer, injected as `bootKey`, `pqMaterial` and `ownerSigner`, plus the box side's opener.
import { ed, hybridSealKeygen, hybridSign, hybridSigKeygen, openLeaseV3 } from "@flagship/protocol";

const fill = (v: number) => new Uint8Array(32).fill(v);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

export const pqBootSeed = fill(0x1b);
export const pqBootPubHex = hex(ed.getPublicKey(pqBootSeed));
export const pqOwner = hybridSigKeygen(fill(0x31), fill(0x32));
export const pqLeaseKem = hybridSealKeygen(fill(0x33));

/** deps that make a box with v2 boot material and a browser whose derived account key is the bound one. */
export const pqUnlockDeps = {
  bootKey: async () => pqBootPubHex,
  pqMaterial: async () => ({ leaseKemPublicKey: pqLeaseKem.publicKey }),
  ownerSigner: async () => ({ publicKey: pqOwner.publicKey, sign: async (p: string, m: Uint8Array) => hybridSign(pqOwner.secretKey, p, m), wipe() {} }),
};

/** What the box does with a deposited v3 lease: open its sealed key with the lease key, under the owner's key. */
export function openDepositedLease(lease: { serverDomain: string; stkPub: string; leaseId: string; sealedKey: string; issuedAt: number; expiresAt: number }): Uint8Array {
  return openLeaseV3({
    lease: { serverDomain: lease.serverDomain, bootPubHex: lease.stkPub, leaseId: lease.leaseId, issuedAt: lease.issuedAt, expiresAt: lease.expiresAt },
    sealedKey: unhex(lease.sealedKey), leaseKemSecretKey: pqLeaseKem.secretKey, ownerHybridPublicKey: pqOwner.publicKey, nowMs: lease.issuedAt + 1,
  });
}
