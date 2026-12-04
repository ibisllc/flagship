import { describe, expect, it } from "vitest";
import { buildCgkRekey, buildDiskRekey, buildSwkRekey, ed, hybridSealKeygen } from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handleConsumeRekeyDeposits, handlePostRekeyDeposit } from "../src/secretMailbox.js";

// Re-keys after an account-key change (docs/account-key-rotation.md "Servers"): `.com` keeps only what
// the account's admin root signed for its current key epoch, holds it for a box that is off, and hands
// every waiting one to the box at once.

const HOST = "home.alice.flagship.services";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const ROOT = seed(0x21);
const BOX = ed.getPublicKey(seed(0x22));
const BOX_KEM = hybridSealKeygen(seed(0x23)).publicKey;
const sign = (s: Uint8Array) => (m: Uint8Array) => ed.sign(m, s);

async function world(keyEpoch = 1) {
  const s = new InMemoryStorage();
  await s.usernames.put({ username: "alice", irkPubHex: hex(ed.getPublicKey(seed(0x23))), adminRootPubHex: hex(ed.getPublicKey(ROOT)), keyEpoch, claimedAt: 1 });
  await s.servers.put({ serverDomain: HOST, username: "alice", identityPubKeyHex: hex(BOX), registeredAt: 2 });
  return { s, deps: { servers: s.servers, usernames: s.usernames, secretMailbox: s.secretMailbox, boxSealedLeases: s.boxSealedLeases } };
}

const cgk = (epoch = 1, signer = ROOT, host = HOST) => buildCgkRekey({ serverDomain: host, toEpoch: epoch, cgk: seed(5), boxKemPub: BOX_KEM, issuedAt: 9, adminRoot: sign(signer) });

describe("the re-key lane", () => {
  it("keeps admin-root-signed re-keys for the current epoch and hands them all to the box once", async () => {
    const { deps } = await world();
    const a = cgk();
    const b = { ...buildSwkRekey({ serverDomain: HOST, toEpoch: 1, oldSwk: seed(1), newSwk: seed(2), boxKemPub: BOX_KEM, issuedAt: 9, adminRoot: sign(ROOT) }), pqSignature: { suite: "hybrid-ed25519-mldsa65/v1", signature: "ab".repeat(8) } };
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: a })).status).toBe(200);
    // A retry of the same re-key is fine and stores nothing new.
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: a })).status).toBe(200);
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: b })).status).toBe(200);
    expect(await deps.secretMailbox.pendingDepositPurposes(HOST, Date.now())).toContain("rekey");
    const got = await handleConsumeRekeyDeposits(deps, HOST);
    expect(got.status).toBe(200);
    const deposits = (got.body as { deposits: unknown[] }).deposits;
    expect(deposits).toHaveLength(2);
    expect(deposits).toContainEqual(JSON.parse(JSON.stringify(a)));
    expect(deposits).toContainEqual(JSON.parse(JSON.stringify(b)));
    expect((await handleConsumeRekeyDeposits(deps, HOST)).status).toBe(404);
  });

  it("refuses another signer, another epoch, another server and a malformed re-key", async () => {
    const { deps } = await world();
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: cgk(1, seed(0x99)) })).status).toBe(403);
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: cgk(2) })).status).toBe(409);
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: cgk(1, ROOT, "other.alice.flagship.services") })).status).toBe(403);
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: { kind: "cgk-rekey" } })).status).toBe(400);
    expect((await handleConsumeRekeyDeposits(deps, HOST)).status).toBe(404);
  });

  it("keeps a disk re-key only when the account's current key confirmed it", async () => {
    const { deps } = await world();
    const disk = (confirm: Uint8Array) =>
      buildDiskRekey({ serverDomain: HOST, toEpoch: 1, diskKey: new Uint8Array(64).fill(4), boxKemPub: BOX_KEM, issuedAt: 9, adminRoot: sign(ROOT), newIrk: sign(confirm) });
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: disk(seed(0x99)) })).status).toBe(403);
    expect((await handlePostRekeyDeposit(deps, HOST, { deposit: disk(seed(0x23)) })).status).toBe(200);
    const got = await handleConsumeRekeyDeposits(deps, HOST);
    expect((got.body as { deposits: { kind: string; confirmHex: string }[] }).deposits[0]).toMatchObject({ kind: "disk-rekey" });
  });
});
