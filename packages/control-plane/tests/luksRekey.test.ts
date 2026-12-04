import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import { accountKemPublicKey, canonicalLuksRekeyConfirm, ed, sealDiskDeposit, signRekey } from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handleRekeySealedLuksKey } from "../src/luksKeys.js";

// After an account-key change the disk key's copy on `.com` is sealed again to the new account key by a
// device of the account, under `flagship/luks-rekey-confirm/v1` signed by that new key.

const HOST = "home.alice.flagship.services";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const NEW_IRK = new Uint8Array(32).fill(0x31);
const OLD_IRK = new Uint8Array(32).fill(0x32);
const NOW = 1_795_000_000_000;

async function world(keyEpoch = 1) {
  const s = new InMemoryStorage();
  await s.usernames.put({ username: "alice", irkPubHex: hex(ed.getPublicKey(NEW_IRK)), keyEpoch, claimedAt: 1 });
  await s.servers.put({ serverDomain: HOST, username: "alice", identityPubKeyHex: "ab".repeat(32), registeredAt: 2 });
  await s.luksKeys.putSealed({ serverDomain: HOST, sealedKeyHex: "cd".repeat(60), sealedAt: 3 });
  return { s, deps: { servers: s.servers, usernames: s.usernames, luksKeys: s.luksKeys, now: () => NOW } };
}

/** The copy sealed again, hybrid to the new account receive key (pq-suites.md §24). */
const HYBRID = sealDiskDeposit({ accountKemPub: accountKemPublicKey(new Uint8Array(32).fill(0x72)), serverDomain: HOST, diskKey: new Uint8Array(64).fill(7), issuedAt: 1 });
function body(opts: { signer?: Uint8Array; epoch?: number; sealed?: Uint8Array; digestOf?: Uint8Array } = {}) {
  const sealed = opts.sealed ?? HYBRID;
  const confirm = { serverDomain: HOST, toEpoch: opts.epoch ?? 1, sealedKeyDigestHex: hex(sha256(opts.digestOf ?? sealed)), issuedAt: NOW };
  return { confirm, sealedKey: hex(sealed), signatureHex: signRekey(canonicalLuksRekeyConfirm(confirm), (m: Uint8Array) => ed.sign(m, opts.signer ?? NEW_IRK)) };
}

describe("sealing the disk key again after an account-key change", () => {
  it("replaces the copy only under the account's current key and epoch", async () => {
    const { s, deps } = await world();
    expect((await handleRekeySealedLuksKey(deps, HOST, body({ signer: OLD_IRK }))).status).toBe(403);
    expect((await handleRekeySealedLuksKey(deps, HOST, body({ epoch: 2 }))).status).toBe(409);
    expect((await handleRekeySealedLuksKey(deps, HOST, body({ digestOf: new Uint8Array(80) }))).status).toBe(403);
    // A copy sealed again with the X25519 form is refused.
    expect((await handleRekeySealedLuksKey(deps, HOST, body({ sealed: new Uint8Array(1200).fill(7) }))).status).toBe(400);
    expect((await s.luksKeys.getSealed(HOST))?.sealedKeyHex).toBe("cd".repeat(60));
    expect((await handleRekeySealedLuksKey(deps, HOST, body())).status).toBe(200);
    expect((await s.luksKeys.getSealed(HOST))?.sealedKeyHex).toBe(hex(HYBRID));
  });

  it("is refused on an account whose key never changed", async () => {
    const { deps } = await world(0);
    expect((await handleRekeySealedLuksKey(deps, HOST, body({ epoch: 0 }))).status).toBe(409);
  });

  it("refuses to seal an older copy over one the box replaced since it was read", async () => {
    const { s, deps } = await world();
    const read = hex(sha256(Buffer.from("cd".repeat(60), "hex")));
    await s.luksKeys.putSealed({ serverDomain: HOST, sealedKeyHex: "ef".repeat(60), sealedAt: 4 });
    expect((await handleRekeySealedLuksKey(deps, HOST, { ...body(), replacesDigestHex: read })).status).toBe(409);
    expect((await s.luksKeys.getSealed(HOST))?.sealedKeyHex).toBe("ef".repeat(60));
    const now = hex(sha256(Buffer.from("ef".repeat(60), "hex")));
    expect((await handleRekeySealedLuksKey(deps, HOST, { ...body(), replacesDigestHex: now })).status).toBe(200);
    expect((await handleRekeySealedLuksKey(deps, HOST, { ...body(), replacesDigestHex: "x" })).status).toBe(400);
  });
});
