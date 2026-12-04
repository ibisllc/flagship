/**
 * The webapp's side of the per-server re-keys (lib/serverRekeys.js): what it sends each server, how the
 * outbox survives a network failure, the disk key sealed again to the new account key, and pairing
 * again under the session token it holds.
 */
import { beforeEach, describe, expect, it } from "vitest";
import {
  deriveCGK,
  deriveSWK,
  ed,
  openSealedFromEd25519Recipient,
  parseRekeyCarrier,
  rekeyCanonical,
  sealForEd25519Recipient,
  swkCommitHex,
  verifyRekey,
  canonicalLuksRekeyConfirm,
  hybridSealKeygen,
  openAtBox,
  openDiskDeposit,
  accountKemPublicKey,
} from "@flagship/protocol";
import { sha256 } from "@noble/hashes/sha256";

class MemStorage {
  m = new Map<string, string>();
  getItem(k: string) { return this.m.has(k) ? this.m.get(k)! : null; }
  setItem(k: string, v: string) { this.m.set(k, v); }
  removeItem(k: string) { this.m.delete(k); }
  clear() { this.m.clear(); }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  get length() { return this.m.size; }
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = (n: number) => new Uint8Array(32).fill(n);
const HOST = "home.alice.flagship.services";
const BOX = seed(0x51);
const BOX_PUB = hex(ed.getPublicKey(BOX));
/** The box's receive key (pq-suites.md §23): re-keys are hybrid-sealed to it. */
const KEM_SEED = seed(0x5a);
const KEM_PUB = hybridSealKeygen(KEM_SEED).publicKey;
const KEM = { boxKemFor: async () => KEM_PUB };
const openRekey = (c: { kind: string; rekey: { sealedHex: string; toEpoch: number } }) =>
  openAtBox({
    kemSeed: KEM_SEED,
    purpose: c.kind === "cgk-rekey" ? "flagship/cgk-rekey-seal/v1" : c.kind === "swk-rekey" ? "flagship/swk-rekey-seal/v1" : "flagship/disk-rekey-seal/v1",
    serverDomain: HOST,
    ...(c.kind === "disk-rekey" ? {} : { toEpoch: c.rekey.toEpoch }),
    sealed: Uint8Array.from(Buffer.from(c.rekey.sealedHex, "hex")),
  });
const ROOT = seed(0x52);
const OLD_UMK = seed(0x53);
const NEW_UMK = seed(0x54);
const pods = [{ serverDomain: HOST, identityPubKey: BOX_PUB }, { serverDomain: "gone.alice.flagship.services", identityPubKey: BOX_PUB, revokedAt: 5 }];

let R: typeof import("../public/webapp/lib/serverRekeys.js");
let A: typeof import("../public/webapp/lib/accountKeyRotation.js");
beforeEach(async () => {
  (globalThis as { localStorage?: unknown }).localStorage = new MemStorage();
  const pins = await import("../public/webapp/lib/serverPins.js");
  pins.pinServerKey(HOST, BOX_PUB);
  R = await import("../public/webapp/lib/serverRekeys.js");
  A = await import("../public/webapp/lib/accountKeyRotation.js");
});

describe("server re-keys from the webapp", () => {
  it("builds both re-keys per live, pinned server from the new account key", async () => {
    const items = await R.buildServerRekeys({ pods, toEpoch: 3, oldUmk: OLD_UMK, newUmk: NEW_UMK, adminRootSeed: ROOT, now: 7 }, KEM);
    expect(items.map((i) => [i.serverDomain, i.carrier.kind])).toEqual([[HOST, "cgk-rekey"], [HOST, "swk-rekey"]]);
    for (const { carrier } of items) {
      const c = parseRekeyCarrier(carrier)!;
      expect(verifyRekey(() => rekeyCanonical(c), c.signatureHex, hex(ed.getPublicKey(ROOT)))).toBe(true);
      const opened = openRekey(c);
      if (c.kind === "cgk-rekey") expect(opened).toEqual(deriveCGK(NEW_UMK));
      else {
        expect(opened).toEqual(deriveSWK({ seed: NEW_UMK }, HOST));
        expect(c.rekey.oldSwkCommitHex).toBe(swkCommitHex(deriveSWK({ seed: OLD_UMK }, HOST)));
      }
    }
  });

  it("keeps what .com did not take, drops what it refused or kept", async () => {
    const items = await R.buildServerRekeys({ pods, toEpoch: 3, oldUmk: OLD_UMK, newUmk: NEW_UMK, adminRootSeed: ROOT }, KEM);
    R.queueServerRekeys("alice", items);
    let calls = 0;
    const offline = (async () => { calls++; throw new Error("offline"); }) as unknown as typeof fetch;
    expect(await R.flushServerRekeys("alice", { fetch: offline, comBase: "https://com" })).toEqual({ sent: 0, left: 2 });
    const statuses = [200, 409];
    const online = (async () => new Response("{}", { status: statuses.shift() })) as unknown as typeof fetch;
    expect(await R.flushServerRekeys("alice", { fetch: online, comBase: "https://com" })).toEqual({ sent: 1, left: 0 });
    expect(R.pendingRekeys("alice")).toEqual([]);
    expect(calls).toBe(2);
  });

  it("seals the disk key again to the new account key under the new key's confirmation", async () => {
    const oldIrk = A.deriveIrkSeedInScheme(OLD_UMK, "ios", 1);
    const newIrk = A.deriveIrkSeedInScheme(NEW_UMK, "web", 1);
    const diskKey = seed(0x77);
    const onFile = hex(sealForEd25519Recipient(diskKey, ed.getPublicKey(oldIrk)));
    const posted: { confirm: { sealedKeyDigestHex: string; toEpoch: number }; sealedKey: string; signatureHex: string }[] = [];
    const kemPuts: { kemPubHex: string; irkPubHex: string }[] = [];
    const f = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/rekey")) {
        posted.push(JSON.parse(String(init!.body)));
        return new Response("{}", { status: 200 });
      }
      // The new account key's receive key is published first (pq-suites.md §24).
      if (String(url).endsWith("/account-kem")) {
        if (init?.method === "PUT") kemPuts.push(JSON.parse(String(init.body)));
        return new Response("{}", { status: init?.method === "PUT" ? 200 : 404 });
      }
      return new Response(JSON.stringify({ sealedKey: onFile }), { status: 200 });
    }) as unknown as typeof fetch;
    const failed = await R.resealDiskKeys(
      { username: "alice", pods, oldUmk: OLD_UMK, oldIrkPubHex: hex(ed.getPublicKey(oldIrk)), newUmk: NEW_UMK, newIrkPubHex: hex(ed.getPublicKey(newIrk)), newIrkScheme: "web", toEpoch: 3, now: 9 },
      { fetch: f, comBase: "https://com", accountReadFetch: (u: string, i: RequestInit) => f(u, i) },
    );
    expect(failed).toEqual([]);
    expect(posted).toHaveLength(1);
    const p = posted[0]!;
    const again = Uint8Array.from(Buffer.from(p.sealedKey, "hex"));
    expect(openDiskDeposit({ umkSeed: NEW_UMK, serverDomain: HOST, sealed: again })).toEqual(diskKey);
    expect(kemPuts).toHaveLength(1);
    expect(kemPuts[0]!.irkPubHex).toBe(hex(ed.getPublicKey(newIrk)));
    expect(kemPuts[0]!.kemPubHex).toBe(hex(accountKemPublicKey(NEW_UMK)));
    expect(p.confirm.sealedKeyDigestHex).toBe(hex(sha256(again)));
    expect(verifyRekey(() => canonicalLuksRekeyConfirm(p.confirm as never), p.signatureHex, hex(ed.getPublicKey(newIrk)))).toBe(true);
  });

  it("pairs again under the token it holds, only where it had a session", async () => {
    const built: string[] = [];
    const deposited: string[] = [];
    const failed = await R.repairSessionsAfterKeyChange({ pods: [...pods, { serverDomain: "other.alice.flagship.services", identityPubKey: BOX_PUB }] }, {
      sessionTokenFor: (d: string) => (d === HOST ? "tok" : null),
      buildPairingOrder: async (a: { serverDomain: string }, o: { token: string }) => (built.push(`${a.serverDomain}:${o.token}`), { pairingOrderJson: "{}" }),
      depositPairingOrder: async (a: { serverDomain: string; identityPubKeyHex: string }) => void deposited.push(`${a.serverDomain}:${a.identityPubKeyHex}`),
    });
    expect(failed).toEqual([]);
    expect(built).toEqual([`${HOST}:tok`]);
    expect(deposited).toEqual([`${HOST}:${BOX_PUB}`]);
  });

  it("sends the disk re-key with the passphrase `.com` keeps, confirmed by the new account key", async () => {
    const oldIrk = A.deriveIrkSeedInScheme(OLD_UMK, "ios", 1);
    const newIrk = A.deriveIrkSeedInScheme(NEW_UMK, "web", 1);
    const diskKey = new Uint8Array(64).fill(0x66);
    const onFile = hex(sealForEd25519Recipient(diskKey, ed.getPublicKey(oldIrk)));
    const f = (async () => new Response(JSON.stringify({ sealedKey: onFile }), { status: 200 })) as unknown as typeof fetch;
    const items = await R.buildServerRekeys(
      { pods, toEpoch: 3, oldUmk: OLD_UMK, newUmk: NEW_UMK, adminRootSeed: ROOT, username: "alice", oldIrkPubHex: hex(ed.getPublicKey(oldIrk)), newIrkPubHex: hex(ed.getPublicKey(newIrk)), now: 7 },
      { fetch: f, comBase: "https://com", accountReadFetch: (u: string, i: RequestInit) => f(u, i), ...KEM },
    );
    expect(items.map((i) => i.carrier.kind)).toEqual(["cgk-rekey", "swk-rekey", "disk-rekey"]);
    const c = parseRekeyCarrier(items[2]!.carrier)!;
    expect(c.kind).toBe("disk-rekey");
    expect(verifyRekey(() => rekeyCanonical(c), c.signatureHex, hex(ed.getPublicKey(ROOT)))).toBe(true);
    expect(verifyRekey(() => rekeyCanonical(c), (c as { confirmHex: string }).confirmHex, hex(ed.getPublicKey(newIrk)))).toBe(true);
    const plain = new TextDecoder().decode(openRekey(c));
    expect(plain).toBe(`flagship/disk-rekey-key/v1|${HOST}|3|${hex(diskKey)}`);
  });

  it("rebuilds only what a server still reports due, and nothing while the outbox holds its re-keys", async () => {
    const newIrk = A.deriveIrkSeedInScheme(NEW_UMK, "web", 1);
    const oldIrk = A.deriveIrkSeedInScheme(OLD_UMK, "android", 1);
    const diskKey = new Uint8Array(64).fill(0x67);
    const onFile = hex(sealForEd25519Recipient(diskKey, ed.getPublicKey(oldIrk)));
    const posted: { deposit: { kind: string; rekey: { oldSwkCommitHex?: string } } }[] = [];
    const f = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/rekey-deposit")) {
        posted.push(JSON.parse(String(init!.body)));
        return new Response("{}", { status: 200 });
      }
      return new Response(JSON.stringify({ sealedKey: onFile }), { status: 200 });
    }) as unknown as typeof fetch;
    const deps = { fetch: f, comBase: "https://com", accountReadFetch: (u: string, i: RequestInit) => f(u, i), ...KEM };
    const base = { username: "alice", pods, keyEpoch: 3, umk: NEW_UMK, retiredUmks: [OLD_UMK], adminRootSeed: ROOT, irkPubHex: hex(ed.getPublicKey(newIrk)) };
    // Not verified yet, or nothing due: nothing is sent.
    expect(await R.resendDueRekeys({ ...base, statuses: [{ domain: HOST, status: { trustedEpoch: 2, rekeyDue: ["cgk"] } }] }, deps)).toEqual([]);
    expect(await R.resendDueRekeys({ ...base, statuses: [{ domain: HOST, status: { trustedEpoch: 3, rekeyDue: [] } }] }, deps)).toEqual([]);
    expect(await R.resendDueRekeys({ ...base, statuses: [{ domain: HOST, status: { trustedEpoch: 3, rekeyDue: ["swk", "disk"] } }] }, deps)).toEqual([HOST]);
    expect(posted.map((p) => p.deposit.kind)).toEqual(["swk-rekey", "disk-rekey"]);
    expect(posted[0]!.deposit.rekey.oldSwkCommitHex).toBe(swkCommitHex(deriveSWK({ seed: OLD_UMK }, HOST)));
    // A re-key still waiting in the outbox goes on its own; nothing is rebuilt beside it.
    R.queueServerRekeys("alice", [{ serverDomain: HOST, carrier: { kind: "cgk-rekey" } }]);
    expect(await R.resendDueRekeys({ ...base, statuses: [{ domain: HOST, status: { trustedEpoch: 3, rekeyDue: ["cgk"] } }] }, deps)).toEqual([]);
  });
});
