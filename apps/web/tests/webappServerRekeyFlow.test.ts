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
    const items = await R.buildServerRekeys({ pods, toEpoch: 3, oldUmk: OLD_UMK, newUmk: NEW_UMK, adminRootSeed: ROOT, now: 7 });
    expect(items.map((i) => [i.serverDomain, i.carrier.kind])).toEqual([[HOST, "cgk-rekey"], [HOST, "swk-rekey"]]);
    for (const { carrier } of items) {
      const c = parseRekeyCarrier(carrier)!;
      expect(verifyRekey(() => rekeyCanonical(c), c.signatureHex, hex(ed.getPublicKey(ROOT)))).toBe(true);
      const opened = openSealedFromEd25519Recipient(Uint8Array.from(Buffer.from(c.rekey.sealedHex, "hex")), BOX);
      if (c.kind === "cgk-rekey") expect(opened).toEqual(deriveCGK(NEW_UMK));
      else {
        expect(opened).toEqual(deriveSWK({ seed: NEW_UMK }, HOST));
        expect(c.rekey.oldSwkCommitHex).toBe(swkCommitHex(deriveSWK({ seed: OLD_UMK }, HOST)));
      }
    }
  });

  it("keeps what .com did not take, drops what it refused or kept", async () => {
    const items = await R.buildServerRekeys({ pods, toEpoch: 3, oldUmk: OLD_UMK, newUmk: NEW_UMK, adminRootSeed: ROOT });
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
    const f = (async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/rekey")) {
        posted.push(JSON.parse(String(init!.body)));
        return new Response("{}", { status: 200 });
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
    expect(openSealedFromEd25519Recipient(again, newIrk)).toEqual(diskKey);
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
});
