/**
 * The install-time disk-key backup (pq-suites.md §31.2; Q01 P23): sealed to the recipient of the chain the installer
 * verified from the recipe's genesis, never to a key `.com` picks.
 */
import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  checkDiskBackupManifest,
  checkDiskBackupPassphrase,
  diskBackupManifestFields,
  hybridSigKeygen,
  parseDiskBackup,
  pqKeyId,
  signDiskBackupManifest,
  signRecipeAuthPin,
  stateHash,
  verifyBoxReadTokenRequest,
  type AuthHop,
  type DiskBackupWire,
} from "@flagship/protocol";
import { InstallDiskBackupError, sealInstallDiskBackup } from "../src/installDiskBackup.js";
import { Chain } from "./authState/fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const now = T0 + 60 * 60_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seeds = (c: { secret: Uint8Array }) => ({ edSeed: c.secret.slice(0, 32), mldsaSeed: c.secret.slice(32) });

function fakeCom(served: AuthHop[]): { fetchImpl: typeof fetch; tokenAsked: () => number } {
  let asked = 0;
  const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (u.pathname.endsWith("/read-token") && init?.method === "POST") {
      const b = JSON.parse(String(init.body));
      if (!verifyBoxReadTokenRequest(b.box, b.signature, Buffer.from(b.box.stkPubHex, "hex"))) return json(401, {});
      asked++;
      return json(200, { token: "t", expiresAt: now + 86_400_000 });
    }
    if ((init?.headers as Record<string, string>)?.authorization !== "Bearer t") return json(401, {});
    if (u.pathname.endsWith("/auth-state/head")) {
      const h = served[served.length - 1];
      return h ? json(200, { version: h.body.version, stateHash: stateHash(h.body) }) : json(404, {});
    }
    if (u.pathname.endsWith("/auth-state")) {
      const after = Number(u.searchParams.get("after") ?? 0);
      return json(200, { hops: served.filter((h) => h.body.version > after) });
    }
    return json(404, {});
  }) as typeof fetch;
  return { fetchImpl, tokenAsked: () => asked };
}

function opts(chain: Chain, served: AuthHop[], pin: { headVersion?: number; headHash?: string } = {}) {
  const stkSeed = randomBytes(32);
  const mldsaSeed = randomBytes(32);
  const stkHybrid = hybridSigKeygen(stkSeed, mldsaSeed).publicKey;
  const com = fakeCom(served);
  const passphrase = randomBytes(64);
  const luks = { tested: 0, opens: true };
  return {
    com,
    luks,
    stkHybrid,
    o: {
      controlOrigin: "https://flagshipserver.test/",
      username: "alice",
      serverDomain: "new.alice.flagship.services",
      pin: { accountId: chain.accountId, genesisHash: chain.genesisHash, ...pin },
      serial: "fs-order",
      authPin: signRecipeAuthPin(
        { v: 1, accountId: chain.accountId, genesisHash: chain.genesisHash, headVersion: 1, headHash: chain.genesisHash,
          serverDomain: "new.alice.flagship.services", serial: "fs-order", joinKeyId: "ab".repeat(32), issuedAt: T0 },
        seeds(chain.admin),
      ) as unknown,
      stkPub: ed25519.getPublicKey(stkSeed),
      serverId: hex(pqKeyId(0x0002, stkHybrid)),
      signAsBox: (m: Uint8Array) => ed25519.sign(m, stkSeed),
      passphrase,
      testPassphrase: async (p: Uint8Array) => {
        luks.tested++;
        if (!luks.opens || !Buffer.from(p).equals(Buffer.from(passphrase))) throw new Error("No key available with this passphrase.");
      },
      signManifest: async (b: DiskBackupWire) =>
        signDiskBackupManifest(diskBackupManifestFields(b, 1, passphrase, now), new Uint8Array([...stkSeed, ...mldsaSeed])),
      fetchImpl: com.fetchImpl,
      now: () => now,
    },
  };
}

describe("install-time disk-key backup v3", () => {
  it("seals to the head's recipient after verifying the chain from the recipe's genesis", async () => {
    const chain = new Chain(T0);
    chain.change();
    const { o, com, luks, stkHybrid } = opts(chain, chain.hops, { headVersion: 2, headHash: stateHash(chain.head.body) });
    const { backup: wire, manifest } = await sealInstallDiskBackup(o);
    expect(com.tokenAsked()).toBe(1);
    expect(luks.tested).toBe(1);
    const m = checkDiskBackupManifest(manifest, wire, stkHybrid).manifest;
    expect(m.keyslotGen).toBe(1);
    checkDiskBackupPassphrase(m, o.passphrase);
    expect(parseDiskBackup(wire)).toEqual(wire);
    expect(wire.recipientKeyId).toBe(chain.head.body.accountBackupRecipient.keyId);
    expect(wire.accountId).toBe(chain.accountId);
    expect(wire.serverId).toBe(o.serverId);
    expect(wire.umkEpoch).toBe(1);
  });

  it("refuses a chain from another genesis (a relay choosing its own recipient)", async () => {
    const chain = new Chain(T0);
    const forged = new Chain(T0);
    const { o } = opts(chain, forged.hops);
    await expect(sealInstallDiskBackup(o)).rejects.toBeInstanceOf(InstallDiskBackupError);
  });

  it("refuses a chain that stops below the recipe's head (a withheld change)", async () => {
    const chain = new Chain(T0);
    const genesisOnly = [...chain.hops];
    chain.change();
    const { o } = opts(chain, genesisOnly, { headVersion: 2, headHash: stateHash(chain.head.body) });
    await expect(sealInstallDiskBackup(o)).rejects.toMatchObject({ code: "behind-recipe" });
  });

  it("never seals a passphrase that does not open the disk, and asks .com nothing", async () => {
    const chain = new Chain(T0);
    const { o, com, luks } = opts(chain, chain.hops);
    luks.opens = false;
    await expect(sealInstallDiskBackup(o)).rejects.toMatchObject({ code: "luks" });
    expect(com.tokenAsked()).toBe(0);
  });

  it("refuses a recipe whose account pin no admin device signed for this order (P48)", async () => {
    const chain = new Chain(T0);
    const { o } = opts(chain, chain.hops);
    for (const authPin of [undefined, { ...(o.authPin as object), serial: "another" }]) {
      await expect(sealInstallDiskBackup({ ...o, authPin })).rejects.toMatchObject({ code: "bad-pin" });
    }
    const byMember = signRecipeAuthPin(
      { v: 1, accountId: chain.accountId, genesisHash: chain.genesisHash, headVersion: 1, headHash: chain.genesisHash,
        serverDomain: o.serverDomain, serial: o.serial, issuedAt: T0 },
      seeds(chain.member),
    );
    await expect(sealInstallDiskBackup({ ...o, authPin: byMember })).rejects.toMatchObject({ code: "bad-pin" });
  });

  it("refuses when .com serves no chain", async () => {
    const chain = new Chain(T0);
    const { o } = opts(chain, []);
    await expect(sealInstallDiskBackup(o)).rejects.toMatchObject({ code: "auth-state" });
  });
});
