// The webapp's auto-unlock lease is the box-sealed v2 lease iOS and Android
// deposit: `.com` receives only the disk key sealed FOR the box's STK, in a
// lease the account IRK signs and that pins that STK. The plaintext v1 lease
// (the disk key handed to `.com`) is gone.
import { describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  deriveIRK,
  deriveSTK,
  openAutoUnlockLeaseV2,
  verifyAutoUnlockLeaseV2,
  verifyLeaseRevocation,
} from "@flagship/protocol";
import { pinServerKey } from "../public/webapp/lib/serverPins.js";
import { openDepositedLease, pqBootPubHex, pqUnlockDeps } from "./helpers/pqUnlockFixture.js";
import { readFileSync } from "node:fs";
import {
  canonicalLeaseV2Bytes,
  enableLongLived,
  renewIfExpiringSoon,
  revokeLease,
} from "../public/webapp/lib/leases.js";

const NOW = 1_800_000_000_000;
const DOMAIN = "home.plucky-avocet.flagship.services";
const umkSeed = new Uint8Array(32).fill(7);
const irk = deriveIRK({ seed: umkSeed });
const stk = deriveSTK(new Uint8Array(32).fill(9));
// A lease is sealed only to the key this device pinned (docs/first-contact.md).
pinServerKey(DOMAIN, Array.from(stk.publicKey, (b) => b.toString(16).padStart(2, "0")).join(""));
const luksKey = new Uint8Array(32).map((_, i) => i + 1);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const signWithIrk = async (_umk: Uint8Array, bytes: Uint8Array) => ed25519.sign(bytes, irk.privateKey);
const notLocked = async () => ({ suspended: false, epoch: 0, seq: 0 });
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

describe("enableLongLived deposits a box-sealed v2 lease", () => {
  it("refuses a box without v2 boot material or when this browser's account key is not the bound one (B-1)", async () => {
    const d = {
      session: { umk: umkSeed, username: "plucky-avocet" }, fetch: vi.fn(async () => json(404, {})), comBase: "https://flagshipserver.com",
      signWithIrk, now: () => NOW, boxStk: async () => hex(stk.publicKey), readSuspension: notLocked,
    };
    await expect(enableLongLived(DOMAIN, 1000, { ...d, ...pqUnlockDeps, bootKey: async () => null })).rejects.toMatchObject({ code: "box-has-no-v2" });
    await expect(enableLongLived(DOMAIN, 1000, { ...d, ...pqUnlockDeps, pqMaterial: async () => null })).rejects.toMatchObject({ code: "box-has-no-v2" });
    await expect(enableLongLived(DOMAIN, 1000, { ...d, ...pqUnlockDeps, ownerSigner: async () => null })).rejects.toMatchObject({ code: "phone-cannot-sign-hybrid" });
    expect(d.fetch.mock.calls.some((c) => String(c[0]).endsWith("/sealed-luks-key"))).toBe(false);
  });

  it("with no disk-unlock wrap the lease fails as no disk key, and `.com`'s backup copy is never read", async () => {
    const d = {
      session: { umk: umkSeed, username: "plucky-avocet" }, fetch: vi.fn(async () => json(200, {})), comBase: "https://flagshipserver.com",
      signWithIrk, now: () => NOW, boxStk: async () => hex(stk.publicKey), readSuspension: notLocked, ...pqUnlockDeps,
    };
    await expect(enableLongLived(DOMAIN, 1000, d)).rejects.toMatchObject({ code: "no-disk-key" });
    expect(d.fetch.mock.calls.some((c) => String(c[0]).includes("sealed-luks-key") || String(c[0]).endsWith("/lease-v2"))).toBe(false);
  });

  it("re-seals the disk key for the box's STK and signs the lease with the IRK", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith("/unlock-key/lease-v2")) return json(200, { ok: true });
      return json(404, {});
    });
    const out = await enableLongLived(DOMAIN, 7 * 86_400_000, {
      session: { umk: umkSeed, username: "plucky-avocet" },
      fetch,
      comBase: "https://flagshipserver.com",
      signWithIrk,
      now: () => NOW,
      boxStk: async () => hex(stk.publicKey),
      readSuspension: notLocked,
      readDiskKey: async () => luksKey.slice(),
      ...pqUnlockDeps,
    });
    // `.com`'s disk-key copy is the account's backup, never read for a lease (pq-suites.md §31.2).
    expect(calls.some((c) => c.url.endsWith("/sealed-luks-key"))).toBe(false);
    const post = calls.find((c) => c.url === `https://flagshipserver.com/api/server/${DOMAIN}/unlock-key/lease-v2`);
    expect(post?.init?.method).toBe("POST");
    const body = JSON.parse(String(post!.init!.body));
    expect(Object.keys(body.lease).sort()).toEqual(["expiresAt", "issuedAt", "leaseId", "sealedKey", "serverDomain", "stkPub"]);
    expect(body.lease).not.toHaveProperty("unlockKey");
    expect(String(post!.init!.body)).not.toContain(hex(luksKey));
    const lease = {
      serverDomain: body.lease.serverDomain,
      stkPub: unhex(body.lease.stkPub),
      leaseId: body.lease.leaseId,
      sealedKey: unhex(body.lease.sealedKey),
      issuedAt: body.lease.issuedAt,
      expiresAt: body.lease.expiresAt,
    };
    expect(verifyAutoUnlockLeaseV2(lease, unhex(body.signature), irk.publicKey)).toBe(true);
    // Strict from genesis (B-1): a v3 lease, pinned to the boot key, sealed to its lease key.
    expect(body.lease.stkPub).toBe(pqBootPubHex);
    expect(openDepositedLease(body.lease)).toEqual(luksKey);
    expect(out).toEqual({ leaseId: body.lease.leaseId, expiresAt: NOW + 7 * 86_400_000 });
  });

  it("refuses a server the directory doesn't list", async () => {
    await expect(
      enableLongLived(DOMAIN, 1000, {
        session: { umk: umkSeed, username: "plucky-avocet" },
        fetch: vi.fn(),
        signWithIrk,
        boxStk: async () => null,
        readSuspension: notLocked,
        }),
    ).rejects.toThrow(/isn't in your account's server list/);
  });
});

describe("revokeLease signs the v2 kill switch", () => {
  it("DELETEs the lease with an IRK-signed auto-unlock-lease-revoke/v1", async () => {
    const fetch = vi.fn(async () => json(200, { ok: true, removed: true }));
    await revokeLease(DOMAIN, "0123456789abcdef0123456789abcdef", {
      session: { umk: umkSeed },
      fetch,
      comBase: "https://flagshipserver.com",
      signWithIrk,
      now: () => NOW,
    });
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`https://flagshipserver.com/api/server/${DOMAIN}/unlock-key/lease-v2/0123456789abcdef0123456789abcdef`);
    expect(init.method).toBe("DELETE");
    const body = JSON.parse(String(init.body));
    expect(body.request).toEqual({ serverDomain: DOMAIN, leaseId: "0123456789abcdef0123456789abcdef", issuedAt: NOW });
    expect(verifyLeaseRevocation(body.request, unhex(body.signature), irk.publicKey)).toBe(true);
  });
});

describe("the lease orders are IRK-signed", () => {
  it("are not routed to the admin root (`.com` verifies them against the account IRK)", async () => {
    const { SENSITIVE_TAGS } = await import("../public/webapp/lib/adminRoot.js");
    for (const tag of [
      "flagship/auto-unlock-lease/v2",
      "flagship/auto-unlock-lease-revoke/v1",
      "flagship/auto-unlock-lease/v1",
      "flagship/revoke-auto-unlock-lease/v1",
    ]) {
      expect(SENSITIVE_TAGS.has(tag), tag).toBe(false);
    }
  });
});

describe("renewIfExpiringSoon", () => {
  const deps = (leases: Array<{ leaseId: string; expiresAt: number }>) => {
    const enable = vi.fn(async () => ({ leaseId: "new", expiresAt: NOW + 7 * 86_400_000 }));
    // This device knows the server's serving policy (no lock), so it may renew silently.
    const known = JSON.stringify({ [DOMAIN]: { locks: false, until: null, at: NOW } });
    const storage = { getItem: (k: string) => (k === "flagship.servingState.v1" ? known : null), setItem: () => {} };
    return { enable, deps: { session: { umk: umkSeed }, now: () => NOW, listLeases: async () => leases, enableLongLived: enable, storage } };
  };

  it("re-deposits when the newest lease has under a day left", async () => {
    const { enable, deps: d } = deps([{ leaseId: "old", expiresAt: NOW + 3_600_000 }]);
    expect(await renewIfExpiringSoon(DOMAIN, 86_400_000, d)).toEqual([
      { oldLeaseId: "old", newLeaseId: "new", expiresAt: NOW + 7 * 86_400_000 },
    ]);
    expect(enable).toHaveBeenCalledTimes(1);
  });

  it("leaves a fresh lease, and a server with auto-unlock off, alone", async () => {
    const fresh = deps([{ leaseId: "a", expiresAt: NOW + 3_600_000 }, { leaseId: "b", expiresAt: NOW + 5 * 86_400_000 }]);
    expect(await renewIfExpiringSoon(DOMAIN, 86_400_000, fresh.deps)).toEqual([]);
    const off = deps([]);
    expect(await renewIfExpiringSoon(DOMAIN, 86_400_000, off.deps)).toEqual([]);
    expect(fresh.enable).not.toHaveBeenCalled();
    expect(off.enable).not.toHaveBeenCalled();
  });
});

// packages/protocol/test-vectors/auto-unlock-lease: the lease is the owner IRK's
// to sign (the boot worker and `.com` both verify it against the IRK); a lease
// signed by the admin root does not verify under it.
describe("the shared auto-unlock lease vector", () => {
  const V = JSON.parse(
    readFileSync(new URL("../../../packages/protocol/test-vectors/auto-unlock-lease/vectors.json", import.meta.url), "utf8"),
  );
  it("the webapp's canonical bytes are the vector's, the IRK signature verifies and the admin root's does not", () => {
    const l = V.lease;
    expect(
      new TextDecoder().decode(
        canonicalLeaseV2Bytes({
          serverDomain: l.serverDomain, stkPubHex: l.stkPubHex, leaseId: l.leaseId,
          sealedKeyHex: l.sealedKeyHex, issuedAt: l.issuedAt, expiresAt: l.expiresAt,
        }),
      ),
    ).toBe(V.canonical);
    const msg = new TextEncoder().encode(V.canonical);
    expect(ed25519.verify(unhex(V.irkSignatureHex), msg, unhex(V.irkPubHex))).toBe(true);
    expect(ed25519.verify(unhex(V.adminSignatureHex), msg, unhex(V.irkPubHex))).toBe(false);
  });
});

describe("a locked server takes no lease (SEC-LOCK-001)", () => {
  const base = (over: Record<string, unknown> = {}) => ({
    session: { umk: umkSeed, username: "plucky-avocet" },
    fetch: vi.fn(async () => json(200, { ok: true })),
    comBase: "https://flagshipserver.com",
    signWithIrk,
    now: () => NOW,
    boxStk: async () => hex(stk.publicKey),
    readSuspension: notLocked,
    readDiskKey: async () => luksKey.slice(),
    ...pqUnlockDeps,
    ...over,
  });
  const leaseBody = (f: ReturnType<typeof vi.fn>) => {
    const call = f.mock.calls.find((c) => String(c[0]).endsWith("/unlock-key/lease-v2"));
    return JSON.parse(String((call![1] as RequestInit).body)).lease;
  };

  it("deposits nothing for a locked server, or when the lock state can't be read", async () => {
    const locked = base({ readSuspension: async () => ({ suspended: true, epoch: 1, seq: 0 }) });
    await expect(enableLongLived(DOMAIN, 1000, locked)).rejects.toThrow(/locked/);
    expect(locked.fetch).not.toHaveBeenCalled();
    const unknown = base({ readSuspension: async () => null });
    await expect(enableLongLived(DOMAIN, 1000, unknown)).rejects.toThrow(/whether this server is locked/);
  });

  it("a serving policy that locks caps the lease at its deadline, and refuses one with none left", async () => {
    const capped = base({ serving: { locks: true, until: NOW + 3_600_000 } });
    const out = await enableLongLived(DOMAIN, 7 * 86_400_000, capped);
    expect(out.expiresAt).toBe(NOW + 3_600_000);
    expect(leaseBody(capped.fetch).expiresAt).toBe(NOW + 3_600_000);
    const lapsed = base({ serving: { locks: true, until: NOW - 1 } });
    await expect(enableLongLived(DOMAIN, 1000, lapsed)).rejects.toThrow("This server locks when no admin opens Flagship, and its time has run out. Open Flagship on an admin device, then turn auto-unlock on.");
    const noDeadline = base({ serving: { locks: true, until: null } });
    await expect(enableLongLived(DOMAIN, 1000, noDeadline)).rejects.toThrow(/time has run out/);
    expect(noDeadline.fetch).not.toHaveBeenCalled();
    const stopApps = base({ serving: { locks: false, until: null } });
    expect((await enableLongLived(DOMAIN, 7 * 86_400_000, stopApps)).expiresAt).toBe(NOW + 7 * 86_400_000);
  });

  it("silent renewal leaves a server alone when its serving state is unknown", async () => {
    const enable = vi.fn();
    const m = new Map<string, string>();
    const storage = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
    const r = await renewIfExpiringSoon(DOMAIN, 86_400_000, {
      session: { umk: umkSeed }, now: () => NOW, listLeases: async () => [{ leaseId: "old", expiresAt: NOW + 1000 }],
      enableLongLived: enable, storage,
    });
    expect(r).toEqual([]);
    expect(enable).not.toHaveBeenCalled();
  });

  it("the old dead-man switch no longer bounds or blocks a lease", async () => {
    const d = base();
    const out = await enableLongLived(DOMAIN, 7 * 86_400_000, d);
    expect(out.expiresAt).toBe(NOW + 7 * 86_400_000);
    expect(leaseBody(d.fetch).expiresAt).toBe(NOW + 7 * 86_400_000);
    const mod = await import("../public/webapp/lib/leases.js");
    expect("bindLeasesToDeadMan" in mod).toBe(false);
  });
});
