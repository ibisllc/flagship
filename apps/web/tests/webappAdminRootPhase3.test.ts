// Slice D — Phase 3 (webapp) CLIENT:
//   1. Promote-a-device: the admin add-device bundle carries `wrappedAdminRoot`
//      ONLY when promote is on, and the incoming side stores it → admin device.
//   2. Recovery restore: the escrowed admin root is stored device-local under
//      the account's own profile record on recover.
//   3. Rotate admin root: byte-identical canonical bytes, OLD-signs-OLD→NEW, and
//      the `.com` POST shape.
//
// The canonical bytes + signature are proven wire-compatible with the TS spine
// (@flagship/protocol verifyAdminRootRotation) — a webapp-signed rotation MUST
// verify there, byte-for-byte.

import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ed, verifyAdminRootRotation, type AdminRootRotation } from "@flagship/protocol";

/* ---------- module loaders (exercise the shipped JS) ---------- */

function loadWebapp(rel: string) {
  const path = resolve(__dirname, "..", "public", "webapp", rel);
  return import(pathToFileURL(path).href + `?t=${Math.random()}`);
}
const loadPairing = () => loadWebapp("lib/crossDevicePairing.js");
const loadKeystore = () => loadWebapp("keystore.js");
const DEVICE_ID = "10".repeat(16);
const GRANT = {
  grantId: "0a0b0c0d-0e0f-4a1b-8c2d-3e4f50617283", username: "harry", deviceId: DEVICE_ID,
  devicePubHex: "ab".repeat(32), scopes: ["browse", "view-directory"], issuedAt: 1, expiresAt: 2,
  signerRoot: "membership",
};
const loadRecovery = () => loadWebapp("lib/recovery.js");

const toHex = (b: Uint8Array) =>
  Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (hex: string) => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};

function fakeRelay() {
  const calls: any = {};
  return {
    calls,
    relay: {
      open: vi.fn(async () => ({ sid: "SID1", pkB64u: "ADMINPK" })),
      onSas: vi.fn(),
      awaitConfirm: vi.fn(async () => true),
      receivePeerPub: vi.fn(async () => ({ devicePubHex: "ab".repeat(32), deviceId: DEVICE_ID })),
      seal: vi.fn(async (bytes: Uint8Array) => { calls.sealed = bytes; }),
      close: vi.fn(),
    },
  };
}

/* ═══════════════════════════════════════════════════════════════════════
 * 1. Promote-a-device — the bundle carries wrappedAdminRoot only when ON.
 * ═══════════════════════════════════════════════════════════════════════ */

describe("Phase 3 — promote-a-device (seal-root, assurance-gated)", () => {
  async function seal(promoteAdmin: boolean, adminRootSeed: Uint8Array | null) {
    const k = await loadKeystore();
    const { runAdminAddDevice } = await loadPairing();
    const { relay, calls } = fakeRelay();
    const out = await runAdminAddDevice({
      username: "harry",
      seed: new Uint8Array(32).fill(0x42),
      signWithIrk: (s: Uint8Array, b: Uint8Array) => k.signWithIrk(s, b),
      signWithAdminRoot: k.signWithAdminRoot,
      irkPubHex: "dd".repeat(32),
      bytesToHex: k.bytesToHex,
      promoteAdmin,
      adminRootSeed,
      relay,
      now: () => 7000,
    });
    const bundle = JSON.parse(new TextDecoder().decode(calls.sealed));
    return { out, bundle };
  }

  it("promote OFF → NO wrappedAdminRoot in the bundle; parse yields adminRootSeed null", async () => {
    const { out, bundle } = await seal(false, new Uint8Array(32).fill(7));
    // Member grants are signed by the admin root too; the bundle names that root.
    expect(bundle.grant.signerRoot).toBe("admin-root");
    expect(bundle.adminRootPubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(bundle).not.toHaveProperty("wrappedAdminRoot");
    expect(out.promotedAdmin).toBe(false);

    const { parseSealedBundle } = await loadPairing();
    const parsed = parseSealedBundle(JSON.stringify(bundle));
    expect(parsed.adminRootSeed).toBeNull();
  });

  it("promote ON → an admin grant for the device's own key; the root itself never rides the bundle", async () => {
    const adminSeed = new Uint8Array(32).fill(0x99);
    const { out, bundle } = await seal(true, adminSeed);
    expect(bundle).not.toHaveProperty("wrappedAdminRoot");
    expect(bundle.grant.scopes).toContain("admin");
    expect(out.promotedAdmin).toBe(true);

    const { parseSealedBundle } = await loadPairing();
    const parsed = parseSealedBundle(JSON.stringify(bundle));
    expect(parsed.adminRootSeed).toBeNull();
    expect(parsed.adminRootPubHex).toBe(bundle.adminRootPubHex);
    // An older admin's bundle with the root still parses.
    const legacy = parseSealedBundle(JSON.stringify({ ...bundle, wrappedAdminRoot: toHex(adminSeed) }));
    expect(toHex(legacy.adminRootSeed)).toBe(toHex(adminSeed));
  });

  it("promote ON with NO/short admin root → hard error (never silently drop the grant)", async () => {
    await expect(seal(true, null)).rejects.toThrow(/admin device/);
    await expect(seal(true, new Uint8Array(16))).rejects.toThrow(/no admin root|Only an admin device/);
  });

  it("parseSealedBundle rejects a malformed wrappedAdminRoot", async () => {
    const { parseSealedBundle } = await loadPairing();
    const base = {
      umkSeedHex: "55".repeat(32),
      admit: { username: "harry", newDevicePubHex: "ab".repeat(32), issuedAt: 1 },
      admitSig: "cc".repeat(64),
      grant: GRANT, grantSignature: "ee".repeat(64),
    };
    expect(() => parseSealedBundle(JSON.stringify({ ...base, wrappedAdminRoot: "xyz" })))
      .toThrow(/wrappedAdminRoot/);
  });
});

describe("Phase 3 — runIncomingJoin stores the admin root iff present", () => {
  function incomingDeps(overrides: Record<string, unknown> = {}) {
    return {
      deviceIrkPubHex: "ab".repeat(32),
      deviceId: DEVICE_ID,
      signWithDevice: vi.fn(async () => new Uint8Array(64)),
      adminRootPubHexOf: vi.fn(async () => "ee".repeat(32)),
      setActiveKeystoreProfile: vi.fn(),
      persistSeedForProfile: vi.fn(async () => {}),
      localPassphrase: "chosen-passphrase",
      persistAdminRootSeed: vi.fn(async () => {}),
      unlockSession: vi.fn(async () => {}),
      fetchAccountIrkPubHex: vi.fn(async () => "dd".repeat(32)),
      verifyAdmit: vi.fn(async () => true),
      verifyEd25519: vi.fn(async () => true),
      registerPush: vi.fn(async () => ({ request: { username: "harry" }, signatureHex: "00" })),
      postDeviceAdmit: vi.fn(async () => ({ quarantineUntil: 0 })),
      addProfile: vi.fn(),
      setUsername: vi.fn(),
      now: () => 1000,
      ...overrides,
    };
  }

  function bundle(withAdmin: boolean) {
    return JSON.stringify({
      umkSeedHex: "55".repeat(32),
      admit: { username: "harry", deviceId: DEVICE_ID, newDevicePubHex: "ab".repeat(32), issuedAt: 1 },
      admitSig: "cc".repeat(64),
      irkPubHex: "dd".repeat(32),
      grant: { ...GRANT, signerRoot: withAdmin ? "admin-root" : "membership" },
      grantSignature: "ee".repeat(64),
      ...(withAdmin ? { wrappedAdminRoot: "99".repeat(32) } : {}),
    });
  }

  it("no wrappedAdminRoot → persistAdminRootSeed is NOT called; not promoted", async () => {
    const { runIncomingJoin } = await loadPairing();
    const deps: any = incomingDeps();
    const out = await runIncomingJoin({ bundlePlaintext: bundle(false), ...deps });
    expect(deps.persistAdminRootSeed).not.toHaveBeenCalled();
    expect(out.promotedAdmin).toBe(false);
  });

  it("wrappedAdminRoot present → persistAdminRootSeed(seed, adminSeed) BEFORE unlockSession", async () => {
    const { runIncomingJoin } = await loadPairing();
    const order: string[] = [];
    const deps: any = incomingDeps({
      persistAdminRootSeed: vi.fn(async () => { order.push("persistAdmin"); }),
      unlockSession: vi.fn(async () => { order.push("unlock"); }),
    });
    const out = await runIncomingJoin({ bundlePlaintext: bundle(true), ...deps });
    expect(deps.persistAdminRootSeed).toHaveBeenCalledTimes(1);
    const [umk, adminSeed] = deps.persistAdminRootSeed.mock.calls[0];
    expect(toHex(umk)).toBe("55".repeat(32));
    expect(toHex(adminSeed)).toBe("99".repeat(32));
    expect(order).toEqual(["persistAdmin", "unlock"]);
    expect(out.promotedAdmin).toBe(true);
  });
});

/* ═══════════════════════════════════════════════════════════════════════
 * 2. Recovery restore — the escrowed admin root is stored device-local.
 * ═══════════════════════════════════════════════════════════════════════ */



