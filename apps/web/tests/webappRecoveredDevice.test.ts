// A browser back through cloud recovery settles which device of the account it is (docs/multi-device.md
// "A recovered device"), the phones' RecoveredDeviceAdoption: keep its entry, adopt the one whose key it holds,
// or register once; never a new device at every recovery. And a failed admin-key import is reported with a retry.
import { describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { liveDevices, settleDevice } from "../public/webapp/lib/recoveredDevice.js";

const ID = (c: string) => c.repeat(32);
const PUB = (c: string) => c.repeat(64);
const NOW = 1_000_000;
const grant = (deviceId: string, devicePubHex: string, extra: Record<string, unknown> = {}) => ({
  username: "alice", deviceId, devicePubHex, scopes: ["browse"], issuedAt: 1, expiresAt: NOW + 1000, ...extra,
});

function deps(over: Record<string, unknown> = {}) {
  const adopted: string[] = [];
  const confirmed: string[] = [];
  const registered: string[] = [];
  const d = {
    confirmedId: () => null as string | null,
    formerId: () => null as string | null,
    grants: async () => ({ grants: [] as unknown[] }) as object | null,
    storedKeyPub: async (_id: string) => null as string | null,
    derivedKeyPub: async (_id: string) => null as string | null,
    register: async (id: string) => { registered.push(id); return "registered"; },
    adopt: (id: string) => { adopted.push(id); },
    confirm: (id: string) => { confirmed.push(id); },
    now: () => NOW,
    ...over,
  };
  return { d, adopted, confirmed, registered };
}

describe("recovered device: settle the id", () => {
  it("keeps a confirmed id without reading the device book", async () => {
    const grants = vi.fn();
    const { d } = deps({ confirmedId: () => ID("a"), grants });
    expect(await settleDevice("alice", ID("a"), d)).toEqual({ state: "confirmed", deviceId: ID("a") });
    expect(grants).not.toHaveBeenCalled();
  });

  it("keeps the current id when it is live with this browser's key", async () => {
    const { d, confirmed, registered } = deps({
      grants: async () => ({ grants: [grant(ID("a"), PUB("1"))] }),
      storedKeyPub: async (id: string) => (id === ID("a") ? PUB("1") : null),
    });
    expect(await settleDevice("alice", ID("a"), d)).toEqual({ state: "kept", deviceId: ID("a") });
    expect(confirmed).toEqual([ID("a")]);
    expect(registered).toEqual([]);
  });

  it("adopts an earlier entry whose stored key this browser holds instead of registering a new device", async () => {
    const { d, adopted, confirmed, registered } = deps({
      grants: async () => ({ grants: [grant(ID("b"), PUB("2"))] }),
      storedKeyPub: async (id: string) => (id === ID("b") ? PUB("2") : null),
    });
    expect(await settleDevice("alice", ID("c"), d)).toEqual({ state: "adopted", deviceId: ID("b") });
    expect(adopted).toEqual([ID("b")]);
    expect(confirmed).toEqual([ID("b")]);
    expect(registered).toEqual([]);
  });

  it("adopts the former id on its derived key, but a derived key alone never adopts another id", async () => {
    const book = { grants: [grant(ID("b"), PUB("2"))] };
    const derived = async (id: string) => (id === ID("b") ? PUB("2") : null);
    const former = deps({ grants: async () => book, derivedKeyPub: derived, formerId: () => ID("b") });
    expect(await settleDevice("alice", ID("c"), former.d)).toEqual({ state: "adopted", deviceId: ID("b") });
    const stranger = deps({ grants: async () => book, derivedKeyPub: derived });
    expect(await settleDevice("alice", ID("c"), stranger.d)).toEqual({ state: "registered", deviceId: ID("c") });
    expect(stranger.adopted).toEqual([]);
  });

  it("registers the current id once when no entry is this browser's", async () => {
    const { d, confirmed, registered } = deps();
    expect(await settleDevice("alice", ID("c"), d)).toEqual({ state: "registered", deviceId: ID("c") });
    expect(registered).toEqual([ID("c")]);
    expect(confirmed).toEqual([ID("c")]);
  });

  it("registers nothing when the device book can't be read or the registration is refused", async () => {
    const unread = deps({ grants: async () => null });
    expect(await settleDevice("alice", ID("c"), unread.d)).toEqual({ state: "unavailable" });
    expect(unread.registered).toEqual([]);
    const refused = deps({ register: async () => "refused-403" });
    expect(await settleDevice("alice", ID("c"), refused.d)).toEqual({ state: "unavailable" });
    expect(refused.confirmed).toEqual([]);
  });

  it("reads only live entries of this account", () => {
    const live = liveDevices({
      grants: [
        grant(ID("a"), PUB("1")),
        grant(ID("b"), PUB("2"), { revokedAt: 5 }),
        grant(ID("c"), PUB("3"), { expiresAt: NOW - 1 }),
        grant(ID("d"), PUB("4"), { username: "bob" }),
      ],
    }, "Alice", NOW);
    expect(live).toEqual([{ deviceId: ID("a"), devicePubHex: PUB("1") }]);
  });
});

describe("recovered device: wiring", () => {
  const src = (p: string) => readFileSync(resolve(__dirname, "../public/webapp", p), "utf8");

  it("settles before the account-key upkeep signs as the device, and before the key change lists devices", () => {
    expect(src("lib/accountKeyUpkeep.js")).toMatch(/settleOwnDevice\)\(\{ session, profile \}\)[\s\S]*resumePendingRotation/);
    expect(src("views/rotateAccountKey.js")).toContain("settleOwnDevice({ session, profile })");
    expect(src("views/rotateAccountKey.js")).not.toContain("registerSelfDevice(");
  });

  it("a takeover keeps the former id as evidence, then settles and reports the admin key", () => {
    expect(src("lib/loginTakeover.js")).toMatch(/rememberFormerDevice\(username\)[\s\S]*generateDeviceId\(\)/);
    const boot = src("views/bootstrap.js");
    expect(boot).toMatch(/outcome === "takeover"[\s\S]*settleOwnDevice[\s\S]*reportAdminKeyImport\(\)/);
    expect(boot).toContain('tr("Your admin key wasn\'t restored")');
    expect(boot).toContain('okLabel: tr("Try again")');
  });
});

describe("recovery: the admin key import is never silent", () => {
  it("retries a failed import and clears it once stored", async () => {
    const R = await import("../public/webapp/lib/recovery.js");
    R.setPendingAdminKeyImportForTests({ umkSeed: new Uint8Array(32), adminRootSeed: new Uint8Array(32).fill(7), username: "alice" });
    expect(R.adminKeyImportFailed()).toBe(true);
    const failing = vi.fn(async () => { throw new Error("quota"); });
    expect(await R.retryAdminKeyImport({ persist: failing })).toBe(false);
    expect(failing).toHaveBeenCalledTimes(2);
    expect(R.adminKeyImportFailed()).toBe(true);
    const ok = vi.fn(async () => {});
    expect(await R.retryAdminKeyImport({ persist: ok })).toBe(true);
    expect(R.adminKeyImportFailed()).toBe(false);
  });

  it("a failed store no longer fails the whole recovery", () => {
    const src = readFileSync(resolve(__dirname, "../public/webapp/lib/recovery.js"), "utf8");
    expect(src).toContain("if (!(await importAdminKey(args))) pendingAdminKeyImport = args;");
  });
});
