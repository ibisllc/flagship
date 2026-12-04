// Keep running if a server goes down (docs/app-sync-and-failover.md §2, §3, §7) on the webapp: one switch. The
// flagship/app-sync/v1 order (no servers named) against the shared vectors, signed with the sensitive-order key and
// sent to every server with the app; each server's refusal in the owner's words; each server's own status and the
// switch they add up to (owner order over the app's definition, held back for the plan or a shared database); the
// section's HTML (one switch, the rule, "turned on by the app's definition", one row per server, read-only devices);
// and the page and shell wiring.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
// @ts-expect-error — plain-JS webapp module, no types
import { ScreensError } from "../public/webapp/lib/api.js";

const VECTORS = JSON.parse(
  readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/app-sync/vectors.json"), "utf8"),
);

class MemStorage {
  private m = new Map<string, string>();
  getItem(k: string) {
    return this.m.has(k) ? this.m.get(k)! : null;
  }
  setItem(k: string, v: string) {
    this.m.set(k, String(v));
  }
  removeItem(k: string) {
    this.m.delete(k);
  }
  clear() {
    this.m.clear();
  }
  key(i: number) {
    return [...this.m.keys()][i] ?? null;
  }
  get length() {
    return this.m.size;
  }
}

const load = (rel: string) => import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", rel)).href);
const loadSync = () => load("lib/appSync.js");
const source = (rel: string) => readFileSync(resolve(__dirname, "..", "public", "webapp", rel), "utf8");

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const utf8 = (b: Uint8Array) => new TextDecoder().decode(b);
const err = (status: number, body: Record<string, unknown> = {}) => new ScreensError(String(body.error ?? `HTTP ${status}`), status, body);

const HOME = "home.alice.flagship.services";
const CABIN = "cabin.alice.flagship.services";
const VPS = "vps.alice.flagship.services";
const NOW = 1_764_633_600_000;
const seed = fromHex(VECTORS.seedHex);
const signWithSeed = async (_umk: Uint8Array, bytes: Uint8Array) => ed25519.sign(bytes, seed);

type Init = { method?: string; body?: string };
function fakeBoxes(boxes: Record<string, (path: string, init: Init) => unknown>) {
  const calls: { fqdn: string; path: string; init: Init }[] = [];
  const clientFor = (fqdn: string) => ({
    fetch: async (path: string, init: Init = {}) => {
      calls.push({ fqdn, path, init });
      const h = boxes[fqdn];
      if (!h) throw err(0);
      return h(path, init);
    },
  });
  return { calls, clientFor };
}

const view = (extra: Record<string, unknown> = {}) => ({
  serviceId: "alice--notes",
  on: true,
  source: "owner",
  blocked: null,
  orderIssuedAt: NOW,
  members: [CABIN],
  role: "standby",
  term: 1,
  primary: HOME,
  cloned: true,
  lastError: null,
  changedAt: NOW,
  ...extra,
});

beforeEach(() => {
  vi.stubGlobal("localStorage", new MemStorage());
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("app-sync order — the shared vectors", () => {
  it("builds the canonical bytes and the signature of the vectors' key", async () => {
    const { canonicalAppSyncBytes, signAppSync, TAG_APP_SYNC } = await loadSync();
    expect(TAG_APP_SYNC).toBe("flagship/app-sync/v1");
    expect(hex(ed25519.getPublicKey(seed))).toBe(VECTORS.publicKeyHex);
    for (const v of VECTORS.vectors) {
      expect(utf8(canonicalAppSyncBytes(v.order))).toBe(v.canonicalUtf8);
      const body = await signAppSync({ ...v.order, umk: new Uint8Array(32), signWithIrk: signWithSeed });
      expect(body).toEqual({ order: v.order, signature: v.signatureHex });
    }
  });

  it("refuses every order the vectors refuse", async () => {
    const { canonicalAppSyncBytes } = await loadSync();
    for (const r of VECTORS.refused) expect(() => canonicalAppSyncBytes(r.order), r.why).toThrow();
    const ok = VECTORS.vectors[0].order;
    expect(() => canonicalAppSyncBytes({ ...ok, issuedAt: 1.5 })).toThrow(/issuedAt/);
    expect(() => canonicalAppSyncBytes({ ...ok, enabled: "yes" })).toThrow(/enabled/);
  });

  it("signs with the sensitive-order key (admin root when held)", async () => {
    const { SENSITIVE_TAGS, canonicalTag, makeSensitiveSigner } = await load("lib/adminRoot.js");
    const { canonicalAppSyncBytes } = await loadSync();
    expect(SENSITIVE_TAGS.has("flagship/app-sync/v1")).toBe(true);
    const bytes = canonicalAppSyncBytes(VECTORS.vectors[0].order);
    expect(canonicalTag(bytes)).toBe("flagship/app-sync/v1");
    const admin = vi.fn(async () => new Uint8Array(64).fill(1));
    const legacy = vi.fn(async () => new Uint8Array(64));
    await makeSensitiveSigner(new Uint8Array(32), legacy, { signWithAdminRoot: admin })(new Uint8Array(32), bytes);
    expect(admin).toHaveBeenCalledTimes(1);
    expect(legacy).not.toHaveBeenCalled();
  });
});

describe("sending the order", () => {
  it("signs once and posts the same body, naming no server, to every server with the app", async () => {
    const s = await loadSync();
    const { calls, clientFor } = fakeBoxes({ [HOME]: () => view({ role: "primary" }), [CABIN]: () => view() });
    const out = await s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN, HOME], umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    expect(calls.map((c) => [c.fqdn, c.path, c.init.method])).toEqual([
      [HOME, "/api/screens/app-sync/order", "POST"],
      [CABIN, "/api/screens/app-sync/order", "POST"],
    ]);
    expect(calls[0]!.init.body).toBe(calls[1]!.init.body);
    const body = JSON.parse(calls[0]!.init.body!);
    expect(body.order).toEqual(VECTORS.vectors[0].order);
    expect(body.signature).toBe(VECTORS.vectors[0].signatureHex);
    expect(out.results.map((r: { ok: boolean }) => r.ok)).toEqual([true, true]);
    expect(s.resultsSummary(out.results)).toEqual({ errors: [] });
  });

  it("turning off sends enabled:false", async () => {
    const s = await loadSync();
    const { calls, clientFor } = fakeBoxes({ [HOME]: () => view({ on: false, role: "off" }), [CABIN]: () => view({ on: false, role: "off" }) });
    await s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: false, servers: [HOME, CABIN], umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    expect(JSON.parse(calls[0]!.init.body!).order).toEqual({ serviceId: "alice--notes", enabled: false, issuedAt: NOW });
    expect(calls.map((c) => c.fqdn).sort()).toEqual([CABIN, HOME].sort());
  });

  it("a switch held back is still accepted; each refusal is in the owner's words", async () => {
    const s = await loadSync();
    const { clientFor } = fakeBoxes({
      [HOME]: () => view({ on: false, blocked: "Live sync for another app isn't part of this account's plan." }),
      [CABIN]: () => {
        throw err(409, { error: "a newer order is already in place" });
      },
      [VPS]: () => {
        throw err(404, { error: "not found" });
      },
    });
    const out = await s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN, VPS, "attic.alice.flagship.services"], umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    expect(out.results[0]).toMatchObject({ ok: true, view: { on: false, blocked: "Live sync for another app isn't part of this account's plan." } });
    expect(out.results.slice(1).map((r: { error: string }) => r.error)).toEqual(["a newer order is already in place", s.SYNC_NEEDS_UPDATE, s.SYNC_NOT_PAIRED]);
    expect(s.resultsSummary(out.results).errors[0]).toBe("cabin: a newer order is already in place");
  });

  it("refuses to sign while the webapp is locked", async () => {
    const s = await loadSync();
    await expect(s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN], umk: null, signWithIrk: signWithSeed })).rejects.toThrow(/unlock/);
  });
});

describe("each server's own status and the switch", () => {
  it("reads each server's view; not synced is off, a missing route needs an update, no session is unknown", async () => {
    const s = await loadSync();
    const { calls, clientFor } = fakeBoxes({
      [HOME]: () => view({ role: "primary" }),
      [CABIN]: () => {
        throw err(404, { error: "not synced" });
      },
      [VPS]: () => {
        throw err(404, { error: "not found" });
      },
    });
    const rows = await s.fetchSyncStatus({ serviceId: "alice--notes", servers: [HOME, CABIN, VPS, "attic.alice.flagship.services"], clientFor, hasSession: (f: string) => f !== "attic.alice.flagship.services" });
    expect(rows.map((r: { state: string }) => r.state)).toEqual(["synced", "off", "needs-update", "unknown"]);
    expect(rows[0].view).toMatchObject({ on: true, source: "owner", members: [CABIN], role: "primary" });
    expect(calls[0]!.path).toBe("/api/screens/app-sync/status/alice--notes");
    expect(calls.some((c) => c.fqdn === "attic.alice.flagship.services")).toBe(false);
  });

  it("the owner's newest order decides, also over the app's definition", async () => {
    const s = await loadSync();
    const rows = [
      { fqdn: HOME, state: "synced", view: s.readView(view({ orderIssuedAt: 1, on: true })) },
      { fqdn: CABIN, state: "synced", view: s.readView(view({ orderIssuedAt: 2, on: false, role: "off" })) },
      { fqdn: VPS, state: "synced", view: s.readView(view({ source: "app", orderIssuedAt: null })) },
    ];
    expect(s.syncSwitch(rows)).toEqual({ on: false, source: "owner", blocked: null });
  });

  it("with no owner order the app's definition turns it on; held back still reads on, with why", async () => {
    const s = await loadSync();
    const app = [{ fqdn: HOME, state: "synced", view: s.readView(view({ source: "app", orderIssuedAt: null })) }];
    expect(s.syncSwitch(app)).toEqual({ on: true, source: "app", blocked: null });
    const held = [{ fqdn: HOME, state: "synced", view: s.readView(view({ on: false, source: "owner", blocked: "x" })) }];
    expect(s.syncSwitch(held)).toEqual({ on: true, source: "owner", blocked: "x" });
    expect(s.syncSwitch([{ fqdn: HOME, state: "off", view: null }], { requested: false })).toEqual({ on: false, source: "none", blocked: null });
    // No server answered: the app summary's syncRequested stands in for the definition.
    expect(s.syncSwitch([{ fqdn: HOME, state: "unknown", view: null }], { requested: true })).toEqual({ on: true, source: "app", blocked: null });
  });

  it("shows the box's held-back sentences in the owner's words", async () => {
    const s = await loadSync();
    expect(s.blockedMessage("Live sync for another app isn't part of this account's plan.")).toBe(s.SYNC_PLAN_REFUSED);
    expect(s.blockedMessage("This app keeps its data in the server's shared database: give it its own database first.")).toBe(s.SYNC_OWN_DATABASE);
    expect(s.blockedMessage("something new")).toBe("something new");
    expect(s.blockedMessage(null)).toBe("");
  });

  it("direct access has no failover: the refusal and the waiting master read in the owner's words", async () => {
    const s = await loadSync();
    const D = "This app has a direct name, and direct access has no failover. Turn off its direct name to use live sync or copies on other servers.";
    expect(s.blockedMessage(D)).toBe(s.SYNC_DIRECT_ACCESS);
    expect(s.syncRefusalMessage(err(409, { error: D, code: "sync-direct-access" }))).toBe(s.SYNC_DIRECT_ACCESS);
    expect(s.blockedMessage("Waiting for flagshipserver.com to confirm this server as the one that writes this app's data.")).toBe(s.SYNC_WAITING_CROWN);
  });

  it("labels each server: Master, Live copy, Copying…, Off", async () => {
    const s = await loadSync();
    const label = (v: Record<string, unknown>) => s.syncRoleLabel({ state: "synced", view: s.readView(view(v)) }).label;
    expect(label({ role: "primary" })).toBe("Master");
    expect(label({ role: "standby", cloned: true })).toBe("Live copy");
    expect(label({ role: "standby", cloned: false })).toBe("Copying…");
    expect(label({ role: "cloning" })).toBe("Copying…");
    expect(label({ role: "demoting" })).toBe("Copying…");
    expect(label({ on: false, role: "off" })).toBe("Off");
    expect(s.syncRoleLabel({ state: "off", view: null }).label).toBe("Off");
    expect(s.syncRoleLabel({ state: "unknown", view: null }).label).toBe("Can't reach");
    expect(s.syncRoleLabel({ state: "needs-update", view: null }).label).toBe("Needs an update");
  });
});

describe("the section", () => {
  const rowsOn = async () => {
    const s = await loadSync();
    return [
      { fqdn: HOME, name: "home", state: "synced", view: s.readView(view({ role: "primary" })) },
      { fqdn: CABIN, name: "cabin", state: "synced", view: s.readView(view({ cloned: false, lastError: "the primary refused pairing (409)" })) },
    ];
  };

  it("one switch with the rule under it; no server or main-server picker", async () => {
    const s = await loadSync();
    const html = s.appSyncHtml({ status: [], sw: { on: false, source: "none", blocked: null } });
    expect(html).toContain("data-sync-switch");
    expect(html).toContain(s.SYNC_SWITCH);
    expect(html).toContain(s.SYNC_RULE);
    expect(html).toContain(s.SYNC_PLAN_LINE);
    expect(html).not.toMatch(/data-sync-switch[^>]*checked/);
    for (const gone of ["data-sync-server=", "data-sync-primary", "data-sync-apply", "data-sync-request-go", "<select"]) expect(html).not.toContain(gone);
  });

  it("on: one row per server with its role and last problem", async () => {
    const s = await loadSync();
    const status = await rowsOn();
    const html = s.appSyncHtml({ status, sw: s.syncSwitch(status) });
    expect(html).toMatch(/data-sync-switch[^>]*checked/);
    expect(html).toContain(`data-sync-row="${HOME}"`);
    expect(html).toContain(`data-sync-row="${CABIN}"`);
    expect(html).toContain(">Master<");
    expect(html).toContain(">Copying…<");
    expect(html).toContain("Last problem: the primary refused pairing (409)");
    expect(html).toContain(s.SYNC_MIRROR_NOTE);
    expect(html).not.toContain("data-sync-from-app");
  });

  it("turned on by the app's definition, held back with why, and the one-server hint", async () => {
    const s = await loadSync();
    const one = [{ fqdn: HOME, name: "home", state: "synced", view: s.readView(view({ source: "app", on: false, orderIssuedAt: null, blocked: "This app keeps its data in the server's shared database: give it its own database first." })) }];
    const html = s.appSyncHtml({ status: one, sw: s.syncSwitch(one) });
    expect(html).toContain(s.SYNC_FROM_APP);
    expect(html).toContain(s.SYNC_OWN_DATABASE);
    expect(html).toContain(s.SYNC_NEEDS_TWO);
    expect(html).toMatch(/data-sync-switch[^>]*checked/);
  });

  it("only an admin device changes it", async () => {
    const s = await loadSync();
    const status = await rowsOn();
    const admin = s.appSyncHtml({ status, sw: s.syncSwitch(status), adminOnly: true });
    expect(admin).toContain(s.SYNC_ADMIN_ONLY);
    expect(admin).toMatch(/data-sync-switch[^>]*disabled/);
    expect(s.appSyncHtml({ status, sw: s.syncSwitch(status), companion: true })).toContain(s.SYNC_COMPANION);
  });
});

describe("the app page and the shell", () => {
  it("the app page loads the section after Runs on, sends to every server with the app, and signs with sensitiveSigner", () => {
    const page = source("views/service-detail.js");
    expect(page).toContain('<div id="sd-sync"></div>');
    expect(page).toContain("void loadAppSync(app, state.rows);");
    expect(page).toContain('runsOnRows.filter((r) => r.state === "has")');
    expect(page).toContain("syncSwitch(status, { requested: state.app.syncRequested === true })");
    expect(page).toMatch(/sendAppSyncOrder\(\{[^}]*servers: state\.servers[^}]*signWithIrk: sensitiveSigner\(\)/);
  });

  it("the shell precaches the lib at v303", () => {
    const sw = source("service-worker.js");
    expect(sw).toContain('"/lib/appSync.js"');
    expect(sw).toContain('SHELL_VERSION = "v303"');
  });
});
