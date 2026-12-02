// Keep running if a server goes down (docs/app-sync-and-failover.md) on the webapp: the flagship/app-sync/v1 order
// against the shared vectors, signed with the sensitive-order key and sent to every server it names; each server's
// refusal in the owner's words; each server's own status; the draft the app page edits; the section's HTML (the
// manifest's request, the two-server floor, read-only devices); and the page and shell wiring.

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
  enabled: true,
  servers: [HOME, CABIN],
  orderIssuedAt: NOW,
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
    expect(() => canonicalAppSyncBytes({ ...ok, servers: Array.from({ length: 9 }, (_, i) => `s${i}.alice.flagship.services`) })).toThrow(/2 to 8/);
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
  it("signs once and posts the same body to every server it names, main server first", async () => {
    const s = await loadSync();
    const { calls, clientFor } = fakeBoxes({ [HOME]: () => view({ role: "primary" }), [CABIN]: () => view() });
    const out = await s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN], umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    expect(calls.map((c) => [c.fqdn, c.path, c.init.method])).toEqual([
      [HOME, "/api/screens/app-sync/order", "POST"],
      [CABIN, "/api/screens/app-sync/order", "POST"],
    ]);
    expect(calls[0]!.init.body).toBe(calls[1]!.init.body);
    const body = JSON.parse(calls[0]!.init.body!);
    expect(body.order).toEqual(VECTORS.vectors[0].order);
    expect(body.signature).toBe(VECTORS.vectors[0].signatureHex);
    expect(out.results.map((r: { ok: boolean }) => r.ok)).toEqual([true, true]);
    expect(s.resultsSummary(out.results)).toEqual({ message: "Accepted by home, cabin.", errors: [] });
  });

  it("turning off sends enabled:false to the same servers", async () => {
    const s = await loadSync();
    const { calls, clientFor } = fakeBoxes({ [HOME]: () => view({ enabled: false, role: "off" }), [CABIN]: () => view({ enabled: false, role: "off" }) });
    const next = s.draftOrder({ on: false, servers: [], primary: "" }, { enabled: true, servers: [CABIN, HOME], issuedAt: NOW });
    expect(next).toEqual({ enabled: false, servers: [CABIN, HOME] });
    await s.sendAppSyncOrder({ serviceId: "alice--notes", ...next, umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    const body = JSON.parse(calls[0]!.init.body!);
    expect(body.order).toMatchObject({ enabled: false, servers: [CABIN, HOME] });
    expect(calls.map((c) => c.fqdn).sort()).toEqual([CABIN, HOME].sort());
  });

  it("reports each refusal in the owner's words", async () => {
    const s = await loadSync();
    const { clientFor } = fakeBoxes({
      [HOME]: () => {
        throw err(402, { error: "Live sync is part of Pro (one app) and Pro Max (every app).", code: "sync-plan" });
      },
      [CABIN]: () => {
        throw err(409, { error: "x", code: "sync-needs-own-database" });
      },
      [VPS]: () => {
        throw err(404, { error: "not found" });
      },
    });
    const out = await s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN, VPS, "attic.alice.flagship.services"], umk: new Uint8Array(32), signWithIrk: signWithSeed, clientFor, now: () => NOW });
    expect(out.results.map((r: { error: string }) => r.error)).toEqual([s.SYNC_PLAN_REFUSED, s.SYNC_OWN_DATABASE, s.SYNC_NEEDS_UPDATE, s.SYNC_NOT_PAIRED]);
    const sum = s.resultsSummary(out.results);
    expect(sum.message).toBe("");
    expect(sum.errors[0]).toBe(`home: ${s.SYNC_PLAN_REFUSED}`);
    expect(s.syncRefusalMessage(err(409, { error: "a newer order is already in place" }))).toBe("a newer order is already in place");
  });

  it("refuses to sign while the webapp is locked", async () => {
    const s = await loadSync();
    await expect(s.sendAppSyncOrder({ serviceId: "alice--notes", enabled: true, servers: [HOME, CABIN], umk: null, signWithIrk: signWithSeed })).rejects.toThrow(/unlock/);
  });
});

describe("each server's own status", () => {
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
    expect(calls[0]!.path).toBe("/api/screens/app-sync/status/alice--notes");
    expect(calls.some((c) => c.fqdn === "attic.alice.flagship.services")).toBe(false);
  });

  it("the order in force is the newest any server holds", async () => {
    const s = await loadSync();
    const rows = [
      { fqdn: HOME, state: "synced", view: view({ orderIssuedAt: 1, servers: [HOME, CABIN] }) },
      { fqdn: CABIN, state: "synced", view: view({ orderIssuedAt: 2, servers: [CABIN, HOME], enabled: false }) },
      { fqdn: VPS, state: "unknown", view: null },
    ];
    expect(s.currentSyncOrder(rows)).toEqual({ enabled: false, servers: [CABIN, HOME], issuedAt: 2 });
    expect(s.currentSyncOrder([])).toEqual({ enabled: false, servers: [], issuedAt: 0 });
  });

  it("labels each role: Serving, Live copy, Copying…, Handing over…", async () => {
    const s = await loadSync();
    const label = (v: Record<string, unknown>) => s.syncRoleLabel({ state: "synced", view: v }).label;
    expect(label(view({ role: "primary" }))).toBe("Serving");
    expect(label(view({ role: "standby", cloned: true }))).toBe("Live copy");
    expect(label(view({ role: "standby", cloned: false }))).toBe("Copying…");
    expect(label(view({ role: "cloning" }))).toBe("Copying…");
    expect(label(view({ role: "demoting" }))).toBe("Handing over…");
    expect(label(view({ enabled: false, role: "off" }))).toBe("Off");
    expect(s.syncRoleLabel({ state: "unknown", view: null }).label).toBe("Can't reach");
    expect(s.syncRoleLabel({ state: "needs-update", view: null }).label).toBe("Needs an update");
  });
});

describe("the draft the page edits", () => {
  it("the main server is the one serving the app now (its canonical address), else the current one", async () => {
    const s = await loadSync();
    expect(s.servedFrom(`https://notes.${CABIN}`, [HOME, CABIN], HOME)).toBe(CABIN);
    expect(s.servedFrom(`https://notes.${VPS}`, [HOME, CABIN], CABIN)).toBe(CABIN);
    expect(s.servedFrom(null, [HOME, CABIN], "elsewhere.alice.flagship.services")).toBe(HOME);
  });

  it("starts from the order in force, else every server the app is on with the serving one first", async () => {
    const s = await loadSync();
    const off = { enabled: false, servers: [], issuedAt: 0 };
    expect(s.initialDraft({ order: off, candidates: [HOME, CABIN, VPS], served: CABIN })).toEqual({ on: false, servers: [CABIN, HOME, VPS], primary: CABIN });
    const on = { enabled: true, servers: [VPS, HOME], issuedAt: NOW };
    expect(s.initialDraft({ order: on, candidates: [HOME, CABIN, VPS], served: CABIN })).toEqual({ on: true, servers: [VPS, HOME], primary: VPS });
  });

  it("sends only a change, with the main server first", async () => {
    const s = await loadSync();
    const off = { enabled: false, servers: [], issuedAt: 0 };
    expect(s.draftOrder({ on: true, servers: [HOME, CABIN], primary: CABIN }, off)).toEqual({ enabled: true, servers: [CABIN, HOME] });
    expect(s.draftOrder({ on: true, servers: [HOME], primary: HOME }, off)).toBeNull();
    expect(s.draftOrder({ on: false, servers: [HOME, CABIN], primary: HOME }, off)).toBeNull();
    const on = { enabled: true, servers: [HOME, CABIN], issuedAt: NOW };
    expect(s.draftOrder({ on: true, servers: [HOME, CABIN], primary: HOME }, on)).toBeNull();
    expect(s.draftOrder({ on: true, servers: [HOME, CABIN, VPS], primary: HOME }, on)).toEqual({ enabled: true, servers: [HOME, CABIN, VPS] });
  });
});

describe("the section", () => {
  const candidates = [
    { fqdn: HOME, name: "home" },
    { fqdn: CABIN, name: "cabin" },
  ];

  it("an app that asks for it gets the prompt, which leads to the switch", async () => {
    const s = await loadSync();
    const order = { enabled: false, servers: [], issuedAt: 0 };
    const draft = s.initialDraft({ order, candidates: [HOME, CABIN], served: HOME });
    const html = s.appSyncHtml({ requested: true, candidates, order, draft });
    expect(html).toContain(s.SYNC_REQUEST_TITLE);
    expect(html).toContain("data-sync-request-go");
    expect(html).toContain("data-sync-switch");
    expect(html).toContain(s.SYNC_PLAN_LINE);
    expect(s.appSyncHtml({ requested: false, candidates, order, draft })).not.toContain(s.SYNC_REQUEST_TITLE);
    expect(s.appSyncHtml({ requested: true, candidates, order: { enabled: true, servers: [HOME, CABIN], issuedAt: 1 }, draft: { ...draft, on: true } })).not.toContain(s.SYNC_REQUEST_TITLE);
  });

  it("switched on: the servers, the main server and Turn on", async () => {
    const s = await loadSync();
    const order = { enabled: false, servers: [], issuedAt: 0 };
    const html = s.appSyncHtml({ candidates, order, draft: { on: true, servers: [HOME, CABIN], primary: HOME } });
    expect(html).toContain(`data-sync-server="${HOME}"`);
    expect(html).toContain(`data-sync-server="${CABIN}"`);
    expect(html).toContain("data-sync-primary");
    expect(html).toContain(">Turn on<");
    expect(html).toContain(s.SYNC_MIRROR_NOTE);
  });

  it("on: each server's role, its last problem, and Turn off once switched off", async () => {
    const s = await loadSync();
    const order = { enabled: true, servers: [HOME, CABIN], issuedAt: NOW };
    const status = [
      { fqdn: HOME, name: "home", state: "synced", view: view({ role: "primary" }) },
      { fqdn: CABIN, name: "cabin", state: "synced", view: view({ cloned: false, lastError: "the primary refused pairing (409)" }) },
    ];
    const html = s.appSyncHtml({ candidates, status, order, draft: { on: true, servers: [HOME, CABIN], primary: HOME } });
    expect(html).toContain(">Serving<");
    expect(html).toContain(">Copying…<");
    expect(html).toContain("Last problem: the primary refused pairing (409)");
    expect(html).not.toContain("data-sync-apply");
    const off = s.appSyncHtml({ candidates, status, order, draft: { on: false, servers: [HOME, CABIN], primary: HOME } });
    expect(off).toContain(">Turn off<");
  });

  it("needs two servers, and only an admin device changes it", async () => {
    const s = await loadSync();
    const order = { enabled: false, servers: [], issuedAt: 0 };
    const one = s.appSyncHtml({ requested: true, candidates: [candidates[0]], order, draft: { on: false, servers: [HOME], primary: HOME } });
    expect(one).toContain(s.SYNC_NEEDS_TWO);
    expect(one).toMatch(/data-sync-switch[^>]*disabled/);
    expect(one).not.toContain("data-sync-request-go");
    const admin = s.appSyncHtml({ candidates, order, draft: { on: true, servers: [HOME, CABIN], primary: HOME }, adminOnly: true });
    expect(admin).toContain(s.SYNC_ADMIN_ONLY);
    expect(admin).not.toContain("data-sync-apply");
    expect(admin).toMatch(/data-sync-switch[^>]*disabled/);
    expect(s.appSyncHtml({ candidates, order, draft: { on: false, servers: [], primary: "" }, companion: true })).toContain(s.SYNC_COMPANION);
  });
});

describe("the app page and the shell", () => {
  it("the app page loads the section after Runs on and signs with sensitiveSigner", () => {
    const page = source("views/service-detail.js");
    expect(page).toContain('<div id="sd-sync"></div>');
    expect(page).toContain("void loadAppSync(app, state.rows);");
    expect(page).toContain("requested: state.app.syncRequested === true");
    expect(page).toMatch(/sendAppSyncOrder\(\{[^}]*signWithIrk: sensitiveSigner\(\)/);
  });

  it("the shell precaches the lib at v298", () => {
    const sw = source("service-worker.js");
    expect(sw).toContain('"/lib/appSync.js"');
    expect(sw).toContain('SHELL_VERSION = "v298"');
  });
});
