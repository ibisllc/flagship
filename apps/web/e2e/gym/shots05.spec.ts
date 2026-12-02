/**
 * 0.5 UI review (docs/runbooks/0.5-plan.md step E): the webapp screens 0.5 changed, one PNG per state, in the
 * language `SHOTS05_LANG` names, into `SHOTS05_DIR`. No backend: the gym's static server and one route router.
 * Run with playwright.shots05.config.ts; skipped without SHOTS05_DIR.
 */

import { test, expect, type Page } from "@playwright/test";
import { HOME, OFFICE, PASSPHRASE, USER, livePod, mock, seedSession, type Mock } from "./gymKit.js";
import { join } from "node:path";

const DIR = process.env.SHOTS05_DIR ?? "";
const LANG = process.env.SHOTS05_LANG ?? "en";
const LOCALE: Record<string, string> = { en: "en-US", fr: "fr-FR", ja: "ja-JP", de: "de-DE", es: "es-ES", "pt-BR": "pt-BR", "zh-Hans": "zh-CN" };

test.use({ viewport: { width: 430, height: 932 }, locale: LOCALE[LANG] ?? LANG });
test.skip(!DIR, "Set SHOTS05_DIR to capture.");

const SERVICE_ID = "smoketest--notes";
const NOW = Date.now();
const box = (host: string, path: string) => (u: URL) => u.host === host && u.pathname === path;

const PLAN_BLOCKED = "Live sync is part of Pro (one app) and Pro Max (every app).";
const SHARED_DB_BLOCKED = "This app keeps its data in the server's shared database: give it its own database first.";
const RELAY_DOWN_DETAIL =
  "At its last start-up the private relay did not answer, so this server asked Flagship to unlock it directly: " +
  "flagshipserver.com saw this server's address. The server started normally. If this keeps happening, check the " +
  "private relay's status or change the server's proxy.";

async function snap(page: Page, name: string, locator?: ReturnType<Page["locator"]>): Promise<void> {
  await page.waitForTimeout(600);
  if (locator) {
    await locator.evaluate((el) => {
      (el as HTMLElement).style.scrollMarginTop = "88px";
      el.scrollIntoView({ block: "start" });
    });
  }
  await page.waitForTimeout(300);
  await page.screenshot({ path: join(DIR, `${name}.png`) });
}

/** Create and unlock an account by ids only (every label is translated), then seed it. */
async function signIn(page: Page, servers: string[]): Promise<void> {
  await page.goto("/index.html");
  await expect(page.locator("#view-bootstrap")).toBeVisible();
  await page.click("#bootstrap-create");
  await page.fill(".modal-input", PASSPHRASE);
  await page.click("[data-modal-ok]");
  await page.waitForTimeout(400);
  await page.fill(".modal-input", PASSPHRASE);
  await page.click("[data-modal-ok]");
  await expect(page.locator("#toast")).toBeVisible({ timeout: 30_000 });
  await page.goto("/index.html?view=home");
  await expect(page.locator("#view-unlock")).toBeVisible({ timeout: 15_000 });
  await page.fill("#unlock-passphrase", PASSPHRASE);
  await page.click("#unlock-go");
  await expect(page.locator("#view-home")).toBeVisible({ timeout: 30_000 });
  await page.waitForTimeout(2_000);
  await seedSession(page, { kind: "admin", servers });
}

/** A passphrase prompt to sign, if the page asks for one. */
async function passIfAsked(page: Page): Promise<void> {
  const input = page.locator(".modal-input");
  if (await input.isVisible({ timeout: 3_000 }).catch(() => false)) {
    await input.fill(PASSPHRASE);
    await page.click("[data-modal-ok]");
  }
}

function appDetail() {
  return {
    app: { serviceId: SERVICE_ID, slug: "notes", creator: USER, summary: "Shared notes for the house", status: "running", version: "1.2.0", urlLabel: "notes", url: `https://notes.${HOME}` },
    manifest: { name: "notes", runtime: { base: "node-24" } },
    dataLayerInstances: [],
    members: [],
    editable: false,
  };
}

function appRoutes(m: Mock, sync: () => Record<string, Record<string, unknown> | null>): void {
  m.get("/api/users/smoketest/pods", { pods: [livePod(HOME), livePod(OFFICE)] });
  m.get(box(HOME, `/api/screens/app-detail/${SERVICE_ID}`), appDetail());
  for (const host of [HOME, OFFICE]) {
    m.get(box(host, "/api/screens/apps-list"), { apps: [{ serviceId: SERVICE_ID, slug: "notes", status: "running" }] });
    m.get(box(host, `/api/screens/app-sync/status/${SERVICE_ID}`), () => {
      const v = sync()[host];
      return v ? { json: v } : { status: 404, json: { error: "not synced" } };
    });
  }
  m.get("/api/services/endpoints", { passthroughIPv4: "149.248.216.86", passthroughIPv6: "2a09:8280:1::110:d2b6:0" });
}

async function openApp(page: Page): Promise<void> {
  await page.evaluate(async (id) => {
    const { enterServiceDetail } = await import("/views/service-detail.js");
    await enterServiceDetail(id);
  }, SERVICE_ID);
  await expect(page.locator("#view-service-detail")).toBeVisible({ timeout: 10_000 });
}

function view(host: string, o: Record<string, unknown>): Record<string, unknown> {
  return { serviceId: SERVICE_ID, members: [host === HOME ? OFFICE : HOME], term: 2, changedAt: NOW - 600_000, ...o };
}

test("shots05 live sync states", async ({ page }) => {
  await signIn(page, [HOME, OFFICE]);
  let state = "off";
  const m = await mock(page);
  appRoutes(m, () => {
    switch (state) {
      case "master":
      case "app":
        return {
          [HOME]: view(HOME, { on: true, source: state === "app" ? "app" : "owner", orderIssuedAt: state === "app" ? 0 : NOW - 3_600_000, role: "primary", primary: HOME, cloned: true }),
          [OFFICE]: view(OFFICE, { on: true, source: state === "app" ? "app" : "owner", orderIssuedAt: state === "app" ? 0 : NOW - 3_600_000, role: "standby", primary: HOME, cloned: true }),
        };
      case "plan":
      case "shared-db": {
        const blocked = state === "plan" ? PLAN_BLOCKED : SHARED_DB_BLOCKED;
        return {
          [HOME]: view(HOME, { on: false, source: "owner", blocked, orderIssuedAt: NOW - 600_000, role: "off" }),
          [OFFICE]: view(OFFICE, { on: false, source: "owner", blocked, orderIssuedAt: NOW - 600_000, role: "off" }),
        };
      }
      default:
        return { [HOME]: null, [OFFICE]: null };
    }
  });
  const shots: Array<[string, string]> = [
    ["off", "sync-off"],
    ["master", "sync-on-master-with-live-copy"],
    ["plan", "sync-held-by-plan"],
    ["shared-db", "sync-held-by-shared-database"],
    ["app", "sync-turned-on-by-app-definition"],
  ];
  for (const [s, name] of shots) {
    state = s;
    await openApp(page);
    const card = page.locator("#sd-sync-card");
    await expect(card.locator("[data-sync-switch]")).toBeVisible({ timeout: 15_000 });
    if (s === "master" || s === "app") await expect(card.locator("[data-sync-servers]")).toBeVisible({ timeout: 10_000 });
    if (s === "plan" || s === "shared-db") await expect(card.locator("[data-sync-blocked]")).toBeVisible({ timeout: 10_000 });
    await snap(page, name, page.locator("#sd-sync-title"));
  }
});

test("shots05 custom domain wizard", async ({ page }) => {
  await signIn(page, [HOME, OFFICE]);
  const m = await mock(page);
  appRoutes(m, () => ({ [HOME]: null, [OFFICE]: null }));
  m.post(`/api/users/smoketest/apps/${SERVICE_ID}/custom-domain/domain-connect`, {
    provider: "Cloudflare",
    applyUrl: "https://domainconnect.example/v2/domainTemplates/providers/flagshipserver.com/services/app/apply",
  });
  m.post(`/api/users/smoketest/apps/${SERVICE_ID}/custom-domain`, { ok: true });
  await openApp(page);
  const input = page.locator("#sd-cd-input");
  await expect(input).toBeVisible({ timeout: 15_000 });
  await input.fill("example.com");
  await page.click("#sd-cd-plan");
  await expect(page.locator("[data-dns-record]").first()).toBeVisible({ timeout: 15_000 });
  await snap(page, "custom-domain-records", input);
  await page.click("#sd-cd-add");
  await passIfAsked(page);
  await expect(page.locator("#sd-cd-dc")).toBeVisible({ timeout: 20_000 });
  await page.locator("#sd-cd-dc").evaluate((el) => el.scrollIntoView({ block: "center" }));
  await snap(page, "custom-domain-set-it-up-at-cloudflare");
});

/** A box key made in the page, and its signed request that came without the private relay. */
async function relayDownRequest(page: Page, fqdn: string, purpose: string) {
  return page.evaluate(async ({ fqdn, purpose }) => {
    const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const stk = hex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)));
    const nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
    const issuedAt = Date.now();
    const canonical = new TextEncoder().encode(["flagship/secret-request/v1", fqdn, stk, purpose, nonce, issuedAt].join("|"));
    const sig = hex(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, canonical)));
    return {
      stk,
      request: {
        serverDomain: fqdn, stkPub: stk, purpose, requestNonceHex: nonce, requestSignature: sig, issuedAt,
        deviceInfo: { ip: "203.0.113.7", region: "fsn1", os: "Debian 13", privateRelay: "unavailable" },
      },
    };
  }, { fqdn, purpose });
}

test("shots05 boot approval with the private relay down", async ({ page }) => {
  await signIn(page, [HOME]);
  const r = await relayDownRequest(page, HOME, "entitlement");
  const m = await mock(page);
  m.get("/api/users/smoketest/pods", {
    pods: [{
      serverDomain: HOME, identityPubKey: r.stk, registeredAt: Date.now() - 600_000,
      pendingRequests: [{ id: r.request.requestNonceHex, type: r.request.purpose, issuedAt: r.request.issuedAt, expiresAt: r.request.issuedAt + 600_000 }],
    }],
  });
  m.post("/api/secret-requests", { requests: [r.request] });
  await page.evaluate(async () => (await import("/views/boot-approval.js")).enterBootApproval());
  await expect(page.locator("#view-activity")).toBeVisible({ timeout: 10_000 });
  const warn = page.locator("[data-private-relay-down]");
  await expect(warn).toBeVisible({ timeout: 15_000 });
  await warn.evaluate((el) => el.closest("[data-boot-request-id]")?.scrollIntoView({ block: "center" }));
  await snap(page, "boot-approval-private-relay-down");
});

test("shots05 activity started without the private relay", async ({ page }) => {
  await signIn(page, [HOME]);
  const m = await mock(page);
  m.get("/api/users/smoketest/pods", { pods: [livePod(HOME)] });
  m.get(box(HOME, "/api/screens/activity"), {
    entries: [
      { ts: NOW - 20 * 60_000, kind: "server.boot.private-relay-down", ok: false, detail: RELAY_DOWN_DETAIL },
      { ts: NOW - 3_600_000, kind: "server.backup.created", ok: true, detail: "2 apps, 41 MB" },
    ],
  });
  m.get(/\/api\/users\/smoketest\/audit/, { events: [] });
  m.post("/api/secret-requests", { requests: [] });
  await page.click('[data-tab-target="activity"]');
  await expect(page.locator("#view-activity")).toBeVisible();
  const feed = page.locator("#activity-feed");
  await expect(feed.locator(".card").first()).toBeVisible({ timeout: 15_000 });
  await page.waitForTimeout(1_500);
  await snap(page, "activity-started-without-private-relay", feed);
});

test("shots05 business plan below three seats", async ({ page }) => {
  await signIn(page, [HOME]);
  const orgId = "0f".repeat(16);
  const m = await mock(page);
  m.get("/api/users/smoketest/pods", { pods: [livePod(HOME)] });
  for (const [status, name] of [["trial", "plan-business-2-people-trial"], ["paid", "plan-business-2-people-paid"]] as const) {
    m.first("GET", `/api/orgs/${orgId}/plan`, {
      status,
      seatLimit: status === "trial" ? 10 : 3,
      paidSeats: status === "trial" ? 0 : 3,
      paidUntil: status === "trial" ? 0 : NOW + 20 * 86_400_000,
      trialEndsAt: status === "trial" ? NOW + 12 * 86_400_000 : NOW - 40 * 86_400_000,
      coveredUntil: status === "trial" ? NOW + 12 * 86_400_000 : NOW + 20 * 86_400_000,
      liveSeats: 2,
    });
    await page.click('[data-tab-target="settings"]');
    await page.waitForTimeout(800);
    await page.evaluate(async (orgId) => {
      const { renderOrgPlan } = await import("/views/orgPlan.js");
      const views = [...document.querySelectorAll<HTMLElement>('[id^="view-"]')].filter((e) => e.offsetParent !== null);
      const view = views[0] ?? document.body;
      document.querySelector("#shots05-org")?.remove();
      const card = document.createElement("div");
      card.id = "shots05-org";
      card.className = "card";
      view.prepend(card);
      card.scrollIntoView({ block: "start" });
      await renderOrgPlan({ orgId, seatId: "s1" }, null, card, { isOrgAdmin: false, refresh: () => {} });
    }, orgId);
    await expect(page.locator("#shots05-org [data-org-plan-status]")).toBeVisible({ timeout: 10_000 });
    await snap(page, name, page.locator("#shots05-org"));
  }
});
