import { describe, expect, it } from "vitest";
import { CertManager } from "../src/certManager.js";
import { bareDomainRedirect, bareOfWww, CustomDomainServing } from "../src/customDomains.js";
import { customDomainApp } from "../src/runtime.js";
import { buildAlpnChallengeCert } from "../src/acme/alpnChallengeCert.js";

const HOME = "home.alice.flagship.services";
const CABIN = "cabin.alice.flagship.services";
const MAIN = "notes.alice.flagship.services";
const SID = "alice--notes";
const DAY = 86_400_000;

function setup(opts: { server?: string; confirmed?: boolean; fqdn?: string; failBare?: boolean } = {}) {
  let now = 1_700_000_000_000;
  const issued: string[][] = [];
  const saved = new Map<string, { certPem: string; privateKeyPem: string; notAfter: number }>();
  const certManager = new CertManager();
  const serving = new CustomDomainServing({
    serverFqdn: opts.server ?? HOME,
    apps: () => [{ serviceId: SID, label: "notes" }],
    readDomain: async (serviceId) => (serviceId === SID ? { fqdn: opts.fqdn ?? "www.example.com", confirmed: opts.confirmed ?? true } : null),
    issuer: {
      async issue(names) {
        issued.push(names);
        if (opts.failBare && names[0] === "example.com") throw new Error("validation failed");
        const pair = await buildAlpnChallengeCert("k", names[0]!);
        return { ...pair, notAfter: now + 90 * DAY };
      },
    },
    certManager,
    persistence: {
      put: (key, certPem, privateKeyPem, _names, notAfter) => void saved.set(key, { certPem, privateKeyPem, notAfter }),
      load: async (key) => saved.get(key) ?? null,
    },
    now: () => now,
    log: () => {},
  });
  return { serving, issued, saved, certManager, advance: (ms: number) => (now += ms) };
}

describe("CustomDomainServing", () => {
  it("maps www to the app and the bare domain to a redirect, only once confirmed", async () => {
    const pending = setup({ confirmed: false });
    await pending.serving.refresh();
    expect(pending.serving.appForSni("www.example.com")).toBeUndefined();
    expect(pending.serving.isCustomName("www.example.com")).toBe(false);

    const { serving } = setup();
    await serving.refresh();
    expect(serving.appForSni("WWW.example.com")).toBe(SID);
    expect(serving.appForSni("example.com")).toBeUndefined();
    expect(serving.bareRedirectTarget("example.com")).toBe("www.example.com");
    expect(serving.isCustomName("example.com")).toBe(true);
    expect(serving.isCustomName("notes.alice.flagship.services")).toBe(false);
    expect(serving.domains()[0]).toMatchObject({ mainName: MAIN, www: "www.example.com", bare: "example.com" });
  });

  it("issues only on the server holding the app's main name, for www and the bare domain", async () => {
    const { serving, issued, certManager, saved } = setup();
    await serving.refresh();
    await serving.tick();
    expect(issued).toEqual([]);
    serving.onDomainGranted({ fqdn: MAIN, ownerServerId: CABIN });
    await serving.tick();
    expect(issued).toEqual([]);
    serving.onDomainGranted({ fqdn: MAIN, ownerServerId: HOME });
    await serving.tick();
    expect(issued).toEqual([["www.example.com"], ["example.com"]]);
    expect(certManager.contextFor("www.example.com")).not.toBeNull();
    expect(certManager.contextFor("example.com")).not.toBeNull();
    expect([...saved.keys()]).toEqual(["custom:www.example.com", "custom:example.com"]);
    await serving.tick();
    expect(issued).toHaveLength(2);
  });

  it("backs off a bare domain that doesn't validate without holding up www", async () => {
    const { serving, issued, certManager, advance } = setup({ failBare: true });
    await serving.refresh();
    serving.onDomainGranted({ fqdn: MAIN, ownerServerId: HOME });
    await serving.tick();
    expect(certManager.contextFor("www.example.com")).not.toBeNull();
    expect(issued.filter((n) => n[0] === "example.com")).toHaveLength(1);
    await serving.tick();
    expect(issued.filter((n) => n[0] === "example.com")).toHaveLength(1);
    advance(61 * 60_000);
    await serving.tick();
    expect(issued.filter((n) => n[0] === "example.com")).toHaveLength(2);
    advance(61 * 60_000);
    await serving.tick();
    expect(issued.filter((n) => n[0] === "example.com")).toHaveLength(2);
  });

  it("a restarted server serves its saved certificate without issuing again", async () => {
    const first = setup();
    await first.serving.refresh();
    first.serving.onDomainGranted({ fqdn: MAIN, ownerServerId: HOME });
    await first.serving.tick();

    const cm = new CertManager();
    const issued: string[][] = [];
    const again = new CustomDomainServing({
      serverFqdn: HOME,
      apps: () => [{ serviceId: SID, label: "notes" }],
      readDomain: async () => ({ fqdn: "www.example.com", confirmed: true }),
      issuer: { issue: async (n) => { issued.push(n); throw new Error("no"); } },
      certManager: cm,
      persistence: { put: () => {}, load: async (k) => first.saved.get(k) ?? null },
      now: () => 1_700_000_000_000 + DAY,
      log: () => {},
    });
    await again.refresh();
    again.onDomainGranted({ fqdn: MAIN, ownerServerId: HOME });
    await again.tick();
    expect(cm.contextFor("www.example.com")).not.toBeNull();
    expect(issued).toEqual([]);
  });

  it("a non-www order routes its own name and has no bare domain", async () => {
    const { serving } = setup({ fqdn: "shop.example.com" });
    await serving.refresh();
    expect(serving.appForSni("shop.example.com")).toBe(SID);
    expect(serving.bareRedirectTarget("example.com")).toBeNull();
    expect(bareOfWww("shop.example.com")).toBeNull();
  });

  it("keeps what it had when .com can't be read, and forgets a removed domain (but still fences its name)", async () => {
    let answer: "ok" | "down" | "gone" = "ok";
    const serving = new CustomDomainServing({
      serverFqdn: HOME,
      apps: () => [{ serviceId: SID, label: "notes" }],
      readDomain: async () => {
        if (answer === "down") throw new Error("offline");
        return answer === "ok" ? { fqdn: "www.example.com", confirmed: true } : { fqdn: null };
      },
      issuer: null,
      certManager: new CertManager(),
      persistence: null,
      log: () => {},
    });
    await serving.refresh();
    answer = "down";
    await serving.refresh();
    expect(serving.appForSni("www.example.com")).toBe(SID);
    answer = "gone";
    await serving.refresh();
    expect(serving.appForSni("www.example.com")).toBeUndefined();
    expect(serving.isCustomName("www.example.com")).toBe(true);
  });
});

describe("bare domain redirect and app lookup", () => {
  it("308s to the same path on www", () => {
    expect(bareDomainRedirect("www.example.com", "/notes?id=3")).toMatchObject({
      status: 308,
      headers: { location: "https://www.example.com/notes?id=3" },
    });
    expect(bareDomainRedirect("www.example.com", "").headers?.location).toBe("https://www.example.com/");
  });

  it("customDomainApp resolves through the platform", () => {
    const app = { serviceId: SID } as never;
    const platform = { byServiceId: (id: string) => (id === SID ? app : undefined) };
    expect(customDomainApp("www.example.com", { appForSni: () => SID }, platform)).toBe(app);
    expect(customDomainApp("www.example.com", { appForSni: () => undefined }, platform)).toBeUndefined();
    expect(customDomainApp("www.example.com", null, platform)).toBeUndefined();
  });
});
