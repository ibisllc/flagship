// The custom-domain wizard's DNS step (docs/app-sync-and-failover.md §6, §6a) on the webapp: the bundled protocol
// dnsPlan (vendor/flagship-dns, rebuilt from this tree) against the shared vectors, the wizard's plan for what the
// owner typed, the records to copy, the relay's addresses from .com, and that no Cloudflare token or API call ever
// leaves the page (Cloudflare's API answers no browser preflight; the shell's CSP allows only Flagship's hosts).

import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/dns-plan/vectors.json"), "utf8"));
const WEBAPP = resolve(__dirname, "..", "public", "webapp");
const load = (rel: string) => import(pathToFileURL(resolve(WEBAPP, rel)).href);
const source = (rel: string) => readFileSync(resolve(WEBAPP, rel), "utf8");

const TARGET = "notes.plucky-avocet.flagship.services";
const RELAY = { ipv4: ["149.248.216.86"], ipv6: ["2a09:8280:1::110:d2b6:0"] };

describe("dns-plan — the shared vectors through the bundled protocol", () => {
  it("the bundle is built from this tree (vendor/flagship-dns/dns.js)", () => {
    expect(() => execFileSync(process.execPath, [resolve(__dirname, "../../../scripts/build-webapp-dns-vendor.mjs"), "--check"], { stdio: "pipe" })).not.toThrow();
  });

  it("every plan and every diff", async () => {
    const dns = await load("vendor/flagship-dns/dns.js");
    expect(V.plans.length).toBeGreaterThan(0);
    for (const c of V.plans) expect(dns.dnsPlan(c.input), c.name).toEqual(c.result);
    for (const c of V.diffs) expect(dns.dnsDiff(c.plan, c.existing), c.name).toEqual(c.result);
  });
});

describe("the wizard's plan", () => {
  it("takes the bare domain or its www name, and binds www.<domain>", async () => {
    const w = await load("lib/customDomainDns.js");
    for (const input of ["example.com", "www.example.com", "https://www.Example.com/path", " example.com. "]) {
      const r = w.planCustomDomain({ input, appTarget: TARGET, apexMode: "relay", relay: RELAY });
      expect(r.ok, input).toBe(true);
      expect(r.orderFqdn).toBe("www.example.com");
      expect(r.plan.records).toEqual([
        { type: "CNAME", name: "www.example.com", content: TARGET },
        { type: "A", name: "example.com", content: "149.248.216.86" },
        { type: "AAAA", name: "example.com", content: "2a09:8280:1::110:d2b6:0" },
      ]);
    }
    const fwd = w.planCustomDomain({ input: "example.com", appTarget: TARGET, apexMode: "forward", relay: RELAY });
    expect(fwd.plan.records).toEqual([{ type: "CNAME", name: "www.example.com", content: TARGET }]);
  });

  it("an IDN is planned in punycode", async () => {
    const w = await load("lib/customDomainDns.js");
    const r = w.planCustomDomain({ input: "bücher.de", appTarget: TARGET, apexMode: "forward", relay: RELAY });
    expect(r.plan.www).toBe("www.xn--bcher-kva.de");
  });

  it("says why a domain can't be used, in the owner's words", async () => {
    const w = await load("lib/customDomainDns.js");
    const msg = (input: string, extra: Record<string, unknown> = {}) =>
      w.planCustomDomain({ input, appTarget: TARGET, apexMode: "forward", relay: RELAY, ...extra }).message;
    expect(msg("co.uk")).toBe(w.planProblemMessage("domain-public-suffix"));
    expect(msg("app.flagship.services")).toBe(w.planProblemMessage("domain-own-zone"));
    expect(msg("not a domain")).toBe(w.planProblemMessage("domain-invalid"));
    expect(msg("example.com", { appTarget: "" })).toBe(w.planProblemMessage("target-invalid"));
    expect(msg("example.com", { apexMode: "relay", relay: { ipv4: [], ipv6: [] } })).toBe(w.planProblemMessage("relay-addresses-missing"));
    expect(w.planCustomDomain({ input: "", appTarget: TARGET, apexMode: "forward", relay: RELAY })).toEqual({ ok: false, message: "" });
  });

  it("the app's main name is <label>.<user>.<apex>", async () => {
    const w = await load("lib/customDomainDns.js");
    expect(w.appMainName("Notes", "plucky-avocet", "flagship.services")).toBe(TARGET);
    expect(w.appMainName("", "plucky-avocet", "flagship.services")).toBe("");
  });

  it("reads the relay's addresses from .com's endpoints, and none on a failure", async () => {
    const w = await load("lib/customDomainDns.js");
    expect(w.relayAddressesFrom({ passthroughIPv4: "149.248.216.86", passthroughIPv6: null })).toEqual({ ipv4: ["149.248.216.86"], ipv6: [] });
    const urls: string[] = [];
    const ok = await w.fetchRelayAddresses({
      comBase: "https://flagshipserver.com",
      fetch: async (u: string) => {
        urls.push(u);
        return { ok: true, json: async () => ({ passthroughIPv4: RELAY.ipv4[0], passthroughIPv6: RELAY.ipv6[0] }) };
      },
    });
    expect(urls).toEqual(["https://flagshipserver.com/api/services/endpoints"]);
    expect(ok).toEqual(RELAY);
    const down = await w.fetchRelayAddresses({ comBase: "x", fetch: async () => { throw new Error("offline"); } });
    expect(down).toEqual({ ipv4: [], ipv6: [] });
  });
});

describe("the records to copy", () => {
  it("each record with its name as DNS hosts ask for it, its value and a copy button", async () => {
    const w = await load("lib/customDomainDns.js");
    const { plan } = w.planCustomDomain({ input: "example.com", appTarget: TARGET, apexMode: "relay", relay: RELAY });
    const html = w.recordsHtml(plan);
    expect(html).toContain('data-dns-record="CNAME www.example.com"');
    expect(html).toContain('<span class="dns-name mono" title="www.example.com">www</span>');
    expect(html).toContain('<span class="dns-name mono" title="example.com">@</span>');
    expect(html).toContain(`data-copy="${TARGET}"`);
    expect(html).toContain(w.CLOUDFLARE_NOTE);
    expect(w.recordsText(plan)).toBe(
      `www.example.com. CNAME ${TARGET}.\nexample.com. A 149.248.216.86\nexample.com. AAAA 2a09:8280:1::110:d2b6:0`,
    );
    expect(w.relativeName("deep.www.example.com", "example.com")).toBe("deep.www");
  });

  it("the bare domain's two ways, relay off when its addresses are unknown", async () => {
    const w = await load("lib/customDomainDns.js");
    expect(w.apexModeHtml("relay")).toMatch(/value="relay" data-cd-apex checked/);
    expect(w.apexModeHtml("forward", { relayAvailable: false })).toMatch(/value="relay" data-cd-apex disabled/);
  });

  it("Buy a domain only links out to registrars", async () => {
    const w = await load("lib/customDomainDns.js");
    const html = w.buyDomainHtml();
    for (const r of w.REGISTRARS) {
      expect(r.url.startsWith("https://")).toBe(true);
      expect(html).toContain(`href="${r.url}" target="_blank" rel="noopener noreferrer"`);
    }
  });
});

describe("no DNS token ever leaves the page", () => {
  function jsFiles(dir: string, out: string[] = []): string[] {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) jsFiles(p, out);
      else if (name.endsWith(".js")) out.push(p);
    }
    return out;
  }

  it("the webapp never calls a DNS host's API and stores no token", () => {
    for (const f of jsFiles(WEBAPP)) expect(readFileSync(f, "utf8"), f).not.toContain("api.cloudflare.com");
    const page = source("views/service-detail.js") + source("lib/customDomainDns.js");
    // The token is read from a password field and sent only to the owner's own server, never kept.
    expect(page).not.toMatch(/(localStorage|sessionStorage|indexedDB)[^\n]*token/i);
    expect(source("lib/customDomainDns.js")).toContain('type="password" autocomplete="off"');
  });

  it("the owner's server makes the Cloudflare calls: preview, then apply exactly what was shown", async () => {
    const w = await load("lib/customDomainDns.js");
    const sent: Array<{ path: string; body: any }> = [];
    const client = { fetch: async (path: string, init: { body: string }) => (sent.push({ path, body: JSON.parse(init.body) }), { diff: { create: [], update: [], conflict: [] }, diffSha256: "d" }) };
    const args = { domain: "example.com", appTarget: TARGET, apexMode: "forward", relay: RELAY, token: "t".repeat(40) };
    await w.cloudflareStep(client, "preview", args);
    await w.cloudflareStep(client, "apply", { ...args, diffSha256: "d" });
    expect(sent.map((x) => x.path)).toEqual([w.CLOUDFLARE_PATH, w.CLOUDFLARE_PATH]);
    expect(sent[0]!.body).toMatchObject({ step: "preview", input: { domain: "example.com", appTarget: TARGET } });
    expect(sent[1]!.body).toMatchObject({ step: "apply", diffSha256: "d" });
    const cname = { type: "CNAME", name: "www.example.com", content: TARGET };
    expect(w.cloudflareDiffHtml({ create: [cname], update: [], conflict: [] })).toContain('id="sd-cd-cf-apply"');
    expect(w.cloudflareDiffHtml({ create: [cname], update: [], conflict: [{ record: cname, reason: "different" }] })).not.toContain("sd-cd-cf-apply");
    expect(w.cloudflareDiffHtml({ create: [], update: [], conflict: [] })).toContain("data-cf-nothing");
  });

  it("the page wires the wizard and the shell precaches it at v298", () => {
    const page = source("views/service-detail.js");
    expect(page).toContain("planCustomDomain({ input: cdWizard.input, appTarget: cdAppTarget()");
    expect(page).toContain("await bindCustomDomain(fqdn);");
    expect(page).toContain("buyDomainHtml()");
    const sw = source("service-worker.js");
    expect(sw).toContain('"/lib/customDomainDns.js"');
    expect(sw).toContain('"/vendor/flagship-dns/dns.js"');
    expect(sw).toContain('SHELL_VERSION = "v298"');
  });
});
