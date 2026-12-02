import { generateKeyPairSync, sign as nodeSign, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import { isPublicSuffix } from "@flagship/protocol";
import { dcApplyQuery, dcKeyTxtRecords, handleDomainConnect, parseDcSettings, parseDcTxt, type DomainConnectRouteDeps } from "../src/index.js";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signRs256 = async (d: Uint8Array) => new Uint8Array(nodeSign("sha256", d, privateKey));
const SETTINGS = { providerId: "cloudflare.com", providerName: "Cloudflare", urlSyncUX: "https://dash.cloudflare.com/domainconnect", urlAPI: "https://api.cloudflare.com/client/v4/dns/domainconnect" };

function deps(over: Partial<DomainConnectRouteDeps> = {}, seen: string[] = []): DomainConnectRouteDeps {
  return {
    customDomainOrders: { get: async (u, id) => (u === "alice" && id === "alice--notes" ? { fqdn: "www.shop.example.co.uk" } : undefined) },
    aliases: { get: async () => undefined } as never,
    servicesApex: "flagship.services",
    relay: { ipv4: "149.248.216.86", ipv6: "2a09:8280:1::110:d2b6:0" },
    signRs256,
    txt: async (name) => (seen.push(`txt ${name}`), name === "_domainconnect.example.co.uk" ? ['"api.cloudflare.com/client/v4/dns/domainconnect"'] : []),
    fetch: async (url) => {
      seen.push(`get ${url}`);
      if (url.endsWith("/v2/example.co.uk/settings")) return { ok: true, status: 200, json: async () => SETTINGS };
      if (url.endsWith("/v2/domainTemplates/providers/flagshipserver.com/services/app-domain")) return { ok: true, status: 200, json: async () => ({}) };
      return { ok: false, status: 404, json: async () => ({}) };
    },
    isPublicSuffix,
    ...over,
  };
}

describe("Domain Connect (no DNS token anywhere)", () => {
  it("finds the zone, signs exactly the query it sends, and puts sig last", async () => {
    const seen: string[] = [];
    const r = await handleDomainConnect(deps({}, seen), "alice", "alice--notes", { apex: "relay" });
    expect(r.status).toBe(200);
    const { provider, applyUrl } = r.body as { provider: string; applyUrl: string };
    expect(provider).toBe("Cloudflare");
    const u = new URL(applyUrl);
    expect(u.origin + u.pathname).toBe("https://dash.cloudflare.com/domainconnect/v2/domainTemplates/providers/flagshipserver.com/services/app-domain/apply");
    expect(u.searchParams.get("domain")).toBe("example.co.uk");
    expect(u.searchParams.get("host")).toBe("shop");
    expect(u.searchParams.get("groupId")).toBe("www,apex");
    expect(u.searchParams.get("target")).toMatch(/\.alice\.flagship\.services$/);
    const raw = applyUrl.split("?")[1]!;
    expect(raw.split("&").pop()!.startsWith("sig=")).toBe(true);
    const query = raw.slice(0, raw.indexOf("&key="));
    expect(verify("sha256", Buffer.from(query), publicKey, Buffer.from(u.searchParams.get("sig")!, "base64"))).toBe(true);
    // Never asked about the public suffix itself.
    expect(seen).not.toContain("txt _domainconnect.co.uk");
  });
  it("forward mode asks only for the www record", async () => {
    const r = await handleDomainConnect(deps(), "alice", "alice--notes", { apex: "forward" });
    expect(new URL((r.body as { applyUrl: string }).applyUrl).searchParams.get("groupId")).toBe("www");
  });
  it("signs only for the domain the account ordered for that app", async () => {
    expect((await handleDomainConnect(deps(), "alice", "alice--other", {})).status).toBe(404);
    expect((await handleDomainConnect(deps(), "bob", "alice--notes", {})).status).toBe(404);
  });
  it("says so when the DNS host doesn't speak it, hasn't taken the template, or no key is set", async () => {
    const none = await handleDomainConnect(deps({ txt: async () => [] }), "alice", "alice--notes", {});
    expect((none.body as { code: string }).code).toBe("no-domain-connect");
    const noTpl = await handleDomainConnect(deps({ fetch: async (url) => ({ ok: url.endsWith("/settings"), status: url.endsWith("/settings") ? 200 : 404, json: async () => SETTINGS }) }), "alice", "alice--notes", {});
    expect((noTpl.body as { code: string }).code).toBe("template-not-supported");
    expect((await handleDomainConnect(deps({ signRs256: null }), "alice", "alice--notes", {})).status).toBe(503);
  });
  it("parses only well-formed settings and TXT", () => {
    expect(parseDcSettings({ ...SETTINGS, urlSyncUX: "http://dash.example" })).toBeNull();
    expect(parseDcSettings({ ...SETTINGS, urlAPI: "https://x.example/?a=1" })).toBeNull();
    expect(parseDcTxt(['"api.cloudflare.com/client/v4/dns/domainconnect"'])).toBe("api.cloudflare.com/client/v4/dns/domainconnect");
    expect(parseDcTxt(["not a host"])).toBeNull();
    expect(dcApplyQuery({ zone: "a.com", host: "", groups: ["www"], target: "n.alice.flagship.services" })).toBe("domain=a.com&groupId=www&target=n.alice.flagship.services");
    expect(dcKeyTxtRecords("x".repeat(450))).toEqual([`p=1,a=RS256,d=${"x".repeat(200)}`, `p=2,a=RS256,d=${"x".repeat(200)}`, `p=3,a=RS256,d=${"x".repeat(50)}`]);
  });
});
