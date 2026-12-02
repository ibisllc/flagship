import { describe, expect, it } from "vitest";
import type { FetchLike } from "@flagship/protocol";
import { buildCustomDomainDnsHttp, CUSTOM_DOMAIN_CLOUDFLARE_PATH } from "../src/customDomainDnsHttp.js";

const TOKEN = "t".repeat(40);
const input = { domain: "example.com", appTarget: "notes.alice.flagship.services", apexMode: "forward" as const, relayAddresses: { ipv4: [], ipv6: [] } };

/** A tiny Cloudflare: one zone, records kept in memory. */
function fakeCloudflare() {
  const records: Array<{ id: string; type: string; name: string; content: string; proxied: boolean }> = [];
  const calls: string[] = [];
  const fetch: FetchLike = async (url, init) => {
    calls.push(`${init.method} ${url.replace("https://api.cloudflare.com/client/v4", "")}`);
    if (init.headers.authorization !== `Bearer ${TOKEN}`) return { ok: false, status: 403, json: async () => ({ success: false, errors: [{ message: "bad token" }] }) };
    const u = new URL(url);
    const ok = (result: unknown) => ({ ok: true, status: 200, json: async () => ({ success: true, errors: [], result, result_info: { page: 1, total_pages: 1 } }) });
    if (u.pathname.endsWith("/zones")) return ok(u.searchParams.get("name") === "example.com" ? [{ id: "z1", name: "example.com" }] : []);
    if (init.method === "GET") return ok(records.filter((r) => r.name === u.searchParams.get("name")));
    if (init.method === "POST") {
      const b = JSON.parse(init.body!);
      const r = { id: `r${records.length + 1}`, type: b.type, name: b.name, content: b.content, proxied: b.proxied };
      records.push(r);
      return ok(r);
    }
    return { ok: false, status: 405, json: async () => ({ success: false, errors: [{ message: "no" }] }) };
  };
  return { fetch, records, calls };
}
const req = (body: unknown) => ({ method: "POST", path: CUSTOM_DOMAIN_CLOUDFLARE_PATH, headers: {}, body: Buffer.from(JSON.stringify(body)) });

describe("custom domain DNS on Cloudflare from the owner's server", () => {
  it("previews, then applies exactly the diff the owner saw", async () => {
    const cf = fakeCloudflare();
    const h = buildCustomDomainDnsHttp({ accountZone: "alice.flagship.services", fetch: cf.fetch });
    const p = await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "preview", input, token: TOKEN }), { companion: false });
    expect(p!.status).toBe(200);
    const pv = JSON.parse(String(p!.body));
    expect(pv.diff.create.map((r: { name: string; type: string }) => `${r.type} ${r.name}`)).toContain("CNAME www.example.com");
    expect(cf.records).toHaveLength(0);
    const a = await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "apply", input, token: TOKEN, diffSha256: pv.diffSha256 }), { companion: false });
    expect(a!.status).toBe(200);
    expect(cf.records.find((r) => r.name === "www.example.com")).toMatchObject({ type: "CNAME", content: "notes.alice.flagship.services", proxied: false });
  });
  it("refuses to apply when the records changed since the preview", async () => {
    const cf = fakeCloudflare();
    const h = buildCustomDomainDnsHttp({ accountZone: "alice.flagship.services", fetch: cf.fetch });
    const r = await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "apply", input, token: TOKEN, diffSha256: "0".repeat(64) }), { companion: false });
    expect(r!.status).toBe(409);
    expect(cf.records).toHaveLength(0);
  });
  it("refuses another account's target, a companion session, and a malformed token, before calling Cloudflare", async () => {
    const cf = fakeCloudflare();
    const h = buildCustomDomainDnsHttp({ accountZone: "alice.flagship.services", fetch: cf.fetch });
    const bad = [
      await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "preview", input: { ...input, appTarget: "notes.bob.flagship.services" }, token: TOKEN }), { companion: false }),
      await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "preview", input, token: TOKEN }), { companion: true }),
      await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "preview", input, token: "x y" }), { companion: false }),
    ];
    expect(bad.map((r) => r!.status)).toEqual([403, 403, 400]);
    expect(cf.calls).toHaveLength(0);
  });
  it("passes Cloudflare's refusal back without the token", async () => {
    const cf = fakeCloudflare();
    const h = buildCustomDomainDnsHttp({ accountZone: "alice.flagship.services", fetch: cf.fetch });
    const r = await h.handle(CUSTOM_DOMAIN_CLOUDFLARE_PATH, "POST", req({ step: "preview", input, token: "w".repeat(40) }), { companion: false });
    expect(r!.status).toBe(502);
    expect(String(r!.body)).not.toContain("w".repeat(40));
  });
});
