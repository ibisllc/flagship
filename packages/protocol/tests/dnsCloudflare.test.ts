import { describe, expect, it } from "vitest";
import {
  CloudflareDnsError,
  cloudflareApplyDiff,
  cloudflareDiffPlan,
  cloudflareFindZone,
  cloudflareListRecords,
  dnsPlan,
  type FetchLike,
} from "../src/index.js";

interface Call {
  method: string;
  url: string;
  auth: string | undefined;
  body: unknown;
}

function fakeFetch(answer: (c: Call) => { status?: number; body: unknown }): { fetch: FetchLike; calls: Call[] } {
  const calls: Call[] = [];
  const fetch: FetchLike = async (url, init) => {
    const c: Call = { method: init.method, url, auth: init.headers.authorization, body: init.body ? JSON.parse(init.body) : undefined };
    calls.push(c);
    const a = answer(c);
    const status = a.status ?? 200;
    return { ok: status >= 200 && status < 300, status, json: async () => a.body };
  };
  return { fetch, calls };
}

const ok = (result: unknown, extra: Record<string, unknown> = {}) => ({ body: { success: true, errors: [], result, ...extra } });
const BASE = "https://api.cloudflare.com/client/v4";

function relayPlan() {
  const r = dnsPlan({
    domain: "example.com",
    appTarget: "notes.plucky-avocet.flagship.services",
    relayAddresses: { ipv4: ["149.248.216.86"], ipv6: [] },
    apexMode: "relay",
    domainHasNoCaa: true,
  });
  if (!r.ok) throw new Error(r.problem);
  return r.plan;
}

describe("cloudflareFindZone", () => {
  it("finds the zone by name and sends the token to Cloudflare only", async () => {
    const f = fakeFetch(() => ok([{ id: "z1", name: "example.com" }]));
    expect(await cloudflareFindZone({ token: "t0k", fetch: f.fetch }, "example.com")).toEqual({ id: "z1", name: "example.com" });
    expect(f.calls).toEqual([{ method: "GET", url: `${BASE}/zones?name=example.com`, auth: "Bearer t0k", body: undefined }]);
  });

  it("walks up to the parent zone, never past a public suffix", async () => {
    const f = fakeFetch((c) => (c.url.endsWith("name=example.co.uk") ? ok([{ id: "z2", name: "example.co.uk" }]) : ok([])));
    expect(await cloudflareFindZone({ token: "t", fetch: f.fetch }, "shop.example.co.uk")).toEqual({ id: "z2", name: "example.co.uk" });
    expect(f.calls.map((c) => c.url)).toEqual([`${BASE}/zones?name=shop.example.co.uk`, `${BASE}/zones?name=example.co.uk`]);
    const g = fakeFetch(() => ok([]));
    await expect(cloudflareFindZone({ token: "t", fetch: g.fetch }, "example.co.uk")).rejects.toMatchObject({ code: "zone-not-found" });
    expect(g.calls.map((c) => c.url)).toEqual([`${BASE}/zones?name=example.co.uk`]);
  });

  it("stops with Cloudflare's own error text", async () => {
    const f = fakeFetch(() => ({ status: 403, body: { success: false, errors: [{ code: 9109, message: "Invalid access token" }] } }));
    const e = await cloudflareFindZone({ token: "bad", fetch: f.fetch }, "example.com").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(CloudflareDnsError);
    expect(e).toMatchObject({ code: "cloudflare", message: "9109: Invalid access token", status: 403 });
    expect(f.calls).toHaveLength(1);
  });

  it("treats a 200 without success as a failure", async () => {
    const f = fakeFetch(() => ({ body: { success: false, errors: [] } }));
    await expect(cloudflareFindZone({ token: "t", fetch: f.fetch }, "example.com")).rejects.toMatchObject({ code: "cloudflare", message: "HTTP 200" });
  });
});

describe("cloudflareListRecords", () => {
  it("lists each name, follows pages and reads CAA from data", async () => {
    const f = fakeFetch((c) => {
      if (c.url.includes("name=www.example.com")) {
        return ok([{ id: "r1", type: "CNAME", name: "www.example.com", content: "example.netlify.app", proxied: true }]);
      }
      if (c.url.endsWith("&page=1")) {
        return ok([{ id: "r2", type: "A", name: "example.com", content: "203.0.113.7", proxied: false }], { result_info: { total_pages: 2 } });
      }
      return ok([{ id: "r3", type: "CAA", name: "example.com", content: "", data: { flags: 0, tag: "issue", value: "letsencrypt.org" } }], {
        result_info: { total_pages: 2 },
      });
    });
    const recs = await cloudflareListRecords({ token: "t", fetch: f.fetch }, "z1", ["www.example.com", "example.com"]);
    expect(recs).toEqual([
      { id: "r1", type: "CNAME", name: "www.example.com", content: "example.netlify.app", proxied: true },
      { id: "r2", type: "A", name: "example.com", content: "203.0.113.7" },
      { id: "r3", type: "CAA", name: "example.com", content: '0 issue "letsencrypt.org"' },
    ]);
    expect(f.calls.map((c) => c.url)).toEqual([
      `${BASE}/zones/z1/dns_records?name=www.example.com&per_page=100&page=1`,
      `${BASE}/zones/z1/dns_records?name=example.com&per_page=100&page=1`,
      `${BASE}/zones/z1/dns_records?name=example.com&per_page=100&page=2`,
    ]);
  });
});

describe("cloudflareApplyDiff", () => {
  it("creates and updates with the documented endpoints, never proxied, never deleting", async () => {
    const plan = relayPlan();
    const f = fakeFetch((c) => {
      if (c.url.includes("/zones?name=")) return ok([{ id: "z1", name: "example.com" }]);
      if (c.method === "GET" && c.url.includes("name=www.example.com")) {
        return ok([{ id: "r1", type: "CNAME", name: "www.example.com", content: "plucky-avocet.flagship.services" }]);
      }
      if (c.method === "GET") return ok([]);
      return ok({ id: `new-${f.calls.length}`, ...(c.body as object) });
    });
    const o = { token: "t", fetch: f.fetch };
    const { zone, diff } = await cloudflareDiffPlan(o, plan);
    expect(diff.conflict).toEqual([]);
    const applied = await cloudflareApplyDiff(o, zone.id, diff);
    const writes = f.calls.filter((c) => c.method !== "GET");
    expect(writes.map((c) => `${c.method} ${c.url}`)).toEqual([
      `POST ${BASE}/zones/z1/dns_records`,
      `POST ${BASE}/zones/z1/dns_records`,
      `PATCH ${BASE}/zones/z1/dns_records/r1`,
    ]);
    expect(writes.map((c) => c.body)).toEqual([
      { type: "A", name: "example.com", content: "149.248.216.86", ttl: 1, proxied: false },
      { type: "CAA", name: "example.com", ttl: 1, data: { flags: 0, tag: "issue", value: "letsencrypt.org" } },
      { type: "CNAME", name: "www.example.com", content: "notes.plucky-avocet.flagship.services", ttl: 1, proxied: false },
    ]);
    expect(f.calls.some((c) => c.method === "DELETE")).toBe(false);
    expect(applied.created).toHaveLength(2);
    expect(applied.updated).toHaveLength(1);
  });

  it("refuses a diff with conflicts before any call", async () => {
    const f = fakeFetch(() => ok({}));
    const plan = relayPlan();
    await expect(
      cloudflareApplyDiff({ token: "t", fetch: f.fetch }, "z1", {
        create: plan.records,
        update: [],
        conflict: [{ record: { type: "A", name: "www.example.com", content: "203.0.113.5", id: "r9" }, reason: "www-has-other-record" }],
      }),
    ).rejects.toMatchObject({ code: "conflicts" });
    expect(f.calls).toEqual([]);
  });

  it("stops at the first refusal without retrying", async () => {
    const plan = relayPlan();
    let n = 0;
    const f = fakeFetch(() => {
      n++;
      return n === 2 ? { status: 400, body: { success: false, errors: [{ code: 81057, message: "Record already exists." }] } } : ok({ id: "x" });
    });
    const e = await cloudflareApplyDiff({ token: "t", fetch: f.fetch }, "z1", { create: plan.records, update: [], conflict: [] }).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: "cloudflare", message: "81057: Record already exists.", status: 400 });
    expect(f.calls).toHaveLength(2);
  });

  it("refuses an update without the host's record id", async () => {
    const f = fakeFetch(() => ok({}));
    const r = { type: "CNAME", name: "www.example.com", content: "notes.plucky-avocet.flagship.services" };
    await expect(
      cloudflareApplyDiff({ token: "t", fetch: f.fetch }, "z1", { create: [], update: [{ from: { ...r, content: "old.plucky-avocet.flagship.services" }, to: r }], conflict: [] }),
    ).rejects.toMatchObject({ code: "unexpected-answer" });
    expect(f.calls).toEqual([]);
  });
});
