import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { recoveryCspFor } from "../apps/com/src/securityHeaders.js";
import {
  type CfAuditEntry,
  type CfCustomDomain,
  type CfRecord,
  type CfRoute,
  type DohAnswer,
  type Expectations,
  type WatchDeps,
  classifyAudit,
  inCidrs,
  notifyEmail,
  opsSummary,
  parseExpectations,
  routeFor,
  runUrlWatch,
  sameIp,
} from "./url-watch-lib.js";
import { parseArgs } from "./url-watch.js";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const APEX = "example.test";
const RELAY4 = "203.0.113.7";
const CF4 = "104.16.1.1";

const exp: Expectations = parseExpectations({
  v: 1,
  relay: { v4: [RELAY4], v6: ["2001:db8::7"] },
  cloudflareRanges: { v4: ["104.16.0.0/13"], v6: ["2606:4700::/32"] },
  audit: { alertScripts: ["flagship-recovery"], alertDnsZones: [APEX], ignoreRecordNames: ["_acme-challenge.*"] },
  zones: {
    [APEX]: {
      caa: { mode: "report" },
      routes: [{ pattern: `${APEX}/*`, script: "flagship-com" }],
      customDomains: [
        { hostname: `recovery.${APEX}`, service: "flagship-recovery" },
        { hostname: `webapp.${APEX}`, service: "flagship-webapp" },
      ],
      records: [
        { name: APEX, types: ["A", "AAAA"], proxied: true, required: true, why: "apex" },
        { name: `recovery.${APEX}`, types: ["A", "AAAA"], proxied: true, why: "custom domain" },
        { name: `webapp.${APEX}`, types: ["A", "AAAA"], proxied: true, why: "custom domain" },
        { name: "_acme-challenge.*", glob: true, types: ["TXT"], why: "challenges" },
      ],
    },
    "svc.test": {
      caa: { mode: "exact", issue: ["letsencrypt.org"], issuewild: ["letsencrypt.org"] },
      routes: [],
      customDomains: [],
      records: [{ name: "*.svc.test", types: ["A"], content: [RELAY4], proxied: false, required: true, why: "wildcard" }],
    },
  },
  hosts: [
    { host: APEX, zone: APEX, answeredBy: "worker:flagship-com", publicDns: "cloudflare", tls: { issuers: ["Google Trust Services"], minDaysLeft: 14 } },
    { host: `webapp.${APEX}`, zone: APEX, answeredBy: "worker:flagship-webapp", publicDns: "cloudflare" },
    {
      host: `recovery.${APEX}`,
      zone: APEX,
      answeredBy: "worker:flagship-recovery",
      publicDns: "cloudflare",
      recovery: { apex: APEX, cspMustContain: ["frame-ancestors 'none';", `connect-src 'self' https://${APEX}/api/recovery/;`] },
    },
    { host: "*.svc.test", zone: "svc.test", answeredBy: "dns", publicDns: "relay" },
  ],
});

// ---- a healthy world, which each test then breaks in one place ----

const FILES: Record<string, string> = { "/index.html": "<html>recovery</html>", "/recovery.js": "console.log(1)", "/_headers": "unserved" };
function manifestText(files = FILES) {
  const m = { v: 1, apex: APEX, files: Object.fromEntries(Object.entries(files).map(([p, b]) => [p, sha(b)])) };
  return JSON.stringify(m, null, 1) + "\n";
}

interface World {
  records: Record<string, CfRecord[]>;
  routes: Record<string, CfRoute[]>;
  domains: CfCustomDomain[];
  audit: CfAuditEntry[];
  dns: Record<string, { status: number; answers: DohAnswer[] }>;
  served: Record<string, string>; // path -> body on the recovery host
  manifest: string;
  signature: unknown;
  csp: string;
  committed: { manifestSha256: string; issuedAt: number; apex: string }[];
  signatureValid: boolean;
}

function healthy(): World {
  const manifest = manifestText();
  return {
    records: {
      [APEX]: [
        { name: APEX, type: "A", content: "192.0.2.1", proxied: true },
        { name: `recovery.${APEX}`, type: "AAAA", content: "100::", proxied: true },
        { name: `webapp.${APEX}`, type: "AAAA", content: "100::", proxied: true },
        { name: `_acme-challenge.home.${APEX}`, type: "TXT", content: "token", proxied: false },
      ],
      "svc.test": [{ name: "*.svc.test", type: "A", content: RELAY4, proxied: false }],
    },
    routes: { [APEX]: [{ pattern: `${APEX}/*`, script: "flagship-com" }], "svc.test": [] },
    domains: [
      { hostname: `recovery.${APEX}`, service: "flagship-recovery" },
      { hostname: `webapp.${APEX}`, service: "flagship-webapp" },
    ],
    audit: [],
    dns: {},
    served: { "/": FILES["/index.html"]!, "/recovery.js": FILES["/recovery.js"]! },
    manifest,
    signature: { v: 1, manifestSha256: sha(manifest) },
    csp: recoveryCspFor(APEX),
    committed: [{ manifestSha256: sha(manifest), issuedAt: 2, apex: APEX }],
    signatureValid: true,
  };
}

function deps(w: World, over: Partial<WatchDeps> = {}): WatchDeps {
  const zoneIds: Record<string, string> = { [APEX]: "z1", "svc.test": "z2" };
  const byId = (id: string) => Object.keys(zoneIds).find((k) => zoneIds[k] === id)!;
  return {
    cf: {
      zoneId: async (n) => zoneIds[n] ?? null,
      dnsRecords: async (id) => w.records[byId(id)] ?? [],
      workerRoutes: async (id) => w.routes[byId(id)] ?? [],
      customDomains: async () => w.domains,
      auditLogs: async () => w.audit,
    },
    doh: async (name, type) => {
      const key = `${name} ${type}`;
      if (w.dns[key]) return w.dns[key]!;
      if (type === "CAA") return { status: 0, answers: name === "svc.test" ? [{ name, type: 257, data: '0 issue "letsencrypt.org"' }, { name, type: 257, data: '0 issuewild "letsencrypt.org"' }] : [] };
      if (type === "AAAA") return { status: 0, answers: [] };
      if (name.endsWith(".svc.test")) return { status: 0, answers: [{ name, type: 1, data: RELAY4 }] };
      return { status: 0, answers: [{ name, type: 1, data: CF4 }] };
    },
    tls: async () => ({ ok: true, issuerOrg: "Google Trust Services", validTo: 1_000 * 86_400_000 }),
    fetch: (async (url: string) => {
      const u = new URL(url);
      if (u.pathname === "/release-manifest.json") return new Response(w.manifest);
      if (u.pathname === "/release-signature.json") return new Response(JSON.stringify(w.signature));
      const body = w.served[u.pathname];
      return body === undefined ? new Response("nope", { status: 404 }) : new Response(body, { headers: { "content-security-policy": w.csp } });
    }) as unknown as typeof fetch,
    verifyRelease: (doc, want) => {
      const d = doc as { manifestSha256?: string };
      return w.signatureValid && d.manifestSha256 === want.manifestSha256 ? { ok: true } : { ok: false, reason: "signature-invalid" };
    },
    committedReleases: w.committed,
    now: 10 * 86_400_000,
    sinceMinutes: 70,
    includeGym: false,
    requireCloudflare: true,
    randomLabel: () => "probe",
    ...over,
  };
}

const checks = (r: Awaited<ReturnType<typeof runUrlWatch>>) => r.deviations.map((d) => `${d.check} ${d.host}`);

describe("url-watch", () => {
  it("reports nothing when every name points where expected", async () => {
    const r = await runUrlWatch(exp, deps(healthy()));
    expect(r.deviations).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.rows.find((x) => x.host === `recovery.${APEX}`)?.answeredBy).toBe("worker:flagship-recovery");
    expect(r.rows.find((x) => x.host === APEX)?.answeredBy).toBe("worker:flagship-com");
    expect(r.rows.find((x) => x.host === "*.svc.test")?.answeredBy).toBe("dns");
  });

  it("flags a recovery custom domain moved to another Worker", async () => {
    const w = healthy();
    w.domains[0] = { hostname: `recovery.${APEX}`, service: "flagship-com" };
    const r = await runUrlWatch(exp, deps(w));
    expect(checks(r)).toContain(`custom-domain recovery.${APEX}`);
    expect(checks(r)).toContain(`answerer recovery.${APEX}`);
    expect(r.deviations.find((d) => d.check === "custom-domain")!.message).toMatch(/flagship-com \(expected flagship-recovery\)/);
  });

  it("flags a route added for the recovery host, and the route that now answers it", async () => {
    const w = healthy();
    w.domains = w.domains.filter((d) => !d.hostname.startsWith("recovery."));
    w.routes[APEX]!.push({ pattern: `recovery.${APEX}/*`, script: "evil-worker" });
    const r = await runUrlWatch(exp, deps(w));
    expect(checks(r)).toEqual(expect.arrayContaining([`route recovery.${APEX}`, `custom-domain recovery.${APEX}`, `answerer recovery.${APEX}`]));
    expect(r.rows.find((x) => x.host === `recovery.${APEX}`)?.answeredBy).toBe("worker:evil-worker");
  });

  it("flags a dangling CNAME to an unclaimed provider", async () => {
    const w = healthy();
    w.records[APEX]!.push({ name: `old.${APEX}`, type: "CNAME", content: "gone.herokuapp.example", proxied: false });
    w.dns["gone.herokuapp.example A"] = { status: 3, answers: [] };
    const r = await runUrlWatch(exp, deps(w));
    expect(checks(r)).toEqual(expect.arrayContaining([`dns.unexpected old.${APEX}`, `dns.dangling-cname old.${APEX}`]));
  });

  it("flags a watched host whose public answer is a CNAME with nothing behind it", async () => {
    const w = healthy();
    w.dns[`webapp.${APEX} A`] = { status: 0, answers: [{ name: `webapp.${APEX}`, type: 5, data: "unclaimed.pages.example." }] };
    const r = await runUrlWatch(exp, deps(w));
    expect(checks(r)).toContain(`dns.dangling-cname webapp.${APEX}`);
  });

  it("flags unsigned recovery content", async () => {
    const w = healthy();
    w.served["/recovery.js"] = "steal(umk)";
    w.manifest = manifestText({ ...FILES, "/recovery.js": "steal(umk)" });
    w.signature = { v: 1, manifestSha256: sha(w.manifest) };
    w.signatureValid = false;
    const r = await runUrlWatch(exp, deps(w));
    expect(checks(r)).toEqual(expect.arrayContaining([`recovery.release recovery.${APEX}`, `recovery.signature recovery.${APEX}`]));
    expect(r.deviations.find((d) => d.check === "recovery.release")!.message).toMatch(/no committed signature names/);
  });

  it("flags live files that differ from the signed manifest, an older signed release and a weakened CSP", async () => {
    const w = healthy();
    w.served["/recovery.js"] = "tampered";
    w.csp = "default-src *";
    w.committed.push({ manifestSha256: "f".repeat(64), issuedAt: 3, apex: APEX });
    const r = await runUrlWatch(exp, deps(w));
    expect(r.deviations.find((d) => d.check === "recovery.file")!.message).toMatch(/\/recovery\.js/);
    expect(r.deviations.find((d) => d.check === "recovery.release")!.message).toMatch(/older signed release/);
    expect(r.deviations.filter((d) => d.check === "recovery.csp")).toHaveLength(2);
  });

  it("alerts on an audit-log route or recovery-script change, not on challenge records", async () => {
    const w = healthy();
    w.audit = [
      { when: "t1", action: { type: "create" }, actor: { type: "user" }, resource: { type: "worker_route" }, metadata: { zone_name: APEX, pattern: `recovery.${APEX}/*` } },
      { when: "t2", action: { type: "create" }, actor: { type: "token" }, resource: { type: "DNS_record" }, metadata: { zone_name: APEX, name: `_acme-challenge.home.${APEX}` } },
      { when: "t3", action: { type: "update" }, actor: { type: "token" }, resource: { type: "script", id: "flagship-recovery" } },
      { when: "t4", action: { type: "update" }, actor: { type: "token" }, resource: { type: "script", id: "flagship-com" } },
    ];
    const r = await runUrlWatch(exp, deps(w));
    const audit = r.deviations.filter((d) => d.check === "audit");
    expect(audit).toHaveLength(2);
    expect(audit.map((d) => d.message).join("\n")).toMatch(/route create/);
    expect(audit.map((d) => d.message).join("\n")).toMatch(/flagship-recovery update/);
    expect(r.info.join("\n")).toMatch(/4 entries, 2 expected changes/);
  });

  it("flags a repointed wildcard, a CAA that lets another CA issue, an unexpected issuer and a missing record", async () => {
    const w = healthy();
    w.dns["probe.svc.test A"] = { status: 0, answers: [{ name: "probe.svc.test", type: 1, data: "198.51.100.9" }] };
    w.dns["svc.test CAA"] = { status: 0, answers: [{ name: "svc.test", type: 257, data: '0 issue "letsencrypt.org"' }, { name: "svc.test", type: 257, data: '0 issue "evilca.example"' }] };
    w.records["svc.test"] = [];
    const r = await runUrlWatch(exp, deps(w, { tls: async () => ({ ok: true, issuerOrg: "Shady CA", validTo: 11 * 86_400_000 }) }));
    expect(checks(r)).toEqual(expect.arrayContaining(["dns.public *.svc.test", "dns.caa svc.test", `tls ${APEX}`, "dns.missing *.svc.test"]));
    expect(r.deviations.filter((d) => d.check === "tls")).toHaveLength(2); // issuer and 1 day left
  });

  it("counts a run without the Cloudflare token as a deviation only when required", async () => {
    const strict = await runUrlWatch(exp, deps(healthy(), { cf: null }));
    expect(checks(strict)).toEqual(["cloudflare *"]);
    const local = await runUrlWatch(exp, deps(healthy(), { cf: null, requireCloudflare: false }));
    expect(local.ok).toBe(true);
    expect(local.info.join(" ")).toMatch(/Cloudflare checks skipped/);
  });

  it("writes a content-free notice: hosts and what changed, no token", () => {
    const n = notifyEmail(
      { ok: false, generatedAt: "now", rows: [], info: [], deviations: [{ host: `recovery.${APEX}`, check: "custom-domain", message: "custom domain now served by x (expected flagship-recovery)" }] },
      { from: "watch@mail.example", to: "security@example, b@example", runUrl: "https://ci/run/1" },
    );
    expect(n.to).toEqual(["security@example", "b@example"]);
    expect(n.subject).toBe(`URL watch: 1 deviation (recovery.${APEX})`);
    expect(n.text).toMatch(/recovery\.example\.test \[custom-domain\]/);
    expect(JSON.stringify(n)).not.toMatch(/Bearer|token/i);
  });
});

describe("url-watch helpers", () => {
  it("matches addresses to CIDRs and compares IPv6 forms", () => {
    expect(inCidrs("104.23.255.1", ["104.16.0.0/13"])).toBe(true);
    expect(inCidrs("104.24.0.1", ["104.16.0.0/13"])).toBe(false);
    expect(inCidrs("2606:4700:3030::ac43:1", ["2606:4700::/32"])).toBe(true);
    expect(inCidrs("2a09:8280:1::1", ["2606:4700::/32"])).toBe(false);
    expect(sameIp("2a09:8280:1::110:d2b6:0", "2a09:8280:0001:0000:0000:0110:d2b6:0000")).toBe(true);
  });

  it("picks the most specific route", () => {
    const routes = [{ pattern: "*.z.test/*", script: "wild" }, { pattern: "a.z.test/*", script: "exact" }];
    expect(routeFor("a.z.test", routes)?.script).toBe("exact");
    expect(routeFor("b.z.test", routes)?.script).toBe("wild");
    expect(routeFor("z.test", routes)).toBeNull();
  });

  it("ignores audit entries that change nothing about where URLs point", () => {
    expect(classifyAudit({ when: "t", resource: { type: "account_member" }, action: { type: "add" } }, exp)).toBeNull();
  });

  it("sums up for npm run ops", () => {
    const ok = opsSummary({ ok: true, generatedAt: "t", rows: [{ host: "a", answeredBy: "dns", publicDns: "x", tls: "-" }], deviations: [], info: [] });
    expect(ok.hints).toEqual([]);
    expect(ok.lines[1]).toMatch(/1 hostnames checked, 0 deviations/);
    const bad = opsSummary({ ok: false, generatedAt: "t", rows: [], info: [], deviations: [{ host: "r", check: "answerer", message: "m" }] });
    expect(bad.hints[0]).toMatch(/npm run url-watch/);
  });

  it("parses its arguments", () => {
    expect(parseArgs(["--gym", "--since-minutes", "1440", "--notify"])).toMatchObject({ gym: true, sinceMinutes: 1440, notify: true });
    expect(() => parseArgs(["--since-minutes", "0"])).toThrow();
    expect(() => parseArgs(["--token", "x"])).toThrow();
  });
});

describe("release/url-expectations.json", () => {
  const real = parseExpectations(JSON.parse(readFileSync(new URL("../release/url-expectations.json", import.meta.url), "utf8")));

  it("keeps the recovery host on flagship-recovery and checks its signed release and CSP", () => {
    const h = real.hosts.find((x) => x.host === "recovery.flagshipserver.com")!;
    expect(h.answeredBy).toBe("worker:flagship-recovery");
    expect(real.zones["flagshipserver.com"]!.customDomains).toContainEqual({ hostname: "recovery.flagshipserver.com", service: "flagship-recovery" });
    const csp = recoveryCspFor("flagshipserver.com");
    for (const piece of h.recovery!.cspMustContain) expect(csp).toContain(piece);
    expect(real.audit.alertScripts).toContain("flagship-recovery");
  });

  it("names the hostnames we serve and the relay the services wildcard must point at", () => {
    const names = real.hosts.filter((h) => !h.gym).map((h) => h.host);
    for (const n of ["flagshipserver.com", "www.flagshipserver.com", "webapp.flagshipserver.com", "remote.flagshipserver.com", "recovery.flagshipserver.com",
      "boot.flagshipserver.com", "inference.flagshipserver.com", "flagship.services", "*.flagship.services", "fshp.tech", "fshp.app"]) {
      expect(names).toContain(n);
    }
    expect(real.hosts.filter((h) => h.gym).length).toBeGreaterThan(0);
    const wild = real.zones["flagship.services"]!.records.filter((r) => r.name === "*.flagship.services");
    expect(wild.flatMap((r) => r.content ?? [])).toEqual([...real.relay.v4, ...real.relay.v6]);
  });
});
