// url-watch: where every hostname we serve points, checked against release/url-expectations.json
// (docs/runbooks/url-watch.md). Read-only. The recovery host stays on our own zone (owner decision
// 2026-12-05, pq-suites.md §32.5), so anyone with Workers Routes or DNS edit on the zone could repoint
// it; this watch is how we notice.
//
// Pure logic with injected readers (Cloudflare API, DNS over HTTPS, a TLS probe, HTTPS fetch and the
// recovery-release verifier), so the tests drive it with fakes. No workspace imports here.
import { createHash } from "node:crypto";

// ---- expectations ------------------------------------------------------------

export interface RecordRule {
  /** Exact record name, or a glob when `glob` is true (`*` = any run of characters). */
  name: string;
  glob?: boolean;
  types: string[];
  /** Allowed contents (exact, or globs with `*`); absent = any content. */
  content?: string[];
  /** Required proxy state; absent = either. */
  proxied?: boolean;
  /** At least one record must match this rule. */
  required?: boolean;
  why: string;
}

export interface ZoneExpect {
  caa: { mode: "exact"; issue: string[]; issuewild: string[] } | { mode: "report" };
  routes: { pattern: string; script: string }[];
  customDomains: { hostname: string; service: string }[];
  records: RecordRule[];
}

export type Answerer = `worker:${string}` | "dns" | "r2" | "none";

export interface HostExpect {
  /** A hostname; a leading `*.` probes a random label under it. */
  host: string;
  zone: string;
  gym?: boolean;
  answeredBy: Answerer;
  /** "cloudflare": every address in Cloudflare's ranges; "relay": exactly the relay's; "any": resolves. */
  publicDns: "cloudflare" | "relay" | "any";
  tls?: { issuers: string[]; minDaysLeft: number };
  recovery?: { apex: string; cspMustContain: string[] };
  /** HTTP status the host's `/` must answer (no redirect follow). */
  status?: number[];
}

export interface Expectations {
  v: 1;
  zones: Record<string, ZoneExpect>;
  hosts: HostExpect[];
  relay: { v4: string[]; v6: string[] };
  cloudflareRanges: { v4: string[]; v6: string[] };
  audit: { alertScripts: string[]; alertDnsZones: string[]; ignoreRecordNames: string[] };
}

export function parseExpectations(raw: unknown): Expectations {
  const e = raw as Expectations;
  if (!e || e.v !== 1 || typeof e.zones !== "object" || !Array.isArray(e.hosts)) throw new Error("url-expectations: not a v1 expectations file");
  for (const h of e.hosts) {
    if (!e.zones[h.zone]) throw new Error(`url-expectations: host ${h.host} names unknown zone ${h.zone}`);
    if (!/^(worker:[a-z0-9-]+|dns|r2|none)$/.test(h.answeredBy)) throw new Error(`url-expectations: host ${h.host} has a bad answeredBy`);
  }
  return e;
}

// ---- readers -----------------------------------------------------------------

export interface CfRecord { name: string; type: string; content: string; proxied: boolean }
export interface CfRoute { pattern: string; script: string | null }
export interface CfCustomDomain { hostname: string; service: string; zone_name?: string }
export interface CfAuditEntry {
  when: string;
  action?: { type?: string; result?: boolean };
  actor?: { type?: string };
  resource?: { type?: string; id?: string };
  metadata?: Record<string, unknown>;
  newValue?: unknown;
  oldValue?: unknown;
}

export interface CloudflareReader {
  zoneId(name: string): Promise<string | null>;
  dnsRecords(zoneId: string): Promise<CfRecord[]>;
  workerRoutes(zoneId: string): Promise<CfRoute[]>;
  customDomains(): Promise<CfCustomDomain[]>;
  auditLogs(sinceIso: string): Promise<CfAuditEntry[]>;
}

export interface DohAnswer { name: string; type: number; data: string }
/** status: the DNS RCODE (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN). */
export type DohLookup = (name: string, type: "A" | "AAAA" | "CNAME" | "CAA") => Promise<{ status: number; answers: DohAnswer[] }>;
export type TlsProbe = (host: string) => Promise<{ ok: boolean; issuerOrg?: string; validTo?: number; error?: string }>;
export type ReleaseVerifier = (doc: unknown, want: { manifestSha256: string; apex: string }) => { ok: boolean; reason?: string };
export interface CommittedRelease { manifestSha256: string; issuedAt: number; apex: string }

export interface WatchDeps {
  cf: CloudflareReader | null;
  doh: DohLookup;
  tls: TlsProbe;
  fetch: typeof fetch;
  verifyRelease: ReleaseVerifier | null;
  committedReleases: CommittedRelease[];
  now: number;
  sinceMinutes: number;
  includeGym: boolean;
  /** A run without the Cloudflare checks is itself a deviation (the scheduled run sets this). */
  requireCloudflare: boolean;
  randomLabel?: () => string;
}

// ---- report ------------------------------------------------------------------

export type Check =
  | "cloudflare" | "dns.unexpected" | "dns.missing" | "dns.dangling-cname" | "dns.public" | "dns.caa"
  | "route" | "custom-domain" | "answerer" | "tls" | "http"
  | "recovery.release" | "recovery.signature" | "recovery.file" | "recovery.csp" | "audit";

export interface Deviation { host: string; check: Check; message: string }
export interface HostRow { host: string; answeredBy: string; publicDns: string; tls: string }
export interface WatchReport {
  ok: boolean;
  generatedAt: string;
  rows: HostRow[];
  deviations: Deviation[];
  info: string[];
}

// ---- small helpers -------------------------------------------------------------

export function globMatch(glob: string, s: string): boolean {
  const re = new RegExp("^" + glob.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i");
  return re.test(s);
}

const lc = (s: string) => s.toLowerCase().replace(/\.$/, "");

function ipv4ToInt(ip: string): number | null {
  const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0]! << 24) >>> 0) + (p[1]! << 16) + (p[2]! << 8) + p[3]!;
}

export function ipv6ToBig(ip: string): bigint | null {
  if (!/^[0-9a-f:]+$/i.test(ip) || (ip.match(/::/g) ?? []).length > 1) return null;
  const [head, tail] = ip.includes("::") ? ip.split("::") : [ip, undefined];
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
  const fill = tail === undefined ? 0 : 8 - h.length - t.length;
  if (fill < 0) return null;
  const groups = [...h, ...Array(fill).fill("0"), ...t];
  if (groups.length !== 8 || groups.some((g) => g.length === 0 || g.length > 4)) return null;
  return groups.reduce((acc, g) => (acc << 16n) + BigInt(parseInt(g, 16)), 0n);
}

export function inCidrs(ip: string, cidrs: string[]): boolean {
  const v4 = ipv4ToInt(ip);
  for (const c of cidrs) {
    const [base, bitsS] = c.split("/");
    const bits = Number(bitsS);
    if (v4 !== null) {
      const b = ipv4ToInt(base!);
      if (b === null) continue;
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      if (((v4 & mask) >>> 0) === ((b & mask) >>> 0)) return true;
    } else {
      const a = ipv6ToBig(ip);
      const b = ipv6ToBig(base!);
      if (a === null || b === null) continue;
      const shift = BigInt(128 - bits);
      if (a >> shift === b >> shift) return true;
    }
  }
  return false;
}

export function sameIp(a: string, b: string): boolean {
  if (a.includes(":") || b.includes(":")) {
    const x = ipv6ToBig(a);
    return x !== null && x === ipv6ToBig(b);
  }
  return a === b;
}

/** The Worker route that answers `host` (Cloudflare: the most specific host pattern wins). */
export function routeFor(host: string, routes: CfRoute[]): CfRoute | null {
  const hostPart = (p: string) => p.split("/")[0]!.toLowerCase();
  const matches = routes.filter((r) => globMatch(hostPart(r.pattern), host));
  matches.sort((a, b) => Number(hostPart(a.pattern).includes("*")) - Number(hostPart(b.pattern).includes("*")) || hostPart(b.pattern).length - hostPart(a.pattern).length);
  return matches[0] ?? null;
}

export function recordMatches(r: CfRecord, rule: RecordRule): boolean {
  const name = lc(r.name);
  if (!(rule.glob ? globMatch(lc(rule.name), name) : lc(rule.name) === name)) return false;
  if (!rule.types.includes(r.type)) return false;
  if (rule.proxied !== undefined && rule.proxied !== r.proxied) return false;
  if (rule.content && !rule.content.some((c) => (c.includes("*") ? globMatch(lc(c), lc(r.content)) : lc(c) === lc(r.content) || sameIp(c, r.content)))) return false;
  return true;
}

const sha256Hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

function parseCaa(data: string): { tag: string; value: string } | null {
  // DoH JSON renders CAA as `0 issue "letsencrypt.org"`; some resolvers give RFC 3597 hex instead.
  const m = data.match(/^\d+\s+(\w+)\s+"?([^"]*)"?$/);
  return m ? { tag: m[1]!.toLowerCase(), value: m[2]!.trim().toLowerCase() } : null;
}

// ---- the run -------------------------------------------------------------------

export async function runUrlWatch(exp: Expectations, deps: WatchDeps): Promise<WatchReport> {
  const deviations: Deviation[] = [];
  const info: string[] = [];
  const dev = (host: string, check: Check, message: string) => deviations.push({ host, check, message });
  const hosts = exp.hosts.filter((h) => deps.includeGym || !h.gym);
  const label = deps.randomLabel ?? (() => `url-watch-${Math.random().toString(36).slice(2, 10)}`);

  // Cloudflare: the zone inventory, routes, custom domains, audit log.
  const routesByZone = new Map<string, CfRoute[]>();
  let domains: CfCustomDomain[] | null = null;
  const cnameTargets = new Map<string, string>();
  if (!deps.cf) {
    if (deps.requireCloudflare) dev("*", "cloudflare", "the Cloudflare checks did not run (no read-only token)");
    else info.push("Cloudflare checks skipped (no CLOUDFLARE_URL_WATCH_TOKEN): routes, custom domains, the zone inventory and the audit log are unchecked.");
  } else {
    try {
      domains = await deps.cf.customDomains();
    } catch (e) {
      dev("*", "cloudflare", `custom domains unreadable: ${(e as Error).message}`);
    }
    for (const [zone, ze] of Object.entries(exp.zones)) {
      let id: string | null = null;
      try {
        id = await deps.cf.zoneId(zone);
      } catch (e) {
        dev(zone, "cloudflare", `zone unreadable: ${(e as Error).message}`);
        continue;
      }
      if (!id) {
        dev(zone, "cloudflare", "zone not found with this token");
        continue;
      }
      try {
        const records = await deps.cf.dnsRecords(id);
        const hit = new Set<RecordRule>();
        for (const r of records) {
          const rule = ze.records.find((x) => recordMatches(r, x));
          if (rule) hit.add(rule);
          else dev(lc(r.name), "dns.unexpected", `${r.type} ${r.content}${r.proxied ? " (proxied)" : ""} matches no expectation`);
          if (r.type === "CNAME") cnameTargets.set(lc(r.name), lc(r.content));
        }
        for (const rule of ze.records) if (rule.required && !hit.has(rule)) dev(rule.name, "dns.missing", `no ${rule.types.join("/")} record (${rule.why})`);
      } catch (e) {
        dev(zone, "cloudflare", `DNS records unreadable: ${(e as Error).message}`);
      }
      try {
        const routes = await deps.cf.workerRoutes(id);
        routesByZone.set(zone, routes);
        const key = (r: { pattern: string; script: string | null }) => `${r.pattern.toLowerCase()} -> ${r.script ?? "(no Worker)"}`;
        const want = new Set(ze.routes.map(key));
        const got = new Set(routes.map(key));
        for (const r of routes) if (!want.has(key(r))) dev(r.pattern.split("/")[0]!, "route", `unexpected route ${key(r)}`);
        for (const r of ze.routes) if (!got.has(key(r))) dev(r.pattern.split("/")[0]!, "route", `missing route ${key(r)}`);
      } catch (e) {
        dev(zone, "cloudflare", `Worker routes unreadable: ${(e as Error).message}`);
      }
      if (domains) {
        const mine = domains.filter((d) => lc(d.hostname) === lc(zone) || lc(d.hostname).endsWith("." + lc(zone)));
        for (const d of mine) {
          const w = ze.customDomains.find((x) => lc(x.hostname) === lc(d.hostname));
          if (!w) dev(lc(d.hostname), "custom-domain", `unexpected custom domain served by ${d.service}`);
          else if (w.service !== d.service) dev(lc(d.hostname), "custom-domain", `custom domain now served by ${d.service} (expected ${w.service})`);
        }
        for (const w of ze.customDomains) if (!mine.some((d) => lc(d.hostname) === lc(w.hostname))) dev(lc(w.hostname), "custom-domain", `custom domain missing (expected on ${w.service})`);
      }
    }
    try {
      const since = new Date(deps.now - deps.sinceMinutes * 60_000).toISOString();
      const entries = await deps.cf.auditLogs(since);
      let quiet = 0;
      for (const a of entries) {
        const c = classifyAudit(a, exp);
        if (!c) continue;
        if (c.alert) dev(c.host, "audit", c.message);
        else quiet++;
      }
      info.push(`Audit log since ${since}: ${entries.length} entries, ${quiet} expected change${quiet === 1 ? "" : "s"} (not alerted).`);
    } catch (e) {
      dev("*", "cloudflare", `audit log unreadable: ${(e as Error).message}`);
    }
  }

  // Dangling CNAMEs anywhere in the zones: a target nobody answers for can be claimed by someone else.
  for (const [name, target] of cnameTargets) {
    try {
      const a = await deps.doh(target, "A");
      const aaaa = await deps.doh(target, "AAAA");
      const has = [...a.answers, ...aaaa.answers].some((x) => x.type === 1 || x.type === 28);
      if (a.status === 3 || !has) dev(name, "dns.dangling-cname", `CNAME to ${target}, which does not resolve: anyone who can claim ${target} would serve this name`);
    } catch (e) {
      dev(name, "dns.dangling-cname", `CNAME target ${target} could not be resolved (${(e as Error).message})`);
    }
  }

  // CAA per zone, from public DNS.
  for (const [zone, ze] of Object.entries(exp.zones)) {
    try {
      const r = await deps.doh(zone, "CAA");
      const caa = r.answers.filter((x) => x.type === 257).map((x) => parseCaa(x.data)).filter((x): x is { tag: string; value: string } => !!x);
      const show = caa.map((c) => `${c.tag} ${c.value}`).join(", ") || "none";
      if (ze.caa.mode === "report") info.push(`CAA ${zone}: ${show}`);
      else {
        const want = (tag: string, list: string[]) => {
          const got = [...new Set(caa.filter((c) => c.tag === tag).map((c) => c.value.split(";")[0]!.trim()))].sort();
          const exp2 = [...list].map((s) => s.toLowerCase()).sort();
          if (got.join(",") !== exp2.join(",")) dev(zone, "dns.caa", `CAA ${tag} is ${got.join(", ") || "absent"} (expected ${exp2.join(", ")})`);
        };
        want("issue", ze.caa.issue);
        want("issuewild", ze.caa.issuewild);
      }
    } catch (e) {
      dev(zone, "dns.caa", `CAA lookup failed (${(e as Error).message})`);
    }
  }

  // Each host: who answers, public DNS, TLS, HTTP, and the recovery release.
  const rows: HostRow[] = [];
  for (const h of hosts) {
    const probe = h.host.startsWith("*.") ? `${label()}.${h.host.slice(2)}` : h.host;
    const row: HostRow = { host: h.host, answeredBy: deps.cf ? "?" : "(no token)", publicDns: "?", tls: "-" };

    if (deps.cf) {
      const cd = domains?.find((d) => lc(d.hostname) === lc(probe));
      const route = routeFor(probe, routesByZone.get(h.zone) ?? []);
      const actual: string = cd ? `worker:${cd.service}` : route ? (route.script ? `worker:${route.script}` : "none") : "dns";
      row.answeredBy = actual;
      // An R2 custom domain shows as DNS here (no Worker route or Worker domain names it).
      const expected = h.answeredBy === "r2" ? "dns" : h.answeredBy;
      if (actual !== expected) dev(h.host, "answerer", `answered by ${actual} (expected ${h.answeredBy})`);
    }

    try {
      const a = await deps.doh(probe, "A");
      const aaaa = await deps.doh(probe, "AAAA");
      const addrs = [...a.answers, ...aaaa.answers].filter((x) => x.type === 1 || x.type === 28).map((x) => x.data);
      const chain = [...a.answers, ...aaaa.answers].filter((x) => x.type === 5).map((x) => lc(x.data));
      row.publicDns = addrs.length ? addrs.join(" ") : a.status === 3 ? "NXDOMAIN" : "no address";
      if (!addrs.length) {
        if (chain.length) dev(h.host, "dns.dangling-cname", `CNAME to ${chain[chain.length - 1]} with no address behind it`);
        else dev(h.host, "dns.public", `does not resolve (${row.publicDns})`);
      } else if (h.publicDns === "cloudflare") {
        const off = addrs.filter((x) => !inCidrs(x, x.includes(":") ? exp.cloudflareRanges.v6 : exp.cloudflareRanges.v4));
        if (off.length) dev(h.host, "dns.public", `resolves outside Cloudflare: ${off.join(", ")}`);
      } else if (h.publicDns === "relay") {
        const want = [...exp.relay.v4, ...exp.relay.v6];
        const off = addrs.filter((x) => !want.some((w) => sameIp(w, x)));
        if (off.length) dev(h.host, "dns.public", `resolves to ${off.join(", ")}, not the relay`);
      }
    } catch (e) {
      dev(h.host, "dns.public", `lookup failed (${(e as Error).message})`);
    }

    if (h.tls) {
      const t = await deps.tls(probe).catch((e) => ({ ok: false, error: (e as Error).message }) as Awaited<ReturnType<TlsProbe>>);
      if (!t.ok) {
        row.tls = "FAILED";
        dev(h.host, "tls", `TLS failed: ${t.error ?? "untrusted certificate"}`);
      } else {
        const days = t.validTo !== undefined ? Math.floor((t.validTo - deps.now) / 86_400_000) : NaN;
        row.tls = `${t.issuerOrg ?? "?"}, ${Number.isNaN(days) ? "?" : days} d`;
        if (!h.tls.issuers.some((i) => (t.issuerOrg ?? "").toLowerCase().includes(i.toLowerCase()))) dev(h.host, "tls", `certificate issued by ${t.issuerOrg ?? "unknown"} (expected ${h.tls.issuers.join(" or ")})`);
        if (!Number.isNaN(days) && days < h.tls.minDaysLeft) dev(h.host, "tls", `certificate ends in ${days} days`);
      }
    }

    if (h.status && !h.recovery) {
      try {
        const r = await deps.fetch(`https://${probe}/`, { redirect: "manual", signal: AbortSignal.timeout(15_000) });
        if (!h.status.includes(r.status)) dev(h.host, "http", `HTTP ${r.status} (expected ${h.status.join("/")})`);
      } catch (e) {
        dev(h.host, "http", `HTTPS request failed (${(e as Error).message})`);
      }
    }

    if (h.recovery) await checkRecovery(h, deps, dev);
    rows.push(row);
  }

  return { ok: deviations.length === 0, generatedAt: new Date(deps.now).toISOString(), rows, deviations, info };
}

// ---- recovery: the live files are the latest YubiKey-signed release ---------------

async function checkRecovery(h: HostExpect, deps: WatchDeps, dev: (host: string, check: Check, message: string) => void): Promise<void> {
  const r = h.recovery!;
  const base = `https://${h.host}`;
  const get = (p: string) => deps.fetch(`${base}${p}?v=${deps.now}`, { cache: "no-store", signal: AbortSignal.timeout(15_000) } as RequestInit);
  const committed = deps.committedReleases.filter((c) => c.apex === r.apex).sort((a, b) => b.issuedAt - a.issuedAt);
  if (!committed.length) {
    dev(h.host, "recovery.release", "no signed recovery release is committed in release/recovery/");
    return;
  }
  let manifestBytes: Uint8Array;
  let manifest: { apex?: string; files?: Record<string, string> };
  try {
    const res = await get("/release-manifest.json");
    if (res.status !== 200) {
      dev(h.host, "recovery.release", `release-manifest.json answered HTTP ${res.status}`);
      return;
    }
    manifestBytes = new Uint8Array(await res.arrayBuffer());
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
  } catch (e) {
    dev(h.host, "recovery.release", `release-manifest.json unreadable (${(e as Error).message})`);
    return;
  }
  const liveSha = sha256Hex(manifestBytes);
  const latest = committed[0]!;
  if (liveSha !== latest.manifestSha256) {
    const older = committed.find((c) => c.manifestSha256 === liveSha);
    dev(h.host, "recovery.release", older
      ? `serves an older signed release (manifest ${liveSha.slice(0, 12)}, signed ${new Date(older.issuedAt).toISOString()}), not the latest ${latest.manifestSha256.slice(0, 12)}`
      : `serves a manifest (${liveSha.slice(0, 12)}) that no committed signature names: unsigned content`);
  }
  if (manifest.apex !== r.apex) dev(h.host, "recovery.release", `the live manifest names apex ${String(manifest.apex)} (expected ${r.apex})`);

  if (!deps.verifyRelease) dev(h.host, "recovery.signature", "the release verifier is unavailable (build packages/protocol)");
  else {
    try {
      const res = await get("/release-signature.json");
      const doc = res.status === 200 ? await res.json() : null;
      if (!doc) dev(h.host, "recovery.signature", `release-signature.json answered HTTP ${res.status}`);
      else {
        const v = deps.verifyRelease(doc, { manifestSha256: liveSha, apex: r.apex });
        if (!v.ok) dev(h.host, "recovery.signature", `the served signature does not verify under RECOVERY_RELEASE_PIN (${v.reason ?? "invalid"})`);
      }
    } catch (e) {
      dev(h.host, "recovery.signature", `release-signature.json unreadable (${(e as Error).message})`);
    }
  }

  let firstPage: Response | null = null;
  for (const [p, want] of Object.entries(manifest.files ?? {})) {
    if (p === "/_headers") continue; // applied by the assets layer, never served
    try {
      const res = await get(p === "/index.html" ? "/" : p);
      if (p === "/index.html") firstPage = res;
      if (res.status !== 200) {
        dev(h.host, "recovery.file", `${p}: HTTP ${res.status}`);
        continue;
      }
      const got = sha256Hex(new Uint8Array(await res.arrayBuffer()));
      if (got !== want) dev(h.host, "recovery.file", `${p}: live bytes differ from the signed manifest`);
    } catch (e) {
      dev(h.host, "recovery.file", `${p}: ${(e as Error).message}`);
    }
  }
  try {
    const page = firstPage ?? (await get("/"));
    const csp = page.headers.get("content-security-policy") ?? "";
    for (const want of r.cspMustContain) if (!csp.includes(want)) dev(h.host, "recovery.csp", `Content-Security-Policy lacks ${want}`);
  } catch (e) {
    dev(h.host, "recovery.csp", `could not read the page's headers (${(e as Error).message})`);
  }
}

// ---- audit log ---------------------------------------------------------------------

/** What an audit entry changed, and whether it is worth an alert. null = unrelated to where URLs point. */
export function classifyAudit(a: CfAuditEntry, exp: Expectations): { host: string; message: string; alert: boolean } | null {
  const type = `${a.resource?.type ?? ""} ${a.action?.type ?? ""}`.toLowerCase();
  const meta = a.metadata ?? {};
  const zone = String(meta.zone_name ?? meta.zone ?? "").toLowerCase();
  const name = String(meta.name ?? meta.hostname ?? meta.pattern ?? (a.newValue as { name?: string } | undefined)?.name ?? "").toLowerCase();
  const script = String(meta.script ?? meta.script_name ?? meta.service ?? (a.resource?.type?.toLowerCase().includes("script") ? a.resource?.id : "") ?? "");
  const who = a.actor?.type ?? "unknown actor";
  const verb = a.action?.type ?? "change";
  const at = a.when;
  if (/route/.test(type)) return { host: name || zone || "*", message: `Worker route ${verb} ${name || ""} on ${zone || "a zone"} at ${at} (${who})`, alert: true };
  if (/domain/.test(type) && !/dns/.test(type)) {
    return { host: name || "*", message: `Worker custom domain ${verb} ${name} at ${at} (${who})`, alert: true };
  }
  if (/dns/.test(type)) {
    const ignored = exp.audit.ignoreRecordNames.some((g) => globMatch(g, name));
    const watched = exp.audit.alertDnsZones.some((z) => zone === z || name === z || name.endsWith("." + z));
    return { host: name || zone || "*", message: `DNS ${verb} ${name || ""} in ${zone || "a zone"} at ${at} (${who})`, alert: watched && !ignored };
  }
  if (/script|worker/.test(type)) {
    const watched = exp.audit.alertScripts.some((s) => s === script || name === s);
    return { host: script || "*", message: `Worker ${script || "script"} ${verb} at ${at} (${who})`, alert: watched };
  }
  return null;
}

// ---- output ------------------------------------------------------------------------

export function formatReport(r: WatchReport): string {
  const lines = [`URL watch (${r.generatedAt})`, ""];
  const w = Math.max(10, ...r.rows.map((x) => x.host.length));
  const a = Math.max(10, ...r.rows.map((x) => x.answeredBy.length));
  for (const x of r.rows) lines.push(`  ${x.host.padEnd(w)}  ${x.answeredBy.padEnd(a)}  ${x.tls.padEnd(28)}  ${x.publicDns}`);
  if (r.info.length) lines.push("", ...r.info.map((i) => `  ${i}`));
  lines.push("");
  if (r.ok) lines.push("OK: every hostname points where release/url-expectations.json says.");
  else {
    lines.push(`DEVIATIONS: ${r.deviations.length}`);
    for (const d of r.deviations) lines.push(`  - [${d.check}] ${d.host}: ${d.message}`);
    lines.push("", "If you did not make this change, treat it as a possible takeover: docs/runbooks/url-watch.md \"When it alerts\".");
  }
  return lines.join("\n");
}

/** One summary line set for `npm run ops`. */
export function opsSummary(r: WatchReport): { lines: string[]; hints: string[] } {
  const lines = ["Where our URLs point (npm run url-watch)"];
  lines.push(`  ${r.rows.length} hostnames checked, ${r.deviations.length} deviation${r.deviations.length === 1 ? "" : "s"}`);
  for (const d of r.deviations.slice(0, 8)) lines.push(`  - [${d.check}] ${d.host}: ${d.message}`);
  if (r.deviations.length > 8) lines.push(`  … ${r.deviations.length - 8} more (npm run url-watch)`);
  return { lines, hints: r.ok ? [] : [`url-watch found ${r.deviations.length} deviation(s): npm run url-watch`] };
}

/** The security@ notice: which host, which check, what changed. No secret, no account, no token. */
export function notifyEmail(r: WatchReport, opts: { from: string; to: string; runUrl?: string }) {
  const hosts = [...new Set(r.deviations.map((d) => d.host))];
  return {
    from: opts.from.trim(),
    to: opts.to.split(",").map((s) => s.trim()).filter(Boolean),
    subject: `URL watch: ${r.deviations.length} deviation${r.deviations.length === 1 ? "" : "s"} (${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? ", …" : ""})`,
    text:
      `The hourly URL watch found hostnames that do not point where release/url-expectations.json says.\n\n` +
      r.deviations.map((d) => `- ${d.host} [${d.check}]: ${d.message}`).join("\n") +
      `\n\nChecked at ${r.generatedAt}.${opts.runUrl ? `\nRun: ${opts.runUrl}` : ""}\n` +
      `If nobody on the team made this change, follow docs/runbooks/url-watch.md "When it alerts".\n`,
  };
}
