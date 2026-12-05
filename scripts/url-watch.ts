#!/usr/bin/env tsx
/**
 * url-watch: where every hostname we serve points, against release/url-expectations.json
 * (docs/runbooks/url-watch.md). Read-only: it changes nothing anywhere.
 *
 *   npm run url-watch                          every check it can run, a report, exit 1 on any deviation
 *   npm run url-watch -- --gym                 also the gym's names
 *   npm run url-watch -- --since-minutes 1440  how far back to read Cloudflare's audit log (default 70)
 *   npm run url-watch -- --json                the report as JSON
 *   npm run url-watch -- --require-cloudflare  a run without the Cloudflare token is itself a deviation (CI)
 *   npm run url-watch -- --notify              on a deviation, email security@ through Resend (CI)
 *
 * Env: CLOUDFLARE_URL_WATCH_TOKEN (read-only: Zone Read, DNS Read, Workers Routes Read, Workers Scripts
 * Read, Account Audit Logs Read) and CLOUDFLARE_ACCOUNT_ID for the Cloudflare half; without them it
 * checks public DNS, CAA, TLS and the recovery release only. --notify needs RESEND_API_KEY,
 * URL_WATCH_NOTIFY_TO and URL_WATCH_NOTIFY_FROM. Nothing it prints contains a token.
 *
 * Exit: 0 all as expected, 1 a deviation, 2 it could not run.
 */
import { readdirSync, readFileSync } from "node:fs";
import { connect } from "node:tls";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  type CfAuditEntry,
  type CfCustomDomain,
  type CfRecord,
  type CfRoute,
  type CloudflareReader,
  type CommittedRelease,
  type DohLookup,
  type ReleaseVerifier,
  type TlsProbe,
  type WatchReport,
  formatReport,
  notifyEmail,
  parseExpectations,
  runUrlWatch,
} from "./url-watch-lib.js";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
export const EXPECTATIONS_FILE = join(ROOT, "release", "url-expectations.json");
const CF = "https://api.cloudflare.com/client/v4";
const DOH = "https://cloudflare-dns.com/dns-query";

export function cloudflareReader(token: string, accountId: string, fetchFn: typeof fetch = fetch): CloudflareReader {
  async function get<T>(path: string): Promise<{ result: T; info?: { page?: number; total_pages?: number }; cursor?: string }> {
    const r = await fetchFn(`${CF}${path}`, { headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20_000) });
    const body = (await r.json().catch(() => ({}))) as { success?: boolean; result?: T; result_info?: { page?: number; total_pages?: number; cursor?: string }; errors?: { message?: string }[] };
    // Cloudflare's own error text only; the request (and so the token) is never echoed.
    if (!r.ok || body.success === false) throw new Error(`HTTP ${r.status}${body.errors?.[0]?.message ? `: ${body.errors[0].message}` : ""}`);
    return { result: body.result as T, info: body.result_info, cursor: body.result_info?.cursor };
  }
  async function all<T>(path: string): Promise<T[]> {
    const out: T[] = [];
    for (let page = 1; page <= 50; page++) {
      const sep = path.includes("?") ? "&" : "?";
      const r = await get<T[]>(`${path}${sep}page=${page}&per_page=${path.includes("dns_records") ? 5000 : 100}`);
      out.push(...(r.result ?? []));
      if (!r.info?.total_pages || page >= r.info.total_pages) break;
    }
    return out;
  }
  return {
    async zoneId(name) {
      const r = await get<{ id: string; name: string }[]>(`/zones?name=${encodeURIComponent(name)}`);
      return r.result?.find((z) => z.name === name)?.id ?? null;
    },
    async dnsRecords(zoneId) {
      return (await all<CfRecord>(`/zones/${zoneId}/dns_records`)).map((r) => ({ name: r.name, type: r.type, content: r.content, proxied: !!r.proxied }));
    },
    async workerRoutes(zoneId) {
      return (await get<CfRoute[]>(`/zones/${zoneId}/workers/routes`)).result.map((r) => ({ pattern: r.pattern, script: r.script ?? null }));
    },
    async customDomains() {
      return (await get<CfCustomDomain[]>(`/accounts/${accountId}/workers/domains`)).result.map((d) => ({ hostname: d.hostname, service: d.service, zone_name: d.zone_name }));
    },
    async auditLogs(sinceIso) {
      const out: CfAuditEntry[] = [];
      for (let page = 1; page <= 20; page++) {
        const r = await get<CfAuditEntry[]>(`/accounts/${accountId}/audit_logs?since=${encodeURIComponent(sinceIso)}&per_page=1000&page=${page}&direction=desc`);
        out.push(...(r.result ?? []));
        if ((r.result ?? []).length < 1000) break;
      }
      return out;
    },
  };
}

export const dohLookup = (fetchFn: typeof fetch = fetch): DohLookup => async (name, type) => {
  const r = await fetchFn(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(10_000) });
  if (!r.ok) throw new Error(`DoH HTTP ${r.status}`);
  const j = (await r.json()) as { Status: number; Answer?: { name: string; type: number; data: string }[] };
  return { status: j.Status, answers: j.Answer ?? [] };
};

export const tlsProbe: TlsProbe = (host) =>
  new Promise((resolve) => {
    const s = connect({ host, port: 443, servername: host, timeout: 10_000 }, () => {
      const c = s.getPeerCertificate();
      const issuer = c?.issuer as unknown as Record<string, string | string[]> | undefined;
      const org = issuer ? [issuer.O, issuer.CN].flat().filter(Boolean).join(" / ") : undefined;
      resolve({ ok: s.authorized, issuerOrg: org, validTo: c?.valid_to ? Date.parse(c.valid_to) : undefined, error: s.authorized ? undefined : String(s.authorizationError) });
      s.end();
    });
    s.on("timeout", () => {
      s.destroy();
      resolve({ ok: false, error: "timeout" });
    });
    s.on("error", (e) => resolve({ ok: false, error: e.message }));
  });

export function committedReleases(dir = join(ROOT, "release", "recovery")): CommittedRelease[] {
  let names: string[] = [];
  try {
    names = readdirSync(dir).filter((n) => /^[0-9a-f]{64}\.json$/.test(n));
  } catch {
    return [];
  }
  const out: CommittedRelease[] = [];
  for (const n of names) {
    try {
      const d = JSON.parse(readFileSync(join(dir, n), "utf8")) as { manifestSha256?: string; issuedAt?: number; apex?: string };
      if (typeof d.manifestSha256 === "string" && typeof d.issuedAt === "number" && typeof d.apex === "string") out.push({ manifestSha256: d.manifestSha256, issuedAt: d.issuedAt, apex: d.apex });
    } catch {
      /* a malformed file signs nothing */
    }
  }
  return out;
}

async function releaseVerifier(): Promise<ReleaseVerifier | null> {
  try {
    const m = await import("./recovery-release.js");
    return (doc, want) => {
      const v = m.verifyRecoveryRelease(doc, want);
      return v.ok ? { ok: true } : { ok: false, reason: v.reason };
    };
  } catch {
    return null; // @flagship/protocol not built: reported as a recovery.signature deviation
  }
}

export interface CliOptions { gym: boolean; json: boolean; notify: boolean; requireCloudflare: boolean; sinceMinutes: number }

export function parseArgs(argv: string[]): CliOptions {
  const o: CliOptions = { gym: false, json: false, notify: false, requireCloudflare: false, sinceMinutes: 70 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--gym") o.gym = true;
    else if (a === "--json") o.json = true;
    else if (a === "--notify") o.notify = true;
    else if (a === "--require-cloudflare") o.requireCloudflare = true;
    else if (a === "--since-minutes") o.sinceMinutes = Number(argv[++i]);
    else throw new Error(`unknown argument: ${a}`);
  }
  if (!Number.isInteger(o.sinceMinutes) || o.sinceMinutes < 1 || o.sinceMinutes > 43_200) throw new Error("--since-minutes takes a whole number from 1 to 43200");
  return o;
}

/** Run every check this environment allows. Used by the CLI and by `npm run ops -- urls`. */
export async function watch(o: Pick<CliOptions, "gym" | "requireCloudflare" | "sinceMinutes">, env: NodeJS.ProcessEnv = process.env): Promise<WatchReport> {
  const exp = parseExpectations(JSON.parse(readFileSync(EXPECTATIONS_FILE, "utf8")));
  const token = env.CLOUDFLARE_URL_WATCH_TOKEN;
  const account = env.CLOUDFLARE_ACCOUNT_ID;
  return runUrlWatch(exp, {
    cf: token && account ? cloudflareReader(token, account) : null,
    doh: dohLookup(),
    tls: tlsProbe,
    fetch,
    verifyRelease: await releaseVerifier(),
    committedReleases: committedReleases(),
    now: Date.now(),
    sinceMinutes: o.sinceMinutes,
    includeGym: o.gym,
    requireCloudflare: o.requireCloudflare,
  });
}

async function main(): Promise<number> {
  let o: CliOptions;
  try {
    o = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error((e as Error).message);
    return 2;
  }
  const report = await watch(o);
  console.log(o.json ? JSON.stringify(report, null, 2) : formatReport(report));
  if (!report.ok && o.notify) {
    const { RESEND_API_KEY: key, URL_WATCH_NOTIFY_TO: to, URL_WATCH_NOTIFY_FROM: from } = process.env;
    if (!key || !to || !from) console.error("--notify: RESEND_API_KEY, URL_WATCH_NOTIFY_TO or URL_WATCH_NOTIFY_FROM is not set; no notice sent");
    else {
      const runUrl = process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}` : undefined;
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
        body: JSON.stringify(notifyEmail(report, { from, to, runUrl })),
        signal: AbortSignal.timeout(15_000),
      }).catch((e: Error) => ({ ok: false, status: e.name }) as const);
      console.error(res.ok ? "notice sent to security@" : `notice NOT sent (Resend ${res.status})`);
    }
  }
  return report.ok ? 0 : 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then(
    (c) => process.exit(c),
    (e) => {
      console.error(`url-watch: ${e instanceof Error ? e.message : String(e)}`);
      process.exit(2);
    },
  );
}
