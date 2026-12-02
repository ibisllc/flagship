/**
 * Cloudflare as a DNS host for a custom domain (docs/app-sync-and-failover.md §6a): a thin, fixed mapping of a
 * `dnsDiff` onto Cloudflare's documented v4 DNS records API. Runtime-agnostic: the caller passes `fetch` and the token
 * the user pasted on their device; the token goes to Cloudflare only.
 *
 * It finds the zone (`GET /zones?name=`), lists the records at the plan's names (`GET /zones/:id/dns_records?name=`)
 * and applies create (`POST /zones/:id/dns_records`) and update (`PATCH /zones/:id/dns_records/:id`) lines in order.
 * Nothing is deleted, nothing is retried: the first answer that isn't a success stops the run with Cloudflare's own
 * error text.
 */
import { dnsDiff, isPublicSuffix, type DnsDiff, type DnsPlan, type DnsRecord } from "./dnsPlan.js";

export interface FetchLikeResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<FetchLikeResponse>;

export interface CloudflareDnsOptions {
  token: string;
  fetch: FetchLike;
  /** Default `https://api.cloudflare.com/client/v4`. */
  baseUrl?: string;
}

export type CloudflareDnsErrorCode = "cloudflare" | "zone-not-found" | "conflicts" | "unexpected-answer";

export class CloudflareDnsError extends Error {
  constructor(
    readonly code: CloudflareDnsErrorCode,
    message: string,
    readonly status: number = 0,
  ) {
    super(message);
    this.name = "CloudflareDnsError";
  }
}

export const CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4";

interface CfEnvelope {
  success?: unknown;
  errors?: unknown;
  result?: unknown;
  result_info?: { total_pages?: unknown };
}

interface CfRecord {
  id?: unknown;
  type?: unknown;
  name?: unknown;
  content?: unknown;
  proxied?: unknown;
  data?: { flags?: unknown; tag?: unknown; value?: unknown };
}

function cfErrorText(env: CfEnvelope | null, status: number): string {
  const errs = Array.isArray(env?.errors) ? (env!.errors as Array<{ code?: unknown; message?: unknown }>) : [];
  const parts = errs
    .map((e) => (typeof e?.message === "string" ? (typeof e.code === "number" ? `${e.code}: ${e.message}` : e.message) : ""))
    .filter((m) => m.length > 0);
  return parts.length > 0 ? parts.join("; ") : `HTTP ${status}`;
}

async function call(o: CloudflareDnsOptions, method: string, path: string, body?: unknown): Promise<CfEnvelope> {
  const url = `${(o.baseUrl ?? CLOUDFLARE_API_BASE).replace(/\/+$/, "")}${path}`;
  const res = await o.fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${o.token}`,
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  let env: CfEnvelope | null = null;
  try {
    const j = await res.json();
    env = j && typeof j === "object" ? (j as CfEnvelope) : null;
  } catch {
    env = null;
  }
  if (!res.ok || env?.success !== true) throw new CloudflareDnsError("cloudflare", cfErrorText(env, res.status), res.status);
  return env;
}

/** The Cloudflare zone holding `domain`: the domain itself, else the nearest parent that isn't a public suffix. */
export async function cloudflareFindZone(o: CloudflareDnsOptions, domain: string): Promise<{ id: string; name: string }> {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join(".");
    if (isPublicSuffix(name)) break;
    const env = await call(o, "GET", `/zones?name=${encodeURIComponent(name)}`);
    if (!Array.isArray(env.result)) throw new CloudflareDnsError("unexpected-answer", "zones: no result list");
    const hit = (env.result as Array<{ id?: unknown; name?: unknown }>).find(
      (z) => typeof z?.id === "string" && typeof z.name === "string" && z.name.toLowerCase() === name,
    );
    if (hit) return { id: hit.id as string, name };
  }
  throw new CloudflareDnsError("zone-not-found", domain);
}

function toRecord(r: CfRecord): DnsRecord | null {
  if (typeof r.id !== "string" || typeof r.type !== "string" || typeof r.name !== "string") return null;
  let content = typeof r.content === "string" ? r.content : "";
  if (r.type === "CAA" && r.data && typeof r.data.tag === "string" && typeof r.data.value === "string") {
    content = `${typeof r.data.flags === "number" ? r.data.flags : 0} ${r.data.tag} "${r.data.value}"`;
  }
  return {
    id: r.id,
    type: r.type,
    name: r.name.toLowerCase().replace(/\.$/, ""),
    content,
    ...(r.proxied === true ? { proxied: true } : {}),
  };
}

/** Every record Cloudflare holds at each of `names` (exact names). */
export async function cloudflareListRecords(
  o: CloudflareDnsOptions,
  zoneId: string,
  names: readonly string[],
): Promise<DnsRecord[]> {
  const out: DnsRecord[] = [];
  for (const name of [...new Set(names.map((n) => n.toLowerCase()))]) {
    for (let page = 1; ; page++) {
      const env = await call(
        o,
        "GET",
        `/zones/${encodeURIComponent(zoneId)}/dns_records?name=${encodeURIComponent(name)}&per_page=100&page=${page}`,
      );
      if (!Array.isArray(env.result)) throw new CloudflareDnsError("unexpected-answer", "dns_records: no result list");
      for (const r of env.result as CfRecord[]) {
        const rec = toRecord(r);
        if (!rec) throw new CloudflareDnsError("unexpected-answer", "dns_records: a record without id, type or name");
        out.push(rec);
      }
      const pages = typeof env.result_info?.total_pages === "number" ? env.result_info.total_pages : 1;
      if (page >= pages) break;
    }
  }
  return out;
}

/** The body Cloudflare takes for one of the plan's records: never proxied, automatic TTL. */
export function cloudflareRecordBody(r: DnsRecord): Record<string, unknown> {
  if (r.type === "CAA") {
    const m = /^(\d+)\s+(\S+)\s+"([^"]*)"$/.exec(r.content.trim());
    if (!m) throw new CloudflareDnsError("unexpected-answer", `CAA content: ${r.content}`);
    return { type: "CAA", name: r.name, ttl: 1, data: { flags: Number(m[1]), tag: m[2], value: m[3] } };
  }
  return { type: r.type, name: r.name, content: r.content, ttl: 1, proxied: false };
}

/** The zone and the diff for a plan, read from Cloudflare. */
export async function cloudflareDiffPlan(
  o: CloudflareDnsOptions,
  plan: DnsPlan,
): Promise<{ zone: { id: string; name: string }; existing: DnsRecord[]; diff: DnsDiff }> {
  const zone = await cloudflareFindZone(o, plan.domain);
  const existing = await cloudflareListRecords(o, zone.id, [plan.www, plan.domain]);
  return { zone, existing, diff: dnsDiff(plan, existing) };
}

/**
 * Apply a diff's create and update lines, in that order, one call each. Refuses a diff with conflicts, and an update
 * without the record id Cloudflare gave. Stops at the first refusal; what was applied before it stays applied.
 */
export async function cloudflareApplyDiff(
  o: CloudflareDnsOptions,
  zoneId: string,
  diff: DnsDiff,
): Promise<{ created: DnsRecord[]; updated: DnsRecord[] }> {
  if (diff.conflict.length > 0) {
    throw new CloudflareDnsError("conflicts", diff.conflict.map((c) => `${c.record.name} ${c.record.type}`).join(", "));
  }
  for (const u of diff.update) {
    if (typeof u.from.id !== "string" || u.from.id.length === 0) {
      throw new CloudflareDnsError("unexpected-answer", `no record id for ${u.from.name} ${u.from.type}`);
    }
  }
  const created: DnsRecord[] = [];
  const updated: DnsRecord[] = [];
  const zone = encodeURIComponent(zoneId);
  for (const r of diff.create) {
    const env = await call(o, "POST", `/zones/${zone}/dns_records`, cloudflareRecordBody(r));
    const rec = env.result && typeof env.result === "object" ? toRecord(env.result as CfRecord) : null;
    created.push(rec ?? r);
  }
  for (const u of diff.update) {
    const env = await call(o, "PATCH", `/zones/${zone}/dns_records/${encodeURIComponent(u.from.id!)}`, cloudflareRecordBody(u.to));
    const rec = env.result && typeof env.result === "object" ? toRecord(env.result as CfRecord) : null;
    updated.push(rec ?? u.to);
  }
  return { created, updated };
}
