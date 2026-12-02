#!/usr/bin/env node
/**
 * The gym relay's IPv4 in DNS (owner, 2026-12-01: the gym holds a dedicated IPv4 only during a run). The A records at
 * `gym.flagship.services`, `*.gym.flagship.services` and `gym-a.tunnel.gym.flagship.services` name the address the gym
 * relay holds now, or are absent while it holds none: a released address can go to another Fly customer, and a name of
 * ours must never point at it. AAAA records are never touched (the gym's IPv6 is free and stays). Run by
 * scripts/gym-relays.sh; no dependencies.
 *
 *   node scripts/gym-relay-dns.mjs publish <ipv4> [--dry-run]   exactly one A at each name, at <ipv4>, DNS only
 *   node scripts/gym-relay-dns.mjs unpublish [--dry-run]        no A at any of the names
 *   node scripts/gym-relay-dns.mjs show
 *
 * Env: GYM_DNS_TOKEN or ~/.config/flagship/gym-dns-token (Zone.DNS:Edit on the zone), GYM_DNS_ZONE (default
 * flagship.services), GYM_LIVE_SERVICES_APEX (default gym.flagship.services; must be a gym label of the zone).
 */
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const norm = (s) => String(s).toLowerCase().replace(/\.$/, "");

/** The names this tool manages; refuses any apex that is not a gym label of the zone (production is the zone itself). */
export function managedNames(apex, zone) {
  const a = norm(apex);
  const z = norm(zone);
  const label = a.endsWith(`.${z}`) ? a.slice(0, -(z.length + 1)) : "";
  if (!label || !/^gym[a-z0-9-]*$/.test(label)) throw new Error(`${a} is not a gym apex under ${z}`);
  return [a, `*.${a}`, `gym-a.tunnel.${a}`];
}

export function isIpv4(s) {
  const p = String(s).split(".");
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255);
}

/** What to create and delete so each managed name holds exactly one A at `ipv4` (none when `ipv4` is null). */
export function planGymRelayA(existing, names, ipv4) {
  const managed = new Set(names.map(norm));
  const plan = { create: [], delete: [], keep: [] };
  const kept = new Set();
  for (const r of existing) {
    if (String(r.type).toUpperCase() !== "A" || !managed.has(norm(r.name))) continue;
    const n = norm(r.name);
    if (ipv4 && r.content === ipv4 && r.proxied !== true && !kept.has(n)) {
      plan.keep.push(r);
      kept.add(n);
    } else plan.delete.push(r);
  }
  if (ipv4) for (const n of managed) if (!kept.has(n)) plan.create.push({ type: "A", name: n, content: ipv4 });
  return plan;
}

export class Zone {
  constructor(token, fetchImpl = fetch) {
    this.token = token;
    this.fetchImpl = fetchImpl;
    this.zoneId = "";
  }

  async cf(method, path, body) {
    const r = await this.fetchImpl(`https://api.cloudflare.com/client/v4${path}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.success) throw new Error(`Cloudflare ${method} ${path.split("?")[0]}: ${r.status} ${JSON.stringify(j.errors ?? j).slice(0, 200)}`);
    return j.result;
  }

  async id(zone) {
    if (!this.zoneId) {
      const z = await this.cf("GET", `/zones?name=${encodeURIComponent(zone)}`);
      if (!z?.[0]?.id) throw new Error(`no Cloudflare zone ${zone} for this token`);
      this.zoneId = z[0].id;
    }
    return this.zoneId;
  }

  /** The A records at the managed names (one exact-name query each). */
  async aRecords(zone, names) {
    const z = await this.id(zone);
    const out = [];
    for (const n of names) {
      const rs = await this.cf("GET", `/zones/${z}/dns_records?type=A&name=${encodeURIComponent(n)}&per_page=100`);
      out.push(...rs.filter((r) => norm(r.name) === norm(n)));
    }
    return out;
  }

  async apply(zone, plan, log) {
    const z = await this.id(zone);
    for (const r of plan.delete) {
      await this.cf("DELETE", `/zones/${z}/dns_records/${encodeURIComponent(r.id)}`);
      log(`deleted A ${r.name} ${r.content}`);
    }
    for (const r of plan.create) {
      await this.cf("POST", `/zones/${z}/dns_records`, { type: "A", name: r.name, content: r.content, ttl: 60, proxied: false });
      log(`created A ${r.name} ${r.content}`);
    }
  }
}

/** Publish (ipv4) or unpublish (null), then read the records back and fail unless they are exactly as planned. */
export async function syncGymRelayA({ zone, apex, ipv4, dryRun = false, cf, log = console.log }) {
  if (ipv4 !== null && !isIpv4(ipv4)) throw new Error(`not an IPv4 address: ${ipv4}`);
  const names = managedNames(apex, zone);
  const plan = planGymRelayA(await cf.aRecords(zone, names), names, ipv4);
  for (const r of plan.keep) log(`keep   A ${r.name} ${r.content}`);
  for (const r of plan.delete) log(`${dryRun ? "would delete" : "delete"} A ${r.name} ${r.content}`);
  for (const r of plan.create) log(`${dryRun ? "would create" : "create"} A ${r.name} ${r.content}`);
  if (dryRun) return plan;
  await cf.apply(zone, plan, log);
  const after = planGymRelayA(await cf.aRecords(zone, names), names, ipv4);
  if (after.create.length || after.delete.length) {
    throw new Error(`the zone does not hold what was written (${after.create.length} missing, ${after.delete.length} extra A records)`);
  }
  return plan;
}

function token() {
  const file = join(homedir(), ".config/flagship/gym-dns-token");
  const t = process.env.GYM_DNS_TOKEN || (existsSync(file) ? readFileSync(file, "utf8").trim() : "");
  if (!t) throw new Error(`no Cloudflare DNS token: set GYM_DNS_TOKEN or write ${file}`);
  return t;
}

async function main(argv) {
  const [cmd, arg] = argv.filter((a) => a !== "--dry-run");
  const dryRun = argv.includes("--dry-run");
  const zone = process.env.GYM_DNS_ZONE || "flagship.services";
  const apex = process.env.GYM_LIVE_SERVICES_APEX || "gym.flagship.services";
  const cf = new Zone(token());
  if (cmd === "publish" && arg) await syncGymRelayA({ zone, apex, ipv4: arg, dryRun, cf });
  else if (cmd === "unpublish") await syncGymRelayA({ zone, apex, ipv4: null, dryRun, cf });
  else if (cmd === "show") for (const r of await cf.aRecords(zone, managedNames(apex, zone))) console.log(`A ${r.name} ${r.content}${r.proxied ? " (proxied)" : ""}`);
  else {
    console.error("usage: gym-relay-dns.mjs publish <ipv4> | unpublish | show [--dry-run]");
    process.exit(2);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(`✗ gym-relay-dns: ${e.message}`);
    process.exit(1);
  });
}
