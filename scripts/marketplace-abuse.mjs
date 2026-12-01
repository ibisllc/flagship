#!/usr/bin/env node
// marketplace-abuse — the owner's review of marketplace reports (docs/marketplace.md "Reports and takedowns"). Talks to
// /api/admin/marketplace/* on .com (packages/control-plane/src/marketplace.ts). Apple expects a report of
// user-generated content to be acted on within 24 h.
//
//   npm run marketplace-abuse -- list [--all]                      open reports (or every report), oldest first
//   npm run marketplace-abuse -- show <creator> <slug>             every report of one listing
//   npm run marketplace-abuse -- takedown <creator> <slug> <reason> down for good: the bundle is deleted
//   npm run marketplace-abuse -- restore <creator> <slug>          back up (an admin takedown needs a republish)
//   npm run marketplace-abuse -- dismiss <creator> <slug>          close its open reports, keep it listed
//
// Env: FLAGSHIP_ADMIN_SECRET (required), FLAGSHIP_BASE_URL (default https://flagshipserver.com).

import { fileURLToPath } from "node:url";

export function parseArgs(argv) {
  const o = { args: [], all: false };
  for (const a of argv) {
    if (a === "--all") o.all = true;
    else if (a === "-h" || a === "--help") o.help = true;
    else if (a.startsWith("--")) throw new Error(`unknown argument: ${a}`);
    else o.args.push(a);
  }
  o.verb = o.args.shift();
  if (o.help) return o;
  const need = { list: 0, show: 2, takedown: 3, restore: 2, dismiss: 2 }[o.verb];
  if (need === undefined) throw new Error("first argument: list | show | takedown | restore | dismiss");
  if (o.args.length !== need) throw new Error(`${o.verb} takes ${need} argument(s)`);
  return o;
}

export function client({ base, secret, fetchFn = fetch }) {
  return async (method, sub, body) => {
    const res = await fetchFn(`${base.replace(/\/+$/, "")}/api/admin/marketplace/${sub}`, {
      method,
      headers: { "x-admin-secret": secret, ...(body ? { "content-type": "application/json" } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`${method} ${sub}: ${res.status} ${text}`);
    return JSON.parse(text);
  };
}

export async function run(o, call, out = console.log) {
  if (o.verb === "list" || o.verb === "show") {
    const q = new URLSearchParams();
    if (o.verb === "show") {
      q.set("creator", o.args[0]);
      q.set("slug", o.args[1]);
      q.set("all", "1");
    } else if (o.all) q.set("all", "1");
    const { reports } = await call("GET", `reports?${q}`);
    if (reports.length === 0) out("no reports");
    for (const r of reports) {
      const when = new Date(r.createdAt).toISOString();
      const state = r.resolvedAt ? r.resolution : "OPEN";
      out(`${when}  ${state.padEnd(10)} ${r.creator}/${r.slug}  ${r.reason}${r.note ? `: ${r.note}` : ""}`);
    }
    return;
  }
  const [creator, slug, reason] = o.args;
  const res = await call("POST", o.verb, { creator, slug, ...(reason ? { reason } : {}) });
  out(`${o.verb}: ${creator}/${slug} (${res.resolvedReports ?? 0} report(s) closed)${o.verb === "restore" && res.bundleKept === false ? "; the creator must publish again" : ""}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const o = parseArgs(process.argv.slice(2));
    if (o.help) {
      console.log("usage: npm run marketplace-abuse -- list [--all] | show <creator> <slug> | takedown <creator> <slug> <reason> | restore <creator> <slug> | dismiss <creator> <slug>");
      process.exit(0);
    }
    const secret = process.env.FLAGSHIP_ADMIN_SECRET;
    if (!secret) throw new Error("FLAGSHIP_ADMIN_SECRET is not set");
    await run(o, client({ base: process.env.FLAGSHIP_BASE_URL ?? "https://flagshipserver.com", secret }));
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(1);
  }
}
