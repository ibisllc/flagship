#!/usr/bin/env -S npx tsx
/**
 * Debug probe: install ONE service on a gym box via the real owner-IRK daemon
 * path and LEAVE it installed, so we can SSH in and inspect the daemon's actual
 * container + app-proxy hop (root-causing the serve 502). Does NOT uninstall.
 *
 *   GYM_ADMIN_SECRET=… GYM_DEMO_IRK_KEK=… LIVE_E2E_REUSE_USER=gymdbg \
 *     npx tsx tools/live-e2e/install-probe.ts [--port 80|8080] [--uninstall]
 */
import { appRef, installApp, uninstallApp } from "./lib/appOrders.js";
import { Account, type Box } from "./lib/fleet.js";

const SERVICES = process.env.GYM_LIVE_SERVICES_APEX || "gym.flagship.services";
const user = process.env.LIVE_E2E_REUSE_USER || "gymdbg";
const port = Number(process.argv.includes("--port") ? process.argv[process.argv.indexOf("--port") + 1] : 80);
const doUninstall = process.argv.includes("--uninstall");
const fqdn = `home.${user}.${SERVICES}`;
const slug = "probe";

async function http(url: string, opts: RequestInit, ms = 90000) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(url, { ...opts, signal: ac.signal });
    const text = await r.text();
    return { status: r.status, text };
  } finally {
    clearTimeout(t);
  }
}

async function main() {
  const acct = new Account(user);
  const box = { fqdn } as Box;
  const serviceId = appRef(acct, slug);

  if (doUninstall) {
    const r = await uninstallApp(acct, box, serviceId);
    console.log(`uninstall ${slug}: ${r.status} ${r.text.slice(0, 120)}`);
    return;
  }

  const manifest = JSON.stringify({
    schema_version: 1, name: slug, version: "0.1.0", description: "serve probe",
    runtime: { image: "traefik/whoami", port }, data: {},
    network: { subdomain: slug }, access: { enabled: true, public_routes: ["/"] },
    migration: { verification: "standard" },
  });
  const r = await installApp(acct, box, slug, manifest);
  console.log(`install ${slug} (port ${port}): ${r.status}`);
  console.log(`  body: ${r.text.slice(0, 300)}`);
  const list = await http(`https://${fqdn}/api/services`, {}, 20000);
  console.log(`  /api/services: ${list.text.slice(0, 400)}`);
  // External serve probe (through the hub → box TLS → app-proxy → container)
  const serve = await http(`https://${slug}.${fqdn}/`, {}, 15000).catch((e) => ({ status: 0, text: String(e) }));
  console.log(`  serve https://${slug}.${fqdn}/ → ${serve.status}  ${String(serve.text).replace(/\s+/g, " ").slice(0, 80)}`);
}

main().catch((e) => { console.error("probe failed:", e instanceof Error ? e.message : e); process.exit(1); });
