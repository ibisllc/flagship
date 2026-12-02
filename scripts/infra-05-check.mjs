#!/usr/bin/env node
// infra-05-check — is 0.5's infrastructure in place (docs/runbooks/0.5-infrastructure.md)? Read-only: lists the
// Workers' and the repo's secret NAMES (never values), the R2 buckets, and sends one sealed request through each
// production OHTTP relay. Exit 1 when anything is missing.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const COM = join(ROOT, "apps/com");
let missing = 0;
const line = (ok, what, hint = "") => {
  if (!ok) missing++;
  console.log(`${ok ? "ok     " : "MISSING"} ${what}${!ok && hint ? `  → ${hint}` : ""}`);
};
const run = (cmd, args, cwd = ROOT) => {
  try {
    return execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 120_000 });
  } catch {
    return "";
  }
};
const secretNames = (extra) => new Set([...run("npx", ["wrangler", "secret", "list", ...extra], COM).matchAll(/"name":\s*"([A-Z0-9_]+)"/g)].map((m) => m[1]));

const prod = secretNames([]);
const gym = secretNames(["-c", "wrangler.gym.toml"]);
for (const s of ["OHTTP_GATEWAY_KEYS", "DOMAIN_CONNECT_PRIVATE_KEY_PEM", "VAULT_INCLUDED_KEYS", "VAULT_S3_ACCESS_KEY_ID", "VAULT_S3_SECRET_ACCESS_KEY", "MARKETPLACE_SCAN_QUEUE_SECRET", "MARKETPLACE_SCANNER_PUBKEY_HEX"]) {
  line(prod.has(s), `.com secret ${s}`, "runbook step 2 (VAULT_S3_*) or the owner");
}
for (const s of ["VAULT_INCLUDED_KEYS", "VAULT_S3_ACCESS_KEY_ID", "VAULT_S3_SECRET_ACCESS_KEY"]) line(gym.has(s), `gym secret ${s}`, "runbook step 2");

const repo = new Set(run("gh", ["secret", "list", "--repo", "ibisllc/flagship"]).split("\n").map((l) => l.split(/\s+/)[0]).filter(Boolean));
for (const s of ["FLAGSHIP_R2_BUCKET", "FLAGSHIP_SCANNER_PRIV_HEX", "MARKETPLACE_SCAN_QUEUE_SECRET", "R2_ENDPOINT_URL_S3", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"]) {
  line(repo.has(s), `repo secret ${s}`, "runbook step 1");
}

const buckets = new Set([...run("npx", ["wrangler", "r2", "bucket", "list"], COM).matchAll(/name:\s+(\S+)/g)].map((m) => m[1]));
for (const b of ["flagship-marketplace", "flagship-marketplace-gym", "flagship-marketplace-scans", "flagship-vault", "flagship-vault-gym"]) line(buckets.has(b), `R2 bucket ${b}`);

try {
  const p = await import(join(ROOT, "packages/protocol/dist/index.js"));
  const cfg = await (await fetch("https://flagshipserver.com/api/ohttp/config")).json();
  line(!!cfg.keyConfigHex && cfg.relays?.length > 0, "production publishes a gateway key and a relay");
  const kc = p.parseOhttpKeyConfig(Buffer.from(cfg.keyConfigHex, "hex"));
  for (const r of cfg.relays ?? []) {
    const req = p.encodeBhttpRequest({ method: "GET", scheme: "https", authority: "flagshipserver.com", path: "/api/payments/config", headers: [], body: new Uint8Array(0) });
    const { encapsulated, context } = p.encapsulateOhttpRequest(kc, req);
    let ok = false;
    let why = "";
    try {
      const res = await fetch(r.url, { method: "POST", headers: { "content-type": "message/ohttp-req" }, body: encapsulated, signal: AbortSignal.timeout(15_000) });
      if (res.status === 200) ok = p.decodeBhttpResponse(p.decapsulateOhttpResponse(context, new Uint8Array(await res.arrayBuffer()))).status === 200;
      else why = `outer ${res.status}`;
    } catch (e) {
      why = e.message;
    }
    line(ok, `OHTTP round trip through ${r.url}`, why);
  }
} catch (e) {
  line(false, "OHTTP round trip", `${e.message} (build the protocol package: npx tsc -b packages/protocol)`);
}

{
  const txt = run("dig", ["+short", "TXT", "_dck1.domainconnect.flagshipserver.com"]);
  line(/p=1,a=RS256,d=/.test(txt), "Domain Connect public key at _dck1.domainconnect.flagshipserver.com", "runbook step 3");
}

console.log(missing ? `\n${missing} missing` : "\nall in place");
process.exit(missing ? 1 : 0);
