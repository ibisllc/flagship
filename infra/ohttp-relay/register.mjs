#!/usr/bin/env node
// Register a community OHTTP relay with Flagship (docs/outbound-proxy.md "Community relays"; COMMUNITY.md).
// No dependencies; Node 22 or later.
//
//   node register.mjs keygen --out operator.key                 make an operator key (keep it secret, 0600)
//   node register.mjs register --url https://relay.example.org/ --key operator.key [--contact you@example.org]
//   node register.mjs status --url https://relay.example.org/
//
// --base https://flagshipserver.com (default) for another control plane. Registering says you run the relay under
// the operator policy in POLICY.md (flagship/ohttp-relay-policy/v1).
import { createHash, createPublicKey, randomBytes, sign as edSign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { operatorKeyFromSeedHex, RELAY_POLICY } from "./relay.mjs";

/** The operator's public key (64 hex) from its private key. */
export function publicKeyHex(key) {
  const der = createPublicKey(key).export({ format: "der", type: "spki" });
  return Buffer.from(der).subarray(-32).toString("hex");
}

/** The registration body, signed (`flagship/ohttp-relay-register/v1`). */
export function signedRegistration({ url, contact = "", issuedAt = Date.now() }, key) {
  const operatorKey = publicKeyHex(key);
  const bytes = Buffer.from(`flagship/ohttp-relay-register/v1|${url}|${operatorKey}|${contact}|${RELAY_POLICY}|${issuedAt}`, "utf8");
  return { url, operatorKey, contact, policy: RELAY_POLICY, issuedAt, sig: edSign(null, bytes, key).toString("hex") };
}

/** The URL as `.com` wants it: written the way the URL parser writes it, https, no query or fragment. */
export function normalizeRelayUrl(raw) {
  const u = new URL(raw);
  if (u.protocol !== "https:") throw new Error("the relay URL must be https");
  if (u.search || u.hash || u.username || u.password) throw new Error("the relay URL takes no query, fragment or login");
  return u.href;
}

export const relayIdOf = (url) => createHash("sha256").update(url, "utf8").digest("hex").slice(0, 32);

function args(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) o[a.slice(2)] = argv[++i];
    else o._.push(a);
  }
  return o;
}

async function main(argv) {
  const o = args(argv);
  const base = (o.base ?? "https://flagshipserver.com").replace(/\/+$/, "");
  const cmd = o._[0];
  if (cmd === "keygen") {
    if (!o.out) throw new Error("keygen needs --out <file>");
    const seed = randomBytes(32).toString("hex");
    writeFileSync(o.out, `${seed}\n`, { mode: 0o600, flag: "wx" });
    console.log(`operator key written to ${o.out}`);
    console.log(`public key ${publicKeyHex(operatorKeyFromSeedHex(seed))}`);
    return;
  }
  if (cmd === "register") {
    if (!o.url || !o.key) throw new Error("register needs --url and --key");
    const url = normalizeRelayUrl(o.url);
    const key = operatorKeyFromSeedHex(readFileSync(o.key, "utf8"));
    const body = signedRegistration({ url, contact: o.contact ?? "" }, key);
    const res = await fetch(`${base}/api/ohttp/relays/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`${res.status} ${out.code ?? ""}: ${out.error ?? "refused"}`);
    console.log(`registered ${url} as ${out.relayId} (${out.state}). Flagship checks it within a few hours; it is listed after a day of passing checks.`);
    return;
  }
  if (cmd === "status") {
    if (!o.url) throw new Error("status needs --url");
    const url = normalizeRelayUrl(o.url);
    const res = await fetch(`${base}/api/ohttp/relays/${relayIdOf(url)}`);
    console.log(JSON.stringify(await res.json(), null, 2));
    return;
  }
  throw new Error("usage: register.mjs keygen --out <file> | register --url <url> --key <file> [--contact <c>] | status --url <url>");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).catch((e) => {
    console.error(e.message);
    process.exit(1);
  });
}
