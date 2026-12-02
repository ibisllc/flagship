#!/usr/bin/env node
// Writes packages/protocol/test-vectors/dns-plan/vectors.json from the TS reference
// (docs/app-sync-and-failover.md §6a; packages/protocol/src/dnsPlan.ts).
//   npx tsc -b packages/protocol && node scripts/gen-dns-plan-vectors.mjs
// `--check` exits 1 when the file on disk differs.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as P from "../packages/protocol/dist/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "packages/protocol/test-vectors/dns-plan/vectors.json");

const TARGET = "notes.plucky-avocet.flagship.services";
const RELAY = { ipv4: ["149.248.216.86"], ipv6: ["2a09:8280:1::110:d2b6:0"] };
const base = { domain: "example.com", appTarget: TARGET, relayAddresses: RELAY, apexMode: "forward" };

const plan = (name, patch) => {
  const input = { ...base, ...patch };
  return { name, input, result: P.dnsPlan(input) };
};

const plans = [
  plan("forward: www only", {}),
  plan("relay: www plus the relay's A and AAAA", { apexMode: "relay" }),
  plan("relay with no CAA on the domain", { apexMode: "relay", domainHasNoCaa: true }),
  plan("forward with no CAA on the domain", { domainHasNoCaa: true }),
  plan("uppercase and trailing dot", { domain: "Example.COM." }),
  plan("IDN to punycode", { domain: "bücher.example" }),
  plan("IDN domain, target with case and trailing dot", { domain: "café.fr", appTarget: "NOTES.plucky-avocet.flagship.services." }),
  plan("domain under a country second level", { domain: "example.co.uk" }),
  plan("subdomain as the domain", { domain: "shop.example.com" }),
  plan("duplicate relay addresses collapse", { apexMode: "relay", relayAddresses: { ipv4: ["149.248.216.86", "149.248.216.86"], ipv6: [] } }),
  plan("IPv6 written long becomes compressed", { apexMode: "relay", relayAddresses: { ipv4: [], ipv6: ["2A09:8280:0001:0000:0000:0110:D2B6:0000"] } }),
  plan("refused: bare public suffix", { domain: "co.uk" }),
  plan("refused: single label", { domain: "com" }),
  plan("refused: hosting suffix", { domain: "github.io" }),
  plan("refused: our own zone", { domain: "flagship.services" }),
  plan("refused: under our own zone", { domain: "alice.fshp.app" }),
  plan("refused: starts with www", { domain: "www.example.com" }),
  plan("refused: scheme", { domain: "https://example.com" }),
  plan("refused: path", { domain: "example.com/shop" }),
  plan("refused: wildcard", { domain: "*.example.com" }),
  plan("refused: IP address", { domain: "192.0.2.1" }),
  plan("refused: empty", { domain: "" }),
  plan("refused: label too long", { domain: `${"a".repeat(64)}.com` }),
  plan("refused: target inside the domain", { appTarget: "www.example.com" }),
  plan("refused: target not a hostname", { appTarget: "notes alice" }),
  plan("refused: relay mode without addresses", { apexMode: "relay", relayAddresses: { ipv4: [], ipv6: [] } }),
  plan("refused: relay address not IPv4", { apexMode: "relay", relayAddresses: { ipv4: ["149.248.216.086"], ipv6: [] } }),
  plan("refused: relay address not IPv6", { apexMode: "relay", relayAddresses: { ipv4: [], ipv6: ["2a09::zz"] } }),
];

const okPlan = (patch) => {
  const r = P.dnsPlan({ ...base, ...patch });
  if (!r.ok) throw new Error(`plan refused: ${r.problem}`);
  return r.plan;
};
const diff = (name, planPatch, existing) => {
  const p = okPlan(planPatch);
  return { name, plan: p, existing, result: P.dnsDiff(p, existing) };
};
const rec = (type, name, content, extra = {}) => ({ type, name, content, ...extra });

const diffs = [
  diff("empty zone: create everything (relay, CAA)", { apexMode: "relay", domainHasNoCaa: true }, []),
  diff("already set: nothing to do", { apexMode: "relay" }, [
    rec("CNAME", "www.example.com", "notes.plucky-avocet.flagship.services", { id: "r1" }),
    rec("A", "example.com", "149.248.216.86", { id: "r2" }),
    rec("AAAA", "example.com", "2a09:8280:1:0:0:110:d2b6:0", { id: "r3" }),
  ]),
  diff("names and targets compared without case or trailing dot", {}, [
    rec("CNAME", "WWW.Example.com.", "Notes.plucky-avocet.flagship.services.", { id: "r1" }),
  ]),
  diff("old account stub becomes an update", {}, [rec("CNAME", "www.example.com", "plucky-avocet.flagship.services", { id: "r1" })]),
  diff("app's old label in the same account becomes an update", {}, [
    rec("CNAME", "www.example.com", "jotter.plucky-avocet.flagship.services", { id: "r1" }),
  ]),
  diff("our CNAME behind the host's proxy becomes an update", {}, [
    rec("CNAME", "www.example.com", "notes.plucky-avocet.flagship.services", { id: "r1", proxied: true }),
  ]),
  diff("conflict: www CNAME to another host", {}, [rec("CNAME", "www.example.com", "example.netlify.app", { id: "r1" })]),
  diff("conflict: www CNAME to another Flagship account", {}, [
    rec("CNAME", "www.example.com", "notes.other-user.flagship.services", { id: "r1" }),
  ]),
  diff("conflict: A at www", {}, [rec("A", "www.example.com", "203.0.113.5", { id: "r1" })]),
  diff("conflict: AAAA at www", {}, [rec("AAAA", "www.example.com", "2001:db8::5", { id: "r1" })]),
  diff("conflict: MX at www would be shadowed", {}, [rec("MX", "www.example.com", "mail.example.com", { id: "r1" })]),
  diff("conflict: TXT at www", {}, [rec("TXT", "www.example.com", "v=spf1 -all", { id: "r1" })]),
  diff("conflict: apex A elsewhere in relay mode (the relay's is still created)", { apexMode: "relay" }, [
    rec("A", "example.com", "203.0.113.7", { id: "r1" }),
  ]),
  diff("apex untouched in forward mode", {}, [
    rec("A", "example.com", "203.0.113.7", { id: "r1" }),
    rec("MX", "example.com", "mail.example.com", { id: "r2" }),
  ]),
  diff("conflict: apex CNAME in relay mode", { apexMode: "relay" }, [rec("CNAME", "example.com", "example.herokudns.com", { id: "r1" })]),
  diff("apex MX and TXT are left alone in relay mode", { apexMode: "relay" }, [
    rec("MX", "example.com", "mail.example.com", { id: "r1" }),
    rec("TXT", "example.com", "v=spf1 -all", { id: "r2" }),
  ]),
  diff("relay address behind the host's proxy becomes an update", { apexMode: "relay" }, [
    rec("A", "example.com", "149.248.216.86", { id: "r1", proxied: true }),
  ]),
  diff("conflict: the domain has a CAA after all", { domainHasNoCaa: true }, [rec("CAA", "example.com", '0 issue "digicert.com"', { id: "r1" })]),
  diff("CAA already ours", { domainHasNoCaa: true }, [rec("CAA", "example.com", '0 issue "letsencrypt.org"', { id: "r1" })]),
  diff("records at other names are ignored", { apexMode: "relay" }, [
    rec("A", "shop.example.com", "203.0.113.7", { id: "r1" }),
    rec("CNAME", "blog.example.com", "example.ghost.io", { id: "r2" }),
  ]),
];

const vectors = {
  description:
    "dnsPlan / dnsDiff (docs/app-sync-and-failover.md §6a). Every port must give `result` for `input` (plans) and for `plan` + `existing` (diffs), field for field and in order.",
  plans,
  diffs,
};
const json = JSON.stringify(vectors, null, 2) + "\n";
if (process.argv.includes("--check")) {
  let cur = "";
  try {
    cur = readFileSync(out, "utf8");
  } catch {}
  if (cur !== json) {
    console.error(`${out} is out of date: run node scripts/gen-dns-plan-vectors.mjs`);
    process.exit(1);
  }
} else {
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, json);
  console.log(`wrote ${out}`);
}
