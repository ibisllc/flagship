#!/usr/bin/env node
/**
 * ohttp-relays — the community OHTTP relays (docs/outbound-proxy.md "Community relays"). Reads and writes
 * /api/admin/ohttp-relays (apps/com/src/ohttpCommunity.ts).
 *
 *   npm run ohttp-relays                                 every relay: state, listed, weight, checks, ASN
 *   npm run ohttp-relays -- --json                       the raw answer
 *   npm run ohttp-relays -- pause <relayId>              leave it out of the list (reversible)
 *   npm run ohttp-relays -- resume <relayId>             back to pending; listed again after it passes a check
 *   npm run ohttp-relays -- ban <relayId|operatorKey> [reason...]
 *   npm run ohttp-relays -- unban <relayId|operatorKey>
 *
 * Nothing here says who used which relay: no such data exists.
 * Env: FLAGSHIP_ADMIN_SECRET (required), FLAGSHIP_BASE_URL (default https://flagshipserver.com).
 */

const argv = process.argv.slice(2);
const json = argv.includes("--json");
const rest = argv.filter((a) => a !== "--json");
const secret = process.env.FLAGSHIP_ADMIN_SECRET;
const base = (process.env.FLAGSHIP_BASE_URL ?? "https://flagshipserver.com").replace(/\/+$/, "");
if (!secret) {
  console.error("FLAGSHIP_ADMIN_SECRET is not set.");
  process.exit(2);
}

function bodyFor(args) {
  if (args.length === 0) return { op: "list" };
  const [verb, id, ...reason] = args;
  if (!["pause", "resume", "ban", "unban"].includes(verb) || !id) {
    throw new Error("expected: pause|resume <relayId> | ban|unban <relayId|operatorKey> [reason]");
  }
  const target = /^[0-9a-f]{64}$/.test(id) ? { operatorKey: id } : /^[0-9a-f]{32}$/.test(id) ? { relayId: id } : null;
  if (!target) throw new Error("a relay id is 32 hex, an operator key 64 hex");
  if ((verb === "pause" || verb === "resume") && !target.relayId) throw new Error(`${verb} takes a relay id`);
  return { op: verb, ...target, ...(reason.length ? { reason: reason.join(" ") } : {}) };
}

let body;
try {
  body = bodyFor(rest);
} catch (e) {
  console.error(e.message);
  process.exit(2);
}
const res = await fetch(`${base}/api/admin/ohttp-relays`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-admin-secret": secret },
  body: JSON.stringify(body),
});
const out = await res.json().catch(() => ({}));
if (!res.ok) {
  console.error(`${res.status}: ${out.error ?? "failed"}`);
  process.exit(1);
}
if (json || body.op !== "list") {
  console.log(JSON.stringify(out, null, 2));
} else {
  const when = (t) => (t ? new Date(t).toISOString().slice(0, 16).replace("T", " ") : "-");
  console.log(`mode ${out.mode}; list ${out.list ? `${out.list.count} relays, signed ${when(out.list.issuedAt)}` : "none"}`);
  console.log(Object.entries(out.totals).map(([k, v]) => `${k} ${v}`).join(", "));
  for (const r of out.relays) {
    const last = r.lastCheck ? `${r.lastCheck.ok ? "ok" : r.lastCheck.detail} ${when(r.lastCheck.at)}` : "never checked";
    console.log(
      `${r.relayId}  ${r.state.padEnd(7)} ${r.listed ? `listed w${r.weightIfListed}` : "        "}  ${r.checksOk}/${r.checksOk + r.checksFailed} ok  AS${r.asn ?? "?"} ${r.ipPrefix ?? "?"}  ${last}  ${r.url}  key ${r.operatorKey.slice(0, 12)}…${r.contact ? `  ${r.contact}` : ""}`,
    );
  }
  for (const b of out.bannedOperators) console.log(`banned operator ${b.operatorKey}  ${when(b.at)}  ${b.reason}`);
}
