#!/usr/bin/env node
// Cash top-up codes (docs/voici-helpdesk.md §11). The operator runs this after taking the money.
//   FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs new <vouchers>
//   FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs void <code>
// The code is printed once; only its hash is kept. FLAGSHIP_APEX overrides flagshipserver.com (gym).
const [cmd, arg] = process.argv.slice(2);
const secret = process.env.FLAGSHIP_ADMIN_SECRET;
const units = Number(arg);
if (!secret || !["new", "void"].includes(cmd) || !arg || (cmd === "new" && !(Number.isSafeInteger(units) && units > 0))) {
  console.error("usage: FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs new <vouchers> | void <code>");
  process.exit(2);
}
const apex = process.env.FLAGSHIP_APEX || "flagshipserver.com";
const r = await fetch(`https://${apex}/api/admin/vouchers/cash-codes${cmd === "void" ? "/void" : ""}`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-admin-secret": secret },
  body: JSON.stringify(cmd === "new" ? { units } : { code: arg }),
});
const body = await r.json().catch(() => null);
if (!r.ok) {
  console.error(`refused: ${r.status} ${body?.code ?? body?.error ?? ""}`);
  process.exit(1);
}
console.log(cmd === "new" ? `${body.code}  (${body.units} vouchers)` : "cancelled");
