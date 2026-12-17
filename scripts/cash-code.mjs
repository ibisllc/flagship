#!/usr/bin/env node
// Cash codes and Enterprise grants (docs/voici-helpdesk.md §11). The operator runs this after taking the money.
//   FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs new <vouchers> | enterprise <days> | grant <orgId> <days>
//   FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs void <code>
// The code is printed once; only its hash is kept. FLAGSHIP_APEX overrides flagshipserver.com (gym).
const [cmd, arg, days] = process.argv.slice(2);
const secret = process.env.FLAGSHIP_ADMIN_SECRET;
const count = (v) => Number.isSafeInteger(Number(v)) && Number(v) >= 0;
const apex = process.env.FLAGSHIP_APEX || "flagshipserver.com";
const commands = {
  new: count(arg) && Number(arg) > 0 && ["/api/admin/vouchers/cash-codes", { units: Number(arg) }],
  void: arg && ["/api/admin/vouchers/cash-codes/void", { code: arg }],
  enterprise: count(arg) && Number(arg) > 0 && ["/api/admin/enterprise-codes", { days: Number(arg) }],
  "enterprise-void": arg && ["/api/admin/enterprise-codes/void", { code: arg }],
  grant: /^[0-9a-f]{32}$/.test(arg ?? "") && count(days) && [`/api/admin/orgs/${arg}/enterprise`, { days: Number(days) }],
};
const request = Object.hasOwn(commands, cmd ?? "") ? commands[cmd] : false;
if (!secret || !request) {
  console.error("usage: FLAGSHIP_ADMIN_SECRET=… node scripts/cash-code.mjs new <vouchers> | void <code> | enterprise <days> | enterprise-void <code> | grant <orgId> <days, 0 ends it>");
  process.exit(2);
}
const r = await fetch(`https://${apex}${request[0]}`, {
  method: "POST",
  headers: { "content-type": "application/json", "x-admin-secret": secret },
  body: JSON.stringify(request[1]),
});
const body = await r.json().catch(() => null);
if (!r.ok) {
  console.error(`refused: ${r.status} ${body?.code ?? body?.error ?? ""}`);
  process.exit(1);
}
if (cmd === "new") console.log(`${body.code}  (${body.units} vouchers)`);
else if (cmd === "enterprise") console.log(`${body.code}  (Enterprise, ${body.days} days)`);
else if (cmd === "grant") console.log(`Enterprise until ${new Date(body.enterpriseUntil).toISOString()}`);
else console.log("cancelled");
