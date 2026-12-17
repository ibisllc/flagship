#!/usr/bin/env -S npx tsx
/**
 * Reads a gym box's daemon journal with the account's demo admin credential:
 *   npx tsx tools/live-e2e/journal-cli.ts <user> <serverName> [lines] [regex]
 */
import { journalCommand, postJournal } from "./lib/appOrders.js";
import { Account, type Box } from "./lib/fleet.js";
import { SERVICES } from "./lib/harness.js";

const [user, serverName, linesArg, pattern] = process.argv.slice(2);
if (!user || !serverName) {
  process.stdout.write("usage: journal-cli.ts <user> <serverName> [lines] [regex]\n");
  process.exit(2);
}
const fqdn = `${serverName}.${user}.${SERVICES}`;
const acct = new Account(user);
const box = { fqdn } as Box;
const r = await postJournal(box, await journalCommand(acct, box, Number(linesArg ?? 300)));
const lines: string[] = r.json?.lines ?? r.json?.log ?? [];
const re = pattern ? new RegExp(pattern, "i") : null;
for (const l of lines) if (!re || re.test(l)) process.stdout.write(l + "\n");
if (r.status !== 200) process.stdout.write(`journal ${r.status}: ${r.text.slice(0, 200)}\n`);
