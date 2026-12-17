// The owner's app and box orders as the gym's admin device sends them: command v1 (pq-suites.md §29.5; Q01 P30). The
// box's signed account-key routes for these are gone; every group goes through here.
import { createHash } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { accessListSha256, normalizeAccessList, parseAccessList, serviceEnvValueSha256, withRule, type Command } from "@flagship/protocol";
import { joinedServer, sendCommand, signOwnerCommand, waitJoined } from "./accountHistory.js";
import type { Account, Box } from "./fleet.js";
import { assert, http, postJson, short, type Resp } from "./harness.js";

const sha256Hex = (s: string) => createHash("sha256").update(s).digest("hex");
const attachment = (s: string) => Buffer.from(s, "utf8").toString("hex");
export const appRef = (acct: Account, slug: string) => `${acct.username}--${slug}`;

/** Installs, or updates in place. Resolves the box's answer. */
export async function installApp(acct: Account, box: Box, slug: string, manifestJson: string): Promise<Resp> {
  await waitJoined(acct, box.fqdn);
  return sendCommand(acct, box, "app.install", { ref: appRef(acct, slug), manifestDigest: sha256Hex(manifestJson) }, attachment(manifestJson));
}

export const uninstallApp = (acct: Account, box: Box, ref: string): Promise<Resp> => sendCommand(acct, box, "app.uninstall", { ref });

/** Sets (with `value`) or unsets one variable. */
export function changeAppEnv(acct: Account, box: Box, ref: string, name: string, value?: string): Promise<Resp> {
  return value === undefined
    ? sendCommand(acct, box, "app.env", { ref, name, change: "unset" })
    : sendCommand(acct, box, "app.env", { ref, name, change: "set", valueHash: serviceEnvValueSha256(value) }, attachment(value));
}

export const setFrontPage = (acct: Account, box: Box, label: string): Promise<Resp> => sendCommand(acct, box, "server.front-page", { label });

/** `target` is the access page's rank target (`aid:<hex>`, `share:<id>`, …). */
export const setRank = (acct: Account, box: Box, ref: string, target: string, rank: string): Promise<Resp> =>
  sendCommand(acct, box, "members.rank", { ref, target, rank });

export const removeMember = (acct: Account, box: Box, ref: string, aidHex: string): Promise<Resp> =>
  sendCommand(acct, box, "members.remove", { ref, target: aidHex.toLowerCase() });

/** `server.journal-read`: the command is run once and the lines are its reply. */
export async function journalCommand(acct: Account, box: Box, lines: number, unit = "flagship-daemon"): Promise<Command> {
  return signOwnerCommand(acct, box, "server.journal-read", { unit, lines });
}
export const postJournal = (box: Box, command: Command): Promise<Resp> => postJson(`https://${box.fqdn}/api/journal`, { command }, {}, 60_000);

export const copyApp = async (acct: Account, from: Box, to: Box, ref: string): Promise<Resp> => {
  const source = await joinedServer(acct, from.fqdn);
  assert(source, `${from.fqdn} has not joined the account yet`);
  return sendCommand(acct, to, "app.copy", { ref, source: source.serverId });
};

/** The owner's access list for `ref` with `host` allowed (`app.access-list`: the list rides beside its digest). */
export async function allowEgress(acct: Account, box: Box, session: string, ref: string, host: string): Promise<void> {
  const cur = await http(`https://${box.fqdn}/api/screens/services/${encodeURIComponent(ref)}/access`, { headers: { "x-flagship-session": session } });
  const list = withRule(normalizeAccessList(String(cur.json?.list ?? cur.json?.access?.list ?? "")), "allow", host);
  const rules = parseAccessList(list).rules;
  const names = (a: "allow" | "deny") => [...new Set(rules.filter((r) => r.action === a).map((r) => r.target))].sort();
  const r = await sendCommand(acct, box, "app.access-list", { ref, allow: names("allow"), deny: names("deny"), listDigest: accessListSha256(list) }, attachment(list));
  assert(r.status === 200, `access list ${r.status}: ${short(r.text)}`);
}

/** The same command with its Ed25519 signature broken: every box must refuse it. */
export function forged(command: Command): Command {
  const c = structuredClone(command) as Command & { sig: { ed: string } };
  c.sig.ed = bytesToHex(new Uint8Array(64));
  return c;
}

/**
 * Commands a box must refuse in place of `(op, payload)`: broken or missing signature, signed by another account's
 * admin credential, addressed to another box of this account, and an hour old.
 */
export async function refusedCommands(
  acct: Account,
  box: Box,
  op: string,
  payload: Record<string, unknown>,
  stranger: Account,
  otherBox: Box,
): Promise<Array<{ label: string; command: unknown }>> {
  const good = await signOwnerCommand(acct, box, op, payload);
  const flipped = structuredClone(good) as Command & { sig: { ed: string } };
  flipped.sig.ed = (flipped.sig.ed[0] === "0" ? "1" : "0") + flipped.sig.ed.slice(1);
  const { sig: _sig, ...unsigned } = good;
  const old = Date.now() - 3_600_000;
  return [
    { label: "all-zero signature", command: forged(good) },
    { label: "one bit flipped", command: flipped },
    { label: "signature left out", command: unsigned },
    { label: "signed by account B's admin credential", command: await signOwnerCommand(acct, box, op, payload, stranger) },
    { label: `addressed to ${otherBox.fqdn}`, command: await signOwnerCommand(acct, otherBox, op, payload) },
    { label: "an hour old", command: await signOwnerCommand(acct, box, op, payload, acct, { issuedAt: old, expiresAt: old + 600_000 }) },
  ];
}
