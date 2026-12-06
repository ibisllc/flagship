// The account's authorization history as the gym's admin device holds it (pq-suites.md §28): its admin credential
// (derived from the KEK for demo accounts, random for real ones), the chain read from `.com`, the slot reserved for a
// new box with the recipe pin (§28.12, as a phone does at create), and owner commands (§29) sent to a box.
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { deriveDemoAdminCredential } from "@flagship/control-plane";
import {
  commandOpId,
  OPS,
  credentialId,
  deriveJoinKey,
  hybridSigKeygen,
  reserveJoinSlots,
  signCommand,
  signRecipeAuthPin,
  slotsChange,
  verifyChain,
  type AuthState,
  type Command,
  type CredentialSecrets,
} from "@flagship/protocol";
import { accountReadHeaders, useCredentialForReads } from "../readToken.js";
import { CONTROL, KEK, assert, http, postJson, short, sleep } from "./harness.js";
import type { Account, Box } from "./fleet.js";

export function adminCredential(acct: Account): { credId: string; secrets: Required<CredentialSecrets> } {
  const secrets = acct.keys.authCred ?? (acct.demo ? deriveDemoAdminCredential(Buffer.from(KEK, "hex"), acct.username) : undefined);
  assert(secrets, `no admin credential held for ${acct.username}`);
  const pk = hybridSigKeygen(secrets.edSeed, secrets.mldsaSeed).publicKey;
  return { credId: credentialId(pk.subarray(0, 32), pk.subarray(32)), secrets };
}

/** A `com.read-token` command (§29.5) signed by the account's admin credential on the head `.com` serves. */
export async function mintCredentialReadToken(acct: Account): Promise<{ token: string; expiresAt: number }> {
  const signer = adminCredential(acct);
  const h = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(acct.username)}/auth-state/head`);
  assert(h.status === 200, `auth-state head ${h.status}: ${short(h.text)}`);
  const now = Date.now();
  const command: Command = signCommand(
    {
      v: 1, op: "com.read-token", accountId: String(h.json.accountId), serverId: "*", signer: signer.credId, authVersion: Number(h.json.version),
      stateHash: String(h.json.stateHash), payload: { scope: "account", opId: commandOpId(now) }, nonce: bytesToHex(randomBytes(16)),
      issuedAt: now, expiresAt: now + 240_000,
    },
    signer.secrets.edSeed,
    signer.secrets.mldsaSeed,
  );
  const r = await postJson(`https://${CONTROL}/api/accounts/${encodeURIComponent(acct.username)}/read-token`, { command });
  assert(r.status === 200 && typeof r.json?.token === "string", `read token ${r.status}: ${short(r.text)}`);
  return { token: r.json.token, expiresAt: Number(r.json.expiresAt) };
}

/**
 * A `.com` command (`com.server-create`, `com.rck-register`) signed by the account's admin credential on the head `.com`
 * serves (pq-suites.md §36), as a phone sends it at create.
 */
export async function signCreateCommand(acct: Account, op: string, payload: Record<string, unknown>, serverId = "*"): Promise<Command> {
  const signer = adminCredential(acct);
  const h = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(acct.username)}/auth-state/head`);
  assert(h.status === 200, `auth-state head ${h.status}: ${short(h.text)}`);
  const now = Date.now();
  return signCommand(
    {
      v: 1, op, accountId: String(h.json.accountId), serverId, signer: signer.credId, authVersion: Number(h.json.version),
      stateHash: String(h.json.stateHash), payload: { ...payload, opId: commandOpId(now) }, nonce: bytesToHex(randomBytes(16)),
      issuedAt: now, expiresAt: now + 240_000,
    },
    signer.secrets.edSeed,
    signer.secrets.mldsaSeed,
  );
}

/** Every read of this account's `.com` routes from now on carries a credential-minted token (see readToken.ts). */
export function readWithCredential(acct: Account): void {
  useCredentialForReads(CONTROL, acct.username, () => mintCredentialReadToken(acct));
}

export interface History {
  accountId: string;
  genesisHash: string;
  head: AuthState;
}

/** The chain `.com` serves, verified from its genesis. */
export async function readHistory(acct: Account): Promise<History> {
  readWithCredential(acct);
  const h = await http(`https://${CONTROL}/api/accounts/${encodeURIComponent(acct.username)}/auth-state/head`);
  assert(h.status === 200, `auth-state head ${h.status}: ${short(h.text)}`);
  const accountId = String(h.json.accountId);
  const headers = await accountReadHeaders(CONTROL, acct.username, acct.keys.irk);
  const r = await http(`https://${CONTROL}/api/accounts/${accountId}/auth-state?after=0`, { headers });
  assert(r.status === 200, `auth-state chain ${r.status}: ${short(r.text)}`);
  const hops = r.json.hops as Array<{ body: { issuedAt: number } }>;
  const first = verifyChain(hops.slice(0, 1), Date.now(), { gym: true });
  const v = verifyChain(hops, Date.now(), { gym: true });
  assert(first.ok && v.ok, `the served chain does not verify (${v.ok ? "genesis" : v.code})`);
  return { accountId, genesisHash: first.state.stateHash, head: v.state };
}

/** Reserves `serverDomain`'s slot and returns what the recipe carries: the account pin and the enrolment secret. */
export async function reserveServer(acct: Account, serverDomain: string, serial: string, expiresAt: number): Promise<Record<string, unknown>> {
  const signer = adminCredential(acct);
  const secret = new Uint8Array(randomBytes(32));
  const key = deriveJoinKey(secret).pub;
  let h = await readHistory(acct);
  for (let attempt = 1; ; attempt++) {
    const now = Date.now();
    const slots = reserveJoinSlots(h.head.body, { domain: serverDomain, enrolKey: key, expiresAt, unlockMode: "approve", signer: signer.credId }, now);
    const r = await postJson(`https://${CONTROL}/api/accounts/${h.accountId}/auth-state`, { hops: [slotsChange(h.head, slots, signer, now)] });
    if (r.status === 200) break;
    assert(r.status === 409 && attempt < 3, `reserve ${serverDomain}: ${r.status} ${short(r.text)}`);
    h = await readHistory(acct);
  }
  h = await readHistory(acct);
  const pin = { accountId: h.accountId, genesisHash: h.genesisHash, headVersion: h.head.body.version, headHash: h.head.stateHash };
  const authPin = signRecipeAuthPin({ v: 1, ...pin, serverDomain, serial, joinKeyId: key.id, issuedAt: Date.now() }, signer.secrets);
  return { ...pin, authPin, enrollmentKeyHex: bytesToHex(secret) };
}

/** The box's entry in the history once it joined (null until then). */
export async function joinedServer(acct: Account, serverDomain: string): Promise<{ serverId: string } | null> {
  const h = await readHistory(acct);
  return h.head.body.servers.find((s) => s.domain === serverDomain) ?? null;
}

/**
 * The box's join (§28.12): the history lists its domain. Polls up to `minutes`.
 */
export async function waitJoined(acct: Account, serverDomain: string, minutes = 6): Promise<{ serverId: string }> {
  const deadline = Date.now() + minutes * 60_000;
  for (;;) {
    const e = await joinedServer(acct, serverDomain);
    if (e) return e;
    assert(Date.now() < deadline, `${serverDomain} did not join the account history`);
    await sleep(15_000);
  }
}

/**
 * An owner command to one box (§29), signed by `signAs`'s admin credential (default: the account's own) on the head
 * `.com` serves; `over` sets fields of the command before it is signed (a test of a refusal).
 */
export async function signOwnerCommand(acct: Account, box: Box, op: string, payload: Record<string, unknown> = {}, signAs: Account = acct, over: Partial<Command> = {}): Promise<Command> {
  const signer = adminCredential(signAs);
  const h = await readHistory(acct);
  const entry = h.head.body.servers.find((s) => s.domain === box.fqdn);
  assert(entry, `${box.fqdn} has not joined the account yet`);
  const now = Date.now();
  return signCommand(
    {
      v: 1, op, accountId: h.accountId, serverId: OPS[op]?.target === "account" ? "*" : entry.serverId, signer: signer.credId, authVersion: h.head.body.version,
      stateHash: h.head.stateHash, payload: { ...payload, opId: commandOpId(now) }, nonce: bytesToHex(randomBytes(16)),
      issuedAt: now, expiresAt: now + 600_000, ...over,
    } as Parameters<typeof signCommand>[0],
    signer.secrets.edSeed,
    signer.secrets.mldsaSeed,
  );
}

/**
 * An owner command to one box (§29): signed by the admin credential on the account's head, sent to the box's own
 * `/api/commands`. The box fetches its own head receipt for a sensitive op.
 */
export async function sendCommand(acct: Account, box: Box, op: string, payload: Record<string, unknown> = {}, attachment?: string) {
  const command = await signOwnerCommand(acct, box, op, payload);
  return postJson(`https://${box.fqdn}/api/commands`, { command, ...(attachment ? { attachment } : {}) }, {}, 120_000);
}

/**
 * The owner's server order (§29.5 `server.order`, an account op): one command naming the account's servers by id in
 * `domains` order, handed to every box in `boxes` (each adopts it through its command gate; the boxes also pass it on).
 */
export async function setServerOrder(acct: Account, boxes: Box[], domains: string[]): Promise<{ issuedAt: number; results: Array<{ box: Box; status: number; text: string }> }> {
  const signer = adminCredential(acct);
  const h = await readHistory(acct);
  const order = domains.map((d) => {
    const e = h.head.body.servers.find((s) => s.domain === d);
    assert(e, `${d} has not joined the account yet`);
    return e.serverId;
  });
  const now = Date.now();
  const command: Command = signCommand(
    {
      v: 1, op: "server.order", accountId: h.accountId, serverId: "*", signer: signer.credId, authVersion: h.head.body.version,
      stateHash: h.head.stateHash, payload: { order, opId: commandOpId(now) }, nonce: bytesToHex(randomBytes(16)),
      issuedAt: now, expiresAt: now + 600_000,
    },
    signer.secrets.edSeed,
    signer.secrets.mldsaSeed,
  );
  // `.com`'s lane keeps it as the account's order (what /pods carries), as the apps send it; the boxes take it directly too.
  const lane = await postJson(`https://${CONTROL}/api/accounts/${h.accountId}/box-commands`, { command });
  assert(lane.status === 200, `box-commands lane ${lane.status}: ${short(lane.text)}`);
  const results: Array<{ box: Box; status: number; text: string }> = [];
  for (const box of boxes) {
    const r = await postJson(`https://${box.fqdn}/api/commands`, { command }, {}, 120_000);
    results.push({ box, status: r.status, text: short(r.text) });
  }
  return { issuedAt: now, results };
}
