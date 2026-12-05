/**
 * The install-time disk-key backup (pq-suites.md §31.2; Q01 P23). The installer seals the 64-byte disk passphrase to
 * the account backup recipient of the account's verified authorization state, never to a key a relay hands it:
 *
 *   1. the recipe pins the account (`accountId`, `genesisHash`, the head the creating device saw, §28.5);
 *   2. the box mints its read token with the STK and fetches the chain from `.com`;
 *   3. a throwaway auth-state holder verifies every hop from the pinned genesis and refuses a head below the recipe's;
 *   4. the recipient, `accountId` and `umkEpoch` come from that verified head. The server id is the box's own
 *      (keyId(0x0002, STK Ed25519 ‖ ML-DSA)): the box makes its STK at install, so no state lists it yet.
 *
 * `.com` can withhold the chain (the install then fails and the install-time key stays) but cannot choose the key.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { checkAccountBackupRecipient, sealDiskBackup, signBoxReadTokenRequest, type Bytes, type DiskBackupWire } from "@flagship/protocol";
import { BoxAuthStateHolder, type AuthStatePin } from "./authState/holder.js";
import { HttpAuthStateSource } from "./authState/source.js";

export interface InstallDiskBackupOptions {
  controlOrigin: string;
  username: string;
  serverDomain: string;
  pin: AuthStatePin;
  stkPub: Bytes;
  /** keyId(0x0002, stkEd ‖ stkMldsa), hex. */
  serverId: string;
  signAsBox: (m: Bytes) => Bytes;
  passphrase: Bytes;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export class InstallDiskBackupError extends Error {
  constructor(readonly code: "read-token" | "auth-state" | "behind-recipe" | "bad-recipient", message: string) {
    super(message);
    this.name = "InstallDiskBackupError";
  }
}

async function mintReadToken(o: InstallDiskBackupOptions, fetchImpl: typeof fetch, now: number): Promise<string> {
  const username = o.username.toLowerCase();
  const box = {
    username,
    serverDomain: o.serverDomain.toLowerCase(),
    stkPubHex: Buffer.from(o.stkPub).toString("hex"),
    issuedAt: now,
    nonceHex: randomBytes(16).toString("hex"),
  };
  const r = await fetchImpl(`${o.controlOrigin}/api/accounts/${encodeURIComponent(username)}/read-token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ box, signature: signBoxReadTokenRequest(box, o.signAsBox) }),
    signal: AbortSignal.timeout(20_000),
  });
  const body = (await r.json().catch(() => ({}))) as { token?: unknown };
  if (!r.ok || typeof body.token !== "string") throw new InstallDiskBackupError("read-token", `read token refused: status ${r.status}`);
  return body.token;
}

/** One attempt: verify the chain from the recipe's genesis and seal to its head's recipient. */
export async function sealInstallDiskBackup(o: InstallDiskBackupOptions): Promise<DiskBackupWire> {
  const fetchImpl = o.fetchImpl ?? fetch;
  const now = o.now ?? Date.now;
  const controlOrigin = o.controlOrigin.replace(/\/+$/, "");
  const token = await mintReadToken({ ...o, controlOrigin }, fetchImpl, now());
  const source = new HttpAuthStateSource({ controlOrigin, authorization: async () => token, fetchImpl });
  const dataDir = await mkdtemp(join(tmpdir(), "flagship-install-auth-"));
  try {
    const holder = new BoxAuthStateHolder({ dataDir, pin: o.pin, source, now });
    await holder.load();
    await holder.sync();
    const head = holder.head();
    if (!head) {
      throw new InstallDiskBackupError("auth-state", holder.closedBecause() ?? "no authorization state from the recipe's genesis could be verified");
    }
    if (!holder.reachedRecipeHead()) {
      throw new InstallDiskBackupError("behind-recipe", "the account's authorization state is older than the recipe's");
    }
    const recipient = { keyId: head.body.accountBackupRecipient.keyId, xwingPub: head.body.accountBackupRecipient.xwingPub };
    try {
      checkAccountBackupRecipient(recipient);
    } catch (e) {
      throw new InstallDiskBackupError("bad-recipient", (e as Error).message);
    }
    return sealDiskBackup({
      recipient,
      accountId: head.body.accountId,
      serverId: o.serverId,
      umkEpoch: head.body.umkEpoch,
      issuedAt: now(),
      passphrase: o.passphrase,
    });
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
}
