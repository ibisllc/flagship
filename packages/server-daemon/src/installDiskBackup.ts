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
 *
 * R2 (§31.2): before sealing, the passphrase is tested against the root's LUKS volume (`cryptsetup open
 * --test-passphrase`), so a copy that would not open the disk is never deposited; the copy goes with the box's
 * manifest (keyd `disk.backup.sign`, or the installer's own STK signer on a box without keyd), keyslot generation 1.
 */
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import {
  checkAccountBackupRecipient,
  sealDiskBackup,
  signBoxReadTokenRequest,
  type Bytes,
  type DiskBackupManifestWire,
  type DiskBackupWire, verifyRecipeAuthPin } from "@flagship/protocol";
import { BoxAuthStateHolder, type AuthStatePin } from "./authState/holder.js";
import { HttpAuthStateSource } from "./authState/source.js";

export interface InstallDiskBackupOptions {
  controlOrigin: string;
  username: string;
  serverDomain: string;
  pin: AuthStatePin;
  /** The recipe's signed `authPin` and the order it must name (§31.6 [P48]). */
  authPin: unknown;
  serial: string;
  stkPub: Bytes;
  /** keyId(0x0002, stkEd ‖ stkMldsa), hex. */
  serverId: string;
  signAsBox: (m: Bytes) => Bytes;
  passphrase: Bytes;
  /** Throws unless the passphrase opens the disk (`luksTestPassphrase` on a box). */
  testPassphrase(passphrase: Bytes): Promise<void>;
  /** The box's manifest for the sealed copy, at keyslot generation 1. */
  signManifest(backup: DiskBackupWire): Promise<DiskBackupManifestWire>;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export class InstallDiskBackupError extends Error {
  constructor(readonly code: "luks" | "read-token" | "auth-state" | "behind-recipe" | "bad-pin" | "bad-recipient", message: string) {
    super(message);
    this.name = "InstallDiskBackupError";
  }
}

export async function mintReadToken(
  o: Pick<InstallDiskBackupOptions, "username" | "serverDomain" | "stkPub" | "signAsBox" | "controlOrigin">,
  fetchImpl: typeof fetch,
  now: number,
): Promise<string> {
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

function run(file: string, args: string[], input?: Bytes): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(file, args, { timeout: 60_000 }, (err, stdout, stderr) => {
      if (err) reject(new Error(String(stderr).trim() || err.message));
      else resolve(String(stdout));
    });
    child.stdin?.end(input ? Buffer.from(input) : undefined);
  });
}

/** Throws unless `passphrase` opens a keyslot of the LUKS volume under `/` (the same lookup as DISK_REKEY_SCRIPT). */
export async function luksTestPassphrase(passphrase: Bytes): Promise<void> {
  const src = (await run("findmnt", ["-n", "-o", "SOURCE", "/"])).trim();
  if (!src.startsWith("/dev/mapper/")) throw new Error("the root is not on an encrypted volume");
  const dev = /^\s*device:\s*(\S+)/m.exec(await run("cryptsetup", ["status", src.slice("/dev/mapper/".length)]))?.[1];
  if (!dev) throw new Error("no LUKS device under the root");
  await run("cryptsetup", ["open", "--test-passphrase", "--key-file", "-", dev], passphrase);
}

export interface InstallDiskBackupDeposit {
  backup: DiskBackupWire;
  manifest: DiskBackupManifestWire;
}

/** One attempt: test P against LUKS, verify the chain from the recipe's genesis, seal to its head's recipient, sign. */
export async function sealInstallDiskBackup(o: InstallDiskBackupOptions): Promise<InstallDiskBackupDeposit> {
  try {
    await o.testPassphrase(o.passphrase);
  } catch (e) {
    throw new InstallDiskBackupError("luks", `the passphrase does not open this disk: ${(e as Error).message}`);
  }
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
    const signed = verifyRecipeAuthPin(o.authPin, { serverDomain: o.serverDomain, serial: o.serial }, head, now());
    if (signed !== "ok") {
      throw new InstallDiskBackupError("bad-pin", `the recipe's account pin is not signed for this order by an admin device (${signed})`);
    }
    const recipient = { keyId: head.body.accountBackupRecipient.keyId, xwingPub: head.body.accountBackupRecipient.xwingPub };
    try {
      checkAccountBackupRecipient(recipient);
    } catch (e) {
      throw new InstallDiskBackupError("bad-recipient", (e as Error).message);
    }
    const backup = sealDiskBackup({
      recipient,
      accountId: head.body.accountId,
      serverId: o.serverId,
      umkEpoch: head.body.umkEpoch,
      issuedAt: now(),
      passphrase: o.passphrase,
    });
    return { backup, manifest: await o.signManifest(backup) };
  } finally {
    await rm(dataDir, { recursive: true, force: true });
  }
}
