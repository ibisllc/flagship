import { appUpdateRequired } from "./clientUpdate.js";
import {
  DiskBackupError,
  checkDiskBackupManifest,
  diskBackupSealedDigest,
  parseDiskBackup,
  parseDiskBackupManifest,
  verifyDiskKeyslotReport,
  verifyPutSealedLuksKey,
  type AuthHop,
  type AuthStateBody,
  type PutSealedLuksKey,
} from "@flagship/protocol";
import type { AuthStateStorage, LuksKeyStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
import { hexToBytes } from "./hex.js";
import {
  ACCOUNT_KEY_HOLDERS_ONLY,
  ACCOUNT_READ_HEADERS,
  requireAccountRead,
  type AccountReadTokenDeps,
} from "./accountReadToken.js";
import { conflict, forbidden, malformed, notFound, type HandlerResponse, type HandlerResponseWithHeaders } from "./types.js";

/**
 * The server's disk-key backup `.com` keeps for the account (pq-suites.md §31.2, Q01 P23; never readable here).
 *
 * `POST /api/server/:host/sealed-luks-key`   `{ request: { serverId: <host>, backup: <disk-backup/v3 wire>,
 *                                            manifest: <disk-backup-manifest/v1>, issuedAt }, signature }`, signed by
 *                                            the server identity over `flagship/put-sealed-luks-key/v1` with the
 *                                            envelope bytes
 * `GET  /api/server/:host/sealed-luks-key`   the account's read token; answers `{ serverDomain, backup, manifest,
 *                                            keyslotGen, storedAt, copies, keyslotReport, status }`
 *
 * R2 (§31.2): `.com` keeps the current and the previous keyslot generation (`copies`, newest first; `backup` and
 * `manifest` are the newest), never "the newest umkEpoch" alone. A deposit is checked against the account's effective
 * head (the stored head): the account is the server's, the copy is sealed to the head's `accountBackupRecipient` at
 * the head's `umkEpoch`, and, once the head lists the server, the manifest verifies under the STK the head names (at
 * install no state lists the new server yet: then only the manifest's fields are checked against the copy; the
 * apps verify the signature before opening, §31.2 "Verifying a copy"). An older generation than one on file is
 * refused (409 `backup-generation`), as is an older epoch within a generation. `keyslotReport` is keyd's newest
 * verified report from the heartbeat (`handleDiskKeyslotReport`), the evidence a verifier holds the copy against.
 * `status` is "unchecked" until an app has opened the copy and sent `server.disk-backup-verified` (P03R's op; the box
 * does not report it yet). The installer makes the first copy, the box (keyd) the next at a keyslot change or a
 * `umk-rotate`; only an admin phone or the recovery surface can open one (restore), so routine unlocks never read it. The §24 deposit, the pre-0.5 X25519 copy, its move
 * (`…/hybrid`) and the account-key-change re-seal (`…/rekey`) are gone (clean cutover, q01-plan-v2 §5).
 */
export interface LuksKeyDeps {
  servers: ServerStorage;
  usernames: UsernameStorage;
  luksKeys: LuksKeyStorage;
  /** The account's effective head and its name (the checks above). */
  authStates: Pick<AuthStateStorage, "head" | "usernameFor">;
  maxAgeMs?: number;
  now?: () => number;
}

export interface LuksKeyReadDeps {
  servers: ServerStorage;
  luksKeys: LuksKeyStorage;
  readTokens: AccountReadTokenDeps;
  now?: () => number;
}

const DEFAULT_MAX_AGE = 5 * 60_000;

export async function handlePutSealedLuksKey(deps: LuksKeyDeps, host: string, body: unknown): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;
  const b = body as { request?: Record<string, unknown>; signature?: unknown } | null;
  const r = b?.request ?? {};
  if (typeof r.serverId !== "string" || typeof r.issuedAt !== "number" || typeof b?.signature !== "string" || !/^[0-9a-f]{128}$/.test(b.signature)) {
    return malformed("malformed body");
  }
  if (r.serverId !== host) return forbidden("serverId / host mismatch");
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  if (reg.revokedAt) return forbidden("server is revoked");
  if (Math.abs(now() - r.issuedAt) > maxAgeMs) return forbidden("stale request");
  let backup;
  try {
    backup = parseDiskBackup(r.backup);
  } catch (e) {
    const code = e instanceof DiskBackupError ? e.code : "bad-encoding";
    return { status: 400, body: { error: "the disk key's backup must be a flagship/disk-backup/v3 copy", code } };
  }
  const claim: PutSealedLuksKey = { serverId: host, sealedKey: hexToBytes(backup.sealed), issuedAt: r.issuedAt };
  if (!verifyPutSealedLuksKey(claim, hexToBytes(b.signature), hexToBytes(reg.identityPubKeyHex))) {
    return forbidden("invalid signature");
  }
  let manifest;
  try {
    manifest = parseDiskBackupManifest(r.manifest);
  } catch (e) {
    const code = e instanceof DiskBackupError ? e.code : "bad-encoding";
    return { status: 400, body: { error: "the backup must come with the server's flagship/disk-backup-manifest/v1", code } };
  }
  // The account's effective head decides the recipient, the epoch and (once it lists the server) the STK.
  if ((await deps.authStates.usernameFor(backup.accountId)) !== reg.username) {
    return { status: 403, body: { error: "the backup names another account", code: "wrong-account" } };
  }
  const head = await effectiveHead(deps.authStates, backup.accountId);
  if (!head) return { status: 409, body: { error: "the account has no authorization state yet", code: "no-auth-state" } };
  if (backup.recipientKeyId !== head.accountBackupRecipient.keyId || backup.umkEpoch !== head.umkEpoch) {
    return { status: 409, body: { error: "the backup is not sealed to the account's current backup recipient", code: "backup-recipient" } };
  }
  const listed = head.servers.find((x) => x.serverId === backup.serverId);
  if (listed && listed.domain !== host) return { status: 403, body: { error: "the backup names another server", code: "wrong-server" } };
  try {
    if (listed) checkDiskBackupManifest(manifest, backup, hexToBytes(listed.stkEd + listed.stkMldsa));
    else if (!manifestDescribes(manifest, backup)) throw new DiskBackupError("bad-encoding");
  } catch (e) {
    const code = e instanceof DiskBackupError ? e.code : "bad-encoding";
    return { status: code === "bad-signature" ? 403 : 400, body: { error: "the manifest does not describe this copy", code } };
  }
  const kept = await deps.luksKeys.putSealed({
    serverDomain: host,
    keyslotGen: manifest.keyslotGen,
    serverId: backup.serverId,
    accountId: backup.accountId,
    umkEpoch: backup.umkEpoch,
    wireJson: JSON.stringify(backup),
    manifestJson: JSON.stringify(manifest),
    storedAt: now(),
  });
  if (kept === "older-generation") return { status: 409, body: { error: "a backup for a newer keyslot is on file", code: "backup-generation" } };
  if (kept === "older-epoch") return conflict("a backup for a newer account key is on file");
  return { status: 200, body: { ok: true, keyslotGen: manifest.keyslotGen } };
}

function manifestDescribes(m: ReturnType<typeof parseDiskBackupManifest>, b: ReturnType<typeof parseDiskBackup>): boolean {
  return (
    m.accountId === b.accountId &&
    m.serverId === b.serverId &&
    m.recipientKeyId === b.recipientKeyId &&
    m.umkEpoch === b.umkEpoch &&
    m.sealedDigest === diskBackupSealedDigest(b)
  );
}

async function effectiveHead(store: Pick<AuthStateStorage, "head">, accountId: string): Promise<AuthStateBody | null> {
  const row = await store.head(accountId);
  if (!row) return null;
  try {
    return (JSON.parse(row.hopJson) as AuthHop).body;
  } catch {
    return null;
  }
}

/**
 * keyd's `flagship/disk-keyslot/v1` report from the heartbeat (§31.2 R2): kept when it verifies under the STK the
 * account's effective head lists for this server and names the server's id. Silently dropped otherwise (the
 * heartbeat is best effort and carries other things).
 */
export async function handleDiskKeyslotReport(
  deps: { luksKeys: LuksKeyStorage; authStates: Pick<AuthStateStorage, "headForName">; now?: () => number },
  reg: { serverDomain: string; username: string },
  report: unknown,
): Promise<boolean> {
  if (report === undefined || report === null) return false;
  const row = await deps.authStates.headForName(reg.username);
  let head: AuthStateBody | null = null;
  try {
    head = row ? (JSON.parse(row.hopJson) as AuthHop).body : null;
  } catch {
    head = null;
  }
  const listed = head?.servers.find((x) => x.domain === reg.serverDomain);
  if (!listed) return false;
  try {
    const r = verifyDiskKeyslotReport(report, hexToBytes(listed.stkEd + listed.stkMldsa));
    if (r.serverId !== listed.serverId) return false;
    await deps.luksKeys.putKeyslot({ serverDomain: reg.serverDomain, keyslotGen: r.keyslotGen, reportJson: JSON.stringify(r), reportedAt: (deps.now ?? Date.now)() });
    return true;
  } catch {
    return false;
  }
}

/**
 * Only the account may download its servers' backups (account read token, docs/account-read-token.md). An unknown
 * server and a missing backup both answer 401 to a caller without a token, so names can't be probed.
 */
export async function handleGetSealedLuksKey(
  deps: LuksKeyReadDeps,
  host: string,
  authorization: string | null | undefined,
): Promise<HandlerResponseWithHeaders> {
  const reg = await deps.servers.get(host);
  const check = await requireAccountRead(deps.readTokens, reg?.username ?? "", authorization, ACCOUNT_KEY_HOLDERS_ONLY);
  if (!check.ok) {
    if (!authorization) return { ...appUpdateRequired(401, "startUp"), headers: { ...ACCOUNT_READ_HEADERS } };
    return check.response;
  }
  const recs = reg ? await deps.luksKeys.listSealed(host) : [];
  const newest = recs[0];
  if (!newest) return { ...notFound("no disk-key backup on file"), headers: { ...ACCOUNT_READ_HEADERS } };
  const report = await deps.luksKeys.getKeyslot(host);
  const copy = (r: (typeof recs)[number]) => ({ keyslotGen: r.keyslotGen, backup: JSON.parse(r.wireJson) as unknown, manifest: JSON.parse(r.manifestJson) as unknown, storedAt: r.storedAt });
  return {
    status: 200,
    headers: { ...ACCOUNT_READ_HEADERS },
    body: {
      serverDomain: newest.serverDomain,
      ...copy(newest),
      copies: recs.map(copy),
      keyslotReport: report ? (JSON.parse(report.reportJson) as unknown) : null,
      // P23 stub: "not yet checked" until the box records `server.disk-backup-verified` (§31.2 R2).
      status: "unchecked",
    },
  };
}
