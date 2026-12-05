import { appUpdateRequired } from "./clientUpdate.js";
import { DiskBackupError, parseDiskBackup, verifyPutSealedLuksKey, type PutSealedLuksKey } from "@flagship/protocol";
import type { LuksKeyStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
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
 *                                            issuedAt }, signature }`, signed by the server identity over
 *                                            `flagship/put-sealed-luks-key/v1` with the envelope bytes
 * `GET  /api/server/:host/sealed-luks-key`   the account's read token; answers `{ serverDomain, backup, storedAt }`
 *
 * One copy per server; a copy with an older `umkEpoch` than the one on file is refused (409). The installer makes
 * it, the box (keyd) replaces it at a keyslot change or a `umk-rotate`; only an admin phone or the recovery surface
 * can open it (restore), so routine unlocks never read it. The §24 deposit, the pre-0.5 X25519 copy, its move
 * (`…/hybrid`) and the account-key-change re-seal (`…/rekey`) are gone (clean cutover, q01-plan-v2 §5).
 */
export interface LuksKeyDeps {
  servers: ServerStorage;
  usernames: UsernameStorage;
  luksKeys: LuksKeyStorage;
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
  const kept = await deps.luksKeys.putSealed({
    serverDomain: host,
    serverId: backup.serverId,
    accountId: backup.accountId,
    umkEpoch: backup.umkEpoch,
    wireJson: JSON.stringify(backup),
    storedAt: now(),
  });
  if (!kept) return conflict("a backup for a newer account key is on file");
  return { status: 200, body: { ok: true } };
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
  const rec = reg ? await deps.luksKeys.getSealed(host) : undefined;
  if (!rec) return { ...notFound("no disk-key backup on file"), headers: { ...ACCOUNT_READ_HEADERS } };
  return {
    status: 200,
    headers: { ...ACCOUNT_READ_HEADERS },
    body: { serverDomain: rec.serverDomain, backup: JSON.parse(rec.wireJson) as unknown, storedAt: rec.storedAt },
  };
}
