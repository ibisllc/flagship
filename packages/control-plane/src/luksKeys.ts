import { appUpdateRequired } from "./clientUpdate.js";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalLuksRekeyConfirm, verifyPutSealedLuksKey, verifyRekey, type LuksRekeyConfirm, type PutSealedLuksKey } from "@flagship/protocol";
import type { LuksKeyStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
import { bytesToHex, hexToBytes } from "./hex.js";
import {
  ACCOUNT_KEY_HOLDERS_ONLY,
  ACCOUNT_READ_HEADERS,
  requireAccountRead,
  type AccountReadTokenDeps,
} from "./accountReadToken.js";
import { conflict, forbidden, malformed, notFound, type HandlerResponse, type HandlerResponseWithHeaders } from "./types.js";

/**
 * The disk key `.com` holds sealed for the account (never readable here).
 *
 * `POST   /api/server/:host/sealed-luks-key`   server identity-signed
 * `GET    /api/server/:host/sealed-luks-key`   the account's read token (devices / IRK only)
 *
 * The :host parameter must equal the `serverId` field inside the signed
 * request — defense in depth against a bug that mis-routes between hosts.
 *
 * A box unlocks from the box-sealed lease (secretMailbox.ts lease-v2, the
 * boot worker's /api/boot/lease) or the phone relay. The plaintext lease
 * (auto-unlock-lease/v1 and its /unlock-key/consume release) is gone: `.com`
 * never stores a key it can read.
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
}

const DEFAULT_MAX_AGE = 5 * 60_000;

export async function handlePutSealedLuksKey(
  deps: LuksKeyDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE;

  const b = body as { request?: Record<string, unknown>; signature?: unknown };
  const r = b?.request ?? {};
  if (
    typeof r.serverId !== "string" ||
    typeof r.sealedKey !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.serverId !== host) {
    return forbidden("serverId / host mismatch");
  }
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  if (reg.revokedAt) return forbidden("server is revoked");
  if (Math.abs(now() - r.issuedAt) > maxAgeMs) {
    return forbidden("stale request");
  }

  let sealedKey: Uint8Array;
  let sig: Uint8Array;
  try {
    sealedKey = hexToBytes(r.sealedKey);
    sig = hexToBytes(b.signature);
  } catch {
    return malformed("invalid hex");
  }
  const claim: PutSealedLuksKey = {
    serverId: host,
    sealedKey,
    issuedAt: r.issuedAt,
  };
  if (!verifyPutSealedLuksKey(claim, sig, hexToBytes(reg.identityPubKeyHex))) {
    return forbidden("invalid signature");
  }

  await deps.luksKeys.putSealed({
    serverDomain: host,
    sealedKeyHex: r.sealedKey,
    sealedAt: now(),
  });
  return { status: 200, body: { ok: true } };
}

/**
 * The deposit is sealed to the account IRK with classical X25519, so a copy
 * taken today opens once that falls: only the account's own devices (or its
 * IRK) may download it, with the account read token
 * (docs/account-read-token.md). Every legitimate reader is a device of the
 * owning account opening it with the UMK; no box reads it (boxes unlock from
 * their STK-sealed lease or the phone relay). Demo accounts read without a
 * token, as for `/pods`. An unknown server and a missing deposit both answer
 * 401 to a caller without a token, so names can't be probed for deposits.
 */
export async function handleGetSealedLuksKey(
  deps: LuksKeyReadDeps,
  host: string,
  authorization: string | null | undefined,
): Promise<HandlerResponseWithHeaders> {
  const reg = await deps.servers.get(host);
  const check = await requireAccountRead(
    deps.readTokens,
    reg?.username ?? "",
    authorization,
    ACCOUNT_KEY_HOLDERS_ONLY,
  );
  if (!check.ok) {
    // No token at all is the 0.2 apps' read (it predates the token): tell them to update. The same answer for
    // every name, so it still reveals nothing about which servers hold a deposit.
    if (!authorization) return { ...appUpdateRequired(401, "startUp"), headers: { ...ACCOUNT_READ_HEADERS } };
    return check.response;
  }
  const rec = reg ? await deps.luksKeys.getSealed(host) : undefined;
  if (!rec) return { ...notFound("no sealed key on file"), headers: { ...ACCOUNT_READ_HEADERS } };
  return {
    status: 200,
    headers: { ...ACCOUNT_READ_HEADERS },
    body: {
      serverDomain: rec.serverDomain,
      sealedKey: rec.sealedKeyHex,
      sealedAt: rec.sealedAt,
    },
  };
}

/**
 * `POST /api/server/:host/sealed-luks-key/rekey` — after an account-key change the copy above is sealed to
 * the account key the change replaced, which a removed device still holds, and the account's devices can
 * no longer open it with the new one. A device of the account opens it with its retired key, seals it
 * again to the new account key and posts it with `flagship/luks-rekey-confirm/v1` signed by the new key
 * for the current epoch (docs/account-key-rotation.md "Servers"). The box is not needed, so a server
 * that is off is covered too; `.com` still never holds a key it can read.
 */
export async function handleRekeySealedLuksKey(
  deps: LuksKeyDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const b = body as { confirm?: Record<string, unknown>; signatureHex?: unknown; sealedKey?: unknown } | null;
  const c = b?.confirm ?? {};
  if (
    typeof c.serverDomain !== "string" ||
    typeof c.toEpoch !== "number" ||
    typeof c.sealedKeyDigestHex !== "string" ||
    typeof c.issuedAt !== "number" ||
    typeof b?.signatureHex !== "string" ||
    typeof b.sealedKey !== "string" ||
    !/^(?:[0-9a-f]{2}){44,1024}$/.test(b.sealedKey)
  ) {
    return malformed("malformed body");
  }
  if (c.serverDomain !== host) return forbidden("serverDomain / host mismatch");
  if (Math.abs(now() - c.issuedAt) > (deps.maxAgeMs ?? DEFAULT_MAX_AGE)) return forbidden("stale request");
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  if (reg.revokedAt) return forbidden("server is revoked");
  const user = await deps.usernames.get(reg.username.toLowerCase());
  if (!user) return notFound("unknown user");
  if ((user.keyEpoch ?? 0) < 1 || user.keyEpoch !== c.toEpoch) return conflict("not for the account's current key");
  const sealedKey = hexToBytes(b.sealedKey);
  if (bytesToHex(sha256(sealedKey)) !== c.sealedKeyDigestHex) return forbidden("the digest does not name this sealed key");
  const confirm: LuksRekeyConfirm = { serverDomain: c.serverDomain, toEpoch: c.toEpoch, sealedKeyDigestHex: c.sealedKeyDigestHex, issuedAt: c.issuedAt };
  if (!verifyRekey(() => canonicalLuksRekeyConfirm(confirm), b.signatureHex.toLowerCase(), user.irkPubHex.toLowerCase())) {
    return forbidden("a disk key is sealed again only under the account's current key");
  }
  const onFile = await deps.luksKeys.getSealed(host);
  if (!onFile) return notFound("no sealed key on file");
  // The copy the device opened: the box may have replaced it since (a new keyslot, diskRekey.ts), and an
  // older key sealed again over it would no longer open the disk.
  const replaces = (body as { replacesDigestHex?: unknown }).replacesDigestHex;
  if (replaces !== undefined) {
    if (typeof replaces !== "string" || !/^[0-9a-f]{64}$/.test(replaces)) return malformed("malformed replacesDigestHex");
    if (bytesToHex(sha256(hexToBytes(onFile.sealedKeyHex))) !== replaces) return conflict("the copy on file changed since it was read");
  }
  await deps.luksKeys.putSealed({ serverDomain: host, sealedKeyHex: b.sealedKey, sealedAt: now() });
  return { status: 200, body: { ok: true } };
}
