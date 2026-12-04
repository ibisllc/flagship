import { appUpdateRequired } from "./clientUpdate.js";
import { sha256 } from "@noble/hashes/sha256";
import {
  CLASSICAL_DEPOSIT_READ_UNTIL,
  DiskDepositError,
  canonicalLuksRekeyConfirm,
  checkHybridDeposit,
  isHybridDeposit,
  verifyAccountKemBinding,
  verifyLuksDepositHybrid,
  verifyPutSealedLuksKey,
  verifyRekey,
  type AccountKemWire,
  type LuksRekeyConfirm,
  type PutSealedLuksKey,
} from "@flagship/protocol";
import type { LuksKeyStorage, PqTrustStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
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
 * 0.5 (pq-suites.md §24, gate B-12): `.com` keeps only the hybrid form, sealed to the account receive key
 * (`flagship/luks-deposit/v2`). A pre-0.5 box's X25519 copy is served to the account's devices until
 * `CLASSICAL_DEPOSIT_READ_UNTIL` so the first one to open it can migrate it
 * (`POST /api/server/:host/sealed-luks-key/hybrid`), which deletes it.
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
  now?: () => number;
  /** Tests: when the classical copy stops being served. Default CLASSICAL_DEPOSIT_READ_UNTIL. */
  classicalReadUntil?: number;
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
  // Only the hybrid form (pq-suites.md §24): a box that still seals to the IRK's X25519 form is refused.
  try {
    checkHybridDeposit(sealedKey);
  } catch {
    return { status: 400, body: { error: "the disk key's copy must be sealed to the account's quantum-safe key", code: "deposit-not-hybrid" } };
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
  const hybrid = isHybridDeposit(hexToBytes(rec.sealedKeyHex));
  const until = deps.classicalReadUntil ?? CLASSICAL_DEPOSIT_READ_UNTIL;
  if (!hybrid && (deps.now ?? Date.now)() > until) {
    return {
      status: 410,
      headers: { ...ACCOUNT_READ_HEADERS },
      body: { error: "this server's disk key copy was never moved to quantum-safe protection in time", code: "deposit-classical-expired" },
    };
  }
  return {
    status: 200,
    headers: { ...ACCOUNT_READ_HEADERS },
    body: {
      serverDomain: rec.serverDomain,
      sealedKey: rec.sealedKeyHex,
      sealedAt: rec.sealedAt,
      // The pre-0.5 X25519 copy: the device that opens it seals it again (`/hybrid`) before this date.
      ...(hybrid ? { form: "hybrid" } : { form: "classical", migrateBy: until }),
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
    !/^(?:[0-9a-f]{2}){1136,4096}$/.test(b.sealedKey)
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
  try {
    checkHybridDeposit(sealedKey);
  } catch {
    return { status: 400, body: { error: "the disk key's copy must be sealed to the account's quantum-safe key", code: "deposit-not-hybrid" } };
  }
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

/**
 * `POST /api/server/:host/sealed-luks-key/hybrid` — the migration of a pre-0.5 copy (pq-suites.md §24). A device of
 * the account opened the X25519 copy, sealed the same key to the account receive key, and the account key (IRK)
 * signs `flagship/luks-deposit-hybrid/v1` naming both copies. `.com` replaces the classical copy only while it is
 * the one on file; a hybrid copy is never replaced this way, and the classical one is gone afterwards.
 */
export async function handleMigrateSealedLuksKey(deps: LuksKeyDeps, host: string, body: unknown): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const b = body as { migration?: Record<string, unknown>; signatureHex?: unknown; sealedKey?: unknown } | null;
  const m = b?.migration ?? {};
  if (
    typeof m.serverDomain !== "string" ||
    typeof m.sealedKeyDigestHex !== "string" ||
    typeof m.replacesDigestHex !== "string" ||
    typeof m.issuedAt !== "number" ||
    typeof b?.signatureHex !== "string" ||
    !/^[0-9a-f]{128}$/.test(b.signatureHex) ||
    typeof b.sealedKey !== "string" ||
    !/^(?:[0-9a-f]{2}){1136,4096}$/.test(b.sealedKey)
  ) {
    return malformed("malformed body");
  }
  if (m.serverDomain !== host.toLowerCase()) return forbidden("serverDomain / host mismatch");
  if (Math.abs(now() - m.issuedAt) > (deps.maxAgeMs ?? DEFAULT_MAX_AGE)) return forbidden("stale request");
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  if (reg.revokedAt) return forbidden("server is revoked");
  const user = await deps.usernames.get(reg.username.toLowerCase());
  if (!user) return notFound("unknown user");
  const sealedKey = hexToBytes(b.sealedKey);
  if (bytesToHex(sha256(sealedKey)) !== m.sealedKeyDigestHex) return forbidden("the digest does not name this sealed key");
  try {
    checkHybridDeposit(sealedKey);
  } catch {
    return { status: 400, body: { error: "the disk key's copy must be sealed to the account's quantum-safe key", code: "deposit-not-hybrid" } };
  }
  const migration = { serverDomain: m.serverDomain, sealedKeyDigestHex: m.sealedKeyDigestHex, replacesDigestHex: m.replacesDigestHex, issuedAt: m.issuedAt };
  if (!verifyLuksDepositHybrid(migration, b.signatureHex, user.irkPubHex.toLowerCase())) {
    return forbidden("the account's key did not sign this move");
  }
  const onFile = await deps.luksKeys.getSealed(host);
  if (!onFile) return notFound("no sealed key on file");
  if (isHybridDeposit(hexToBytes(onFile.sealedKeyHex))) return conflict("the copy on file is already quantum-safe");
  if (bytesToHex(sha256(hexToBytes(onFile.sealedKeyHex))) !== m.replacesDigestHex) return conflict("the copy on file changed since it was read");
  await deps.luksKeys.putSealed({ serverDomain: host, sealedKeyHex: b.sealedKey, sealedAt: now() });
  return { status: 200, body: { ok: true } };
}

export interface AccountKemDeps {
  usernames: UsernameStorage;
  pqTrust: PqTrustStorage;
  now?: () => number;
}

/**
 * `PUT /api/accounts/:u/account-kem` — the account receive key's binding (pq-suites.md §24), kept only when it
 * verifies under the account's registered IRK.
 * `GET /api/accounts/:u/account-kem` — public (a public key): the installer and the box verify it again under the
 * IRK they pin before sealing the disk key's copy to it. Served only while it names the account's current IRK.
 */
export async function handlePutAccountKem(deps: AccountKemDeps, username: string, body: unknown): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const u = username.toLowerCase();
  if (!deps.pqTrust.putAccountKem) return forbidden("this service does not take account receive keys");
  const user = await deps.usernames.get(u);
  if (!user) return notFound("unknown user");
  let kemPub: Uint8Array;
  try {
    kemPub = verifyAccountKemBinding(body, { username: u, irkPubHex: user.irkPubHex });
  } catch (e) {
    return forbidden(`the account receive key does not verify: ${e instanceof DiskDepositError ? e.code : "malformed"}`);
  }
  const w = body as AccountKemWire;
  await deps.pqTrust.putAccountKem({ username: u, irkPubHex: w.irkPubHex, kemPubHex: bytesToHex(kemPub), issuedAt: w.issuedAt, wireJson: JSON.stringify(w), storedAt: now });
  return { status: 200, body: { ok: true } };
}

export async function handleGetAccountKem(deps: AccountKemDeps, username: string): Promise<HandlerResponse> {
  const u = username.toLowerCase();
  const user = await deps.usernames.get(u);
  if (!user || !deps.pqTrust.getAccountKem) return notFound("no account receive key on file");
  const rec = await deps.pqTrust.getAccountKem(u);
  if (!rec || rec.irkPubHex !== user.irkPubHex.toLowerCase()) return notFound("no account receive key on file");
  return { status: 200, body: JSON.parse(rec.wireJson) as unknown };
}
