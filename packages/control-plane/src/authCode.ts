import {
  authCodeCanonicalBytes,
  verifyAuthCode,
  verifyAuthCodeAdmin,
  verifyAuthCodeRevocation,
  type AuthCode,
  type AuthCodeRevocation,
} from "@flagship/protocol";
import type { Command } from "@flagship/protocol";
import { loadAuthHead } from "./authStateService.js";
import { buildRecipeAccount, type RecipeCa } from "./recipeAccount.js";
import { sha256 } from "@noble/hashes/sha256";
import type { CommandReplayStore } from "@flagship/protocol";
import type { AuthCodeStorage, AuthStateStorage, DeviceCapabilityGrantStorage, UsernameStorage } from "@flagship/storage";
import { comAccountCommandState } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import { userZoneOf } from "@flagship/services-zone";
import { clearLegacyAccountDns, type AccountDnsDeps } from "./accountDns.js";
import { addServerRefused, authorizeAddServer } from "./adminAuthorityGate.js";
import { HEX64, HEX128, equalHex, hexToBytes, bytesToHex } from "./hex.js";
import { validateServerLabel, validateUserLabel } from "./labels.js";
import {
  conflict, forbidden, malformed, notFound, ok,
  type HandlerResponseWithHeaders,
} from "./types.js";
import { badEd25519Key } from "./edKey.js";

export interface AuthCodeDeps {
  storage: AuthCodeStorage;
  usernames: UsernameStorage;
  /** Admin-granted devices may approve a new server too (wire it in prod). */
  grants?: DeviceCapabilityGrantStorage;
  /**
   * The data-plane apex serverDomains are validated against —
   * `flagship.services` in prod, `gym.flagship.services` in the test env
   * (docs/ui-test-gym.md §6.5). Defaults to the prod literal so prod
   * behavior (and the serverDomain validation) is byte-identical.
   */
  apex?: string;
  /**
   * The zone client (docs/wildcard-dns.md). The new box's name resolves
   * through the zone's root wildcard before it registers, so nothing is
   * published; when wired, an admitted issue only removes the records an older
   * layout left for the account, which would stop that wildcard. Best-effort
   * and idempotent.
   */
  dns?: AccountDnsDeps;
  freshnessMs?: number;
  maxExpiryMs?: number;
  now?: () => number;
  /** The account's authorization state, for `com.server-create` commands (pq-suites.md §36.3). */
  authState?: { store: AuthStateStorage; replay: (accountId: string) => CommandReplayStore };
  /** Signs the recipe's account attestation for an admitted `com.server-create` (recipeAccount.ts). */
  recipeCa?: RecipeCa;
}

/**
 * The signature field of an AuthCode that `.com` admitted on a `com.server-create` command: there is no IRK signature to
 * keep, so the stored record and the recipe carry 64 zero bytes. The box presents it unchanged; `/api/server/register`
 * accepts it only when the stored record holds the same marker, i.e. only for a code a command authorized.
 */
export const COMMAND_AUTH_CODE_SIGNATURE = "00".repeat(64);

export const SERIAL_RE = /^[A-Za-z0-9_-]{8,64}$/;

interface IssueBody {
  code?: {
    version?: number;
    serial?: string;
    username?: string;
    serverName?: string;
    serverDomain?: string;
    delegatedPubKey?: string;
    userPubKey?: string;
    issuedAt?: number;
    expiresAt?: number;
    /**
     * Slice D (docs/device-admin-tier-spec.md §D-1) — the account's pinned ADMIN
     * MASTER ROOT pubkey (hex). OPTIONAL + backward-compatible: when present it
     * is part of the AuthCode's SIGNED canonical bytes (`ar=<hex>`), so it must
     * be reconstructed here for the signature to verify. Absent ⇒ byte-identical
     * canonical bytes (legacy AuthCodes verify unchanged). Persisted so
     * `/api/server/register` re-verifies the same signed bytes + the box pins it.
     */
    adminRootPubKey?: string;
  };
  signature?: string;
  /** The 0.5 form: a `com.server-create` command whose `authCodeDigest` is sha256 of the code's canonical bytes. */
  command?: unknown;
  /**
   * The admin approval: on an admin-pinned account, the admin root (or an
   * admin-granted device) signs `flagship/auth-code-admin/v1|<AuthCode>`
   * (`signAuthCodeAdmin`). Adding a server is admin-only (2026-10-16).
   */
  adminSignature?: string;
}

export async function handleAuthCodeIssue(
  deps: AuthCodeDeps,
  body: IssueBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? (() => Date.now()))();
  const freshnessMs = deps.freshnessMs ?? 5 * 60_000;
  const maxExpiryMs = deps.maxExpiryMs ?? 24 * 3_600_000;

  const c = body?.code;
  if (
    !c ||
    c.version !== 1 ||
    typeof c.serial !== "string" ||
    !SERIAL_RE.test(c.serial) ||
    typeof c.username !== "string" ||
    typeof c.serverName !== "string" ||
    typeof c.serverDomain !== "string" ||
    typeof c.delegatedPubKey !== "string" ||
    !HEX64.test(c.delegatedPubKey) ||
    typeof c.userPubKey !== "string" ||
    !HEX64.test(c.userPubKey) ||
    typeof c.issuedAt !== "number" ||
    typeof c.expiresAt !== "number" ||
    (body?.command === undefined && (typeof body?.signature !== "string" || !HEX128.test(body.signature)))
  ) {
    return malformed("malformed body");
  }
  // The account key is checked below by equality with the registered one: an account made on the recovery surface has
  // none, and its name row holds a SHA-256 marker that is no key (recoverySignup.ts `noAccountKeyMarker`).
  const badDelegated = badEd25519Key(c.delegatedPubKey);
  if (badDelegated) return badDelegated;

  const apex = deps.apex ?? "flagship.services";
  const userV = validateUserLabel(c.username);
  if (!userV.ok) return malformed(userV.reason);
  const serverV = validateServerLabel(c.serverName);
  if (!serverV.ok) return malformed(serverV.reason);
  const expectedDomain = `${serverV.label}.${userV.label}.${apex}`;
  if (c.serverDomain !== expectedDomain) {
    return malformed(`serverDomain must equal ${expectedDomain}`);
  }
  if (c.expiresAt - c.issuedAt > maxExpiryMs || c.expiresAt <= c.issuedAt) {
    return malformed("expiry out of range");
  }
  if (Math.abs(now - c.issuedAt) > freshnessMs) return malformed("stale request");
  if (c.expiresAt < now) return malformed("already expired");

  const registered = await deps.usernames.get(c.username);
  if (!registered) return notFound("username not registered");
  if (!equalHex(registered.irkPubHex, c.userPubKey)) {
    return forbidden("userPubKey does not match registered IRK");
  }

  // Slice D — an OPTIONAL, well-formed admin master root is folded into the
  // signed AuthCode (so the phone's signature covers it) + persisted. A
  // malformed value is ignored (never present in the canonical bytes), so it
  // can't block a legacy client whose signature omits it.
  const adminRootPubKeyHex =
    typeof c.adminRootPubKey === "string" && HEX64.test(c.adminRootPubKey)
      ? c.adminRootPubKey.toLowerCase()
      : undefined;

  const userPubKey = hexToBytes(c.userPubKey);
  const code: AuthCode = {
    version: 1,
    serial: c.serial,
    username: userV.label,
    serverName: serverV.label,
    serverDomain: expectedDomain,
    delegatedPubKey: hexToBytes(c.delegatedPubKey),
    userPubKey,
    issuedAt: c.issuedAt,
    expiresAt: c.expiresAt,
    ...(adminRootPubKeyHex ? { adminRootPubKey: hexToBytes(adminRootPubKeyHex) } : {}),
  };
  if (body?.command !== undefined) return issueByCommand(deps, body.command, code, registered, now);
  // Real accounts add a server only by `com.server-create` (Q01 P34 cut-over): the IRK-signed issue and the admin
  // root's approval (authorizeAddServer, deleted for them) are gone. A demo account (operator-run, no credentials) keeps
  // issuing with its own key.
  if (!registered.isDemo) return addServerRefused();
  const sig = hexToBytes(body.signature as string);
  if (!verifyAuthCode(code, sig, userPubKey)) return forbidden("invalid signature");

  const out = await deps.storage.put({
    serial: code.serial,
    username: userV.label,
    serverName: serverV.label,
    serverDomain: expectedDomain,
    delegatedPubKeyHex: c.delegatedPubKey,
    userPubKeyHex: c.userPubKey,
    userSignatureHex: body.signature as string,
    issuedAt: c.issuedAt,
    expiresAt: c.expiresAt,
    status: "active",
    recordedAt: now,
    ...(adminRootPubKeyHex ? { adminRootPubKeyHex } : {}),
  });
  if (!out.ok) return conflict(out.reason);
  if (deps.dns) {
    const userZone = userZoneOf(expectedDomain, apex);
    if (userZone) await clearLegacyAccountDns(deps.dns, userZone);
  }
  return ok({ ok: true, serial: code.serial, expiresAt: code.expiresAt });
}

/**
 * `com.server-create` (admin, sensitive; Q01 P34): the credential's authority replaces the IRK signature and the admin
 * root's approval. The command names the server label and commits to the exact AuthCode (`authCodeDigest`); the account
 * is the command's `accountId` and must own the code's username. The record is stored with the command marker.
 */
async function issueByCommand(
  deps: AuthCodeDeps,
  input: unknown,
  code: AuthCode,
  registered: { isDemo?: boolean },
  now: number,
): Promise<HandlerResponseWithHeaders> {
  if (!deps.authState) return { status: 503, body: { error: "authorization state isn't configured" } };
  const command = input as { op?: unknown; accountId?: unknown; payload?: { name?: unknown; authCodeDigest?: unknown } } | null;
  if (!command || typeof command !== "object" || command.op !== "com.server-create") {
    return { status: 400, body: { error: "unsupported-version", code: "unsupported-version", got: String(command?.op) } };
  }
  const accountId = command.accountId;
  if (typeof accountId !== "string" || !/^[0-9a-f]{32}$/.test(accountId)) return { status: 400, body: { error: "bad-encoding", code: "bad-encoding" } };
  if (registered.isDemo) return forbidden("a demo account issues with its own key");
  if (command.payload?.name !== code.serverName || command.payload?.authCodeDigest !== bytesToHex(sha256(authCodeCanonicalBytes(code)))) {
    return malformed("the command names another code");
  }
  const store = deps.authState.store;
  const state = await comAccountCommandState({ store, replay: deps.authState.replay, now: () => now }, accountId);
  let reply: HandlerResponseWithHeaders | null = null;
  const r = await submitComCommand({ store: deps.authState.replay, now: () => now }, state, command, async () => {
    if ((await store.accountIdFor(code.username)) !== accountId) {
      reply = forbidden("the request isn't bound to this account");
    } else {
      const out = await deps.storage.put({
        serial: code.serial,
        username: code.username,
        serverName: code.serverName,
        serverDomain: code.serverDomain,
        delegatedPubKeyHex: bytesToHex(code.delegatedPubKey),
        userPubKeyHex: bytesToHex(code.userPubKey),
        userSignatureHex: COMMAND_AUTH_CODE_SIGNATURE,
        issuedAt: code.issuedAt,
        expiresAt: code.expiresAt,
        status: "active",
        recordedAt: now,
        ...(code.adminRootPubKey ? { adminRootPubKeyHex: bytesToHex(code.adminRootPubKey) } : {}),
      });
      if (!out.ok) {
        reply = conflict(out.reason);
      } else {
        if (deps.dns) {
          const userZone = userZoneOf(code.serverDomain, deps.apex ?? "flagship.services");
          if (userZone) await clearLegacyAccountDns(deps.dns, userZone);
        }
        const head = deps.recipeCa ? await loadAuthHead(store, accountId) : null;
        const recipeAccount =
          deps.recipeCa && head
            ? buildRecipeAccount(deps.recipeCa, {
                head,
                credId: (command as unknown as Command).sig!.cred,
                username: code.username,
                serverDomain: code.serverDomain,
                serial: code.serial,
                expiresAt: code.expiresAt,
                now,
              })
            : null;
        reply = ok({ ok: true, serial: code.serial, expiresAt: code.expiresAt, ...(recipeAccount ? { recipeAccount } : {}) });
      }
    }
    return { status: reply.status, body: reply.body };
  });
  if (!r.ok) {
    const status = r.code === "auth-state-unknown" ? 404 : r.code === "bad-encoding" || r.code === "unsupported-version" ? 400 : r.code === "nonce-store-failed" ? 503 : 403;
    return { status, body: { error: r.code, code: r.code, ...(r.got !== undefined ? { got: r.got } : {}) } };
  }
  if (reply) return reply;
  const prior = r.outcome as { status: number; body: unknown } | undefined;
  return prior ? { status: prior.status, body: prior.body } : { status: 409, body: { error: "in-progress", code: "in-progress" } };
}

export async function handleAuthCodeLookup(
  deps: AuthCodeDeps,
  serial: string,
): Promise<HandlerResponseWithHeaders> {
  const r = await deps.storage.get(serial);
  if (!r) return notFound("unknown serial");
  const now = (deps.now ?? (() => Date.now()))();
  const expired = now > r.expiresAt;
  return ok({
    serial: r.serial,
    username: r.username,
    serverDomain: r.serverDomain,
    delegatedPubKey: r.delegatedPubKeyHex,
    userPubKey: r.userPubKeyHex,
    issuedAt: r.issuedAt,
    expiresAt: r.expiresAt,
    status: r.status === "active" && expired ? "expired" : r.status,
    usedAt: r.usedAt ?? null,
    revokedAt: r.revokedAt ?? null,
  });
}

// handleAuthCodeUse REMOVED (Thread G G2). The standalone POST
// /api/auth-code/:serial/use endpoint was vestigial: the real path
// (validateAndUseAuthCode inside /api/server/register) already marks
// the code used atomically. Keeping a separate, unsigned /use endpoint
// gave anyone who knew a serial the ability to burn it, locking out
// the legitimate user — a cheap DoS with no defensive value. Removed.

interface RevokeBody {
  request?: { serial?: string; username?: string; issuedAt?: number };
  signature?: string;
}

export async function handleAuthCodeRevoke(
  deps: AuthCodeDeps,
  serial: string,
  body: RevokeBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  // H5 hardening (Thread C): close the existence/timing oracle.
  // Three independent leaks were present:
  //   (1) get(serial) ran BEFORE signature verification → response time
  //       varied between "serial unknown" and "serial exists but mismatch"
  //   (2) usernames.get(username) ran before signature verification too →
  //       same timing leak across usernames
  //   (3) the response body distinguished "unknown serial" /
  //       "username not registered" / "username/auth-code mismatch" /
  //       "invalid signature" → enumeration oracle
  //
  // Fix: do every lookup unconditionally (fetch both records in parallel
  // every time, regardless of body validity) and collapse every
  // authentication failure to a single 403 with a single message.
  const now = (deps.now ?? (() => Date.now()))();
  const freshnessMs = deps.freshnessMs ?? 5 * 60_000;
  const r = body?.request;
  // Narrow once into a typed `wellFormedRequest` so downstream code
  // doesn't need non-null assertions every time.
  const wellFormedRequest:
    | { serial: string; username: string; issuedAt: number; signatureHex: string }
    | null =
    r &&
    typeof r.serial === "string" &&
    r.serial === serial &&
    typeof r.username === "string" &&
    typeof r.issuedAt === "number" &&
    typeof body?.signature === "string" &&
    HEX128.test(body.signature)
      ? {
          serial: r.serial,
          username: r.username,
          issuedAt: r.issuedAt,
          signatureHex: body.signature,
        }
      : null;

  // Always do the lookups, regardless of well-formedness, so timing
  // doesn't leak "we never got far enough to check storage."
  // Use a stable placeholder username/serial when the body is malformed
  // so the lookups still happen and take comparable time.
  const lookupSerial = wellFormedRequest?.serial ?? serial;
  const lookupUsername = wellFormedRequest?.username ?? "";
  const [existing, userRec] = await Promise.all([
    deps.storage.get(lookupSerial),
    lookupUsername === "" ? Promise.resolve(undefined) : deps.usernames.get(lookupUsername),
  ]);

  // Single failure path: any authentication problem collapses to the
  // same response. We use 403 not 404 because revealing "does this
  // serial exist" is itself an oracle.
  const denied = (): HandlerResponseWithHeaders => forbidden("authentication failed");

  if (!wellFormedRequest) return denied();
  if (Math.abs(now - wellFormedRequest.issuedAt) > freshnessMs) return denied();
  if (!existing) return denied();
  if (!userRec) return denied();
  if (!equalHex(userRec.irkPubHex, existing.userPubKeyHex)) return denied();

  const revocation: AuthCodeRevocation = {
    serial: wellFormedRequest.serial,
    username: wellFormedRequest.username,
    issuedAt: wellFormedRequest.issuedAt,
  };
  const sig = hexToBytes(wellFormedRequest.signatureHex);
  if (!verifyAuthCodeRevocation(revocation, sig, hexToBytes(existing.userPubKeyHex))) {
    return denied();
  }
  await deps.storage.markRevoked(wellFormedRequest.serial, now);
  return ok({ ok: true });
}

// Helper for serverRegister to validate+use atomically.
export async function validateAndUseAuthCode(
  storage: AuthCodeStorage,
  serial: string,
  now: number,
): Promise<{ ok: true; code: AuthCode } | { ok: false; reason: string }> {
  const r = await storage.get(serial);
  if (!r) return { ok: false, reason: "unknown serial" };
  if (r.status === "revoked") return { ok: false, reason: "revoked" };
  if (r.status === "used") return { ok: false, reason: "already used" };
  if (now > r.expiresAt) return { ok: false, reason: "expired" };
  const used = await storage.markUsed(serial, now);
  if (!used.ok) return { ok: false, reason: used.reason };
  return {
    ok: true,
    code: {
      version: 1,
      serial: r.serial,
      username: r.username,
      serverName: r.serverName,
      serverDomain: r.serverDomain,
      delegatedPubKey: hexToBytes(r.delegatedPubKeyHex),
      userPubKey: hexToBytes(r.userPubKeyHex),
      issuedAt: r.issuedAt,
      expiresAt: r.expiresAt,
      // Slice D — carry the persisted admin master root back onto the
      // reconstructed AuthCode (byte-identical to what the phone signed).
      ...(r.adminRootPubKeyHex
        ? { adminRootPubKey: hexToBytes(r.adminRootPubKeyHex) }
        : {}),
    },
  };
}

export const _internalSerialRe = SERIAL_RE;
