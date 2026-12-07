/**
 * `.com` relay-blessing issuer + owner trust-exception sync
 * (docs/maintainer-trust-enforcement.md).
 *
 * - `handleHubBlessing` mints a short-lived `ServiceBlessing` over the
 *   `.services` hub's self-generated key, signed with `.com`'s live hot CA
 *   key (the SAME `CaIssuer` that signs `UserPubKeyBinding`). The box's
 *   daemon verifies it through the maintainer chain before relaying.
 *
 * - `handleStoreTrustException` / `handleListTrustExceptions` sync the
 *   owner-signed, per-cert override through the `.com` directory. The
 *   exception is device-key-signed + cert-hash-scoped, so routing it
 *   through a possibly-rogue `.com` is safe: `.com` can drop or replay but
 *   cannot forge it. These handlers verify the signature SHAPE and (when a
 *   device roster is resolvable) the granting device's membership; the
 *   authoritative roster check also runs again on the consuming box.
 */

import {
  signServiceBlessing,
  signHybridServiceBlessing,
  verifyTrustException,
  type CaHybridSigner,
  type TrustException,
  SERVICE_BLESSING_DEFAULT_TTL_MS,
} from "@flagship/protocol";
import type { TrustExceptionStorage } from "@flagship/storage";
import type { CaIssuer } from "./pubkeyCert.js";
import { constantTimeEqual } from "./customDomainRedirections.js";
import {
  forbidden,
  malformed,
  notFound,
  ok,
  type HandlerResponseWithHeaders,
} from "./types.js";

const HEX_KEY_RE = /^[0-9a-f]{64}$/i;

export interface HubBlessingDeps {
  ca: CaIssuer;
  caHybrid?: CaHybridSigner | null;
  /**
   * The `.services` hub's shared bearer secret (`SERVICES_CONTROL_SECRET`).
   * Unset ⇒ the endpoint refuses (503): without it the hot CA key would
   * sign a blessing for any caller's key, and evicting a rogue hub by
   * ceasing to bless it would mean nothing.
   */
  sharedSecret?: string;
  /** Hosts a blessing may name (the services apex). Empty ⇒ refuse all. */
  allowedHubHosts: readonly string[];
  now?: () => number;
  ttlMs?: number;
  /** Source of a per-blessing anti-replay nonce. Defaults to crypto UUID. */
  newNonce?: () => string;
}

export interface HubBlessingRequest {
  version?: 1 | 2;
  withHybrid?: boolean;
  hubKeyPub: string;
  hubHost: string;
  nonce?: string;
}

/**
 * `POST /api/services/hub-blessing` — body `{ hubKeyPub, hubHost, nonce? }`.
 * Mints + signs a `ServiceBlessing` with the hot CA key, short expiry
 * (~26h). The `.services` Fly app calls this ~daily, authenticated by the
 * shared control secret; an operator evicts a rogue Fly by rotating that
 * secret, so its blessing lapses within a day.
 */
export function handleHubBlessing(
  deps: HubBlessingDeps,
  body: unknown,
  presentedSecret: string | null,
): HandlerResponseWithHeaders {
  if (!deps.sharedSecret) {
    return { status: 503, body: { error: "hub blessing not configured" } };
  }
  if (!presentedSecret || !constantTimeEqual(presentedSecret, deps.sharedSecret)) {
    return { status: 401, body: { error: "unauthorized" } };
  }
  if (!body || typeof body !== "object") return malformed("missing body");
  const b = body as Partial<HubBlessingRequest>;
  if (typeof b.hubKeyPub !== "string" || !HEX_KEY_RE.test(b.hubKeyPub)) {
    return malformed("hubKeyPub must be 64-hex");
  }
  if (typeof b.hubHost !== "string" || b.hubHost.length === 0) {
    return malformed("hubHost required");
  }
  if (b.hubHost.includes("|") || /[\x00-\x1f\x7f]/.test(b.hubHost)) {
    return malformed("hubHost has forbidden characters");
  }
  if (!deps.allowedHubHosts.includes(b.hubHost)) {
    return forbidden("hubHost not allowed");
  }
  if (
    b.nonce !== undefined &&
    (typeof b.nonce !== "string" ||
      b.nonce.includes("|") ||
      /[\x00-\x1f\x7f]/.test(b.nonce))
  ) {
    return malformed("nonce malformed");
  }
  const now = (deps.now ?? (() => Date.now()))();
  const ttlMs = deps.ttlMs ?? SERVICE_BLESSING_DEFAULT_TTL_MS;
  const nonce =
    b.nonce ?? (deps.newNonce ?? (() => crypto.randomUUID()))();
  const unsigned = {
    hubKeyPub: b.hubKeyPub.toLowerCase(),
    hubHost: b.hubHost,
    nonce,
    issuedAt: now,
    expiresAt: now + ttlMs,
  };
  if (b.version === 2) {
    if (b.hubHost.length > 253 || nonce.length > 128) return malformed("hub blessing field too long");
    if (!deps.caHybrid) return { status: 503, body: { error: "hub-blessing-hybrid-unavailable" } };
    return ok({ blessing: signHybridServiceBlessing(unsigned, deps.caHybrid) });
  }
  if (b.version !== undefined && b.version !== 1) return malformed("unsupported hub blessing version");
  const blessing = signServiceBlessing(unsigned, deps.ca.keypair);
  if (b.withHybrid === true && deps.caHybrid) {
    if (b.hubHost.length > 253 || nonce.length > 128) return malformed("hub blessing field too long");
    const serviceBlessingV2 = signHybridServiceBlessing({
      ...unsigned,
      expiresAt: now + Math.min(ttlMs, SERVICE_BLESSING_DEFAULT_TTL_MS),
    }, deps.caHybrid);
    return ok({ blessing, serviceBlessingV2 });
  }
  return ok({ blessing });
}

export interface TrustExceptionDeps {
  storage: TrustExceptionStorage;
  /**
   * Resolve the IRK-anchored device roster (lower-hex pubkeys) for a user.
   * When it returns a non-empty set the granting device MUST be in it.
   * When it returns null (roster not resolvable here) the handler stores
   * the verbatim, signature-valid exception and leaves the authoritative
   * roster check to the consuming box (documented TODO below).
   */
  resolveDeviceRoster?: (username: string) => Promise<string[] | null>;
  now?: () => number;
}

/**
 * `POST /api/users/:u/trust-exceptions` — store a signed TrustException.
 *
 * NOTE (roster check): the box re-verifies every exception against its own
 * config-pinned IRK-anchored device set before honoring it. `.com` only
 * needs to refuse obvious garbage so the directory isn't a spam sink. When
 * `resolveDeviceRoster` is wired (it isn't yet — there is no single
 * IRK-anchored device-roster accessor on `.com` today; watch-delegate +
 * device-capability grants are scope-specific), we additionally reject a
 * granter outside the roster here. Until then we verify the signature is
 * internally consistent (signed by the claimed granting device) and store
 * verbatim. TODO: wire resolveDeviceRoster to the unified device roster.
 */
export async function handleStoreTrustException(
  deps: TrustExceptionDeps,
  username: string,
  body: unknown,
): Promise<HandlerResponseWithHeaders> {
  if (!username) return malformed("username required");
  if (!body || typeof body !== "object") return malformed("missing body");
  const exc = body as TrustException;
  if (
    exc.kind !== "TrustException" ||
    (exc.certClass !== "control" && exc.certClass !== "relay") ||
    typeof exc.certHash !== "string" ||
    typeof exc.grantedByDevicePub !== "string" ||
    !Array.isArray(exc.signatures)
  ) {
    return malformed("malformed TrustException");
  }

  // Resolve the roster if a resolver is wired; else verify against the
  // claimed granter only (signature-internal consistency).
  let roster: string[] | null = null;
  if (deps.resolveDeviceRoster) {
    roster = await deps.resolveDeviceRoster(username);
  }
  const allowed = roster && roster.length > 0
    ? roster
    : [exc.grantedByDevicePub];
  const verdict = verifyTrustException(exc, allowed);
  if (!verdict.ok) return malformed(`trust-exception: ${verdict.reason}`);

  await deps.storage.put(username, exc);
  return ok({ stored: true, certHash: exc.certHash, certClass: exc.certClass });
}

/** `GET /api/users/:u/trust-exceptions` — list stored exceptions. */
export async function handleListTrustExceptions(
  deps: TrustExceptionDeps,
  username: string,
): Promise<HandlerResponseWithHeaders> {
  if (!username) return malformed("username required");
  const exceptions = await deps.storage.listForUser(username);
  return ok({ exceptions });
}

void notFound; // reserved for future per-cert lookups
