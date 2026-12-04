/**
 * Live sync's write lease, "the crown" (docs/app-sync-and-failover.md §10). Leadership (who holds an app's main name)
 * is chosen as always; `.com` crowns the leader with one compare-and-set per account, app and term, and only the
 * crowned server writes the app's data.
 *
 *   flagship/app-sync-crown/v2|<username>|<serviceId>|<term>|<holder>|<issuedAt>
 *
 * Signed by `.com`'s CA with its hybrid key (Ed25519 + ML-DSA-65, caKeyPq.ts; 0.5 runbook §13), verified by boxes
 * through the same chain as the plan attestation (baked pin, ca-track chain, live CaEndorsement lease), then the
 * ca-track holder's statement for the CA's hybrid key and `verifyCriticalSignature` under the strict profile. v1
 * (Ed25519 only) was never deployed and is refused. It carries no expiry on purpose: a crown stands until a crown at a higher term
 * replaces it (leases are lazy, the owner's rule of 2026-12-04). A peer may relay a crown; it proves itself.
 *
 * A box asks for a crown with an app-sync hello (the same signed shape the boxes use with each other,
 * `flagship/app-sync-hello/v1`, keyd purpose already held) on the channel `crown`, addressed to `.com`'s host. Its
 * `term` is the term asked for; 0 asks only what `.com` holds.
 *
 *   flagship/app-sync-hello/v1|<from>|<to>|<serviceId>|<channel>|<orderIssuedAt>|<term>|<digest>|<issuedAt>
 */
import { legacyFieldGuard } from "./canonicalBase.js";
import type { CaLeasePqPin } from "./caLeasePq.js";
import { signAsCaHybrid, verifyCaHybridArtifact, type CaHybridSigner, type CaKeyPqRefusal, type CaKeyPqWire } from "./caKeyPq.js";
import {
  authorizedCaKeysOrFailClosed,
  MAINTAINER_PINNED_MANDATE_HASH,
  type CaArtifactReject,
  type CaTrustChain,
} from "./maintainerCa.js";
import type { Bytes } from "./types.js";

export const TAG_APP_SYNC_CROWN = "flagship/app-sync-crown/v2";
export const TAG_APP_SYNC_HELLO = "flagship/app-sync-hello/v1";
/**
 * The box's crown request to `.com` (0.5 runbook §11 B3): the `crown` hello, signed hybrid only (the STK's Ed25519 and
 * its ML-DSA-65 half, keyd `sign.hybrid`) under its own tag, so a sibling hello can never be replayed as a request.
 * `.com` verifies it under the server's STK binding (D1 0111) with the strict profile: a classical signature never
 * gets a crown.
 */
export const TAG_APP_SYNC_CROWN_REQUEST = "flagship/app-sync-crown-request/v1";

/** `flagship/app-sync-crown-request/v1|<the crown hello's canonical bytes>`. */
export function appSyncCrownRequestBytes(h: AppSyncHello): Uint8Array {
  if (h.channel !== "crown") throw new Error("app-sync crown request: the hello's channel must be crown");
  const hello = appSyncHelloBytes(h);
  const head = new TextEncoder().encode(`${TAG_APP_SYNC_CROWN_REQUEST}|`);
  const out = new Uint8Array(head.length + hello.length);
  out.set(head, 0);
  out.set(hello, head.length);
  return out;
}
export const APP_SYNC_CROWN_PATH = "/api/app-sync/crown";
/** A crown dated further ahead than this is refused (the clocks of `.com` and the box). */
export const APP_SYNC_CROWN_CLOCK_SKEW_MS = 60_000;
/**
 * `.com` grants a higher term to another server only when the holder has not renewed its crown for this long: the
 * holder renews while it holds the app's main name, so a live holder is never replaced behind its back.
 */
export const APP_SYNC_CROWN_STALE_MS = 90_000;
/** How far a crown request's time may be from `.com`'s clock. */
export const APP_SYNC_CLAIM_MAX_SKEW_MS = 5 * 60_000;

export type AppSyncHelloChannel = "stream" | "files" | "tar" | "pair" | "state" | "crown";
export const APP_SYNC_HELLO_CHANNELS: readonly AppSyncHelloChannel[] = ["stream", "files", "tar", "pair", "state", "crown"];

export interface AppSyncHello {
  /** The sending server's FQDN. */
  from: string;
  /** The server it is for (a peer's FQDN, or `.com`'s host for `crown`). */
  to: string;
  serviceId: string;
  channel: AppSyncHelloChannel;
  /** The owner's order the sender works under (its issuedAt, 0 when none). */
  orderIssuedAt: number;
  /** The sender's highest known term; on `crown`, the term asked for (0: only ask). */
  term: number;
  /** `tar` only: SHA-256 (hex) of the request body. */
  digest?: string;
  issuedAt: number;
}

export function appSyncHelloBytes(h: AppSyncHello): Uint8Array {
  for (const [k, v] of [["from", h.from], ["to", h.to], ["serviceId", h.serviceId], ["channel", h.channel]] as const) {
    if (!v) throw new Error(`app-sync hello: empty ${k}`);
    legacyFieldGuard(k, v);
  }
  if (!APP_SYNC_HELLO_CHANNELS.includes(h.channel)) throw new Error("app-sync hello: bad channel");
  if ((h.channel === "tar") !== (h.digest !== undefined)) throw new Error("app-sync hello: a digest goes with the tar channel only");
  if (h.digest !== undefined && !/^[0-9a-f]{64}$/.test(h.digest)) throw new Error("app-sync hello: bad digest");
  for (const [k, v] of [["orderIssuedAt", h.orderIssuedAt], ["term", h.term], ["issuedAt", h.issuedAt]] as const) {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error(`app-sync hello: bad ${k}`);
  }
  return new TextEncoder().encode(
    [TAG_APP_SYNC_HELLO, h.from, h.to, h.serviceId, h.channel, h.orderIssuedAt, h.term, h.digest ?? "", h.issuedAt].join("|"),
  );
}

export function parseAppSyncHello(v: unknown): AppSyncHello | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  if (typeof r.from !== "string" || typeof r.to !== "string" || typeof r.serviceId !== "string") return null;
  if (typeof r.channel !== "string" || !APP_SYNC_HELLO_CHANNELS.includes(r.channel as AppSyncHelloChannel)) return null;
  for (const k of ["orderIssuedAt", "term", "issuedAt"] as const) if (typeof r[k] !== "number") return null;
  if (r.digest !== undefined && typeof r.digest !== "string") return null;
  const h: AppSyncHello = {
    from: r.from,
    to: r.to,
    serviceId: r.serviceId,
    channel: r.channel as AppSyncHelloChannel,
    orderIssuedAt: r.orderIssuedAt as number,
    term: r.term as number,
    ...(r.digest !== undefined ? { digest: r.digest as string } : {}),
    issuedAt: r.issuedAt as number,
  };
  try {
    appSyncHelloBytes(h);
  } catch {
    return null;
  }
  return h;
}

export interface AppSyncCrownBody {
  username: string;
  serviceId: string;
  /** The term this crown was granted for (≥ 1). */
  term: number;
  /** The FQDN of the server that may write. */
  holder: string;
  /** When `.com` granted this term (ms). */
  issuedAt: number;
}

export interface AppSyncCrown extends AppSyncCrownBody {
  kind: "AppSyncCrown";
  version: 2;
  suite: "hybrid-ed25519-mldsa65/v1";
  /** The CA's hybrid signature, lower hex. */
  signature: string;
  /** The CA's hybrid key and the ca-track holder's statement for it. */
  caPq: CaKeyPqWire;
}

const USERNAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;

export function canonicalAppSyncCrown(b: AppSyncCrownBody): Bytes {
  if (!USERNAME_RE.test(b.username)) throw new Error(`${TAG_APP_SYNC_CROWN}: bad username`);
  if (!HOST_RE.test(b.holder)) throw new Error(`${TAG_APP_SYNC_CROWN}: bad holder`);
  if (!b.serviceId) throw new Error(`${TAG_APP_SYNC_CROWN}: empty serviceId`);
  legacyFieldGuard("username", b.username);
  legacyFieldGuard("serviceId", b.serviceId);
  legacyFieldGuard("holder", b.holder);
  if (!Number.isSafeInteger(b.term) || b.term < 1) throw new Error(`${TAG_APP_SYNC_CROWN}: bad term`);
  if (!Number.isSafeInteger(b.issuedAt) || b.issuedAt < 0) throw new Error(`${TAG_APP_SYNC_CROWN}: bad issuedAt`);
  return new TextEncoder().encode(
    [TAG_APP_SYNC_CROWN, b.username, b.serviceId, String(b.term), b.holder, String(b.issuedAt)].join("|"),
  );
}

export function signAppSyncCrown(body: AppSyncCrownBody, ca: CaHybridSigner, opts: { deterministic?: boolean } = {}): AppSyncCrown {
  const signature = signAsCaHybrid(ca.edSeed, ca.mldsaSeed, TAG_APP_SYNC_CROWN, canonicalAppSyncCrown(body), opts);
  return {
    kind: "AppSyncCrown",
    version: 2,
    username: body.username,
    serviceId: body.serviceId,
    term: body.term,
    holder: body.holder,
    issuedAt: body.issuedAt,
    suite: "hybrid-ed25519-mldsa65/v1",
    signature,
    caPq: ca.caPq,
  };
}

/** Shape-check an untrusted crown (no signature check). */
export function parseAppSyncCrown(v: unknown): AppSyncCrown | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (r.kind !== "AppSyncCrown" || r.version !== 2 || r.suite !== "hybrid-ed25519-mldsa65/v1") return null;
  if (typeof r.username !== "string" || typeof r.serviceId !== "string" || typeof r.holder !== "string" || typeof r.signature !== "string") return null;
  if (typeof r.term !== "number" || typeof r.issuedAt !== "number" || !r.caPq || typeof r.caPq !== "object") return null;
  const c: AppSyncCrown = {
    kind: "AppSyncCrown",
    version: 2,
    username: r.username,
    serviceId: r.serviceId,
    term: r.term,
    holder: r.holder,
    issuedAt: r.issuedAt,
    suite: "hybrid-ed25519-mldsa65/v1",
    signature: r.signature,
    caPq: r.caPq as CaKeyPqWire,
  };
  try {
    canonicalAppSyncCrown(c);
  } catch {
    return null;
  }
  return c;
}

/**
 * The CA chokepoint for a crown: the baked pin and an authorized CA key at `now` (the lease chain), then the CA's
 * hybrid key (the ca-track holder's statement, `holderBindings` beside the leases) and the hybrid signature, strict.
 * No expiry (a crown is replaced, never timed out); a crown dated ahead of `now` by more than the skew is refused.
 */
export function verifyCaSignedAppSyncCrown(
  c: AppSyncCrown,
  chain: CaTrustChain | null,
  now: number,
  opts: { holderBindings: readonly unknown[]; pinnedMandateHash?: string; caLeasePqPin?: CaLeasePqPin },
): { ok: true } | { ok: false; reason: CaArtifactReject | CaKeyPqRefusal | "ca-pq-signature" } {
  const gate = authorizedCaKeysOrFailClosed(chain, now, opts.pinnedMandateHash ?? MAINTAINER_PINNED_MANDATE_HASH);
  if (!gate.ok) return gate;
  if (c.issuedAt > now + APP_SYNC_CROWN_CLOCK_SKEW_MS) return { ok: false, reason: "artifact-expired" };
  let msg: Bytes;
  try {
    msg = canonicalAppSyncCrown(c);
  } catch {
    return { ok: false, reason: "signature-unverified" };
  }
  const v = verifyCaHybridArtifact({
    message: msg,
    purpose: TAG_APP_SYNC_CROWN,
    signatureHex: c.signature,
    caPq: c.caPq,
    authorizedCaKeys: gate.keys,
    holderBindings: opts.holderBindings,
    now,
    ...(opts.caLeasePqPin ? { pin: opts.caLeasePqPin } : {}),
  });
  return v.ok ? { ok: true } : v;
}

/** Whether crown `a` replaces crown `b` for the same app: a strictly higher term. */
export function crownSupersedes(a: Pick<AppSyncCrownBody, "term">, b: Pick<AppSyncCrownBody, "term"> | null | undefined): boolean {
  return !b || a.term > b.term;
}

export interface CrownRow {
  term: number;
  holder: string;
  /** When this term was granted. */
  grantedAt: number;
  /** The holder's newest renewal (the time of its signed request, never later than `.com`'s clock). */
  confirmedAt: number;
}

export type CrownDecision =
  | { kind: "insert"; row: CrownRow }
  | { kind: "renew"; row: CrownRow }
  | { kind: "replace"; row: CrownRow }
  | { kind: "refuse"; reason: "stale-term" | "held" };

/**
 * The compare-and-set rule, as a pure function of the row `.com` holds and one claim:
 *
 *   - no row: grant (insert);
 *   - same term and same holder: renew (the holder says it still leads);
 *   - a higher term from the holder itself, or from another server once the holder has not renewed for
 *     `APP_SYNC_CROWN_STALE_MS`: grant (replace, guarded by the row's old values);
 *   - anything else, a lower or equal term included: refused, and the caller is told the crown `.com` holds.
 */
export function decideCrownClaim(cur: CrownRow | null, claim: { term: number; holder: string; at: number }, now: number, staleMs = APP_SYNC_CROWN_STALE_MS): CrownDecision {
  if (!Number.isSafeInteger(claim.term) || claim.term < 1) return { kind: "refuse", reason: "stale-term" };
  if (!cur) return { kind: "insert", row: { term: claim.term, holder: claim.holder, grantedAt: now, confirmedAt: claim.at } };
  if (claim.term === cur.term && claim.holder === cur.holder) {
    return { kind: "renew", row: { ...cur, confirmedAt: Math.max(cur.confirmedAt, claim.at) } };
  }
  if (claim.term <= cur.term) return { kind: "refuse", reason: "stale-term" };
  if (claim.holder !== cur.holder && now - cur.confirmedAt <= staleMs) return { kind: "refuse", reason: "held" };
  return { kind: "replace", row: { term: claim.term, holder: claim.holder, grantedAt: now, confirmedAt: claim.at } };
}
