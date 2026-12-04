// Custom domains are a Pro feature (owner decision 2026-10-09,
// docs/monetization-free-tier-first.md §3): Free gets none, Pro ("hobby") one,
// Pro Max ("maker") unlimited. `.com` is the only authority over which external
// hostnames the relay routes — the hub routes a custom domain only after `.com`
// pushes (or serves via the lazy lookup) a redirection — so the tier rule is
// enforced here, at order time, in the verifier sweep, and on the two lookup
// endpoints the hub reads.
import type { CustomDomainOrderRecord, RightsPolicyStorage, TierName, TierStorage } from "@flagship/storage";
import { rightsPlanOfTier } from "@flagship/protocol";
import { effectiveTierOf } from "./metering.js";
import { activeRightsPolicy } from "./rightsPolicy.js";

export const CUSTOM_DOMAIN_LIMITS: Readonly<Record<TierName, number>> = {
  free: 0,
  hobby: 1,
  maker: Number.POSITIVE_INFINITY,
};

export { isOwnZone } from "@flagship/protocol";

/**
 * A domain whose subscription lapsed is parked as `pending` with its serving
 * pod still recorded — only a once-active order has `podCanonical` — rather
 * than a new status (the table's CHECK allows pending/active/failed only, and
 * rebuilding it in production isn't worth one state). The verifier never gives
 * up on a suspended order and re-activates it when the tier allows again.
 */
export function isSuspended(r: CustomDomainOrderRecord): boolean {
  return r.status === "pending" && !!r.podCanonical;
}

/** An active domain outside the plan keeps serving this long after the verifier first sees it (then fails closed). */
export const CUSTOM_DOMAIN_GRACE_MS = 30 * 86_400_000;

/** Still inside the grace period that began when the verifier first found it outside the plan. */
export function inLapseGrace(r: CustomDomainOrderRecord, now: number): boolean {
  return r.lapsedAt !== undefined && now - r.lapsedAt < CUSTOM_DOMAIN_GRACE_MS;
}

/** The order without its lapse mark. */
export function withoutLapse(r: CustomDomainOrderRecord): CustomDomainOrderRecord {
  const { lapsedAt: _drop, ...rest } = r;
  return rest;
}

export interface CustomDomainAllowance {
  tier: TierName;
  limit: number;
  /** The rights policy couldn't be read: a new domain must wait (the limit shown is the compiled seed's). */
  unavailable?: true;
}

/**
 * The account's custom-domain limit: the signed policy's `custom-domains.count` for its effective plan when `rights`
 * is given (unlimited = Infinity). When the policy can't be read the compiled seed applies, marked `unavailable`:
 * keeping existing domains (the verifier, the hub's lookups) goes on as before, adding one is refused.
 */
export async function customDomainAllowance(
  tiers: TierStorage,
  username: string,
  nowMs: number,
  rights?: RightsPolicyStorage,
): Promise<CustomDomainAllowance> {
  const tier = await effectiveTierOf(tiers, username, nowMs);
  if (!rights) return { tier, limit: CUSTOM_DOMAIN_LIMITS[tier] };
  const a = await activeRightsPolicy(rights, nowMs).catch(() => null);
  if (!a?.ok) return { tier, limit: CUSTOM_DOMAIN_LIMITS[tier], unavailable: true };
  const v = a.active.policy.plans[rightsPlanOfTier(tier)]["custom-domains.count"];
  return { tier, limit: v === "unlimited" ? Number.POSITIVE_INFINITY : typeof v === "number" ? v : 0 };
}

export const TIER_REQUIRED_ERROR = "Custom domains aren't available yet.";
export function overLimitError(limit: number): string {
  return `Your plan includes ${limit} custom domain${limit === 1 ? "" : "s"} — remove one, or move to Pro Max for unlimited.`;
}
