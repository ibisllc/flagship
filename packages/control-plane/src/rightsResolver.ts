// The one resolver for `.com`'s own decisions (0.5 runbook §11 B4): the active rights policy, the account's effective
// plan (the meter's grace rule) or, for an org's servers (registered under the org's name), its Business plan.
// Null when the policy can't be read: callers refuse new paid work and keep what exists (never an implicit grant).
import { limitNumber, rightsPlanOfTier, type CapabilityId, type LimitValue, type RightValue, type RightsPlan } from "@flagship/protocol";
import type { OrgStorage, RightsPolicyStorage, TierStorage } from "@flagship/storage";
import { effectiveTierOf } from "./meter.js";
import { activeRightsPolicy } from "./rightsPolicy.js";

export interface RightsResolverDeps {
  rights: RightsPolicyStorage;
  tiers: TierStorage;
  /** An org's servers are registered under the org's name; their rights are the org's Business ones. */
  orgs?: Pick<OrgStorage, "getOrgByName">;
}

/** The plan whose rights apply to `account` now. */
export async function rightsPlanOf(deps: RightsResolverDeps, account: string, now: number): Promise<RightsPlan> {
  const u = account.toLowerCase();
  if (deps.orgs && (await deps.orgs.getOrgByName(u).catch(() => null))) return "business";
  return rightsPlanOfTier(await effectiveTierOf(deps.tiers, u, now));
}

/** One right of the account's effective plan under the active policy, with its revision; null when unavailable. */
export async function accountRight(
  deps: RightsResolverDeps,
  account: string,
  id: CapabilityId,
  now: number,
): Promise<{ value: RightValue | undefined; revision: number; plan: RightsPlan } | null> {
  const a = await activeRightsPolicy(deps.rights, now);
  if (!a.ok) return null;
  const plan = await rightsPlanOf(deps, account, now);
  return { value: a.active.policy.plans[plan][id], revision: a.active.revision, plan };
}

/** A limit right (a missing or flag value counts as 0, never a grant); null when unavailable. */
export async function accountLimit(deps: RightsResolverDeps, account: string, id: CapabilityId, now: number): Promise<LimitValue | null> {
  const r = await accountRight(deps, account, id, now);
  if (!r) return null;
  return r.value === "unlimited" ? "unlimited" : typeof r.value === "number" ? r.value : 0;
}

/** A limit as a number for counting code that already uses Infinity for unlimited. */
export function limitAsCount(v: LimitValue): number {
  return v === "unlimited" ? Number.POSITIVE_INFINITY : limitNumber(v);
}
