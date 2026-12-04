/**
 * Configurable feature rights (docs/payments-privacy-and-rails.md "Owner decision — configurable feature rights" and
 * "Rights inventory"). `.com` keeps one revisioned policy: for each plan (Free, Pro, Pro Max, Business) the complete
 * set of typed capabilities below. The issuer resolves an account's or org's rights from the policy active at that
 * moment and signs them (featureRightsDocument.ts); every enforcement site reads a right by its id.
 *
 * A limit is a finite nonnegative safe integer or the explicit tag "unlimited"; a flag is a boolean. A missing,
 * unknown, duplicate or malformed right makes the whole policy invalid: an invalid policy is an operational failure,
 * never an implicit grant. Prices and spending rules stay in PAYMENTS_CONFIG (paymentsConfig.ts), apart from rights.
 */
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_RIGHTS_POLICY = "flagship/rights-policy/v1";

export type CapabilityType = "limit" | "flag";
export type CapabilitySubject = "account" | "org";

export interface CapabilitySpec {
  type: CapabilityType;
  unit: string;
  /** Which subjects' plans carry it. */
  subjects: readonly CapabilitySubject[];
  /** Not in the policy: the issuer fills it from the subject's own state (an org's seats). */
  derived?: true;
}

/** Every capability a policy may name, with its type and unit (the rights inventory). */
export const FEATURE_CAPABILITIES = {
  "egress.monthly-bytes": { type: "limit", unit: "bytes/month", subjects: ["account"] },
  "egress.monthly-bytes-per-seat": { type: "limit", unit: "bytes/month/seat", subjects: ["org"] },
  "ai.monthly-tokens": { type: "limit", unit: "tokens/month", subjects: ["account"] },
  "sync.apps": { type: "limit", unit: "apps", subjects: ["account", "org"] },
  "cluster-backup.servers": { type: "limit", unit: "servers", subjects: ["account", "org"] },
  "custom-domains.count": { type: "limit", unit: "domains", subjects: ["account"] },
  "co-manager.shares": { type: "limit", unit: "shares", subjects: ["account"] },
  "access-lists.per-server": { type: "flag", unit: "on", subjects: ["account"] },
  "outbound-proxy": { type: "flag", unit: "on", subjects: ["account"] },
  "vault.included-blocks": { type: "limit", unit: "blocks/month", subjects: ["account"] },
  "voici.names": { type: "limit", unit: "names", subjects: ["account"] },
  "voici.name-claims": { type: "limit", unit: "claims/30 days", subjects: ["account"] },
  "org.directory-connectors": { type: "flag", unit: "on", subjects: ["org"] },
  "org.seats": { type: "limit", unit: "seats", subjects: ["org"], derived: true },
} as const satisfies Record<string, CapabilitySpec>;

export type CapabilityId = keyof typeof FEATURE_CAPABILITIES;
export const CAPABILITY_IDS = Object.keys(FEATURE_CAPABILITIES).sort() as CapabilityId[];

export type LimitValue = number | "unlimited";
export type RightValue = LimitValue | boolean;
export type Rights = Partial<Record<CapabilityId, RightValue>>;

export const PERSONAL_RIGHTS_PLANS = ["free", "pro", "pro-max"] as const;
export type PersonalRightsPlan = (typeof PERSONAL_RIGHTS_PLANS)[number];
export type RightsPlan = PersonalRightsPlan | "business";
export const RIGHTS_PLANS: readonly RightsPlan[] = ["free", "pro", "pro-max", "business"];

export interface RightsPolicy {
  v: 1;
  plans: Record<RightsPlan, Rights>;
}

/** The `.com` tier name (TierStorage) for a personal plan, and back. */
export function rightsPlanOfTier(tier: string): PersonalRightsPlan {
  return tier === "hobby" ? "pro" : tier === "maker" ? "pro-max" : "free";
}

export function subjectOfPlan(plan: RightsPlan): CapabilitySubject {
  return plan === "business" ? "org" : "account";
}

/** The capabilities a plan for `subject` must list (derived ones excluded). */
export function policyCapabilitiesFor(subject: CapabilitySubject): CapabilityId[] {
  return CAPABILITY_IDS.filter((id) => {
    const c: CapabilitySpec = FEATURE_CAPABILITIES[id];
    return c.subjects.includes(subject) && !c.derived;
  });
}

const GIB = 1024 * 1024 * 1024;

/**
 * Revision 1: exactly the rights the code enforced on 2026-12-04 (the rights inventory). No price or allowance moved;
 * Business's cluster backup is 0 because org boxes enforce the personal plan today (an owner decision to change).
 */
export const SEED_RIGHTS_POLICY: RightsPolicy = {
  v: 1,
  plans: {
    free: {
      "access-lists.per-server": false,
      "ai.monthly-tokens": 1_000_000,
      "cluster-backup.servers": 0,
      "co-manager.shares": 5,
      "custom-domains.count": 0,
      "egress.monthly-bytes": 25 * GIB,
      "outbound-proxy": false,
      "sync.apps": 0,
      "vault.included-blocks": 0,
      "voici.name-claims": 10,
      "voici.names": 5,
    },
    pro: {
      "access-lists.per-server": true,
      "ai.monthly-tokens": 5_000_000,
      "cluster-backup.servers": 3,
      "co-manager.shares": 10,
      "custom-domains.count": 1,
      "egress.monthly-bytes": 250 * GIB,
      "outbound-proxy": true,
      "sync.apps": 1,
      "vault.included-blocks": 1,
      "voici.name-claims": 100,
      "voici.names": 25,
    },
    "pro-max": {
      "access-lists.per-server": true,
      "ai.monthly-tokens": 20_000_000,
      "cluster-backup.servers": "unlimited",
      "co-manager.shares": 25,
      "custom-domains.count": "unlimited",
      "egress.monthly-bytes": 500 * GIB,
      "outbound-proxy": true,
      "sync.apps": "unlimited",
      "vault.included-blocks": 4,
      "voici.name-claims": 500,
      "voici.names": 100,
    },
    business: {
      "cluster-backup.servers": 0,
      "egress.monthly-bytes-per-seat": 100 * GIB,
      "org.directory-connectors": true,
      "sync.apps": "unlimited",
    },
  },
};

/**
 * Revision 2 (owner, 2026-12-04): Business gets cluster backup like Pro Max (every server). Published by migration
 * 0179 as a new revision; revision 1 (the seed) stays as it was applied. An expansion only, so it needs no notice.
 */
export const RIGHTS_POLICY_REVISION_2: RightsPolicy = {
  v: 1,
  plans: {
    ...SEED_RIGHTS_POLICY.plans,
    business: { ...SEED_RIGHTS_POLICY.plans.business, "cluster-backup.servers": "unlimited" },
  },
};

/** The policy the migrations leave active (tests and the vectors start from it). */
export const CURRENT_RIGHTS_POLICY: RightsPolicy = RIGHTS_POLICY_REVISION_2;

/** A limit's order: unlimited above every number. */
function limitRank(v: RightValue | undefined): number {
  if (v === "unlimited") return Number.POSITIVE_INFINITY;
  if (v === true) return 1;
  if (v === false || v === undefined) return 0;
  return v;
}

export interface RightReduction {
  plan: RightsPlan;
  id: CapabilityId;
  from: RightValue;
  /** Null when the capability is gone from the plan. */
  to: RightValue | null;
}

/**
 * Every right `next` lowers against `prev`, per plan: a smaller finite limit, unlimited to finite, a flag turned off,
 * or a capability or plan removed. Empty when `next` only keeps or raises. A reduction must be announced: it may
 * activate no sooner than the payments config's `maxAheadDays` + 2 days after publication (rightsPolicy.ts).
 */
export function rightsReductionDetails(prev: RightsPolicy, next: RightsPolicy): RightReduction[] {
  const out: RightReduction[] = [];
  for (const plan of (Object.keys(prev.plans) as RightsPlan[]).sort()) {
    const a = prev.plans[plan];
    const b = (next.plans as Partial<Record<RightsPlan, Rights>>)[plan];
    for (const id of (Object.keys(a) as CapabilityId[]).sort()) {
      const has = !!b && Object.prototype.hasOwnProperty.call(b, id);
      if (!has || limitRank(b![id]) < limitRank(a[id])) out.push({ plan, id, from: a[id] as RightValue, to: has ? (b![id] as RightValue) : null });
    }
  }
  return out;
}

/** The lowered rights as `<plan>/<capability>`, sorted. */
export function rightsReductions(prev: RightsPolicy, next: RightsPolicy): string[] {
  return rightsReductionDetails(prev, next).map((r) => `${r.plan}/${r.id}`).sort();
}

export function isLimitValue(v: unknown): v is LimitValue {
  return v === "unlimited" || (typeof v === "number" && Number.isSafeInteger(v) && v >= 0);
}

export function isRightValue(id: CapabilityId, v: unknown): v is RightValue {
  return FEATURE_CAPABILITIES[id].type === "flag" ? typeof v === "boolean" : isLimitValue(v);
}

export function isCapabilityId(v: unknown): v is CapabilityId {
  return typeof v === "string" && Object.prototype.hasOwnProperty.call(FEATURE_CAPABILITIES, v);
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** Checks one plan's rights: exactly the capabilities its subject needs, each well typed. */
export function validatePlanRights(subject: CapabilitySubject, raw: unknown): { ok: true; rights: Rights } | { ok: false; error: string } {
  if (!isObj(raw)) return { ok: false, error: "rights must be an object" };
  const need = policyCapabilitiesFor(subject);
  const rights: Rights = {};
  for (const k of Object.keys(raw)) {
    if (!isCapabilityId(k)) return { ok: false, error: `unknown capability ${k}` };
    if (!need.includes(k)) return { ok: false, error: `${k} does not apply to ${subject} plans` };
  }
  for (const id of need) {
    if (!Object.prototype.hasOwnProperty.call(raw, id)) return { ok: false, error: `missing ${id}` };
    const v = raw[id];
    if (!isRightValue(id, v)) return { ok: false, error: `bad value for ${id}` };
    rights[id] = v;
  }
  return { ok: true, rights };
}

/** Validates a whole policy (from JSON text or an object). Anything short of complete and well typed is refused. */
export function parseRightsPolicy(raw: unknown): { ok: true; policy: RightsPolicy } | { ok: false; error: string } {
  let o = raw;
  if (typeof raw === "string") {
    try {
      o = JSON.parse(raw);
    } catch {
      return { ok: false, error: "not JSON" };
    }
  }
  if (!isObj(o)) return { ok: false, error: "policy must be an object" };
  for (const k of Object.keys(o)) if (k !== "v" && k !== "plans") return { ok: false, error: `unknown field ${k}` };
  if (o.v !== 1) return { ok: false, error: "unsupported policy version" };
  if (!isObj(o.plans)) return { ok: false, error: "plans must be an object" };
  for (const k of Object.keys(o.plans)) if (!(RIGHTS_PLANS as readonly string[]).includes(k)) return { ok: false, error: `unknown plan ${k}` };
  const plans = {} as Record<RightsPlan, Rights>;
  for (const p of RIGHTS_PLANS) {
    if (!Object.prototype.hasOwnProperty.call(o.plans, p)) return { ok: false, error: `missing plan ${p}` };
    const r = validatePlanRights(subjectOfPlan(p), o.plans[p]);
    if (!r.ok) return { ok: false, error: `${p}: ${r.error}` };
    plans[p] = r.rights;
  }
  return { ok: true, policy: { v: 1, plans } };
}

function hex(b: Bytes): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** The stable text a policy is stored and digested as. */
export function rightsPolicyText(p: RightsPolicy): string {
  return canonicalJson(p);
}

/** SHA-256 over `flagship/rights-policy/v1|<canonical JSON>`, lower hex. Two readers of one revision agree on it. */
export function rightsPolicyDigest(p: RightsPolicy): string {
  return hex(sha256(new TextEncoder().encode(`${TAG_RIGHTS_POLICY}|${rightsPolicyText(p)}`)));
}

/** One limit against a count: true while `count` more fit under `limit` (`count` already used, asking for one more). */
export function limitAllows(limit: LimitValue | undefined, used: number, more = 1): boolean {
  if (limit === undefined) return false;
  if (limit === "unlimited") return true;
  return used + more <= limit;
}

/** A limit as a number for arithmetic: unlimited is MAX_SAFE_INTEGER, missing is 0 (never a grant). */
export function limitNumber(limit: RightValue | undefined): number {
  if (limit === "unlimited") return Number.MAX_SAFE_INTEGER;
  return typeof limit === "number" ? limit : 0;
}

/** A flag; anything but `true` is off. */
export function flagOn(v: RightValue | undefined): boolean {
  return v === true;
}
