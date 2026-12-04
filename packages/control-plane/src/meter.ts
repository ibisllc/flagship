// Flagship's wiring of the metering core (`@ibisllc/billing-metering`,
// billing/packages/metering; model in billing/docs/spec/metering-v1.md).
//
// The core counts (account, resource, period) and judges usage against a
// plan; this file supplies what is Flagship's: the resources and the tier
// table, the effective-tier lookup, lowercased usernames as account ids, and
// the D1/InMemory stores from @flagship/storage (D1 `meter_counters`,
// migration 0069).
//
//   resource     unit    period  over the allowance
//   "egress"     bytes   month   throttle past the allowance (the .services relay
//                                slows the account to 256 kbit/s); a paid plan's
//                                allowance grows by its prepaid top-ups
//   "egress-topup" bytes month   record only: prepaid overage blocks bought with
//                                vouchers this month (blindVouchers.ts), added to
//                                the egress allowance when judging
//   "ai-tokens"  tokens  month   stop (no new AI-promo credential until reset)
//   "ai-promo-week" / "ai-promo-starter" / "ai-promo-global" /
//   "ai-promo-input" / "ai-promo-output": the free AI promotion's weekly
//       top-up, one-time starter reserve, all-accounts daily cap and raw
//       token counts. Their allowances come from `.com` config at call time
//       (freeAiCredits.ts passes them as `deps.resources`); the entries here
//       are the defaults.
//   "ai-service-day" / "ai-service-input" / "ai-service-output": `.com`'s
//       own model calls (adapter review, inferenceService.ts), counted on a
//       "service:<name>" account, apart from every user's allowance.
//
// API (runtime-agnostic; Worker and tests alike):
//   meterRecord(deps, account, resource, amount, need = 0) → MeterVerdict
//       Add a usage delta, then judge the new total (+ need). Use where usage
//       is observed (relay byte reports, the inference shim's token reports);
//       need = 1 asks "may it consume any more?".
//   meterCheck(deps, account, resource, need = 0) → MeterVerdict
//       Judge without recording: "would `need` more fit?". Use before handing
//       out something that consumes the resource.
//   meterReportBatch(deps, { batchId?, items }) → { duplicate, verdicts }
//       Record an edge's batch (the relay's egress report) and judge each
//       account; a batch id is counted at most once (migration 0070).
//   METER_RESOURCES — the tier table; deps.resources overrides it (tests,
//       future tuning).
//   MeterVerdict.action — "allow" | "throttle" | "stop": what the caller must
//       do right now. `over` alone is not a refusal (paid egress is over but
//       allowed, and billed).
//
// Privacy: the meter stores an account name and a number per resource and
// period. Never content, prompts, hosts, IPs or anything else a request
// carried.

import {
  meterCheck as coreCheck,
  meterRecord as coreRecord,
  meterReport as coreReport,
  type MeterCatalog,
  type MeterDeps as CoreDeps,
  type MeterVerdict as CoreVerdict,
} from "@ibisllc/billing-metering";
import { DEFAULT_PAYMENTS_CONFIG, limitNumber, type RightsPolicy } from "@flagship/protocol";
import type { MeterStorage, RightsPolicyStorage, TierName, TierStorage, TierSubscriptionRecord } from "@flagship/storage";
import { activeRightsPolicy } from "./rightsPolicy.js";
import type { MeterPlan, OverAllowancePolicy } from "@ibisllc/billing-metering";

export {
  meterPeriodKey,
  meterResetsAt,
  type MeterAction,
  type MeterPeriod,
  type MeterPlan,
  type MeterResourceSpec,
  type OverAllowancePolicy,
} from "@ibisllc/billing-metering";

const GB = 1024 * 1024 * 1024;

export type MeterResource =
  | "egress"
  | "egress-topup"
  | "ai-tokens"
  | "ai-promo-week"
  | "ai-promo-starter"
  | "ai-promo-global"
  | "ai-promo-input"
  | "ai-promo-output"
  | "ai-service-day"
  | "ai-service-input"
  | "ai-service-output"
  | "vault-upload";

/** Every tier gets the same plan (the promotion isn't tiered). */
export function sameForEveryTier(allowance: number, over: OverAllowancePolicy): Record<TierName, MeterPlan> {
  return { free: { allowance, over }, hobby: { allowance, over }, maker: { allowance, over } };
}

/** "Effectively unlimited": a counter that only records. */
const RECORD_ONLY = Number.MAX_SAFE_INTEGER;

export const METER_RESOURCES: Readonly<MeterCatalog<MeterResource, TierName>> = {
  // Free worst case = 25 GB × Fly egress (~$0.02/GB) ≈ $0.50/mo per account.
  egress: {
    unit: "bytes",
    period: "month",
    plans: {
      free: { allowance: 25 * GB, over: "throttle" },
      // Prepaid overage only (docs/payments-privacy-and-rails.md §5.5): past the
      // allowance and its top-ups a paid account is slowed like Free, never billed.
      hobby: { allowance: 250 * GB, over: "throttle" },
      maker: { allowance: 500 * GB, over: "throttle" },
    },
  },
  "egress-topup": { unit: "bytes", period: "month", plans: sameForEveryTier(Number.MAX_SAFE_INTEGER, "allow") },
  // True tokens (input + output) served by the in-house model, as reported by
  // its metering shim. Placeholder allowances pending the owner's numbers.
  "ai-tokens": {
    unit: "tokens",
    period: "month",
    plans: {
      free: { allowance: 1_000_000, over: "stop" },
      hobby: { allowance: 5_000_000, over: "stop" },
      maker: { allowance: 20_000_000, over: "stop" },
    },
  },
  // Weighted tokens (input × input weight + output × output weight).
  "ai-promo-week": { unit: "tokens", period: "week", plans: sameForEveryTier(500_000, "stop") },
  "ai-promo-starter": { unit: "tokens", period: "lifetime", plans: sameForEveryTier(2_000_000, "stop") },
  // One counter for every account (account id "*").
  "ai-promo-global": { unit: "tokens", period: "day", plans: sameForEveryTier(50_000_000, "stop") },
  "ai-promo-input": { unit: "tokens", period: "month", plans: sameForEveryTier(RECORD_ONLY, "allow") },
  "ai-promo-output": { unit: "tokens", period: "month", plans: sameForEveryTier(RECORD_ONLY, "allow") },
  // `.com`'s own calls through Flagship Inference (inferenceService.ts), on a
  // "service:<name>" account no username can take: weighted tokens per day,
  // and the raw counts. Never an account's allowance, never the promo's cap.
  "ai-service-day": { unit: "tokens", period: "day", plans: sameForEveryTier(5_000_000, "stop") },
  "ai-service-input": { unit: "tokens", period: "month", plans: sameForEveryTier(RECORD_ONLY, "allow") },
  "ai-service-output": { unit: "tokens", period: "month", plans: sameForEveryTier(RECORD_ONLY, "allow") },
  // Bytes uploaded to Flagship Vault (vault.ts), on a "vault:<vaultId>" account no username can take: record only
  // (the space itself is judged against the vault's blocks).
  "vault-upload": { unit: "bytes", period: "month", plans: sameForEveryTier(RECORD_ONLY, "allow") },
};

export interface MeterDeps {
  meter: MeterStorage;
  tiers: TierStorage;
  now?: () => number;
  resources?: Partial<MeterCatalog<MeterResource, TierName>>;
  /** The feature-rights policy: the egress and AI-token allowances come from its active revision (an explicit
   *  `resources` entry still wins, for tests). Absent: the compiled table, which is the seed revision. */
  rights?: RightsPolicyStorage;
  /** An org's pooled Business egress allowance in bytes (seats × egressGbPerSeat), null when the name is not an org
   *  on trial or paid (docs/plans-and-backup-offer.md "As built"). Asked only once an account is over Free's 25 GB. */
  orgEgressBytes?: (account: string, nowMs: number) => Promise<number | null>;
}

/** The core's verdict, with the plan also under Flagship's name for it. */
export type MeterVerdict = CoreVerdict<MeterResource, TierName> & { tier: TierName };

/** Effective tier for an account: a lapsed paid sub falls back to free. The
 *  one definition of "paid right now" — metering and custom domains share it. */
export async function effectiveTierOf(
  tiers: TierStorage,
  username: string,
  nowMsValue: number,
): Promise<TierName> {
  return tierFrom(await tiers.get(username.toLowerCase()), nowMsValue);
}

/** A paid plan keeps its tier this long past its end, so a phone that was off a day or two never lapses it
 *  (voucher spends inside the grace continue from the old end: blindVouchers.ts). */
export const PLAN_GRACE_MS = DEFAULT_PAYMENTS_CONFIG.graceHours * 3_600_000;

function tierFrom(rec: TierSubscriptionRecord | undefined, nowMsValue: number): TierName {
  if (!rec || rec.tier === "free") return "free";
  if (rec.currentPeriodEnd !== undefined && rec.currentPeriodEnd + PLAN_GRACE_MS < nowMsValue) {
    return "free"; // lapsed, past the grace
  }
  return rec.tier;
}

/** effectiveTierOf for many accounts in one lookup (relay batches). */
async function effectiveTiersOf(
  tiers: TierStorage,
  usernames: string[],
  nowMsValue: number,
): Promise<ReadonlyMap<string, TierName>> {
  if (!tiers.getMany) return new Map();
  const recs = await tiers.getMany(usernames);
  return new Map(usernames.map((u) => [u, tierFrom(recs.get(u), nowMsValue)]));
}

/** The metered allowances a policy sets: `egress.monthly-bytes` and `ai.monthly-tokens` per personal plan. */
export function meterResourcesFromPolicy(p: RightsPolicy): Partial<MeterCatalog<MeterResource, TierName>> {
  const byTier = (id: "egress.monthly-bytes" | "ai.monthly-tokens") => ({
    free: limitNumber(p.plans.free[id]),
    hobby: limitNumber(p.plans.pro[id]),
    maker: limitNumber(p.plans["pro-max"][id]),
  });
  const e = byTier("egress.monthly-bytes");
  const a = byTier("ai.monthly-tokens");
  return {
    egress: {
      ...METER_RESOURCES.egress,
      plans: { free: { allowance: e.free, over: "throttle" }, hobby: { allowance: e.hobby, over: "throttle" }, maker: { allowance: e.maker, over: "throttle" } },
    },
    "ai-tokens": {
      ...METER_RESOURCES["ai-tokens"],
      plans: { free: { allowance: a.free, over: "stop" }, hobby: { allowance: a.hobby, over: "stop" }, maker: { allowance: a.maker, over: "stop" } },
    },
  };
}

// The last policy this isolate read, for the meter only: the relay's byte reports must be judged even while the
// policy row can't be read, and judging them against an older revision (or the compiled seed) never throttles
// everyone nor grants past what some revision granted. Decisions that hand out something new fail closed instead.
let lastMeterPolicy: { revision: number; digest: string; resources: Partial<MeterCatalog<MeterResource, TierName>> } | null = null;

async function policyResources(deps: MeterDeps): Promise<Partial<MeterCatalog<MeterResource, TierName>>> {
  if (!deps.rights) return {};
  const a = await activeRightsPolicy(deps.rights, (deps.now ?? Date.now)()).catch(() => null);
  if (a?.ok) {
    if (lastMeterPolicy?.digest !== a.active.digest) lastMeterPolicy = { revision: a.active.revision, digest: a.active.digest, resources: meterResourcesFromPolicy(a.active.policy) };
    return lastMeterPolicy.resources;
  }
  console.warn(`[rights-policy] meter: ${a ? a.detail : "read failed"}; judging against ${lastMeterPolicy ? `revision ${lastMeterPolicy.revision}` : "the compiled seed"}`);
  return lastMeterPolicy?.resources ?? {};
}

function core(deps: MeterDeps, policy: Partial<MeterCatalog<MeterResource, TierName>> = {}): CoreDeps<MeterResource, TierName> {
  return {
    catalog: { ...METER_RESOURCES, ...policy, ...deps.resources },
    store: deps.meter,
    planOf: (account, nowMs) => effectiveTierOf(deps.tiers, account, nowMs),
    plansOf: (accounts, nowMs) => effectiveTiersOf(deps.tiers, accounts, nowMs),
    now: deps.now,
  };
}

function withTier(v: CoreVerdict<MeterResource, TierName>): MeterVerdict {
  return { ...v, tier: v.plan };
}

/** Egress bytes the account bought as prepaid top-ups this month. */
export async function egressTopUpBytes(deps: MeterDeps, account: string): Promise<number> {
  return (await coreCheck(core(deps, await policyResources(deps)), account.toLowerCase(), "egress-topup")).used;
}

/** An egress verdict judged again with the month's top-ups added. The hot paths (record, relay batches) read the
 *  top-ups only once over the plan's own allowance; a check (the apps' allowance read) always does. */
async function withTopUp(deps: MeterDeps, v: MeterVerdict, need: number, always = false): Promise<MeterVerdict> {
  if (v.resource !== "egress" || (!v.over && !always)) return v;
  let base = v.allowance;
  if (v.tier === "free") {
    const org = deps.orgEgressBytes ? await deps.orgEgressBytes(v.account, (deps.now ?? Date.now)()) : null;
    if (org === null) return v;
    base = org;
  }
  const topUp = await egressTopUpBytes(deps, v.account);
  if (topUp <= 0 && base === v.allowance) return v;
  const allowance = base + topUp;
  const over = v.used + need > allowance;
  return { ...v, allowance, remaining: Math.max(0, allowance - v.used), over, action: over ? v.policy : "allow" };
}

/** Add `amount` to the account's counter for the current period, then judge
 *  the new total plus `need`. */
export async function meterRecord(
  deps: MeterDeps,
  account: string,
  resource: MeterResource,
  amount: number,
  need = 0,
): Promise<MeterVerdict> {
  return withTopUp(deps, withTier(await coreRecord(core(deps, await policyResources(deps)), account.toLowerCase(), resource, amount, need)), need);
}

/** Judge the account's current usage plus `need` more, without recording. */
export async function meterCheck(
  deps: MeterDeps,
  account: string,
  resource: MeterResource,
  need = 0,
): Promise<MeterVerdict> {
  return withTopUp(deps, withTier(await coreCheck(core(deps, await policyResources(deps)), account.toLowerCase(), resource, need)), need, true);
}

/** Record a batch of usage reported by an edge (the relay) and judge every
 *  account in it. With a `batchId` the batch is counted at most once (D1
 *  `meter_batches`, migration 0070); without one it is counted as it comes,
 *  for relays that predate batch ids. */
export async function meterReportBatch(
  deps: MeterDeps,
  report: { batchId?: string; items: Array<{ account: string; resource: MeterResource; amount: number }> },
): Promise<{ duplicate: boolean; verdicts: MeterVerdict[] }> {
  const r = await coreReport(core(deps, await policyResources(deps)), {
    ...(report.batchId !== undefined ? { batchId: report.batchId } : {}),
    items: report.items.map((it) => ({ ...it, account: it.account.toLowerCase() })),
  });
  return { duplicate: r.duplicate, verdicts: await Promise.all(r.verdicts.map((v) => withTopUp(deps, withTier(v), 0))) };
}
