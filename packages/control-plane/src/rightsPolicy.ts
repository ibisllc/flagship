// The feature-rights policy at `.com` (docs/payments-privacy-and-rails.md "configurable feature rights"): reading the
// active revision, the one resolver every decision and the issuer share, and the compare-and-set admin publish.
//
// An invalid, incomplete or tampered stored policy is an operational failure (`rights-policy-unavailable`), never an
// implicit grant: callers refuse new paid work and keep existing data and access.

import {
  parseRightsPolicy,
  rightsPlanOfTier,
  rightsPolicyDigest,
  rightsPolicyText,
  rightsReductionDetails,
  rightsReductions,
  type CapabilityId,
  type RightReduction,
  type RightValue,
  type Rights,
  type RightsPlan,
  type RightsPolicy,
} from "@flagship/protocol";
import type { RightsPolicyStorage, StoredRightsPolicy } from "@flagship/storage";
import type { HandlerResponse } from "./types.js";

export interface ActiveRightsPolicy {
  revision: number;
  digest: string;
  activatesAt: number;
  policy: RightsPolicy;
}

export type ActivePolicyResult = { ok: true; active: ActiveRightsPolicy } | { ok: false; error: "rights-policy-unavailable"; detail: string };

/** Parses a stored row and checks its text and digest are exactly what the policy canonicalises to. */
export function checkStoredPolicy(row: StoredRightsPolicy): { ok: true; active: ActiveRightsPolicy } | { ok: false; detail: string } {
  const p = parseRightsPolicy(row.policyJson);
  if (!p.ok) return { ok: false, detail: `revision ${row.revision}: ${p.error}` };
  if (rightsPolicyText(p.policy) !== row.policyJson) return { ok: false, detail: `revision ${row.revision}: not canonical` };
  if (rightsPolicyDigest(p.policy) !== row.digest) return { ok: false, detail: `revision ${row.revision}: digest mismatch` };
  return { ok: true, active: { revision: row.revision, digest: row.digest, activatesAt: row.activatesAt, policy: p.policy } };
}

/** The policy in force at `now`: one row read, so its rights and revision always belong together. */
export async function activeRightsPolicy(store: RightsPolicyStorage, now: number): Promise<ActivePolicyResult> {
  let row: StoredRightsPolicy | null;
  try {
    row = await store.active(now);
  } catch (e) {
    return { ok: false, error: "rights-policy-unavailable", detail: `read failed: ${(e as Error).message}` };
  }
  if (!row) return { ok: false, error: "rights-policy-unavailable", detail: "no active policy" };
  const c = checkStoredPolicy(row);
  return c.ok ? c : { ok: false, error: "rights-policy-unavailable", detail: c.detail };
}

/** A plan's complete rights under a policy (a copy; derived rights are added by the issuer). */
export function resolvePlanRights(policy: RightsPolicy, plan: RightsPlan): Rights {
  return { ...policy.plans[plan] };
}

/** A personal account's rights from its effective `.com` tier (free / hobby / maker). */
export function resolveTierRights(policy: RightsPolicy, tier: string): Rights {
  return resolvePlanRights(policy, rightsPlanOfTier(tier));
}

/** One right of the active policy for a personal tier; null when the policy is unavailable (callers fail closed). */
export async function tierRight(store: RightsPolicyStorage, tier: string, id: CapabilityId, now: number): Promise<{ revision: number; value: RightValue | undefined } | null> {
  const a = await activeRightsPolicy(store, now);
  if (!a.ok) return null;
  return { revision: a.active.revision, value: resolveTierRights(a.active.policy, tier)[id] };
}

// ── pending reductions ──────────────────────────────────────────────────────

export interface PendingRightsChange {
  revision: number;
  publishedAt: number;
  activatesAt: number;
  /** Every right it lowers, per plan, with the value in force before it and after. */
  reductions: RightReduction[];
}

/**
 * The first published revision still waiting for its activation that lowers a right against the revision before it
 * (the active one for the first). Null when nothing pending lowers anything. Read by the issuer (the apps' notice), the
 * public policy route and the spend paths (effectiveMaxAheadDays).
 */
export async function pendingRightsReduction(store: RightsPolicyStorage, now: number): Promise<PendingRightsChange | null> {
  const active = await activeRightsPolicy(store, now);
  if (!active.ok) return null;
  const waiting = (await store.list(50)).filter((r) => r.activatesAt > now && r.revision > active.active.revision).sort((a, b) => a.revision - b.revision);
  let prev = active.active.policy;
  for (const row of waiting) {
    const c = checkStoredPolicy(row);
    if (!c.ok) continue;
    const reductions = rightsReductionDetails(prev, c.active.policy);
    if (reductions.length > 0) return { revision: row.revision, publishedAt: row.publishedAt, activatesAt: row.activatesAt, reductions };
    prev = c.active.policy;
  }
  return null;
}

/**
 * The `maxAheadDays` a spend may use now: the payments config's, but while a reduction is pending never more than its
 * notice gap allows (activation − publication − the margin). Raising `maxAheadDays` in the config can then never let
 * paid time bought at the old benefits reach past a reduction announced under the old limit.
 */
export function effectiveMaxAheadDays(configured: number, pending: Pick<PendingRightsChange, "publishedAt" | "activatesAt"> | null): number {
  if (!pending) return configured;
  const gapDays = Math.floor((pending.activatesAt - pending.publishedAt) / DAY_MS) - REDUCTION_MARGIN_DAYS;
  return Math.max(0, Math.min(configured, gapDays));
}

/** `effectiveMaxAheadDays` read from the store; the configured value when the policy can't be read. */
export async function spendMaxAheadDays(store: RightsPolicyStorage | undefined, configured: number, now: number): Promise<number> {
  if (!store) return configured;
  const p = await pendingRightsReduction(store, now).catch(() => null);
  return effectiveMaxAheadDays(configured, p);
}

// ── publish ─────────────────────────────────────────────────────────────────

export interface RightsPolicyPublish {
  /** The revision the publisher read; the publish fails with `rights-policy-conflict` when another landed since. */
  prevRevision: number;
  /** A new policy, or … */
  policy?: unknown;
  /** … an older revision to bring back as a new, higher one. */
  reactivate?: number;
  /** When it takes effect (default now); never in the past, never before the newest revision's. */
  activatesAt?: number;
  /** An operator label for the audit (never an account). */
  publishedBy: string;
  note?: string;
  /**
   * The payments config's current `maxAheadDays` (paymentsConfig.ts): a spend never puts a plan further ahead than this,
   * so a revision that lowers a right must activate at least this + {@link REDUCTION_MARGIN_DAYS} after it is published
   * (owner, 2026-12-04). Every plan bought before the publication then ends before the reduction applies, and buyers
   * after it see the notice (`pendingChange`).
   */
  maxAheadDays: number;
}

export type RightsPolicyPublishOutcome =
  | { ok: true; revision: number; digest: string; activatesAt: number }
  | { ok: false; status: number; code: string; detail?: string; earliest?: number };

const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._@:-]{0,63}$/;
/** Days beyond `maxAheadDays` a reduction's activation must leave after its publication. */
export const REDUCTION_MARGIN_DAYS = 2;
const DAY_MS = 86_400_000;

/** How long after publication a revision that lowers a right may activate, at the earliest. */
export function reductionNoticeMs(maxAheadDays: number): number {
  return (Math.max(0, maxAheadDays) + REDUCTION_MARGIN_DAYS) * DAY_MS;
}

/** How far ahead a policy may be scheduled. */
export const RIGHTS_POLICY_MAX_SCHEDULE_MS = 400 * 86_400_000;

export async function publishRightsPolicy(store: RightsPolicyStorage, req: RightsPolicyPublish, now: number): Promise<RightsPolicyPublishOutcome> {
  const bad = (code: string, detail?: string): RightsPolicyPublishOutcome => ({ ok: false, status: 400, code, ...(detail ? { detail } : {}) });
  if (!Number.isSafeInteger(req.prevRevision) || req.prevRevision < 0) return bad("rights-policy-bad-prev");
  if (typeof req.publishedBy !== "string" || !LABEL_RE.test(req.publishedBy)) return bad("rights-policy-bad-label");
  const note = req.note ?? "";
  if (typeof note !== "string" || note.length > 500) return bad("rights-policy-bad-note");
  if ((req.policy === undefined) === (req.reactivate === undefined)) return bad("rights-policy-one-of", "give either policy or reactivate");
  if (typeof req.maxAheadDays !== "number" || !Number.isFinite(req.maxAheadDays) || req.maxAheadDays < 0) return bad("rights-policy-bad-max-ahead");

  let policy: RightsPolicy;
  let reactivates: number | null = null;
  if (req.reactivate !== undefined) {
    if (!Number.isSafeInteger(req.reactivate) || req.reactivate < 1) return bad("rights-policy-bad-reactivate");
    const old = await store.get(req.reactivate);
    if (!old) return { ok: false, status: 404, code: "rights-policy-not-found" };
    const c = checkStoredPolicy(old);
    if (!c.ok) return bad("rights-policy-invalid", c.detail);
    policy = c.active.policy;
    reactivates = old.revision;
  } else {
    const p = parseRightsPolicy(req.policy);
    if (!p.ok) return bad("rights-policy-invalid", p.error);
    policy = p.policy;
  }

  const latest = await store.latest();
  const activatesAt = req.activatesAt ?? now;
  if (!Number.isSafeInteger(activatesAt) || activatesAt < now || activatesAt > now + RIGHTS_POLICY_MAX_SCHEDULE_MS) return bad("rights-policy-bad-activation");
  if (latest && activatesAt < latest.activatesAt) return bad("rights-policy-bad-activation", "before the newest revision's activation");
  // A lowered right (against the policy in force now or the newest one waiting) needs the notice period.
  const against: StoredRightsPolicy[] = [];
  const activeRow = await store.active(now);
  if (activeRow) against.push(activeRow);
  if (latest && latest.revision !== activeRow?.revision) against.push(latest);
  const earliest = now + reductionNoticeMs(req.maxAheadDays);
  for (const row of against) {
    const c = checkStoredPolicy(row);
    if (!c.ok) continue;
    const lowered = rightsReductions(c.active.policy, policy);
    if (lowered.length > 0 && activatesAt < earliest) {
      return {
        ok: false,
        status: 409,
        code: "reduction-too-soon",
        detail: `lowers ${lowered.join(", ")} against revision ${row.revision}: activate at ${earliest} or later`,
        earliest,
      };
    }
  }

  if ((latest?.revision ?? 0) !== req.prevRevision) return { ok: false, status: 409, code: "rights-policy-conflict", detail: `newest is ${latest?.revision ?? 0}` };
  const digest = rightsPolicyDigest(policy);
  const r = await store.publish(req.prevRevision, {
    policyJson: rightsPolicyText(policy),
    digest,
    activatesAt,
    publishedAt: now,
    publishedBy: req.publishedBy,
    note,
    reactivates,
  });
  if (!r.ok) return { ok: false, status: 409, code: "rights-policy-conflict" };
  return { ok: true, revision: r.revision, digest, activatesAt };
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/** `POST /api/admin/rights-policy` (admin secret checked by the route). */
export async function handleRightsPolicyPublish(store: RightsPolicyStorage, body: unknown, now: number, maxAheadDays: number): Promise<HandlerResponse> {
  if (!isObj(body)) return { status: 400, body: { error: "malformed", code: "malformed" } };
  const r = await publishRightsPolicy(
    store,
    {
      prevRevision: body.prevRevision as number,
      ...(body.policy !== undefined ? { policy: body.policy } : {}),
      ...(body.reactivate !== undefined ? { reactivate: body.reactivate as number } : {}),
      ...(body.activatesAt !== undefined ? { activatesAt: body.activatesAt as number } : {}),
      publishedBy: body.publishedBy as string,
      ...(body.note !== undefined ? { note: body.note as string } : {}),
      maxAheadDays,
    },
    now,
  );
  if (!r.ok) return { status: r.status, body: { error: r.code, code: r.code, ...(r.detail ? { detail: r.detail } : {}), ...(r.earliest !== undefined ? { earliest: r.earliest } : {}) } };
  console.log(`[rights-policy] published revision ${r.revision} digest ${r.digest} activates ${r.activatesAt}`);
  return { status: 200, body: { ok: true, revision: r.revision, digest: r.digest, activatesAt: r.activatesAt } };
}

/** `GET /api/admin/rights-policy`: the active revision and the recent history (the audit). */
export async function handleRightsPolicyAdminRead(store: RightsPolicyStorage, now: number): Promise<HandlerResponse> {
  const a = await activeRightsPolicy(store, now);
  const history = (await store.list(50)).map((r) => ({
    revision: r.revision,
    digest: r.digest,
    activatesAt: r.activatesAt,
    publishedAt: r.publishedAt,
    publishedBy: r.publishedBy,
    note: r.note,
    reactivates: r.reactivates,
  }));
  return {
    status: 200,
    body: a.ok
      ? { active: { revision: a.active.revision, digest: a.active.digest, activatesAt: a.active.activatesAt, policy: a.active.policy }, history }
      : { active: null, error: a.error, detail: a.detail, history },
  };
}

/**
 * `GET /api/rights/policy` (public, no account): the active policy, so the apps can describe each plan's rights, and
 * `pendingChange` from a reduction's publication until it activates (the apps' notice).
 */
export async function handleRightsPolicyPublic(store: RightsPolicyStorage, now: number): Promise<HandlerResponse> {
  const a = await activeRightsPolicy(store, now);
  if (!a.ok) return { status: 503, body: { error: a.error, code: a.error } };
  const pending = await pendingRightsReduction(store, now).catch(() => null);
  return {
    status: 200,
    body: {
      revision: a.active.revision,
      digest: a.active.digest,
      activatesAt: a.active.activatesAt,
      policy: a.active.policy,
      ...(pending ? { pendingChange: pending } : {}),
    },
  };
}
