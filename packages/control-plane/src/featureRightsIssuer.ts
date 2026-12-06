// The feature-rights issuer at `.com` (0.5 runbook §11 B3): `GET /api/users/<u>/feature-rights` and
// `GET /api/orgs/<id>/feature-rights`. Each resolves the subject's effective plan (one grace rule: paid rights until
// paidThrough + PLAN_GRACE_MS), the active policy revision in one read, and signs with the CA's hybrid key. The
// caller is authenticated by the route (an account or org read token, whose signer becomes the audience); a removed
// device or box has no current token, so it gets no fresh rights.
//
// No hybrid CA key (no ML-DSA seed, or no ca-track statement for this CA key): 503 `rights-issuer-unavailable`,
// never a classical document.

import {
  FEATURE_RIGHTS_RUNNING_AFTER_PAID_MS,
  FEATURE_RIGHTS_TTL_MS,
  caHybridSecret,
  rightsPlanOfTier,
  signFeatureRights,
  type CaHybridSigner,
  type FeatureRightsDocument,
  type FeatureRightsPendingChange,
  type RightsPlan,
  type PaymentsConfig,
  type Rights,
  type RightsPlanLabel,
} from "@flagship/protocol";
import type { OrgStorage, RightsPolicyStorage, TierStorage, UsernameStorage } from "@flagship/storage";
import { ed } from "@flagship/protocol";
import { PLAN_GRACE_MS } from "./meter.js";
import { orgPlanOf } from "./orgPlan.js";
import { activeRightsPolicy, pendingRightsReduction, resolvePlanRights } from "./rightsPolicy.js";
import type { HandlerResponseWithHeaders } from "./types.js";

/** The CA's hybrid signer (`CaHybridSigner` in @flagship/protocol). */
export type CaHybridIssuer = CaHybridSigner;

const HEX64 = /^[0-9a-f]{64}$/i;

function seed(hex: string | undefined): Uint8Array | null {
  if (!hex || !HEX64.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const toHex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

/**
 * The CA's hybrid signer from the Worker's secrets (`FLAGSHIP_CA_PRIV_HEX`, `FLAGSHIP_CA_MLDSA_SEED_HEX`) and the
 * committed ca-track statements (`.maintainers/ca-pq/bundle.json` `caKeys`); null when any part is missing or the
 * statement names another key. The statement is checked by every verifier; here it only has to match the seeds.
 */
export function caHybridFromEnv(env: { FLAGSHIP_CA_PRIV_HEX?: string; FLAGSHIP_CA_MLDSA_SEED_HEX?: string }, caKeys: readonly unknown[]): CaHybridIssuer | null {
  const edSeed = seed(env.FLAGSHIP_CA_PRIV_HEX);
  const mldsaSeed = seed(env.FLAGSHIP_CA_MLDSA_SEED_HEX);
  if (!edSeed || !mldsaSeed) return null;
  caHybridSecret(edSeed, mldsaSeed);
  const pub = toHex(ed.getPublicKey(edSeed));
  const caPq = caKeys.find((k) => (k as { caEd25519PubHex?: unknown } | null)?.caEd25519PubHex === pub) as CaHybridSigner["caPq"] | undefined;
  if (!caPq || caPq.binding?.ed25519PubHex !== pub) return null;
  return { edSeed, mldsaSeed, caPq };
}

/** The pending reduction of `plan`'s rights (unsigned, display only), from its publication until it activates. */
async function pendingFor(store: RightsPolicyStorage, plan: RightsPlan, now: number): Promise<FeatureRightsPendingChange | null> {
  const p = await pendingRightsReduction(store, now).catch(() => null);
  const mine = p?.reductions.filter((r) => r.plan === plan) ?? [];
  if (!p || mine.length === 0) return null;
  return { revision: p.revision, activatesAt: p.activatesAt, rights: mine.map((r) => ({ id: r.id, from: r.from, to: r.to })) };
}

/**
 * Offline, features already running keep these rights until paid-through + 7 days (owner, 2026-12-04); a paid tier
 * with no end (an operator's comp) gets 7 days past the document; Free and a lapsed org get nothing past expiry.
 */
function runningUntilOf(paid: boolean, paidThrough: number, expiresAt: number): number {
  if (!paid) return expiresAt;
  const base = paidThrough > 0 ? paidThrough : expiresAt;
  return Math.max(expiresAt, base + FEATURE_RIGHTS_RUNNING_AFTER_PAID_MS);
}

const NO_STORE = { "cache-control": "private, no-store" };
const refuse = (status: number, code: string): HandlerResponseWithHeaders => ({ status, body: { error: code, code }, headers: NO_STORE });

/** The token signer as the document's audience. */
export function rightsAudienceOf(sub: string | undefined): string {
  if (!sub) return "demo";
  if (sub.startsWith("box:")) return `s:${sub.slice(4)}`;
  if (sub.startsWith("seat:")) return `o:${sub.slice(5)}`;
  // A credential's token (`c:<64-hex credential id>`): the document's audience grammar has no `c:`, so a phone's read
  // named a bad audience and answered 500. The first 16 bytes of the id name it (`d:<32 hex>`).
  if (/^c:[0-9a-f]{64}$/.test(sub)) return `d:${sub.slice(2, 34)}`;
  return sub;
}

export interface PersonalRightsDeps {
  ca: CaHybridIssuer | null;
  rights: RightsPolicyStorage;
  tiers: TierStorage;
  usernames: Pick<UsernameStorage, "get">;
  now?: () => number;
}

/**
 * The effective personal plan, the one grace rule shared with the meter: paid rights until paidThrough +
 * PLAN_GRACE_MS, then Free. A paid tier with no end (an operator's comp) has neither, and stays paid.
 */
export function effectivePersonalPlan(rec: { tier: string; currentPeriodEnd?: number } | undefined, now: number): { tier: string; paidThrough: number; graceUntil: number } {
  if (!rec || rec.tier === "free") return { tier: "free", paidThrough: 0, graceUntil: 0 };
  if (rec.currentPeriodEnd === undefined) return { tier: rec.tier, paidThrough: 0, graceUntil: 0 };
  const paidThrough = Math.max(0, Math.floor(rec.currentPeriodEnd));
  const graceUntil = paidThrough + PLAN_GRACE_MS;
  if (graceUntil <= now) return { tier: "free", paidThrough: 0, graceUntil: 0 };
  return { tier: rec.tier, paidThrough, graceUntil };
}

export async function handlePersonalFeatureRights(deps: PersonalRightsDeps, rawUsername: string, audience: string): Promise<HandlerResponseWithHeaders<FeatureRightsDocument | { error: string; code: string }>> {
  const username = rawUsername.trim().toLowerCase();
  const user = await deps.usernames.get(username);
  if (!user) return refuse(404, "unknown-account") as never;
  if (!deps.ca) return refuse(503, "rights-issuer-unavailable") as never;
  const now = (deps.now ?? Date.now)();
  const policy = await activeRightsPolicy(deps.rights, now);
  if (!policy.ok) return refuse(503, "rights-policy-unavailable") as never;
  const eff = effectivePersonalPlan(await deps.tiers.get(username), now);
  const plan = rightsPlanOfTier(eff.tier);
  const rights = resolvePlanRights(policy.active.policy, plan);
  // A tier without an end (an admin comp) has no grace to cap at.
  const cap = eff.graceUntil > 0 ? eff.graceUntil : Number.MAX_SAFE_INTEGER;
  const expiresAt = Math.min(now + FEATURE_RIGHTS_TTL_MS, cap);
  const doc = signFeatureRights(
    {
      subjectKind: "account",
      subjectId: username,
      incarnation: Math.max(0, Math.floor(user.claimedAt)),
      keyEpoch: user.keyEpoch ?? 0,
      audience,
      plan,
      policyRevision: policy.active.revision,
      policyDigest: policy.active.digest,
      paidThrough: eff.paidThrough,
      graceUntil: eff.graceUntil,
      issuedAt: now,
      expiresAt,
      runningUntil: runningUntilOf(plan !== "free", eff.paidThrough, expiresAt),
      rights: rights as Record<string, number | string | boolean>,
    },
    deps.ca,
  );
  const pending = await pendingFor(deps.rights, plan, now);
  return { status: 200, body: pending ? { ...doc, pendingChange: pending } : doc, headers: NO_STORE };
}

export interface OrgRightsDeps {
  ca: CaHybridIssuer | null;
  rights: RightsPolicyStorage;
  orgs: Pick<OrgStorage, "getOrg" | "listObjects">;
  payments: PaymentsConfig;
  now?: () => number;
}

/** Business rights come from the org's own plan state and authority, never a personal account's. */
export async function handleOrgFeatureRights(deps: OrgRightsDeps, orgId: string, audience: string): Promise<HandlerResponseWithHeaders<FeatureRightsDocument | { error: string; code: string }>> {
  if (!/^[0-9a-f]{32}$/.test(orgId)) return refuse(400, "malformed") as never;
  const org = await deps.orgs.getOrg(orgId);
  if (!org) return refuse(404, "org-not-found") as never;
  if (!deps.ca) return refuse(503, "rights-issuer-unavailable") as never;
  const now = (deps.now ?? Date.now)();
  const policy = await activeRightsPolicy(deps.rights, now);
  if (!policy.ok) return refuse(503, "rights-policy-unavailable") as never;
  const st = orgPlanOf(deps.payments, org, now);
  const lapsed = st.status === "lapsed";
  const rights: Rights = { ...resolvePlanRights(policy.active.policy, "business"), "org.seats": st.seatLimit >= Number.MAX_SAFE_INTEGER ? "unlimited" : Math.max(0, Math.floor(st.seatLimit)) };
  // A lapsed org keeps what it has and starts nothing new (orgPlanGate): no new connector.
  if (lapsed) rights["org.directory-connectors"] = false;
  // The same grace the org gate uses (orgPlanState): paid seats count until paidUntil + the grace.
  const paidThrough = lapsed ? 0 : st.coveredUntil;
  const graceUntil = lapsed ? 0 : st.status === "paid" ? st.paidUntil + deps.payments.graceHours * 3_600_000 : st.trialEndsAt;
  const plan: RightsPlanLabel = lapsed ? "business-lapsed" : "business";
  const keyEpoch = (await deps.orgs.listObjects(orgId, "authority")).length;
  const expiresAt = Math.min(now + FEATURE_RIGHTS_TTL_MS, graceUntil > now ? graceUntil : now + FEATURE_RIGHTS_TTL_MS);
  const doc = signFeatureRights(
    {
      subjectKind: "org",
      subjectId: orgId,
      incarnation: Math.max(0, Math.floor(org.createdAt)),
      keyEpoch,
      audience,
      plan,
      policyRevision: policy.active.revision,
      policyDigest: policy.active.digest,
      paidThrough,
      graceUntil: Math.max(graceUntil, paidThrough),
      issuedAt: now,
      expiresAt,
      runningUntil: runningUntilOf(!lapsed, paidThrough, expiresAt),
      rights: rights as Record<string, number | string | boolean>,
    },
    deps.ca,
  );
  const pending = lapsed ? null : await pendingFor(deps.rights, "business", now);
  return { status: 200, body: pending ? { ...doc, pendingChange: pending } : doc, headers: NO_STORE };
}
