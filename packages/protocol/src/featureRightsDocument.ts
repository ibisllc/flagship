/**
 * The signed feature-rights document (docs/payments-privacy-and-rails.md "configurable feature rights", 0.5 runbook
 * §11 B3). `.com` resolves an account's or an org's rights from the active policy (featureRights.ts) and signs them
 * with the CA's hybrid key (caKeyPq.ts): Ed25519 + ML-DSA-65, no classical-only form. Free is signed too.
 *
 *   flagship/feature-rights/v1|<subjectKind>|<subjectId>|<incarnation>|<keyEpoch>|<audience>|<plan>
 *     |<policyRevision>|<policyDigest>|<paidThrough>|<graceUntil>|<issuedAt>|<expiresAt>|<runningUntil>|<rights>
 *
 * - subjectKind `account` | `org`; subjectId the username (account) or org id; `incarnation` what a rename keeps and
 *   a reclaim of the name changes (the account's `claimedAt`; an org's `createdAt`), so a reclaimed name never
 *   revives an old document; `keyEpoch` the account key epoch (0164) or the org's authority version.
 * - `audience`: whom `.com` issued it to (the read token's signer: `s:<box fqdn>`, `d:<device id>`, `o:<org seat id>`,
 *   `irk`, `demo`).
 *   A box accepts only its own `s:<fqdn>`: a document copied from another account or box grants nothing there.
 * - `paidThrough` the end of paid time (0 for Free); `graceUntil` = paidThrough + the grace (0 for Free): the one
 *   effective-plan rule. A paid document never outlives its grace (`expiresAt <= graceUntil`), so after the grace
 *   the box must fetch a fresh one (Free); offline it holds none and treats paid rights as unknown.
 * - `runningUntil` (owner, 2026-12-04): offline, a holder keeps paid features ALREADY RUNNING on these rights until
 *   then, after `expiresAt`, while `.com` can't be reached: paidThrough + 7 days for a paid plan, `expiresAt` for Free
 *   or a lapsed org. Starting anything new still needs an unexpired document. Never a downgrade, never data touched.
 * - `rights`: `id=value` pairs sorted by id, joined by `;`; a value is a decimal limit, `unlimited`, `true` or
 *   `false`. Unknown ids are signed and carried but grant nothing (an older verifier ignores them).
 *
 * Every number is a nonnegative safe integer in decimal; ids match `[a-z0-9][a-z0-9.-]*`. Validity is at most
 * {@link FEATURE_RIGHTS_MAX_TTL_MS}. Vectors: test-vectors/feature-rights/vectors.json.
 */
import type { CaLeasePqPin } from "./caLeasePq.js";
import { signAsCaHybrid, verifyCaHybridArtifact, type CaHybridSigner, type CaKeyPqRefusal, type CaKeyPqWire } from "./caKeyPq.js";
import { isCapabilityId, isRightValue, type CapabilityId, type RightValue, type Rights } from "./featureRights.js";
import type { Bytes } from "./types.js";

export const TAG_FEATURE_RIGHTS = "flagship/feature-rights/v1";
export const FEATURE_RIGHTS_KIND = "FeatureRights" as const;
/** Refreshed every three hours; a day and a bit gives slack (as v1 plan attestations). */
export const FEATURE_RIGHTS_TTL_MS = 26 * 60 * 60_000;
export const FEATURE_RIGHTS_MAX_TTL_MS = 27 * 60 * 60_000;
export const FEATURE_RIGHTS_CLOCK_SKEW_MS = 60_000;
/** How long past paid-through a paid plan's running features outlast an expired document offline (owner, 2026-12-04). */
export const FEATURE_RIGHTS_RUNNING_AFTER_PAID_MS = 7 * 86_400_000;

export type RightsSubjectKind = "account" | "org";
export type RightsPlanLabel = "free" | "pro" | "pro-max" | "business" | "business-lapsed";

export interface FeatureRightsBody {
  subjectKind: RightsSubjectKind;
  subjectId: string;
  incarnation: number;
  keyEpoch: number;
  audience: string;
  plan: RightsPlanLabel;
  policyRevision: number;
  policyDigest: string;
  paidThrough: number;
  graceUntil: number;
  issuedAt: number;
  expiresAt: number;
  /** Until when features already running may keep running on these rights after `expiresAt` (offline). */
  runningUntil: number;
  /** Raw values by id, known and unknown alike (all are signed). */
  rights: Record<string, string | number | boolean>;
}

export interface FeatureRightsDocument extends FeatureRightsBody {
  kind: typeof FEATURE_RIGHTS_KIND;
  version: 1;
  suite: "hybrid-ed25519-mldsa65/v1";
  signature: string;
  /** The CA's hybrid key and the ca-track holder's statement for it. */
  caPq: CaKeyPqWire;
  /**
   * NOT signed, display only: a published reduction of this plan's rights still waiting for its activation
   * (rightsPolicy.ts pendingRightsReduction), so the apps can give notice. Never used for a decision.
   */
  pendingChange?: FeatureRightsPendingChange;
}

export interface FeatureRightsPendingChange {
  revision: number;
  activatesAt: number;
  rights: Array<{ id: string; from: string | number | boolean; to: string | number | boolean | null }>;
}

const ACCOUNT_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ORG_RE = /^[0-9a-f]{32}$/;
const AUDIENCE_RE = /^(?:s:[a-z0-9.-]{1,253}|d:[0-9a-f]{32}|o:[0-9a-f]{32}|irk|demo)$/;
const ID_RE = /^[a-z0-9][a-z0-9.-]{0,63}$/;
const VALUE_RE = /^(?:unlimited|true|false|0|[1-9][0-9]{0,15})$/;
const HEX32 = /^[0-9a-f]{64}$/;
const PLANS: readonly RightsPlanLabel[] = ["free", "pro", "pro-max", "business", "business-lapsed"];

const isNat = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

function valueText(v: unknown): string {
  if (v === true) return "true";
  if (v === false) return "false";
  if (v === "unlimited") return "unlimited";
  if (isNat(v)) return String(v);
  throw new Error(`${TAG_FEATURE_RIGHTS}: bad right value`);
}

/** The rights field of the canonical bytes. */
export function canonicalRights(rights: Record<string, unknown>): string {
  const ids = Object.keys(rights).sort();
  return ids
    .map((id) => {
      if (!ID_RE.test(id)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad right id`);
      const t = valueText(rights[id]);
      if (!VALUE_RE.test(t)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad right value`);
      return `${id}=${t}`;
    })
    .join(";");
}

export function canonicalFeatureRights(b: FeatureRightsBody): Bytes {
  if (b.subjectKind !== "account" && b.subjectKind !== "org") throw new Error(`${TAG_FEATURE_RIGHTS}: bad subject kind`);
  if (!(b.subjectKind === "account" ? ACCOUNT_RE : ORG_RE).test(b.subjectId)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad subject`);
  if (!AUDIENCE_RE.test(b.audience)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad audience`);
  if (!PLANS.includes(b.plan)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad plan`);
  if (!HEX32.test(b.policyDigest)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad policy digest`);
  for (const [k, v] of [
    ["incarnation", b.incarnation],
    ["keyEpoch", b.keyEpoch],
    ["policyRevision", b.policyRevision],
    ["paidThrough", b.paidThrough],
    ["graceUntil", b.graceUntil],
    ["issuedAt", b.issuedAt],
    ["expiresAt", b.expiresAt],
    ["runningUntil", b.runningUntil],
  ] as const) {
    if (!isNat(v)) throw new Error(`${TAG_FEATURE_RIGHTS}: bad ${k}`);
  }
  if (b.policyRevision < 1) throw new Error(`${TAG_FEATURE_RIGHTS}: bad policyRevision`);
  if (b.expiresAt <= b.issuedAt || b.expiresAt - b.issuedAt > FEATURE_RIGHTS_MAX_TTL_MS) throw new Error(`${TAG_FEATURE_RIGHTS}: bad validity`);
  if (b.graceUntil < b.paidThrough) throw new Error(`${TAG_FEATURE_RIGHTS}: grace before paid end`);
  if (b.runningUntil < b.expiresAt) throw new Error(`${TAG_FEATURE_RIGHTS}: runningUntil before expiry`);
  return new TextEncoder().encode(
    [
      TAG_FEATURE_RIGHTS,
      b.subjectKind,
      b.subjectId,
      b.incarnation,
      b.keyEpoch,
      b.audience,
      b.plan,
      b.policyRevision,
      b.policyDigest,
      b.paidThrough,
      b.graceUntil,
      b.issuedAt,
      b.expiresAt,
      b.runningUntil,
      canonicalRights(b.rights),
    ].join("|"),
  );
}

/** `.com`'s issue: the CA's two seeds sign; `caPq` is the CA key's material that travels with it. */
export function signFeatureRights(b: FeatureRightsBody, ca: CaHybridSigner, opts: { deterministic?: boolean } = {}): FeatureRightsDocument {
  const sig = signAsCaHybrid(ca.edSeed, ca.mldsaSeed, TAG_FEATURE_RIGHTS, canonicalFeatureRights(b), opts);
  const body: FeatureRightsBody = {
    subjectKind: b.subjectKind,
    subjectId: b.subjectId,
    incarnation: b.incarnation,
    keyEpoch: b.keyEpoch,
    audience: b.audience,
    plan: b.plan,
    policyRevision: b.policyRevision,
    policyDigest: b.policyDigest,
    paidThrough: b.paidThrough,
    graceUntil: b.graceUntil,
    issuedAt: b.issuedAt,
    expiresAt: b.expiresAt,
    runningUntil: b.runningUntil,
    rights: { ...b.rights },
  };
  return { kind: FEATURE_RIGHTS_KIND, version: 1, ...body, suite: "hybrid-ed25519-mldsa65/v1", signature: sig, caPq: ca.caPq };
}

export type FeatureRightsRefusal =
  | "rights-malformed"
  | "rights-version"
  | "rights-subject"
  | "rights-audience"
  | "rights-not-yet-valid"
  | "rights-expired"
  | CaKeyPqRefusal
  | "ca-pq-signature";

export interface VerifiedFeatureRights {
  doc: FeatureRightsDocument;
  /** False when accepted past `expiresAt` under `allowRunning` (only running features may use it). */
  fresh: boolean;
  /** Only the capabilities this verifier knows, with well-typed values. */
  rights: Rights;
}

export interface FeatureRightsExpectation {
  subjectKind: RightsSubjectKind;
  subjectId: string;
  /** The verifier's own audience (a box: `s:<its fqdn>`); omit only where any holder may read (display). */
  audience?: string;
  now: number;
  authorizedCaKeys: readonly string[];
  holderBindings: readonly unknown[];
  pin?: CaLeasePqPin;
  /** Accept an expired document until its `runningUntil` (then `fresh: false`): for features already running. */
  allowRunning?: boolean;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * Verifies a document: shape and version, subject, audience, time window, then the CA's hybrid key and signature
 * (strict: a classical signature never passes). Refusals come before anything is trusted.
 */
export function verifyFeatureRights(raw: unknown, expect: FeatureRightsExpectation): { ok: true; value: VerifiedFeatureRights } | { ok: false; reason: FeatureRightsRefusal } {
  if (!isObj(raw)) return { ok: false, reason: "rights-malformed" };
  if (raw.kind !== FEATURE_RIGHTS_KIND || raw.version !== 1 || raw.suite !== "hybrid-ed25519-mldsa65/v1") return { ok: false, reason: "rights-version" };
  if (typeof raw.signature !== "string" || !isObj(raw.rights)) return { ok: false, reason: "rights-malformed" };
  const d = raw as unknown as FeatureRightsDocument;
  let msg: Bytes;
  try {
    msg = canonicalFeatureRights(d);
  } catch {
    return { ok: false, reason: "rights-malformed" };
  }
  if (d.subjectKind !== expect.subjectKind || d.subjectId !== expect.subjectId) return { ok: false, reason: "rights-subject" };
  if (expect.audience !== undefined && d.audience !== expect.audience) return { ok: false, reason: "rights-audience" };
  if (d.issuedAt > expect.now + FEATURE_RIGHTS_CLOCK_SKEW_MS) return { ok: false, reason: "rights-not-yet-valid" };
  const fresh = expect.now < d.expiresAt;
  if (!fresh && !(expect.allowRunning && expect.now < d.runningUntil)) return { ok: false, reason: "rights-expired" };
  const sig = verifyCaHybridArtifact({
    message: msg,
    purpose: TAG_FEATURE_RIGHTS,
    signatureHex: d.signature,
    caPq: d.caPq,
    authorizedCaKeys: expect.authorizedCaKeys,
    holderBindings: expect.holderBindings,
    now: expect.now,
    ...(expect.pin ? { pin: expect.pin } : {}),
  });
  if (!sig.ok) return sig;
  const rights: Rights = {};
  for (const [id, v] of Object.entries(d.rights)) {
    if (isCapabilityId(id) && isRightValue(id as CapabilityId, v)) rights[id as CapabilityId] = v as RightValue;
  }
  return { ok: true, value: { doc: d, fresh, rights } };
}

/** What a holder keeps to refuse a rollback: the newest document it accepted. */
export interface HeldRightsMark {
  incarnation: number;
  keyEpoch: number;
  policyRevision: number;
  issuedAt: number;
}

export type RightsUpdateRefusal = "rights-other-incarnation" | "rights-old-key-epoch" | "rights-old-revision" | "rights-not-newer";

/**
 * Whether a verified document may replace the one held: same incarnation, never an older key epoch or policy
 * revision (a policy rollback is published as a new, higher revision), and issued later. Null: take it.
 */
export function rightsUpdateRefusal(held: HeldRightsMark | null, next: HeldRightsMark): RightsUpdateRefusal | null {
  if (!held) return null;
  if (next.incarnation !== held.incarnation) return "rights-other-incarnation";
  if (next.keyEpoch < held.keyEpoch) return "rights-old-key-epoch";
  if (next.policyRevision < held.policyRevision) return "rights-old-revision";
  if (next.issuedAt <= held.issuedAt) return "rights-not-newer";
  return null;
}

export function heldMarkOf(d: Pick<FeatureRightsBody, "incarnation" | "keyEpoch" | "policyRevision" | "issuedAt">): HeldRightsMark {
  return { incarnation: d.incarnation, keyEpoch: d.keyEpoch, policyRevision: d.policyRevision, issuedAt: d.issuedAt };
}
