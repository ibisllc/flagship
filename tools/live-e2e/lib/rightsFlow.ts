// Signed feature rights in the live gym (docs/payments-privacy-and-rails.md "configurable feature rights", 0.5 runbook
// §11 B and §13): what the gym Worker serves about its CA's hybrid key, the documents and crowns it issues, and the
// admin publish of a rights policy revision.
//
// The harness runs release code, whose CA_LEASE_PQ_PIN is production's. Gym documents are checked the way a gym box
// checks them: the pinned mandate chain the gym serves, its leases gated under the gym's ca-track holder (the one PQ
// binding the chain's current authority holds; scripts/gym-ca-pq.mjs), and the strict hybrid check
// (verifyFeatureRights). A classical-only signature must never pass.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authorizedCaKeys, currentAuthority, verifyMandateChainFromPin, type CaEndorsement, type Mandate } from "@ibisllc/maintainers";
import {
  CA_LEASE_PQ_BINDING_SUBJECT,
  caKeyIdOf,
  gateCaLeasesPq,
  verifyFeatureRights,
  type CaLeasePqPin,
  type CaTrustChain,
  type FeatureRightsDocument,
  type RightsPolicy,
} from "@flagship/protocol";
import { RightsCheck } from "../../../packages/server-daemon/src/rightsCheck.js";
import { accountReadHeaders } from "../readToken.js";
import type { Account } from "./fleet.js";
import { CONTROL, adminHeaders, assert, http, short } from "./harness.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

export interface GymCaMaterial {
  pinnedMandateHash: string;
  pin: CaLeasePqPin;
  chain: CaTrustChain;
  holderBindings: unknown[];
  /** The CA hybrid statements the Worker bundles (`caLeasePq.caKeys`), when it serves them. */
  caKeys: unknown[];
}

/**
 * The gym's CA material from `GET /api/maintainer-blessing`, verified as a box verifies its own copy: the mandate chain
 * from the served pin, the holder = the ca-track bindings of the chain's current authority, the leases gated under them.
 */
export function gymCaMaterialFrom(blessing: Any, now = Date.now()): GymCaMaterial {
  assert(blessing && typeof blessing.pinnedMandateHash === "string" && Array.isArray(blessing.mandates), `blessing: ${short(blessing)}`);
  const verified = verifyMandateChainFromPin(blessing.pinnedMandateHash, blessing.mandates as Mandate[]);
  const authority = String(currentAuthority(verified, new Date(now))?.holder ?? "").toLowerCase();
  const pq = blessing.caLeasePq ?? {};
  const bindings: Any[] = Array.isArray(pq.bindings) ? pq.bindings : [];
  const holders = bindings
    .filter((b) => b?.subjectId === CA_LEASE_PQ_BINDING_SUBJECT && String(b?.ed25519PubHex).toLowerCase() === authority)
    .map((b) => caKeyIdOf(b));
  const pin: CaLeasePqPin = { version: 1, keyIds: [...new Set(holders)], legacyLeases: [] };
  const leases = (blessing.caEndorsements ?? []) as CaEndorsement[];
  const chain: CaTrustChain = {
    authorizedCaKeys: (t: number) => authorizedCaKeys(gateCaLeasesPq(leases, { bindings, endorsements: pq.endorsements ?? [] }, { pin, now: t }).accepted, verified, new Date(t)),
  };
  return { pinnedMandateHash: blessing.pinnedMandateHash, pin, chain, holderBindings: bindings, caKeys: Array.isArray(pq.caKeys) ? pq.caKeys : [] };
}

export async function gymCaMaterial(): Promise<GymCaMaterial> {
  const r = await http(`https://${CONTROL}/api/maintainer-blessing`);
  assert(r.status === 200 && r.json, `maintainer-blessing ${r.status}: ${short(r.text)}`);
  return gymCaMaterialFrom(r.json);
}

/** The same document with only its Ed25519 half: a box must refuse it (strict, no classical fallback). */
export function classicalOnly(doc: FeatureRightsDocument): FeatureRightsDocument {
  return { ...doc, signature: doc.signature.slice(0, 128) };
}

/** A gym box's verdict on a document (any audience). */
export function checkRights(doc: unknown, m: GymCaMaterial, subjectId: string, now = Date.now()) {
  return verifyFeatureRights(doc, {
    subjectKind: "account",
    subjectId: subjectId.toLowerCase(),
    now,
    authorizedCaKeys: m.chain.authorizedCaKeys(now),
    holderBindings: m.holderBindings,
    pin: m.pin,
  });
}

/** `GET /api/users/<u>/feature-rights` with the account's read token (minted with its IRK). */
export async function fetchRights(acct: Account): Promise<{ status: number; doc: FeatureRightsDocument | null; text: string }> {
  const headers = await accountReadHeaders(CONTROL, acct.username, acct.keys.irk);
  const r = await http(`https://${CONTROL}/api/users/${encodeURIComponent(acct.username)}/feature-rights`, { headers });
  return { status: r.status, doc: r.status === 200 ? (r.json as FeatureRightsDocument) : null, text: r.text };
}

/**
 * Whether `.com` can crown at all: an empty crown request reaches the CA check first, so `crown-issuer-unavailable`
 * (503) means the Worker lacks the CA's ML-DSA half or its statement; `malformed` (400) means the issuer is there.
 */
export async function crownIssuer(): Promise<"available" | "unavailable" | string> {
  const r = await http(`https://${CONTROL}/api/app-sync/crown`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  if (r.status === 503 && r.json?.code === "crown-issuer-unavailable") return "unavailable";
  if (r.status === 400 && r.json?.code === "malformed") return "available";
  return `unexpected ${r.status} ${short(r.text, 80)}`;
}

/** Everything about a gym rights document a check states, and why it would be refused. */
export function describeRights(doc: FeatureRightsDocument | null, m: GymCaMaterial, subjectId: string, now = Date.now()): { ok: boolean; why: string } {
  if (!doc) return { ok: false, why: "no document" };
  if (doc.suite !== "hybrid-ed25519-mldsa65/v1") return { ok: false, why: `suite ${doc.suite}` };
  const v = checkRights(doc, m, subjectId, now);
  if (!v.ok) return { ok: false, why: v.reason };
  const c = checkRights(classicalOnly(doc), m, subjectId, now);
  if (c.ok) return { ok: false, why: "the classical-only copy passed too" };
  return { ok: true, why: `plan ${doc.plan}, policy r${doc.policyRevision}, classical-only refused (${c.reason})` };
}

// ── the policy (admin) ─────────────────────────────────────────────────────────────────────────────────

export interface AdminPolicyView {
  active: { revision: number; digest: string; policy: RightsPolicy } | null;
  history: { revision: number; digest: string; publishedBy: string; note: string; reactivates: number | null; activatesAt?: number }[];
}

export async function adminPolicy(): Promise<AdminPolicyView> {
  const r = await http(`https://${CONTROL}/api/admin/rights-policy`, { headers: adminHeaders() });
  assert(r.status === 200 && r.json, `admin rights-policy ${r.status}: ${short(r.text)}`);
  return r.json as AdminPolicyView;
}

/** The label every revision this harness publishes carries, so a crashed run's leftovers can be found and undone. */
export const GYM_RIGHTS_LABEL = "gym-rights-harness";

export async function publishPolicy(body: {
  prevRevision: number;
  policy?: RightsPolicy;
  reactivate?: number;
  activatesAt?: number;
  note: string;
}): Promise<{ status: number; revision: number | null; code: string | null; earliest: number | null; text: string }> {
  const r = await http(`https://${CONTROL}/api/admin/rights-policy`, {
    method: "POST",
    headers: { "content-type": "application/json", ...adminHeaders() },
    body: JSON.stringify({ ...body, publishedBy: GYM_RIGHTS_LABEL }),
  });
  return {
    status: r.status,
    revision: typeof r.json?.revision === "number" ? r.json.revision : null,
    code: typeof r.json?.code === "string" ? r.json.code : null,
    earliest: typeof r.json?.earliest === "number" ? r.json.earliest : null,
    text: r.text,
  };
}

/** `GET /api/rights/policy` (public): the active policy and, while a reduction is announced, its `pendingChange`. */
export async function publicPolicy(): Promise<{ status: number; json: Any }> {
  const r = await http(`https://${CONTROL}/api/rights/policy`);
  return { status: r.status, json: r.json };
}

/** A revision of the gym's policy waiting to activate that this harness published (a scheduled reduction). */
export function pendingHarnessRevision(view: AdminPolicyView, now = Date.now()): number | null {
  const waiting = view.history.filter((h) => h.publishedBy === GYM_RIGHTS_LABEL && typeof h.activatesAt === "number" && h.activatesAt > now);
  return waiting.length ? Math.max(...waiting.map((h) => h.revision)) : null;
}

/** A copy of `policy` with one plan's right changed. */
export function withRight(policy: RightsPolicy, plan: keyof RightsPolicy["plans"], id: string, value: number | "unlimited" | boolean): RightsPolicy {
  const out = JSON.parse(JSON.stringify(policy)) as RightsPolicy;
  assert(id in (out.plans[plan] ?? {}), `${String(plan)} has no right ${id}`);
  (out.plans[plan] as Record<string, unknown>)[id] = value;
  return out;
}

/**
 * The revision to go back to: the newest one this harness did not publish (a crashed run may have left its own on
 * top). Null when every revision is the harness's (nothing to restore to).
 */
export function baselineRevision(view: AdminPolicyView): number | null {
  const theirs = view.history.filter((h) => h.publishedBy !== GYM_RIGHTS_LABEL).map((h) => h.revision);
  return theirs.length ? Math.max(...theirs) : null;
}

/**
 * The box's own rights holder (packages/server-daemon/src/rightsCheck.ts) given a live document: in date it reads the
 * document's limit; once the document has expired it says `unknown` and every limit is null — never Free's 0.
 */
export async function heldAcrossExpiry(doc: FeatureRightsDocument, m: GymCaMaterial, id: "sync.apps" | "co-manager.shares") {
  const dir = mkdtempSync(join(tmpdir(), "gym-rights-"));
  let clock = doc.issuedAt + 1_000;
  try {
    const rc = new RightsCheck({
      path: join(dir, "feature-rights.json"),
      subjectKind: "account",
      subjectId: doc.subjectId,
      audience: doc.audience,
      chain: () => m.chain,
      holderBindings: () => m.holderBindings,
      fetchRights: async () => doc,
      pinnedMandateHash: m.pinnedMandateHash,
      caLeasePqPin: m.pin,
      now: () => clock,
    });
    await rc.refresh();
    const before = { state: rc.state(), limit: rc.limit(id) };
    clock = doc.expiresAt + 1;
    const after = { state: rc.state(), limit: rc.limit(id) };
    return { before, after };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
