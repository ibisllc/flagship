// The signed feature rights in the webapp (docs/payments-privacy-and-rails.md "Client contract for the rights UI").
// `.com` resolves an account's or an org's rights from its revisioned policy and signs them with the CA's hybrid key
// (packages/protocol/src/featureRightsDocument.ts, caKeyPq.ts). This browser verifies the document the way a box does,
// under the CA keys the maintainer chain authorizes here (lib/maintainerTrust.js verifyComBlessing) and the ca-track
// holder's bindings served beside them, then shows it. Display only: every decision stays with `.com` and the box.
//
//   verifyCaKeyPq / verifyFeatureRights   the checks, in the order and with the codes of the protocol package
//                                         (vectors: test-vectors/ca-key-pq, test-vectors/feature-rights)
//   rightsTrustMaterial                   the authorized CA keys and holder bindings, from /api/maintainer-blessing
//   loadAccountRights / loadOrgRights     fetch, verify, keep the newest (never an older one: rightsUpdateRefusal)
//   rightsStatusOf                        checking | known | unknown | update, for the screens
//   loadRightsPolicy                      GET /api/rights/policy (public, unsigned: the plan cards and notice)

import { CA_LEASE_PQ_PIN, hybridKeyIdHex, verifyComBlessing } from "./maintainerTrust.js";
import { hybridVerify, verifyCriticalSignature, verifyPqKeyBinding } from "./pqBinding.js";
import { accountReadFetch } from "./accountRead.js";
import { controlApex } from "./apex.js";
import { BAKED_PIN } from "./serverTrust.js";

export const TAG_FEATURE_RIGHTS = "flagship/feature-rights/v1";
export const TAG_CA_KEY_PQ = "flagship/ca-key-pq/v1";
const MAX_TTL_MS = 27 * 60 * 60_000;
const CLOCK_SKEW_MS = 60_000;

/** Every capability this build understands (featureRights.ts FEATURE_CAPABILITIES): its type. */
export const KNOWN_CAPABILITIES = Object.freeze({
  "access-lists.per-server": "flag",
  "ai.monthly-tokens": "limit",
  "cluster-backup.servers": "limit",
  "co-manager.shares": "limit",
  "custom-domains.count": "limit",
  "egress.monthly-bytes": "limit",
  "egress.monthly-bytes-per-seat": "limit",
  "org.directory-connectors": "flag",
  "org.seats": "limit",
  "outbound-proxy": "flag",
  "sync.apps": "limit",
  "vault.included-blocks": "limit",
  "voici.name-claims": "limit",
  "voici.names": "limit",
});

const ACCOUNT_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ORG_RE = /^[0-9a-f]{32}$/;
const AUDIENCE_RE = /^(?:s:[a-z0-9.-]{1,253}|d:[0-9a-f]{32}|o:[0-9a-f]{32}|irk|demo)$/;
const ID_RE = /^[a-z0-9][a-z0-9.-]{0,63}$/;
const VALUE_RE = /^(?:unlimited|true|false|0|[1-9][0-9]{0,15})$/;
const HEX32 = /^[0-9a-f]{64}$/;
const SIGHEX = /^(?:[0-9a-f]{2})+$/;
const PLANS = ["free", "pro", "pro-max", "business", "business-lapsed"];
const STRICT = Object.freeze({ profile: "strict", rollout: "enforced" });
const enc = (s) => new TextEncoder().encode(s);
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const isNat = (n) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

class Refused extends Error {
  constructor(reason) {
    super(reason);
    this.reason = reason;
  }
}

function valueText(v) {
  if (v === true) return "true";
  if (v === false) return "false";
  if (v === "unlimited") return "unlimited";
  if (isNat(v)) return String(v);
  throw new Refused("rights-malformed");
}

/** The rights field of the canonical bytes. */
export function canonicalRights(rights) {
  return Object.keys(rights)
    .sort()
    .map((id) => {
      if (!ID_RE.test(id)) throw new Refused("rights-malformed");
      const t = valueText(rights[id]);
      if (!VALUE_RE.test(t)) throw new Refused("rights-malformed");
      return `${id}=${t}`;
    })
    .join(";");
}

/** The signed bytes (featureRightsDocument.ts canonicalFeatureRights); throws on anything malformed. */
export function canonicalFeatureRights(b) {
  const bad = () => {
    throw new Refused("rights-malformed");
  };
  if (b.subjectKind !== "account" && b.subjectKind !== "org") bad();
  if (typeof b.subjectId !== "string" || !(b.subjectKind === "account" ? ACCOUNT_RE : ORG_RE).test(b.subjectId)) bad();
  if (typeof b.audience !== "string" || !AUDIENCE_RE.test(b.audience)) bad();
  if (!PLANS.includes(b.plan)) bad();
  if (typeof b.policyDigest !== "string" || !HEX32.test(b.policyDigest)) bad();
  for (const k of ["incarnation", "keyEpoch", "policyRevision", "paidThrough", "graceUntil", "issuedAt", "expiresAt", "runningUntil"]) if (!isNat(b[k])) bad();
  if (b.policyRevision < 1) bad();
  if (b.expiresAt <= b.issuedAt || b.expiresAt - b.issuedAt > MAX_TTL_MS) bad();
  if (b.graceUntil < b.paidThrough) bad();
  if (b.runningUntil < b.expiresAt) bad();
  if (!isObj(b.rights)) bad();
  return enc(
    [
      TAG_FEATURE_RIGHTS, b.subjectKind, b.subjectId, b.incarnation, b.keyEpoch, b.audience, b.plan, b.policyRevision, b.policyDigest,
      b.paidThrough, b.graceUntil, b.issuedAt, b.expiresAt, b.runningUntil, canonicalRights(b.rights),
    ].join("|"),
  );
}

/** The ca-track bindings the pin names, verified: Map keyId -> binding. */
async function caTrackBindings(wires, pin, now) {
  const pinned = new Set((pin?.keyIds ?? []).map((k) => String(k).toLowerCase()));
  const out = new Map();
  for (const raw of Array.isArray(wires) ? wires : []) {
    try {
      const b = verifyPqKeyBinding(raw, { role: "release-key", subjectId: "flagship-ca-track", ed25519PubHex: raw.ed25519PubHex, now });
      const id = await hybridKeyIdHex(b.hybridPublicKey);
      if (pinned.has(id)) out.set(id, b);
    } catch {
      // a binding that does not verify simply does not count
    }
  }
  return out;
}

/**
 * The CA's hybrid key (caKeyPq.ts verifyCaKeyPq): {ok, binding} or {ok: false, reason}. `authorizedCaKeys` are the CA
 * Ed25519 keys the lease chain authorizes now; `holderBindings` the ca-track bindings served beside the leases.
 */
export async function verifyCaKeyPq(wire, { authorizedCaKeys, holderBindings, now, pin = CA_LEASE_PQ_PIN }) {
  if (!pin || !Array.isArray(pin.keyIds) || pin.keyIds.length === 0) return { ok: false, reason: "ca-pq-pin-unconfigured" };
  if (!isObj(wire)) return { ok: false, reason: "ca-pq-malformed" };
  if (wire.kind !== "CaKeyPq" || wire.version !== 1 || typeof wire.signature !== "string" || !SIGHEX.test(wire.signature)) return { ok: false, reason: "ca-pq-malformed" };
  const { caEd25519PubHex: ca, caKeyId, holderKeyId, issuedAt } = wire;
  if (![ca, caKeyId, holderKeyId].every((h) => typeof h === "string" && HEX32.test(h)) || !isNat(issuedAt)) return { ok: false, reason: "ca-pq-malformed" };
  const st = enc([TAG_CA_KEY_PQ, ca, caKeyId, holderKeyId, String(issuedAt)].join("|"));
  if (!(authorizedCaKeys ?? []).map((k) => String(k).toLowerCase()).includes(ca)) return { ok: false, reason: "ca-pq-not-authorized" };
  let binding;
  try {
    binding = verifyPqKeyBinding(wire.binding, { role: "ca-key", subjectId: "flagship-ca", ed25519PubHex: ca, now });
  } catch {
    return { ok: false, reason: "ca-pq-binding" };
  }
  if ((await hybridKeyIdHex(binding.hybridPublicKey)) !== caKeyId) return { ok: false, reason: "ca-pq-key-mismatch" };
  const holder = (await caTrackBindings(holderBindings, pin, now)).get(holderKeyId);
  if (!holder) return { ok: false, reason: "ca-pq-holder-unknown" };
  if (!hybridVerify(holder.hybridPublicKey, TAG_CA_KEY_PQ, st, unhex(wire.signature))) return { ok: false, reason: "ca-pq-statement" };
  return { ok: true, binding };
}

/**
 * featureRightsDocument.ts verifyFeatureRights: shape and version, subject, audience (when given), time, then the CA's
 * hybrid key and signature, strict. {ok: true, value: {doc, fresh, rights}} or {ok: false, reason}.
 */
export async function verifyFeatureRights(raw, expect) {
  if (!isObj(raw)) return { ok: false, reason: "rights-malformed" };
  if (raw.kind !== "FeatureRights" || raw.version !== 1 || raw.suite !== "hybrid-ed25519-mldsa65/v1") return { ok: false, reason: "rights-version" };
  if (typeof raw.signature !== "string" || !isObj(raw.rights)) return { ok: false, reason: "rights-malformed" };
  let msg;
  try {
    msg = canonicalFeatureRights(raw);
  } catch {
    return { ok: false, reason: "rights-malformed" };
  }
  if (raw.subjectKind !== expect.subjectKind || raw.subjectId !== expect.subjectId) return { ok: false, reason: "rights-subject" };
  if (expect.audience !== undefined && raw.audience !== expect.audience) return { ok: false, reason: "rights-audience" };
  if (raw.issuedAt > expect.now + CLOCK_SKEW_MS) return { ok: false, reason: "rights-not-yet-valid" };
  const fresh = expect.now < raw.expiresAt;
  if (!fresh && !(expect.allowRunning && expect.now < raw.runningUntil)) return { ok: false, reason: "rights-expired" };
  const k = await verifyCaKeyPq(raw.caPq, expect);
  if (!k.ok) return k;
  try {
    verifyCriticalSignature({
      message: msg,
      expectedPurpose: TAG_FEATURE_RIGHTS,
      envelope: { suite: "hybrid-ed25519-mldsa65/v1", signature: raw.signature },
      signerEd25519PubHex: k.binding.ed25519PubHex,
      binding: k.binding,
      policy: STRICT,
    });
  } catch {
    return { ok: false, reason: "ca-pq-signature" };
  }
  const rights = {};
  for (const [id, v] of Object.entries(raw.rights)) {
    const t = KNOWN_CAPABILITIES[id];
    if (t === "flag" ? typeof v === "boolean" : t === "limit" && (v === "unlimited" || isNat(v))) rights[id] = v;
  }
  return { ok: true, value: { doc: raw, fresh, rights } };
}

/** Whether `next` may replace the held document (featureRightsDocument.ts rightsUpdateRefusal). Null: take it. */
export function rightsUpdateRefusal(held, next) {
  if (!held) return null;
  if (next.incarnation !== held.incarnation) return "rights-other-incarnation";
  if (next.keyEpoch < held.keyEpoch) return "rights-old-key-epoch";
  if (next.policyRevision < held.policyRevision) return "rights-old-revision";
  if (next.issuedAt <= held.issuedAt) return "rights-not-newer";
  return null;
}

// ── fetching and holding ─────────────────────────────────────────────────────

let trustCache = null;

/** {authorizedCaKeys, holderBindings} from the blessing, checked here from the baked pin; cached an hour. */
export async function rightsTrustMaterial(deps = {}) {
  const now = (deps.now ?? Date.now)();
  if (!deps.fetch && trustCache && now - trustCache.at < 3_600_000) return trustCache.material;
  const f = deps.fetch ?? ((...a) => globalThis.fetch(...a));
  const apex = deps.apex ?? controlApex();
  const r = await f(`${apex}/api/maintainer-blessing`, { headers: { accept: "application/json" }, credentials: "omit" });
  if (!r.ok) throw new Error("blessing-unavailable");
  const blessing = await r.json();
  const v = await verifyComBlessing(blessing, now, deps.pin ?? BAKED_PIN);
  const material = { authorizedCaKeys: v.trusted ? [v.caPubkey] : [], holderBindings: Array.isArray(blessing?.caLeasePq?.bindings) ? blessing.caLeasePq.bindings : [] };
  if (!deps.fetch) trustCache = { at: now, material };
  return material;
}

const heldKey = (kind, id) => `flagship.rights.${kind}.${id}`;

function readHeld(store, kind, id) {
  try {
    const v = JSON.parse(store?.getItem(heldKey(kind, id)) ?? "null");
    return isObj(v) && isObj(v.doc) ? v : null;
  } catch {
    return null;
  }
}

function writeHeld(store, kind, id, value) {
  try {
    store?.setItem(heldKey(kind, id), JSON.stringify(value));
  } catch {
    /* storage off: the next load fetches again */
  }
}

const memory = new Map();

/**
 * One subject's rights, fetched and verified, kept so the screens can show them offline until their signed expiry.
 * Returns {doc, rights, error, checkedAt}: `doc` the newest verified document held (or null), `error` why the last
 * fetch failed ("update" for a format this build doesn't read, "network", "refused", a code from `.com`).
 */
async function loadRights(kind, id, url, readFetch, deps) {
  const store = deps.store === undefined ? globalThis.localStorage : deps.store;
  const now = (deps.now ?? Date.now)();
  const key = `${kind}:${id}`;
  // The in-tab memory belongs to the browser's own storage; an injected store (tests, tools) keeps its own.
  const mem = deps.store === undefined ? memory : new Map();
  const held = mem.get(key) ?? readHeld(store, kind, id);
  let error = null;
  let next = held;
  try {
    const r = await readFetch(url);
    let body = null;
    try {
      body = await r.json();
    } catch {
      /* no body */
    }
    if (!r.ok) {
      error = typeof body?.code === "string" ? body.code : r.status === 426 ? "update" : "network";
    } else {
      const trust = deps.trust ?? (await rightsTrustMaterial(deps));
      const v = await verifyFeatureRights(body, { subjectKind: kind, subjectId: id, now, ...trust, ...(deps.pin ? { pin: deps.pin } : {}) });
      if (!v.ok) {
        error = v.reason === "rights-version" ? "update" : "refused";
      } else if (!rightsUpdateRefusal(held?.doc ?? null, v.value.doc)) {
        next = { doc: v.value.doc, rights: v.value.rights };
        writeHeld(store, kind, id, next);
      }
    }
  } catch {
    error = "network";
  }
  const out = { doc: next?.doc ?? null, rights: next?.rights ?? {}, error, checkedAt: now };
  mem.set(key, { doc: out.doc, rights: out.rights });
  return out;
}

/** The signed-in account's rights (`GET /api/users/<u>/feature-rights`, read token). */
export function loadAccountRights(username, deps = {}) {
  const u = String(username ?? "").toLowerCase();
  const apex = deps.apex ?? controlApex();
  const read = deps.readFetch ?? accountReadFetch;
  return loadRights("account", u, `${apex}/api/users/${encodeURIComponent(u)}/feature-rights`, (url) => read(url, { cache: "no-store" }, { username: u }), deps);
}

/** An org's rights (`GET /api/orgs/<id>/feature-rights`, org read token through `deps.orgFetch`). */
export function loadOrgRights(orgId, deps = {}) {
  const apex = deps.apex ?? controlApex();
  return loadRights("org", String(orgId), `${apex}/api/orgs/${orgId}/feature-rights`, (url) => deps.orgFetch(url), deps);
}

/** What this browser holds for a subject without asking `.com` (the feature screens' plan line). */
export function heldRights(kind, id, deps = {}) {
  const store = deps.store === undefined ? globalThis.localStorage : deps.store;
  const key = `${kind}:${String(id).toLowerCase()}`;
  const h = memory.get(key) ?? readHeld(store, kind, String(id).toLowerCase());
  return h?.doc ? { doc: h.doc, rights: h.rights ?? {}, error: null, checkedAt: 0 } : null;
}

/** Drop what this browser holds (sign-out). */
export function forgetRights(store = globalThis.localStorage) {
  memory.clear();
  try {
    for (let i = (store?.length ?? 0) - 1; i >= 0; i--) {
      const k = store.key(i);
      if (k && k.startsWith("flagship.rights.")) store.removeItem(k);
    }
  } catch {
    /* nothing to forget */
  }
}

/**
 * What the screens show: `checking` (nothing yet), `known` (a document in date), `unknown` (none in date: "can't check
 * your plan right now", never Free), `update` (a format this build can't read). With `known`: plan, paid/kept lines.
 */
export function rightsStatusOf(loaded, now = Date.now()) {
  if (!loaded) return { status: "checking" };
  const d = loaded.doc;
  if (d && now < d.expiresAt) {
    const paid = d.paidThrough > 0;
    return {
      status: "known",
      plan: d.plan,
      rights: loaded.rights,
      paidThrough: d.paidThrough,
      graceUntil: d.graceUntil,
      inGrace: paid && now >= d.paidThrough && now < d.graceUntil,
      offline: loaded.error !== null,
      pendingChange: pendingChangeOf(d, now),
    };
  }
  if (loaded.error === "update") return { status: "update" };
  return { status: "unknown" };
}

/** The document's notice of a reduction for its own plan, while it is still ahead (display only, never a decision). */
export function pendingChangeOf(doc, now = Date.now()) {
  const p = doc?.pendingChange;
  if (!isObj(p) || !isNat(p.revision) || !isNat(p.activatesAt) || p.activatesAt <= now || !Array.isArray(p.rights)) return null;
  const rights = p.rights.filter((r) => isObj(r) && Object.prototype.hasOwnProperty.call(KNOWN_CAPABILITIES, r.id));
  return rights.length > 0 ? { revision: p.revision, activatesAt: p.activatesAt, rights } : null;
}

/** `GET /api/rights/policy` (public): {revision, plans, pendingChange?}, or null when it can't be read or has a newer format. */
export async function loadRightsPolicy(deps = {}) {
  const f = deps.fetch ?? ((...a) => globalThis.fetch(...a));
  const apex = deps.apex ?? controlApex();
  try {
    const r = await f(`${apex}/api/rights/policy`, { credentials: "omit", cache: "no-store" });
    if (!r.ok) return null;
    const body = await r.json();
    if (body?.policy?.v !== 1 || !isObj(body.policy.plans)) return { unsupported: true };
    return { revision: body.revision, plans: body.policy.plans, pendingChange: isObj(body.pendingChange) ? body.pendingChange : null };
  } catch {
    return null;
  }
}
