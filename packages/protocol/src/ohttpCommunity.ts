// Community OHTTP relays (docs/outbound-proxy.md "Community relays"): the
// volunteer's signed registration and health answers, `.com`'s CA-signed list,
// and the client's sticky weighted pick. Swift and Kotlin twins pass
// `test-vectors/ohttp/community.json`.
//
// Owner rule: our infrastructure failing never breaks anything. Every check
// here fails closed for the community list only; the caller then goes on with
// the listed relays and the direct fallback exactly as before.

import { sha256 } from "@noble/hashes/sha256";
import { ed, isAcceptableEd25519PublicKey } from "./edSync.js";
import { isForbiddenRelayHost } from "./ohttpPrivacy.js";

export const TAG_OHTTP_RELAY_REGISTER = "flagship/ohttp-relay-register/v1";
export const TAG_OHTTP_RELAY_HEALTH = "flagship/ohttp-relay-health/v1";
export const TAG_OHTTP_RELAY_LIST = "flagship/ohttp-relay-list/v1";
export const TAG_OHTTP_RELAY_PICK = "flagship/ohttp-relay-pick/v1";
/** The published operator policy a registration and every health answer name (infra/ohttp-relay/POLICY.md). */
export const OHTTP_RELAY_POLICY = "flagship/ohttp-relay-policy/v1";
/** Where a community relay answers the health challenge. */
export const OHTTP_RELAY_HEALTH_PATH = "/.well-known/flagship-ohttp-relay";
/** The canary `.com` puts on its outer probe request; a relay that passes it on leaks caller headers. */
export const OHTTP_RELAY_CANARY_HEADER = "x-flagship-relay-canary";

export const COMMUNITY_LIST_MAX = 40;
export const COMMUNITY_LIST_TTL_MS = 48 * 3_600_000;
export const COMMUNITY_PICK_MAX = 2;
export const COMMUNITY_PICK_EPOCH_MS = 7 * 86_400_000;
export const COMMUNITY_WEIGHT_MAX = 10;
const CLOCK_SKEW_MS = 5 * 60_000;

const te = new TextEncoder();
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

function bytesOfHex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * A relay URL as a registration or list may carry it: `https`, a host, no user,
 * query or fragment, at most 200 characters, no `|`, not on a forbidden host.
 * Returns the URL unchanged, or null.
 */
export function communityRelayUrlOk(url: unknown, controlApex: string): url is string {
  if (typeof url !== "string" || url.length > 200 || url.includes("|") || /\s/.test(url)) return false;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" || !u.hostname || u.username || u.password || u.search || u.hash || url.includes("#") || url.includes("?")) return false;
  if (u.href !== url) return false;
  return !isForbiddenRelayHost(u.hostname, controlApex);
}

/** The relay id: the first 32 hex of SHA-256 of its URL. */
export function communityRelayId(url: string): string {
  return hexOf(sha256(te.encode(url))).slice(0, 32);
}

// ── registration ─────────────────────────────────────────────────────────

export interface CommunityRelayRegistration {
  url: string;
  operatorKey: string;
  /** Shown to the owner only; "" when none. */
  contact: string;
  policy: string;
  issuedAt: number;
  sig: string;
}

export function communityRegistrationBytes(r: Omit<CommunityRelayRegistration, "sig">): Uint8Array {
  return te.encode(`${TAG_OHTTP_RELAY_REGISTER}|${r.url}|${r.operatorKey}|${r.contact}|${r.policy}|${r.issuedAt}`);
}

export function signCommunityRegistration(r: Omit<CommunityRelayRegistration, "sig">, operatorPriv: Uint8Array): CommunityRelayRegistration {
  return { ...r, sig: hexOf(ed.sign(communityRegistrationBytes(r), operatorPriv)) };
}

export type RegistrationRefusal = "bad-shape" | "bad-url" | "bad-key" | "bad-contact" | "bad-policy" | "stale" | "bad-signature";

/** Check a registration body; returns the registration or why it is refused. */
export function verifyCommunityRegistration(
  v: unknown,
  opts: { controlApex: string; now: number; maxSkewMs?: number },
): { ok: true; reg: CommunityRelayRegistration } | { ok: false; code: RegistrationRefusal } {
  if (!v || typeof v !== "object") return { ok: false, code: "bad-shape" };
  const o = v as Record<string, unknown>;
  const contact = o.contact === undefined || o.contact === null ? "" : o.contact;
  if (typeof o.operatorKey !== "string" || typeof o.policy !== "string" || typeof o.sig !== "string" || typeof o.issuedAt !== "number") {
    return { ok: false, code: "bad-shape" };
  }
  if (!communityRelayUrlOk(o.url, opts.controlApex)) return { ok: false, code: "bad-url" };
  if (!HEX64.test(o.operatorKey) || !isAcceptableEd25519PublicKey(o.operatorKey)) return { ok: false, code: "bad-key" };
  if (typeof contact !== "string" || contact.length > 200 || /[|\r\n]/.test(contact)) return { ok: false, code: "bad-contact" };
  if (o.policy !== OHTTP_RELAY_POLICY) return { ok: false, code: "bad-policy" };
  if (!Number.isSafeInteger(o.issuedAt) || Math.abs(opts.now - o.issuedAt) > (opts.maxSkewMs ?? 15 * 60_000)) return { ok: false, code: "stale" };
  if (!HEX128.test(o.sig)) return { ok: false, code: "bad-signature" };
  const reg: CommunityRelayRegistration = { url: o.url, operatorKey: o.operatorKey, contact, policy: o.policy, issuedAt: o.issuedAt, sig: o.sig };
  let good = false;
  try {
    good = ed.verify(bytesOfHex(reg.sig), communityRegistrationBytes(reg), bytesOfHex(reg.operatorKey));
  } catch {
    good = false;
  }
  return good ? { ok: true, reg } : { ok: false, code: "bad-signature" };
}

// ── the health answer ────────────────────────────────────────────────────

export interface CommunityHealthAnswer {
  v: 1;
  url: string;
  gateway: string;
  policy: string;
  at: number;
  sig: string;
}

export function communityHealthBytes(url: string, challenge: string, gateway: string, policy: string, at: number): Uint8Array {
  return te.encode(`${TAG_OHTTP_RELAY_HEALTH}|${url}|${challenge}|${gateway}|${policy}|${at}`);
}

export function signCommunityHealth(
  a: { url: string; challenge: string; gateway: string; policy: string; at: number },
  operatorPriv: Uint8Array,
): CommunityHealthAnswer {
  return {
    v: 1,
    url: a.url,
    gateway: a.gateway,
    policy: a.policy,
    at: a.at,
    sig: hexOf(ed.sign(communityHealthBytes(a.url, a.challenge, a.gateway, a.policy, a.at), operatorPriv)),
  };
}

export type HealthRefusal = "bad-answer" | "wrong-url" | "wrong-gateway" | "wrong-policy" | "stale" | "bad-signature";

/** Check a relay's answer to our challenge: our URL, our gateway, the policy, fresh, signed by its operator key. */
export function verifyCommunityHealth(
  v: unknown,
  want: { url: string; challenge: string; gateway: string; operatorKey: string; now: number },
): { ok: true } | { ok: false; code: HealthRefusal } {
  if (!v || typeof v !== "object") return { ok: false, code: "bad-answer" };
  const o = v as Record<string, unknown>;
  if (o.v !== 1 || typeof o.url !== "string" || typeof o.gateway !== "string" || typeof o.policy !== "string" || typeof o.at !== "number" || typeof o.sig !== "string") {
    return { ok: false, code: "bad-answer" };
  }
  if (o.url !== want.url) return { ok: false, code: "wrong-url" };
  if (o.gateway !== want.gateway) return { ok: false, code: "wrong-gateway" };
  if (o.policy !== OHTTP_RELAY_POLICY) return { ok: false, code: "wrong-policy" };
  if (!Number.isSafeInteger(o.at) || Math.abs(want.now - o.at) > CLOCK_SKEW_MS) return { ok: false, code: "stale" };
  if (!HEX128.test(o.sig)) return { ok: false, code: "bad-signature" };
  try {
    const good = ed.verify(bytesOfHex(o.sig), communityHealthBytes(o.url, want.challenge, o.gateway, o.policy, o.at), bytesOfHex(want.operatorKey));
    return good ? { ok: true } : { ok: false, code: "bad-signature" };
  } catch {
    return { ok: false, code: "bad-signature" };
  }
}

// ── the signed list ──────────────────────────────────────────────────────

export interface CommunityRelay {
  url: string;
  operatorKey: string;
  /** 1..10: new relays weigh little (docs "Sybil limits"). */
  weight: number;
}

export interface CommunityRelayList {
  v: 1;
  issuedAt: number;
  expiresAt: number;
  relays: CommunityRelay[];
  caKey: string;
  sig: string;
}

export function communityListBytes(issuedAt: number, expiresAt: number, relays: readonly CommunityRelay[]): Uint8Array {
  let s = `${TAG_OHTTP_RELAY_LIST}|${issuedAt}|${expiresAt}|${relays.length}`;
  for (const r of relays) s += `|${r.url}|${r.operatorKey}|${r.weight}`;
  return te.encode(s);
}

export function signCommunityList(
  l: { issuedAt: number; expiresAt: number; relays: readonly CommunityRelay[] },
  caPriv: Uint8Array,
): CommunityRelayList {
  const relays = l.relays.map((r) => ({ url: r.url, operatorKey: r.operatorKey, weight: r.weight }));
  return {
    v: 1,
    issuedAt: l.issuedAt,
    expiresAt: l.expiresAt,
    relays,
    caKey: hexOf(ed.getPublicKey(caPriv)),
    sig: hexOf(ed.sign(communityListBytes(l.issuedAt, l.expiresAt, relays), caPriv)),
  };
}

/**
 * The relays of a signed list a client may use, or null (then it ignores the
 * community list and nothing else changes): `caKey` among the CA keys the
 * client checked against the maintainer chain, a good signature, `now` inside
 * the validity (48 h at most, 5 min skew), every entry well formed.
 */
export function verifyCommunityList(
  v: unknown,
  opts: { caKeys: readonly string[]; now: number; controlApex: string },
): CommunityRelay[] | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  if (o.v !== 1 || typeof o.issuedAt !== "number" || typeof o.expiresAt !== "number" || !Array.isArray(o.relays)) return null;
  if (typeof o.caKey !== "string" || typeof o.sig !== "string" || !HEX64.test(o.caKey) || !HEX128.test(o.sig)) return null;
  if (!opts.caKeys.map((k) => k.toLowerCase()).includes(o.caKey)) return null;
  const { issuedAt, expiresAt } = o;
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt)) return null;
  if (expiresAt <= issuedAt || expiresAt - issuedAt > COMMUNITY_LIST_TTL_MS) return null;
  if (opts.now < issuedAt - CLOCK_SKEW_MS || opts.now >= expiresAt) return null;
  if (o.relays.length > COMMUNITY_LIST_MAX) return null;
  const relays: CommunityRelay[] = [];
  for (const r of o.relays as unknown[]) {
    if (!r || typeof r !== "object") return null;
    const e = r as Record<string, unknown>;
    if (!communityRelayUrlOk(e.url, opts.controlApex)) return null;
    if (typeof e.operatorKey !== "string" || !HEX64.test(e.operatorKey)) return null;
    if (typeof e.weight !== "number" || !Number.isInteger(e.weight) || e.weight < 1 || e.weight > COMMUNITY_WEIGHT_MAX) return null;
    relays.push({ url: e.url, operatorKey: e.operatorKey, weight: e.weight });
  }
  try {
    if (!ed.verify(bytesOfHex(o.sig), communityListBytes(issuedAt, expiresAt, relays), bytesOfHex(o.caKey))) return null;
  } catch {
    return null;
  }
  return relays;
}

// ── the pick ─────────────────────────────────────────────────────────────

/** The week a pick holds for. */
export function communityPickEpoch(now: number): number {
  return Math.floor(now / COMMUNITY_PICK_EPOCH_MS);
}

/**
 * The community relays this device tries, in order: at most `max` (2), from
 * different operators, weighted, the same all week for one device seed (32
 * bytes, hex, kept on the device and never sent). Integer maths only, so every
 * port agrees (vectors `community.json`).
 */
export function pickCommunityRelays(relays: readonly CommunityRelay[], seedHex: string, now: number, max = COMMUNITY_PICK_MAX): string[] {
  if (!HEX64.test(seedHex)) return [];
  const epoch = communityPickEpoch(now);
  let pool = relays.filter((r) => Number.isInteger(r.weight) && r.weight >= 1);
  const out: string[] = [];
  for (let round = 0; round < max && pool.length > 0; round++) {
    const total = pool.reduce((n, r) => n + r.weight, 0);
    const h = sha256(te.encode(`${TAG_OHTTP_RELAY_PICK}|${seedHex}|${epoch}|${round}`));
    let x = 0;
    for (let i = 0; i < 6; i++) x = x * 256 + h[i]!;
    let ticket = x % total;
    let chosen = pool[pool.length - 1]!;
    for (const r of pool) {
      if (ticket < r.weight) {
        chosen = r;
        break;
      }
      ticket -= r.weight;
    }
    out.push(chosen.url);
    pool = pool.filter((r) => r.operatorKey !== chosen.operatorKey);
  }
  return out;
}

/**
 * The relay URLs one private request tries, in order: this device's community
 * pick (when the list verifies), then `.com`'s listed relays. Any failure in
 * the community part leaves exactly the listed relays (docs "Community relays" 8).
 */
export function relayUrlsWithCommunity(
  cfg: { relays: ReadonlyArray<{ url: string }>; community?: unknown },
  opts: { caKeys: readonly string[]; seedHex: string | null; now: number; controlApex: string },
): string[] {
  const listed = cfg.relays.map((r) => r.url);
  if (!cfg.community || !opts.seedHex) return listed;
  const relays = verifyCommunityList(cfg.community, opts);
  if (!relays) return listed;
  const picked = pickCommunityRelays(relays, opts.seedHex, opts.now).filter((u) => !listed.includes(u));
  return [...picked, ...listed];
}
