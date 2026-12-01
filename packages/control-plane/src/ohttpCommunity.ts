// Community OHTTP relays, `.com`'s pure policy (docs/outbound-proxy.md
// "Community relays"): when a relay counts as healthy, what it weighs, and
// which relays the signed list carries under the Sybil caps.

import { COMMUNITY_LIST_MAX, type CommunityRelay } from "@flagship/protocol";

export const RELAYS_PER_OPERATOR = 3;
export const LISTED_PER_PREFIX = 2;
export const LISTED_PER_ASN = 3;
/** A check older than this no longer counts. */
export const HEALTHY_CHECK_MAX_AGE_MS = 24 * 3_600_000;
/** Listed only after this long healthy. */
export const LIST_AFTER_HEALTHY_MS = 24 * 3_600_000;
/** A pending relay with no pass for this long is dropped. */
export const PENDING_DROP_AFTER_MS = 14 * 86_400_000;
/** Two failed checks in a row restart the healthy streak. */
export const FAILURES_TO_RESET_STREAK = 2;
/** Where a relay runs is looked up again after this. */
export const PLACEMENT_MAX_AGE_MS = 24 * 3_600_000;
/** Cloudflare's network: a relay there shares an operator with the gateway. */
export const CLOUDFLARE_ASN = "13335";

export type CommunityRelayState = "pending" | "active" | "paused" | "banned";

export interface CommunityRelayRow {
  relayId: string;
  url: string;
  operatorKey: string;
  state: CommunityRelayState;
  lastCheckAt: number | null;
  lastCheckOk: boolean | null;
  consecutiveFailures: number;
  healthySince: number | null;
  ipPrefix: string | null;
  asn: string | null;
}

/** 1 for the first week healthy, 3 until 30 days, then 10. */
export function communityRelayWeight(healthySince: number, now: number): number {
  const days = (now - healthySince) / 86_400_000;
  if (days >= 30) return 10;
  if (days >= 7) return 3;
  return 1;
}

export function isRelayHealthy(r: Pick<CommunityRelayRow, "lastCheckAt" | "lastCheckOk" | "healthySince">, now: number): boolean {
  return r.lastCheckOk === true && r.lastCheckAt !== null && now - r.lastCheckAt < HEALTHY_CHECK_MAX_AGE_MS && r.healthySince !== null;
}

/**
 * The relays the next signed list carries, in a stable order: active, healthy
 * for a day, with a known placement, not on Cloudflare; at most 2 per prefix,
 * 3 per ASN, 3 per operator key, 40 in all. The longer healthy streak wins a
 * cap; the relay id breaks ties.
 */
export function selectCommunityList(rows: readonly CommunityRelayRow[], now: number): CommunityRelay[] {
  const eligible = rows
    .filter((r) => r.state === "active" && isRelayHealthy(r, now) && now - r.healthySince! >= LIST_AFTER_HEALTHY_MS)
    .filter((r) => r.ipPrefix && r.asn && r.asn !== CLOUDFLARE_ASN)
    .sort((a, b) => a.healthySince! - b.healthySince! || (a.relayId < b.relayId ? -1 : 1));
  const perPrefix = new Map<string, number>();
  const perAsn = new Map<string, number>();
  const perOperator = new Map<string, number>();
  const out: CommunityRelay[] = [];
  for (const r of eligible) {
    if (out.length >= COMMUNITY_LIST_MAX) break;
    const p = perPrefix.get(r.ipPrefix!) ?? 0;
    const a = perAsn.get(r.asn!) ?? 0;
    const o = perOperator.get(r.operatorKey) ?? 0;
    if (p >= LISTED_PER_PREFIX || a >= LISTED_PER_ASN || o >= RELAYS_PER_OPERATOR) continue;
    perPrefix.set(r.ipPrefix!, p + 1);
    perAsn.set(r.asn!, a + 1);
    perOperator.set(r.operatorKey, o + 1);
    out.push({ url: r.url, operatorKey: r.operatorKey, weight: communityRelayWeight(r.healthySince!, now) });
  }
  return out.sort((x, y) => (x.url < y.url ? -1 : x.url > y.url ? 1 : 0));
}

/** After one check: the new streak fields. */
export function afterCheck(
  r: Pick<CommunityRelayRow, "consecutiveFailures" | "healthySince">,
  ok: boolean,
  now: number,
): { consecutiveFailures: number; healthySince: number | null } {
  if (ok) return { consecutiveFailures: 0, healthySince: r.healthySince ?? now };
  const failures = r.consecutiveFailures + 1;
  return { consecutiveFailures: failures, healthySince: failures >= FAILURES_TO_RESET_STREAK ? null : r.healthySince };
}

/** The /24 (IPv4) or /48 (IPv6) an address sits in, or null. */
export function ipPrefixOf(addr: string): string | null {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
  if (v4) {
    const parts = v4.slice(1, 5).map(Number);
    if (parts.some((n) => n > 255)) return null;
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (!addr.includes(":")) return null;
  const [head, tail] = addr.toLowerCase().split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return `${groups.slice(0, 3).map((g) => parseInt(g, 16).toString(16)).join(":")}::/48`;
}

/** Reverse-DNS label for Team Cymru's origin lookup (`<rev>.origin.asn.cymru.com` / `origin6`). */
export function cymruQueryName(addr: string): string | null {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
  if (v4) return `${v4[4]}.${v4[3]}.${v4[2]}.${v4[1]}.origin.asn.cymru.com`;
  if (!addr.includes(":")) return null;
  const [head, tail] = addr.toLowerCase().split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined && tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  const nibbles = groups.map((g) => g.padStart(4, "0")).join("").split("").reverse().join(".");
  return `${nibbles}.origin6.asn.cymru.com`;
}

/** The ASN from a Cymru TXT answer (`"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"`), first if several. */
export function asnFromCymruTxt(txt: string): string | null {
  const m = /^"?\s*(\d{1,10})(?:\s+\d{1,10})*\s*\|/.exec(txt.trim());
  return m ? m[1]! : null;
}
