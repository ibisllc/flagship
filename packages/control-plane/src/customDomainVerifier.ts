// Async custom-domain verifier (#79B) + #82 re-verify sweep.
//
// The .com POST only RECORDS an order (Phase 2). This runs out-of-band
// (Worker cron) and is the authoritative CNAME check:
//
//   PENDING  → resolve the fqdn's CNAME (server-side DoH). If it
//              targets the user's stub `<username>.flagship.services`
//              AND the user has a live pod: status→active, store the
//              serving podCanonical, pushRedirection("add"); reset
//              failCount. If not yet, retry next pass; give up
//              (→failed + pushRedirection("delete")) after 24h.
//   ACTIVE   → #82 sweep: re-verify every ~12h. A success resets
//              failCount (transient blips self-heal). 3 consecutive
//              due-fails (which, at the 12h cadence, inherently span
//              ≥24h) → invalidate: status→failed +
//              pushRedirection("delete"). A fixed-enum reason only —
//              never free-form from attacker-controlled DNS.
//
// 0.5 (docs/app-sync-and-failover.md §6): the domain's redirection targets
// the app's main name `<label>.<user>.<apex>` (the relay slot held by the
// app's primary), not the account's first server, so the domain follows the
// primary. The user's `www.<domain>` CNAMEs that main name; the old
// `<user>.<apex>` stub is still accepted for domains set up before 0.5. The
// bare domain of a `www.` order is routed to the same target: it reaches the
// relay only when its A/AAAA point there, and the primary answers it with a
// redirect to `www`.
//
// The CNAME-targets-stub proof works because setting
// `shop.example.com` CNAME → `<user>.flagship.services` already
// requires controlling example.com's DNS, and the target encodes
// which user — an attacker can't CNAME a victim's domain to a
// victim's stub on the victim's behalf.

import { deriveUrlFragment, isOwnZone, isPublicSuffix } from "@flagship/protocol";
import type {
  CustomDomainOrderStorage,
  CustomDomainOrderRecord,
  ServerStorage,
  TierStorage,
  UserServiceAliasStorage,
  RightsPolicyStorage,
} from "@flagship/storage";
import {
  customDomainAllowance,
  inLapseGrace,
  withoutLapse,
  isSuspended,
  type CustomDomainAllowance,
} from "./customDomainEntitlement.js";

/** plan §2 defaults — all cheap to change. */
export const GIVEUP_MS = 24 * 60 * 60_000;
export const REVERIFY_INTERVAL_MS = 12 * 60 * 60_000;
/** 3 consecutive due re-verify fails. At REVERIFY_INTERVAL_MS=12h a
 *  3rd fail is inherently ≥24h after the first, so the plan's
 *  "spanning ≥24h" is enforced by the cadence, not a separate clock. */
export const INVALIDATE_FAILS = 3;

interface DohAnswer {
  name?: string;
  type?: number;
  data?: string;
}

/**
 * Resolve `fqdn`'s CNAME via the Cloudflare public DoH JSON resolver.
 * Returns the CNAME target(s), lowercased + trailing-dot stripped, or
 * [] (no CNAME / NXDOMAIN / network error — verification simply
 * doesn't pass; it never throws into the pass loop).
 */
export async function resolveCnameChain(
  fqdn: string,
  fetchImpl: typeof fetch = fetch,
): Promise<string[]> {
  try {
    const res = await fetchImpl(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(fqdn)}&type=CNAME`,
      { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(5000) },
    );
    if (!res.ok) return [];
    const j = (await res.json()) as { Answer?: DohAnswer[] };
    return (j.Answer ?? [])
      .filter((a) => a.type === 5 && typeof a.data === "string") // 5 = CNAME
      .map((a) => a.data!.replace(/\.$/, "").toLowerCase());
  } catch {
    return [];
  }
}

/** username → the stub a custom domain must CNAME to. */
export function userStub(username: string): string {
  return `${username.toLowerCase()}.flagship.services`;
}

/** Does the resolved CNAME chain target the user's stub? */
export function cnameTargetsStub(chain: string[], username: string): boolean {
  const stub = userStub(username);
  return chain.some((t) => t === stub);
}

/** The proof for an order: the chain names the app's main name, or (domains set up before 0.5) the user's stub. */
export function cnameAccepted(chain: string[], username: string, appTarget: string | null): boolean {
  return cnameTargetsStub(chain, username) || (appTarget !== null && chain.includes(appTarget.toLowerCase()));
}

/** An app's main name `<label>.<user>.<apex>`: the relay slot its primary holds. The label is the app's alias, else
 *  the one derived from its service id (the same label the links read uses). */
export async function appMainName(
  aliases: Pick<UserServiceAliasStorage, "get">,
  username: string,
  serviceId: string,
  apex = "flagship.services",
): Promise<string> {
  const u = username.toLowerCase();
  const label = (await aliases.get(u, serviceId))?.displayLabel ?? deriveUrlFragment(serviceId, u);
  return `${label}.${u}.${apex}`.toLowerCase();
}

/** The bare domain of a `www.<domain>` order, routed with it; null for any other order. */
export function bareDomainOf(fqdn: string): string | null {
  const f = fqdn.trim().toLowerCase().replace(/\.$/, "");
  if (!f.startsWith("www.")) return null;
  const bare = f.slice(4);
  if (!bare.includes(".") || bare.startsWith("www.") || isPublicSuffix(bare) || isOwnZone(bare)) return null;
  return bare;
}

/** Every name an order routes: its fqdn, and the bare domain of a `www.` order. */
export function redirectionNames(fqdn: string): string[] {
  const bare = bareDomainOf(fqdn);
  return bare ? [fqdn.toLowerCase(), bare] : [fqdn.toLowerCase()];
}

export interface VerifierDeps {
  customDomainOrders: CustomDomainOrderStorage;
  servers: ServerStorage;
  /** Paid-tier source — routing a custom domain needs Pro (1) or Pro Max. */
  tiers: TierStorage;
  /** The feature-rights policy (`custom-domains.count`); absent or unreadable: the compiled table. */
  rights?: RightsPolicyStorage;
  /** Injected DoH resolver (real one is `resolveCnameChain`). */
  resolveCname: (fqdn: string) => Promise<string[]>;
  /** The app's main name for an order (`appMainName`). Absent: route to the account's first server, as before 0.5. */
  appTarget?: (userId: string, serviceId: string) => Promise<string | null>;
  /** Best-effort push to `.services` (the real one never throws). */
  pushRedirection: (
    op: "add" | "delete",
    fqdn: string,
    podCanonical?: string,
  ) => Promise<void>;
  now?: () => number;
}

export interface VerificationPassResult {
  activated: number;
  stillPending: number;
  failed: number;
  reverified: number;
  invalidated: number;
  /** Active orders parked because the tier lapsed or dropped below the count. */
  suspended: number;
  /** Suspended orders routed again after the tier allowed them. */
  reactivated: number;
  /** Active orders found outside the plan this pass: they keep serving through the grace period. */
  graced: number;
}

/** The user's serving pod = first non-revoked registered server. */
async function leadPod(
  servers: ServerStorage,
  userId: string,
): Promise<string | undefined> {
  const list = await servers.listForUser(userId);
  return list.find((s) => !s.revokedAt)?.serverDomain;
}

/** One verification pass. Idempotent; safe to run every cron tick.
 *
 *  1. Tier enforcement on ACTIVE orders, every pass (not only when a re-verify
 *     is due), so a lapsed subscription stops routing within one cron tick:
 *     no paid tier ⇒ every active order is suspended; over the plan's count ⇒
 *     the oldest `limit` stay, the rest are suspended.
 *  2. PENDING (and suspended) orders activate only when the CNAME proof holds
 *     AND the plan has room.
 *  3. The #82 CNAME re-verify sweep on the still-active orders. */
export async function runCustomDomainVerificationPass(
  deps: VerifierDeps,
): Promise<VerificationPassResult> {
  const now = (deps.now ?? (() => Date.now()))();
  const out: VerificationPassResult = {
    activated: 0,
    stillPending: 0,
    failed: 0,
    reverified: 0,
    invalidated: 0,
    suspended: 0,
    reactivated: 0,
    graced: 0,
  };
  const allowances = new Map<string, CustomDomainAllowance>();
  const allowanceFor = async (userId: string): Promise<CustomDomainAllowance> => {
    let a = allowances.get(userId);
    if (!a) {
      a = await customDomainAllowance(deps.tiers, userId, now, deps.rights);
      allowances.set(userId, a);
    }
    return a;
  };
  const pushAdd = async (fqdn: string, target: string): Promise<void> => {
    for (const n of redirectionNames(fqdn)) await deps.pushRedirection("add", n, target);
  };
  const pushDelete = async (fqdn: string): Promise<void> => {
    for (const n of redirectionNames(fqdn)) await deps.pushRedirection("delete", n);
  };
  const targetFor = async (o: CustomDomainOrderRecord): Promise<string | null> =>
    deps.appTarget ? await deps.appTarget(o.userId, o.serviceId).catch(() => null) : null;
  const suspend = async (o: CustomDomainOrderRecord): Promise<void> => {
    // Keep podCanonical — it is what marks the order as suspended rather than
    // never-verified (isSuspended), and what renewal re-activates.
    await deps.customDomainOrders.upsert({ ...withoutLapse(o), status: "pending", updatedAt: now });
    await pushDelete(o.fqdn);
    out.suspended++;
  };

  // --- 1. Tier enforcement on ACTIVE ---
  const activeByUser = new Map<string, CustomDomainOrderRecord[]>();
  for (const o of await deps.customDomainOrders.listByStatus("active")) {
    const list = activeByUser.get(o.userId) ?? [];
    list.push(o);
    activeByUser.set(o.userId, list);
  }
  const activeCount = new Map<string, number>();
  for (const [userId, orders] of activeByUser) {
    const { limit } = await allowanceFor(userId);
    const keep = [...orders].sort((a, b) => a.createdAt - b.createdAt);
    const over = keep.splice(Number.isFinite(limit) ? limit : keep.length);
    // Back within the plan (resubscribed): forget the lapse.
    for (const o of keep) if (o.lapsedAt !== undefined) await deps.customDomainOrders.upsert(withoutLapse(o));
    // Outside it: serve through the grace period from the first pass that saw it, then fail closed.
    let graced = 0;
    for (const o of over) {
      if (o.lapsedAt === undefined) {
        await deps.customDomainOrders.upsert({ ...o, lapsedAt: now });
        out.graced++;
        graced++;
      } else if (inLapseGrace(o, now)) {
        graced++;
      } else {
        await suspend(o);
      }
    }
    activeCount.set(userId, keep.length + graced);
  }

  // --- 2. PENDING + suspended: (re)activation ---
  for (const o of await deps.customDomainOrders.listByStatus("pending")) {
    const suspended = isSuspended(o);
    const { limit } = await allowanceFor(o.userId);
    const room = (activeCount.get(o.userId) ?? 0) < limit;
    const chain = await deps.resolveCname(o.fqdn);
    const appTarget = await targetFor(o);
    if (room && cnameAccepted(chain, o.userId, appTarget)) {
      const pod = await leadPod(deps.servers, o.userId);
      if (!pod) {
        // CNAME is right but there's no pod to serve it yet — keep
        // pending, retry when a pod registers.
        out.stillPending++;
        continue;
      }
      const target = appTarget ?? pod;
      await deps.customDomainOrders.upsert({
        ...o,
        status: "active",
        podCanonical: target,
        failCount: 0,
        updatedAt: now,
      });
      await pushAdd(o.fqdn, target);
      activeCount.set(o.userId, (activeCount.get(o.userId) ?? 0) + 1);
      if (suspended) out.reactivated++;
      else out.activated++;
    } else if (suspended) {
      // Parked by a lapsed/smaller plan: never give up on it — renewing
      // the subscription must bring the domain back without re-ordering.
      out.stillPending++;
    } else if (now - o.createdAt >= GIVEUP_MS) {
      await deps.customDomainOrders.upsert({
        ...o,
        status: "failed",
        failCount: o.failCount + 1,
        updatedAt: now,
      });
      // Idempotent cleanup in case anything ever pointed here.
      await pushDelete(o.fqdn);
      out.failed++;
    } else {
      await deps.customDomainOrders.upsert({
        ...o,
        failCount: o.failCount + 1,
        updatedAt: now,
      });
      out.stillPending++;
    }
  }

  // --- 3. ACTIVE: #82 re-verify sweep ---
  for (const o of await deps.customDomainOrders.listByStatus("active")) {
    if (now - o.updatedAt < REVERIFY_INTERVAL_MS) continue; // not due
    const chain = await deps.resolveCname(o.fqdn);
    const appTarget = await targetFor(o);
    if (cnameAccepted(chain, o.userId, appTarget)) {
      // A domain routed to a server before 0.5 (or before a rename) moves to the app's main name.
      const target = appTarget ?? o.podCanonical;
      await deps.customDomainOrders.upsert({ ...o, failCount: 0, updatedAt: now, ...(target ? { podCanonical: target } : {}) });
      if (target && target !== o.podCanonical) await pushAdd(o.fqdn, target);
      out.reverified++;
    } else {
      const failCount = o.failCount + 1;
      if (failCount >= INVALIDATE_FAILS) {
        await deps.customDomainOrders.upsert({
          ...o,
          status: "failed",
          failCount,
          updatedAt: now,
        });
        await pushDelete(o.fqdn);
        out.invalidated++;
      } else {
        await deps.customDomainOrders.upsert({ ...o, failCount, updatedAt: now });
      }
    }
  }

  return out;
}
