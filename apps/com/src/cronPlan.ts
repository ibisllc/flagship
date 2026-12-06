/**
 * Which cron jobs run at which tick. Pure: (cron string, scheduled time) in,
 * job list out, so a test can walk a whole week of ticks and measure each
 * distinct plan against the Workers Free limits (10 ms CPU and 50 subrequests
 * for ONE invocation: every `waitUntil` job of a tick shares them).
 *
 * Two crons exist in wrangler.toml (a Free account has 5 cron triggers in all,
 * and the gym Worker uses two):
 *
 *   `0 *\/6 * * *`  every six hours: custom-domain verification, the CA lease
 *                  warning, log pruning, the relay directory's daily re-mint
 *                  (relayDirectory.ts; nothing while the mesh is off), and the
 *                  names registry's upkeep (held usernames past their 30 days are
 *                  released, new reserved words added; voiciNamesCron.ts). Cheap and constant.
 *                  Also the canary receipts' pruning (updateReceipts.ts; no longer triggered
 *                  by a caller-chosen nonce).
 *   `*\/10 * * * *` every ten minutes: the demo poller every tick, plus ONE
 *                  more thing, rotated:
 *                    even ticks      a window of the CT scan (CT_USERS_PER_TICK
 *                                    users, so every user in turn)
 *                    odd ticks       one of three small groups, each every hour
 *                    00:10 UTC       the daily voucher spend-rate alarm (alone; voucherSupply.ts: yesterday's
 *                                    spends per key against its 28-day baseline and its float; alarm only)
 *                    00:30 UTC       the daily adapter publish (alone)
 *                    00:40 UTC       the daily private-relay probe (alone; feat/outbound-proxy)
 *                    00:50 UTC       the daily vault sweep (alone; vaultRoutes.ts: lapses, deletions, stale uploads)
 *                    Monday 01:30    the weekly adapter insight (alone)
 *
 * Cadence changes against the single big invocation this replaced: the CT scan
 * visits each user every (users / CT_USERS_PER_TICK) x 20 minutes (about 6 hours
 * at 75 accounts, as before); the re-pair and quarantine ladders, the
 * suggestion queue refill (two candidate names a time), the eviction GC, the
 * custom voi.ci name upkeep, the voi.ci pages and mailbox collection and the stale ACME TXT sweep run every hour instead of every ten (their thresholds are hours or days; the
 * TXT sweep only removes records older than an hour). The issuance sweep (certificateIssuance.ts
 * runIssuanceSweep: abandoned orders, CA revocation of certificates whose holder lost its authority, a
 * window of issued certificates re-authorized per run) and the eviction GC run hourly with the re-pair group. The direct-name
 * publisher (directNames.ts: a few fshp.app names reconciled, pending ones first, then any not checked for a day)
 * runs hourly with the re-pair group; an order or a box's address update also publishes its account's names at once.
 */

export type CronJobId =
  | "custom-domain-verify"
  | "ca-lease-warning"
  | "prune-rate-limit-log"
  | "demo"
  | "ct-scan"
  | "repair-alerts"
  | "quarantine-alerts"
  | "suggestions"
  | "eviction-gc"
  | "dns-gc"
  | "legacy-dns-sweep"
  | "adapter-publish"
  | "adapter-insights"
  | "voici-names"
  | "voici-gc"
  | "relay-directory"
  | "names"
  | "issuance-sweep"
  | "prune-update-receipts"
  | "prune-box-claim-mailbox"
  | "prune-boot-unlock"
  | "relay-probe"
  | "ohttp-community"
  | "direct-names"
  | "vault-sweep"
  | "voucher-rate-alarm"
  | "recovery-tick";

export interface CronPlan {
  jobs: CronJobId[];
  /** For "ct-scan": the window of users this tick scans. */
  ctWindow?: { start: number; count: number };
  /** For "voici-names": the window of live names this tick looks at. */
  voiciWindow?: { start: number; count: number };
}

export const SIX_HOURLY_CRON = "0 */6 * * *";
export const TEN_MINUTE_CRON = "*/10 * * * *";

/** Users the CT scan queries per tick: 2 crt.sh queries and a few D1 reads each. */
export const CT_USERS_PER_TICK = 4;
/** Candidate names the suggestion queue tries per tick (2 subrequests each). */
export const SUGGESTION_ATTEMPTS_PER_TICK = 2;
/** Custom voi.ci names the upkeep looks at per run (it runs every hour, alone in its group). */
export const VOICI_NAMES_PER_RUN = 10;

const TEN_MIN_MS = 10 * 60_000;

const MINOR_GROUPS: CronJobId[][] = [
  // direct-names: DIRECT_NAMES_PER_RUN names of the fshp.app zone reconciled (one list and a few writes each).
  // eviction-gc is two D1 calls; issuance-sweep a few D1 reads per certificate it re-checks, and CA calls only for one
  // it revokes (capped per run). Both moved here from the suggestions group, which the queue refill alone nearly fills.
  ["repair-alerts", "quarantine-alerts", "dns-gc", "legacy-dns-sweep", "direct-names", "eviction-gc", "issuance-sweep"],
  // The suggestion queue refill: SUGGESTION_ATTEMPTS_PER_TICK candidates, a few D1 calls and fetches each. recovery-tick
  // applies or voids up to RECOVERY_TICK_LIMIT pending recoveries past their delay (authStateService.ts; none due is one
  // D1 read): the delay is days, so an hour late is fine.
  ["suggestions", "recovery-tick"],
  // voici-names reads each name's account servers and their heartbeats; voici-gc is a few D1 batches and one R2 delete:
  // pieces no index has listed for 30 days, mail past 180 days, old drafts and revocations, abuse counters, and the
  // calls' expired rows (voiciRoutes.ts; the calls' seven deletes are one batch).
  ["voici-names", "voici-gc"],
];

export function cronPlan(cron: string, scheduledTime: number): CronPlan {
  if (cron === SIX_HOURLY_CRON) {
    return {
      jobs: ["custom-domain-verify", "ca-lease-warning", "prune-rate-limit-log", "relay-directory", "names", "prune-update-receipts", "prune-box-claim-mailbox", "prune-boot-unlock"],
    };
  }
  if (cron === TEN_MINUTE_CRON) {
    const d = new Date(scheduledTime);
    const hour = d.getUTCHours();
    const minute = d.getUTCMinutes();
    if (hour === 0 && minute >= 10 && minute < 20) return { jobs: ["voucher-rate-alarm"] };
    if (hour === 0 && minute >= 30 && minute < 40) return { jobs: ["adapter-publish"] };
    if (hour === 0 && minute >= 40 && minute < 50) return { jobs: ["relay-probe"] };
    if (hour === 0 && minute >= 50) return { jobs: ["vault-sweep"] };
    if (hour === 1 && minute >= 30 && minute < 40 && d.getUTCDay() === 1) return { jobs: ["adapter-insights"] };
    // Community OHTTP relays (ohttpCommunity.ts), every odd hour alone in its tick: COMMUNITY_CHECKS_PER_RUN relays
    // checked (two fetches, a D1 write and, once a day each, three DNS lookups), then the list re-signed. It takes one
    // CT-scan tick in those hours. Nothing while OHTTP_COMMUNITY is off.
    if (hour % 2 === 1 && minute >= 40 && minute < 50) return { jobs: ["ohttp-community"] };
    const tick = Math.floor(scheduledTime / TEN_MIN_MS);
    const pair = Math.floor(tick / 2);
    if (tick % 2 === 0) {
      return { jobs: ["demo", "ct-scan"], ctWindow: { start: pair * CT_USERS_PER_TICK, count: CT_USERS_PER_TICK } };
    }
    const group = pair % MINOR_GROUPS.length;
    const plan: CronPlan = { jobs: ["demo", ...MINOR_GROUPS[group]!] };
    // This group runs every hour; its Nth run takes the Nth window of names.
    if (plan.jobs.includes("voici-names")) {
      plan.voiciWindow = { start: Math.floor(pair / MINOR_GROUPS.length) * VOICI_NAMES_PER_RUN, count: VOICI_NAMES_PER_RUN };
    }
    return plan;
  }
  // Unknown cron string: do nothing rather than mis-dispatch (a cron cannot be
  // added without a deploy).
  return { jobs: [] };
}

/** Every distinct plan over a week of ticks, for the budget test. */
export function distinctPlans(week = Date.UTC(2026, 9, 19)): { label: string; cron: string; time: number; plan: CronPlan }[] {
  const seen = new Map<string, { label: string; cron: string; time: number; plan: CronPlan }>();
  for (const cron of [SIX_HOURLY_CRON, TEN_MINUTE_CRON]) {
    const step = cron === SIX_HOURLY_CRON ? 6 * 3_600_000 : TEN_MIN_MS;
    for (let t = week; t < week + 7 * 86_400_000; t += step) {
      const plan = cronPlan(cron, t);
      const key = `${cron}|${plan.jobs.join(",")}`;
      if (!seen.has(key)) seen.set(key, { label: `${cron} -> ${plan.jobs.join("+")}`, cron, time: t, plan });
    }
  }
  return [...seen.values()];
}
