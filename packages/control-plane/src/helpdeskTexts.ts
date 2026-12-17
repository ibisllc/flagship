// An org's prepaid helpdesk texts (docs/voici-helpdesk.md §11): bought with vouchers (blindVouchers.ts, `for: "texts"`),
// counted on the meter's own counters, used one at a time by the voi.ci helpdesk Worker. The price is configuration:
// HELPDESK_TEXTS_PER_VOUCHER, and while it is unset none are sold and, with no balance, none are sent.
import type { MeterStorage, PrepaidCounterKey, PrepaidCounterStorage } from "@flagship/storage";
import { meterPeriodKey } from "./meter.js";

export const HELPDESK_TEXTS_BOUGHT = "helpdesk-texts-bought";
export const HELPDESK_TEXTS_USED = "helpdesk-texts-used";
/** A meter account no username can take. */
export const orgTextsAccount = (orgId: string) => `org:${orgId}`;

export function textsPerVoucherFromEnv(raw: string | undefined): number {
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 && n <= 100_000 ? n : 0;
}

export const orgTextsKey = (orgId: string): PrepaidCounterKey => ({
  account: orgTextsAccount(orgId),
  bought: HELPDESK_TEXTS_BOUGHT,
  used: HELPDESK_TEXTS_USED,
  period: meterPeriodKey("lifetime", 0),
});

export async function orgTextsLeft(meter: MeterStorage, orgId: string): Promise<number> {
  const k = orgTextsKey(orgId);
  const [bought, used] = await Promise.all([meter.get(k.account, k.bought, k.period), meter.get(k.account, k.used, k.period)]);
  return Math.max(0, (bought?.amount ?? 0) - (used?.amount ?? 0));
}

export const takeOrgText = (counters: PrepaidCounterStorage, orgId: string, now: number) => counters.take(orgTextsKey(orgId), now);
export const giveBackOrgText = (counters: PrepaidCounterStorage, orgId: string, now: number) => counters.giveBack(orgTextsKey(orgId), now);
