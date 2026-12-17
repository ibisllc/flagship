import { voiciCallHoursAllow, type OrgPageBody, type OrgPageSettings, type VoiciCallHours } from "@flagship/protocol";
import type { D1Database } from "@flagship/storage";
import type { SmsProvider } from "./sms.js";

export interface Namespace {
  idFromName(name: string): unknown;
  get(id: never): { fetch(request: Request): Promise<Response> };
}

export interface Env {
  DB: D1Database;
  /** `.com`'s `deskAuthority` entrypoint. */
  COM: { fetch(request: Request): Promise<Response> };
  QUEUE: Namespace;
  LIMITS: Namespace;
  SERVICES_APEX: string;
  /** Operator limits per company, against abuse of our text bill; no company sets them. */
  DESK_MAX_LINE?: string;
  DESK_SMS_DAILY_MAX?: string;
  DESK_SMS_ABROAD_DAILY_MAX?: string;
  SMS_HASH_KEY?: string;
  SMS_NUMBER_KEY?: string;
  /** Unset until a provider is chosen; tests put a fake here. */
  SMS?: SmsProvider;
}

export interface Page {
  account: string;
  orgId: string;
  displayName: string;
  inboxPubHex: string;
  hours: VoiciCallHours | null;
  /** Whether a caller may join the line now (the page's hours). */
  open: boolean;
  smsCountry?: string;
  powBits: number;
  /** The signed slides and text, or null when nothing verifiable is published. */
  content: OrgPageBody | null;
  /** False once the company's Enterprise plan has ended: no calls. */
  available: boolean;
}

/** The company's published page, from `.com`. */
export async function loadPage(env: Env, account: string, now: number): Promise<Page | null> {
  const r = await env.COM.fetch(new Request("https://com/desk/page", { method: "POST", body: JSON.stringify({ account }) }));
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`page authority answered ${r.status}`);
  const live = (await r.json()) as { orgId: string; settings: OrgPageSettings; content: OrgPageBody | null; available?: boolean };
  return { ...live.settings, available: live.available === true, account, orgId: live.orgId, open: live.available === true && voiciCallHoursAllow(live.settings.hours, now), content: live.content };
}

const cap = (raw: string | undefined, fallback: number) => (raw && Number.isSafeInteger(Number(raw)) && Number(raw) >= 0 ? Number(raw) : fallback);
export const limits = (env: Env) => ({
  line: cap(env.DESK_MAX_LINE, 500),
  smsDaily: cap(env.DESK_SMS_DAILY_MAX, 2000),
  smsAbroadDaily: cap(env.DESK_SMS_ABROAD_DAILY_MAX, 200),
});

export const alertsAvailable = (env: Env) => !!(env.SMS && env.SMS_HASH_KEY && env.SMS_NUMBER_KEY);

export async function withinBudget(env: Env, name: string, limit: number, windowSec: number): Promise<boolean> {
  const stub = env.LIMITS.get(env.LIMITS.idFromName(name) as never);
  const r = await stub.fetch(new Request("https://limit/", { method: "POST", body: JSON.stringify({ limit, windowSec }) }));
  return ((await r.json()) as { ok: boolean }).ok;
}

export const refuse = (status: number, code: string) => Response.json({ error: code }, { status });
