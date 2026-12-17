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
  SMS_PREFIXES?: string;
  SMS_HASH_KEY?: string;
  SMS_NUMBER_KEY?: string;
  /** Unset until a provider is chosen; tests put a fake here. */
  SMS?: SmsProvider;
}

export interface Page {
  account: string;
  displayName: string;
  open: boolean;
  maxQueue: number;
  maxWaitMin: number;
  smsDailyMax: number;
}

/** STAND-IN for H4: a company has a desk when an operator put a row in `desk_pages`. */
export async function loadPage(db: D1Database, account: string): Promise<Page | null> {
  const r = await db
    .prepare("SELECT display_name, open, max_queue, max_wait_min, sms_daily_max FROM desk_pages WHERE account = ?1")
    .bind(account)
    .first<{ display_name: string; open: number; max_queue: number; max_wait_min: number; sms_daily_max: number }>();
  return r && {
    account,
    displayName: r.display_name,
    open: r.open === 1,
    maxQueue: Math.min(r.max_queue, 100),
    maxWaitMin: r.max_wait_min,
    smsDailyMax: r.sms_daily_max,
  };
}

export const alertsAvailable = (env: Env) => !!(env.SMS && env.SMS_HASH_KEY && env.SMS_NUMBER_KEY);

export async function withinBudget(env: Env, name: string, limit: number, windowSec: number): Promise<boolean> {
  const stub = env.LIMITS.get(env.LIMITS.idFromName(name) as never);
  const r = await stub.fetch(new Request("https://limit/", { method: "POST", body: JSON.stringify({ limit, windowSec }) }));
  return ((await r.json()) as { ok: boolean }).ok;
}

export const refuse = (status: number, code: string) => Response.json({ error: code }, { status });
