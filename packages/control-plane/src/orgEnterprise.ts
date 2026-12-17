// The Enterprise plan of an org (docs/voici-helpdesk.md §11): the call suite (a callable page, its queue, desk phones,
// shifts) is for orgs that hold it. Only the operator grants it; no price lives in code.
import type { OrgStorage } from "@flagship/storage";
import { mintVoucherCode, normalizeVoucherCode } from "./voucher.js";
import { voucherPaymentHash } from "@flagship/protocol";
import type { OrgDeps } from "./orgs.js";
import { malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

const DAY_MS = 86_400_000;
const MAX_DAYS = 3660;
const NO_STORE = { "cache-control": "no-store" } as const;
const codeHash = (code: string) => voucherPaymentHash("cash", `enterprise|${normalizeVoucherCode(code)}`);
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const days = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1 && v <= MAX_DAYS;

export async function orgEnterpriseActive(orgs: Pick<OrgStorage, "getEnterpriseUntil">, orgId: string, now: number): Promise<boolean> {
  return ((await orgs.getEnterpriseUntil(orgId)) ?? 0) > now;
}

export const enterpriseRequired: HandlerResponseWithHeaders = {
  status: 403,
  body: { error: "calls need the Enterprise plan", code: "org-enterprise-required" },
};

/** Admin only (the route checks): `{days}` → `{code, days}`, the code returned once. */
export async function handleEnterpriseCodeCreate(deps: OrgDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!isObj(body) || !days(body.days)) return malformed("days");
  const code = mintVoucherCode();
  await deps.orgs.createEnterpriseCode(codeHash(code), body.days, new Date((deps.now ?? Date.now)()).toISOString().slice(0, 10));
  return ok({ code, days: body.days }, { ...NO_STORE });
}

/** Admin only: an unused code buys nothing any more. */
export async function handleEnterpriseCodeVoid(deps: OrgDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!isObj(body) || typeof body.code !== "string") return malformed("code");
  if (!(await deps.orgs.voidEnterpriseCode(codeHash(body.code)))) return notFound("no unused code like that");
  return ok({ ok: true }, { ...NO_STORE });
}

/** Admin only: `{days}` from now or from the current end, whichever is later; `{days: 0}` ends the plan now. */
export async function handleEnterpriseGrant(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || !(body.days === 0 || days(body.days))) return malformed("days");
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  const n = body.days as number;
  const until = n === 0 ? now : Math.max((await deps.orgs.getEnterpriseUntil(orgId)) ?? 0, now) + n * DAY_MS;
  await deps.orgs.setEnterpriseUntil(orgId, until, now);
  await deps.orgs.appendLog(orgId, "plan-spend", "0".repeat(64), now);
  return ok({ enterpriseUntil: until }, { ...NO_STORE });
}

/** `POST /api/orgs/<orgId>/enterprise {code}`: the code is the proof of payment, so nothing else is asked. */
export async function handleEnterpriseRedeem(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || typeof body.code !== "string" || body.code.length > 64) return malformed("code");
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  const until = await deps.orgs.redeemEnterpriseCode(codeHash(body.code), orgId, now);
  if (until === null) return { status: 400, body: { error: "not an Enterprise code", code: "payment-invalid" } };
  await deps.orgs.appendLog(orgId, "plan-spend", "0".repeat(64), now);
  return ok({ enterpriseUntil: until }, { ...NO_STORE });
}
