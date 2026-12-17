// Blind-signed $1 vouchers at `.com` (docs/payments-privacy-and-rails.md "As built"): the published keys and payment
// numbers, issuing (admin and the gym only until the rails land), redeeming into plan time or an overage block, and
// the sealed wallet the account's devices sync.
//
// Privacy rules this file keeps:
// - Redeeming needs no account credential (anyone may pay anyone's bill) and nothing about the caller is stored: the
//   nullifier table holds the nullifier, its key and the day, never the account. The route takes no cookie and no
//   authorization header, so it can be sent through the OHTTP relay unchanged (ohttpGateway.ts allows it).
// - Issuing stores nothing about who: only the key's signed count (voucherSupply.ts, the per-key supply ceiling).
// - Refusals carry a machine `code`; the apps turn it into a sentence from their i18n catalogs.
import {
  PLAN_TIER,
  isPaidPlan,
  mergePaymentsConfig,
  parseVoucher,
  planOfTier,
  planUnitMs,
  rsaFromVoucherKey,
  rsaPrivateKeyFromJwk,
  signBlindedVoucher,
  verifyVoucher,
  voucherKeyFromRsa,
  voucherNullifier,
  orgPaidUntilAfterSpend,
  orgPlanState,
  type PaidPlan,
  type PaymentsConfig,
  type RsaPrivateKey,
  type Voucher,
  type VoucherPublicKey,
} from "@flagship/protocol";
import type {
  BlindVoucherStorage,
  MeterStorage,
  RightsPolicyStorage,
  SpendCommit,
  SpendCommitOutcome,
  SpendOpRow,
  SpendRowCredit,
  SpendRowSnapshot,
  TierSnapshot,
  TierStorage,
  UsernameStorage,
  VoucherSpendTxnStorage,
  VoucherSupplyStorage,
} from "@flagship/storage";
import { authorizeActiveDevice, type AccountDirectoryDeps, type DirectoryAuthorization } from "./accountDirectory.js";
import { ACCOUNT_KEY_HOLDERS_ONLY, ACCOUNT_READ_HEADERS, requireAccountRead, type AccountReadTokenDeps } from "./accountReadToken.js";
import { egressTopUpBytes, meterPeriodKey, METER_RESOURCES } from "./meter.js";
import { activeRightsPolicy, spendMaxAheadDays } from "./rightsPolicy.js";
import { checkOrgSpend, orgTermsOf } from "./orgPlan.js";
import { orgTextsKey } from "./helpdeskTexts.js";
import type { OrgDeps } from "./orgs.js";
import { handleVaultVoucherRedeem, type VaultRedeemDeps } from "./vault.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";
import { exhaustedRefusal, logSupplyAlarms, noteSpend, splitSpend } from "./voucherSupply.js";

const DAY_MS = 86_400_000;
const GB = 1024 * 1024 * 1024;
const USERNAME = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
export const VOUCHER_WALLET_MAX_BODY = 1024 * 1024;

export interface VoucherSigningKey {
  pub: VoucherPublicKey;
  sk: RsaPrivateKey;
  /** Epoch ms after which the key no longer signs (0: no end). */
  issueUntil: number;
  /** Epoch ms after which its vouchers are refused (0: no end). Gift-card law: at least five years after issueUntil. */
  acceptUntil: number;
}

export type VoucherRefusal =
  | "malformed"
  | "unknown-account"
  | "no-key"
  | "bad-voucher"
  | "voucher-spent"
  | "too-many"
  | "plan-paid-ahead"
  | "overage-needs-plan"
  | "overage-block-size"
  | "issue-off"
  | "forbidden"
  | "too-large"
  | "version-conflict"
  | "not-found"
  | "org-not-found"
  | "texts-off"
  | "org-seats"
  | "org-seats-below-live"
  | "wrong-amount"
  | "vault-off"
  | "voucher-key-exhausted"
  | "op-mismatch"
  | "quote-changed"
  | "over-spending-cap"
  | "conversion-needs-account"
  | "spend-busy";

function refuse(status: number, code: VoucherRefusal, extra: Record<string, unknown> = {}): HandlerResponseWithHeaders {
  return { status, body: { error: code, code, ...extra }, headers: { "cache-control": "no-store" } };
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

/**
 * The `VOUCHER_SIGNING_KEYS` secret: a JSON array of `{jwk, issueUntil?, acceptUntil?}` (an RSA private JWK, 2048 bits
 * or more; `scripts/voucher-key.mjs` makes one). Bad entries are skipped. Current key first.
 */
export function voucherSigningKeysFromEnv(raw: string | undefined): VoucherSigningKey[] {
  if (!raw) return [];
  let arr: unknown;
  try {
    arr = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(arr)) return [];
  const out: VoucherSigningKey[] = [];
  for (const e of arr) {
    if (!isObj(e) || !isObj(e.jwk)) continue;
    try {
      const sk = rsaPrivateKeyFromJwk(e.jwk);
      const pub = voucherKeyFromRsa(sk);
      if (!rsaFromVoucherKey(pub)) continue;
      const t = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v > 0 ? v : 0);
      out.push({ pub, sk, issueUntil: t(e.issueUntil), acceptUntil: t(e.acceptUntil) });
    } catch {
      /* skip */
    }
  }
  return out;
}

export interface PaymentsConfigDeps {
  config: PaymentsConfig;
  keys: VoucherSigningKey[];
  /** The gym's free test issue is on (env `VOUCHER_TEST_ISSUE=1`; never in production). */
  testIssue: boolean;
  /** Which rails sell and the store product ids (voucherRails.ts railsSummary). */
  rails?: { rails: { stripe: boolean; apple: boolean; google: boolean }; products: { units: number; productId: string }[] };
  /** The private relay the apps send spends through (docs/outbound-proxy.md "Failure handling"). */
  ohttp?: unknown;
  /** Flagship Vault's included-space keys the apps blind against (vault.ts); absent while the vault is off. */
  vaultKeys?: VoucherPublicKey[];
  now?: () => number;
}

/** `GET /api/payments/config` (public): the payment numbers, the voucher keys still accepted, the gym flag and the rails. */
export function handlePaymentsConfig(deps: PaymentsConfigDeps): HandlerResponseWithHeaders {
  const now = (deps.now ?? Date.now)();
  const keys = deps.keys
    .filter((k) => k.acceptUntil === 0 || now < k.acceptUntil)
    .map((k) => ({ ...k.pub, issueUntil: k.issueUntil, acceptUntil: k.acceptUntil, issuing: k.issueUntil === 0 || now < k.issueUntil }));
  return ok(
    {
      config: deps.config,
      keys,
      testIssue: deps.testIssue,
      ...(deps.rails ?? {}),
      ...(deps.ohttp !== undefined ? { ohttp: deps.ohttp } : {}),
      ...(deps.vaultKeys ? { vault: { includedKeys: deps.vaultKeys } } : {}),
    },
    { "cache-control": "public, max-age=300" },
  );
}

/** The config the Worker serves: the defaults with `PAYMENTS_CONFIG` overrides. */
export function paymentsConfigFromEnv(raw: string | undefined): PaymentsConfig {
  return mergePaymentsConfig(raw ?? null);
}

/**
 * Sign blinded requests: `{k, blinded: [base64...]}` → `{k, sigs: [base64...]}`. The route decides who may call it
 * (admin secret, or the gym's test issue with `testCap`). Stores only the key's signed count (the supply ceiling).
 */
export async function handleVoucherIssue(
  deps: { keys: VoucherSigningKey[]; config: PaymentsConfig; supply: VoucherSupplyStorage; now?: () => number },
  body: unknown,
  testCap?: number,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || typeof body.k !== "string" || !Array.isArray(body.blinded) || body.blinded.length === 0) return refuse(400, "malformed");
  const cap = Math.min(deps.config.maxPerRequest, testCap ?? Number.MAX_SAFE_INTEGER);
  if (body.blinded.length > cap) return refuse(400, "too-many", { max: cap });
  const key = deps.keys.find((k) => k.pub.keyId === body.k && (k.issueUntil === 0 || now < k.issueUntil));
  if (!key) return refuse(409, "no-key");
  const sigs: string[] = [];
  for (const b of body.blinded) {
    if (typeof b !== "string") return refuse(400, "malformed");
    try {
      sigs.push(signBlindedVoucher(key.sk, b));
    } catch {
      return refuse(400, "malformed");
    }
  }
  if (!(await deps.supply.addSigned(key.pub.keyId, "voucher", sigs.length))) return refuse(409, "no-key");
  return ok({ k: key.pub.keyId, sigs }, { "cache-control": "no-store" });
}

export interface VoucherRedeemDeps {
  keys: VoucherSigningKey[];
  config: PaymentsConfig;
  store: BlindVoucherStorage;
  tiers: TierStorage;
  usernames: Pick<UsernameStorage, "get">;
  meter: MeterStorage;
  /** Orgs: a spend may name an org (`org`) instead of an account; Business seats or an overage block for its egress. */
  orgs?: OrgDeps;
  /** Helpdesk texts one voucher buys (helpdeskTexts.ts); 0 or absent: none are sold. */
  textsPerVoucher?: number;
  /** Flagship Vault: a spend may name a vault (`vault`) instead; absent while the vault is off. */
  vault?: VaultRedeemDeps;
  /** The durable spend (D1 migration 0177): nullifiers, credit and reply in one transaction. Absent (tests): a
   *  serialized stand-in over `store`, `tiers` and `meter` with the same observable outcome. */
  spends?: VoucherSpendTxnStorage;
  /** Read tokens: a spend that converts the account's existing plan time needs one from the account (body `auth`). */
  readTokens?: AccountReadTokenDeps;
  /** The feature-rights policy: its active revision is kept with each spend's receipt. */
  rights?: RightsPolicyStorage;
  now?: () => number;
}

export type RedeemFor = PaidPlan | "overage";

function utcDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/** The new paid-until for `n` vouchers on `plan`, from the account's current tier record. */
export function planEndAfterSpend(
  cfg: PaymentsConfig,
  current: { plan: PaidPlan | null; paidUntil: number },
  plan: PaidPlan,
  n: number,
  now: number,
): number {
  const graceMs = cfg.graceHours * 3_600_000;
  const unit = planUnitMs(cfg, plan);
  let base = now;
  if (current.plan && current.paidUntil > 0 && current.paidUntil + graceMs >= now) {
    if (current.plan === plan) base = current.paidUntil;
    else if (current.paidUntil > now) base = now + Math.floor(((current.paidUntil - now) * unit) / planUnitMs(cfg, current.plan));
  }
  return base + n * unit;
}

/**
 * `POST /api/vouchers/redeem` (public, OHTTP-shaped): `{v: 1, username, for: "pro" | "pro-max" | "overage", vouchers}`.
 *
 * Plan time: every voucher that verifies and was not spent before buys one unit of the plan (`planUnitMs`); those
 * already spent are listed in `spent` and buy nothing, so a device whose wallet was out of date learns which to drop.
 * Refused without spending anything when the plan would end up more than `maxAheadDays` ahead. A different plan than
 * the current one converts the time left at the ratio of the two plans' unit lengths.
 *
 * Overage: exactly `overage.blockUnits` vouchers on a paid plan, all or nothing; adds `overage.blockGb` to this
 * month's egress allowance.
 */
export async function handleVoucherRedeem(rawDeps: VoucherRedeemDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  // While a reduction of the rights is pending, no spend may reach past its notice gap (rightsPolicy.ts
  // effectiveMaxAheadDays): raising maxAheadDays in the config can't carry old-benefit time past the reduction.
  const deps = await withSpendMaxAhead(rawDeps);
  if (isObj(body) && "org" in body) return handleOrgVoucherRedeem(deps, body);
  if (isObj(body) && "vault" in body) {
    return deps.vault
      ? handleVaultVoucherRedeem({ ...deps.vault, ...(deps.now ? { now: deps.now } : {}), ...(deps.spends && !deps.vault.spends ? { spends: deps.spends } : {}) }, body)
      : refuse(404, "vault-off");
  }
  const now = (deps.now ?? Date.now)();
  const cfg = deps.config;
  if (!isObj(body) || body.v !== 1 || typeof body.username !== "string" || !Array.isArray(body.vouchers)) return refuse(400, "malformed");
  const what = body.for;
  if (!(isPaidPlan(what) || what === "overage")) return refuse(400, "malformed");
  const username = body.username.toLowerCase();
  if (!USERNAME.test(username)) return refuse(400, "malformed");
  if (body.vouchers.length === 0) return refuse(400, "malformed");
  if (body.vouchers.length > cfg.maxPerRequest) return refuse(400, "too-many", { max: cfg.maxPerRequest });

  const vouchers: Voucher[] = [];
  const seen = new Set<string>();
  for (const raw of body.vouchers) {
    const v = parseVoucher(raw);
    if (!v) return refuse(400, "malformed");
    const key = deps.keys.find((k) => k.pub.keyId === v.k && (k.acceptUntil === 0 || now < k.acceptUntil));
    if (!key || !verifyVoucher(key.pub, v)) return refuse(400, "bad-voucher", { nullifier: voucherNullifier(v) });
    const nf = voucherNullifier(v);
    if (seen.has(nf)) return refuse(400, "malformed");
    seen.add(nf);
    vouchers.push(v);
  }
  if (!(await deps.usernames.get(username))) return refuse(404, "unknown-account");
  return redeemForAccount(deps, body, username, what, vouchers, now);
}

const OP_RE = /^[0-9a-f]{32}$/;
const NO_STORE = { "cache-control": "no-store" };

function randomOp(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function storedReply(row: SpendOpRow): HandlerResponseWithHeaders {
  const r = JSON.parse(row.result) as { status: number; body: unknown };
  return { status: r.status, body: r.body, headers: NO_STORE };
}

async function withSpendMaxAhead(deps: VoucherRedeemDeps): Promise<VoucherRedeemDeps> {
  if (!deps.rights) return deps;
  const days = await spendMaxAheadDays(deps.rights, deps.config.maxAheadDays, (deps.now ?? Date.now)());
  if (days === deps.config.maxAheadDays) return deps;
  const config = { ...deps.config, maxAheadDays: days };
  return { ...deps, config, ...(deps.vault ? { vault: { ...deps.vault, config: { ...deps.vault.config, maxAheadDays: Math.min(days, deps.vault.config.maxAheadDays) } } } : {}) };
}

export interface RowSpendBuilt {
  reply: Record<string, unknown>;
  row?: Omit<SpendRowCredit, "expect" | "fallback"> & { expectPaidUntil: number | null; fallback?: () => Promise<boolean> };
  meter?: SpendCommit["meter"];
  /** Best effort after the commit (an org's log line); never part of the spend. */
  after?: () => Promise<void>;
}

/**
 * The durable spend for an org's seats or overage and a vault's blocks (0.5 runbook §11 B2; 0177 + 0180): the same
 * op/reply pattern as the personal spend. A retry of `op` after a lost reply gets the stored reply and spends nothing;
 * `build` reads the row and says what to write; the commit puts the nullifiers, the row's compare-and-set (proved by
 * `last_op`) or the meter top-up and the reply in one batch; a race reads again.
 */
/** A retry of an operation that already committed: its stored reply, before any check that its own spend changed. */
export async function priorRowSpend(txn: VoucherSpendTxnStorage, op: unknown, owner: string, forWhat: string): Promise<HandlerResponseWithHeaders | null> {
  if (typeof op !== "string" || !OP_RE.test(op)) return null;
  const row = await txn.getOp(op);
  if (!row) return null;
  return row.username === owner && row.forWhat === forWhat ? storedReply(row) : refuse(409, "op-mismatch");
}

export async function durableRowSpend(
  txn: VoucherSpendTxnStorage,
  s: { op: string; owner: string; forWhat: string; items: Array<{ nullifier: string; keyId: string }>; now: number; rightsRevision: number | null },
  build: (fresh: Array<{ nullifier: string; keyId: string }>, spent: string[]) => Promise<RowSpendBuilt | HandlerResponseWithHeaders>,
): Promise<HandlerResponseWithHeaders> {
  const mine = (row: SpendOpRow) => (row.username === s.owner && row.forWhat === s.forWhat ? storedReply(row) : refuse(409, "op-mismatch"));
  const prior = await txn.getOp(s.op);
  if (prior) return mine(prior);
  for (let attempt = 0; attempt < 16; attempt++) {
    const spentNow = await txn.spentAmong(s.items.map((i) => i.nullifier));
    const fresh = s.items.filter((i) => !spentNow.has(i.nullifier));
    const spent = s.items.filter((i) => spentNow.has(i.nullifier)).map((i) => i.nullifier);
    if (fresh.length === 0) return refuse(409, "voucher-spent", { spent });
    const b = await build(fresh, spent);
    if (!("reply" in b)) return b;
    let row: SpendRowCredit | undefined;
    if (b.row) {
      const snap = await txn.rowSnapshot(b.row.table, b.row.id);
      const { expectPaidUntil, ...rest } = b.row;
      row = { ...rest, expect: { paidUntil: expectPaidUntil, lastOp: snap?.lastOp ?? null } };
    }
    const result = JSON.stringify({ status: 200, body: b.reply });
    const out = await txn.commit({
      op: s.op, username: s.owner, forWhat: s.forWhat, at: s.now, day: utcDay(s.now), rightsRevision: s.rightsRevision, fresh, result,
      ...(row ? { row } : {}), ...(b.meter ? { meter: b.meter } : {}),
    });
    if (out.ok) {
      logSupplyAlarms(out.alarms);
      if (b.after) await b.after().catch(() => {});
      return { status: 200, body: b.reply, headers: NO_STORE };
    }
    if (out.alarms) logSupplyAlarms(out.alarms);
    if (out.reason === "op-exists") {
      const r = await txn.getOp(s.op);
      if (r) return mine(r);
    }
    if (out.reason === "exhausted") return exhaustedRefusal(out.exhausted ?? []);
  }
  return refuse(409, "spend-busy");
}

/**
 * The personal plan or overage spend, durable (0.5 runbook §11 B2). The wallet names the operation with a random
 * `op` (32 hex; one is made up when absent, so an old wallet still gets an atomic spend but no retry); a retry of the
 * same `op` after a lost reply gets the stored reply and spends nothing more. Everything a refusal depends on is
 * checked before anything is spent: the quote the wallet agreed to (`quote`), its own cap (`quote.maxPaidUntil`), the
 * lead limit, the plan state and, when the spend would convert the account's existing plan time to another plan, a
 * read token of the account (`auth`): a gift can add time but only the account can change its plan. Then one
 * transaction spends the vouchers and writes the credit, compare-and-set on the account row it read; a concurrent
 * change makes it read again.
 */
async function redeemForAccount(
  deps: VoucherRedeemDeps,
  body: Record<string, unknown>,
  username: string,
  what: PaidPlan | "overage",
  vouchers: Voucher[],
  now: number,
): Promise<HandlerResponseWithHeaders> {
  const cfg = deps.config;
  if (body.op !== undefined && (typeof body.op !== "string" || !OP_RE.test(body.op))) return refuse(400, "malformed");
  const op = (body.op as string | undefined) ?? randomOp();
  const quote = body.quote;
  if (quote !== undefined && !isObj(quote)) return refuse(400, "malformed");
  const q = (quote ?? {}) as Record<string, unknown>;
  for (const k of ["unitMs", "maxPaidUntil", "blockGb", "blockUnits"]) {
    if (q[k] !== undefined && !(typeof q[k] === "number" && Number.isSafeInteger(q[k]) && (q[k] as number) > 0)) return refuse(400, "malformed");
  }
  const txn = deps.spends ?? standInTxn(deps);

  const prior = await txn.getOp(op);
  if (prior) return prior.username === username && prior.forWhat === what ? storedReply(prior) : refuse(409, "op-mismatch");

  // Quotes first: a changed price never consumes value.
  if (what === "overage") {
    if ((q.blockGb !== undefined && cfg.overage.blockGb < (q.blockGb as number)) || (q.blockUnits !== undefined && cfg.overage.blockUnits > (q.blockUnits as number))) {
      return refuse(409, "quote-changed", { blockGb: cfg.overage.blockGb, blockUnits: cfg.overage.blockUnits });
    }
  } else if (q.unitMs !== undefined && planUnitMs(cfg, what) < (q.unitMs as number)) {
    return refuse(409, "quote-changed", { unitMs: planUnitMs(cfg, what) });
  }

  const items = vouchers.map((v) => ({ nullifier: voucherNullifier(v), keyId: v.k }));
  const graceMs = cfg.graceHours * 3_600_000;
  let authorized = false;
  // Each lost race means another spend committed, so this ends; the bound only stops a pathological loop.
  for (let attempt = 0; attempt < 16; attempt++) {
    const snap = await txn.tierSnapshot(username);
    const curPlan = snap ? planOfTier(snap.tier) : null;
    const current = { plan: curPlan, paidUntil: curPlan ? Math.floor(snap?.currentPeriodEnd ?? 0) : 0 };
    const active = current.plan !== null && current.paidUntil + graceMs >= now;

    if (what === "overage") {
      if (!active) return refuse(409, "overage-needs-plan");
      if (vouchers.length !== cfg.overage.blockUnits) return refuse(400, "overage-block-size", { units: cfg.overage.blockUnits });
    } else {
      if (planEndAfterSpend(cfg, current, what, 0, now) - now > cfg.maxAheadDays * DAY_MS) return refuse(409, "plan-paid-ahead", { paidUntil: current.paidUntil });
      // Converting the time left to another plan changes what the account has: only the account may.
      if (active && current.plan !== what && current.paidUntil > now && !authorized) {
        const auth = typeof body.auth === "string" ? `Bearer ${body.auth}` : null;
        if (!deps.readTokens || !(await requireAccountRead(deps.readTokens, username, auth, ACCOUNT_KEY_HOLDERS_ONLY)).ok) {
          return refuse(403, "conversion-needs-account");
        }
        authorized = true;
      }
    }

    const spentNow = await txn.spentAmong(items.map((i) => i.nullifier));
    const fresh = items.filter((i) => !spentNow.has(i.nullifier));
    const spent = items.filter((i) => spentNow.has(i.nullifier)).map((i) => i.nullifier);
    if (what === "overage" && spent.length > 0) return refuse(409, "voucher-spent", { spent });
    if (fresh.length === 0) return refuse(409, "voucher-spent", { spent });

    const rightsRevision = deps.rights ? await activeRightsPolicy(deps.rights, now).then((a) => (a.ok ? a.active.revision : null)) : null;
    let commit: SpendCommit;
    if (what === "overage") {
      const amount = cfg.overage.blockGb * GB;
      const topUpBytes = (await egressTopUpBytes({ meter: deps.meter, tiers: deps.tiers, now: () => now }, username)) + amount;
      const reply = { status: 200, body: { ok: true, for: what, credited: fresh.length, spent, topUpBytes } };
      commit = {
        op, username, forWhat: what, at: now, day: utcDay(now), rightsRevision, fresh, result: JSON.stringify(reply),
        meter: { account: username, resource: "egress-topup", period: meterPeriodKey(METER_RESOURCES["egress-topup"].period, now), amount },
      };
    } else {
      const paidUntil = planEndAfterSpend(cfg, current, what, fresh.length, now);
      if (q.maxPaidUntil !== undefined && paidUntil > (q.maxPaidUntil as number)) return refuse(409, "over-spending-cap", { paidUntil });
      const reply = { status: 200, body: { ok: true, for: what, credited: fresh.length, spent, plan: what, paidUntil } };
      commit = {
        op, username, forWhat: what, at: now, day: utcDay(now), rightsRevision, fresh, result: JSON.stringify(reply),
        tier: { expect: snap, next: { tier: PLAN_TIER[what], currentPeriodEnd: paidUntil } },
      };
    }
    const out: SpendCommitOutcome = await txn.commit(commit);
    if (out.ok) {
      logSupplyAlarms(out.alarms);
      const r = JSON.parse(commit.result) as { status: number; body: unknown };
      return { status: r.status, body: r.body, headers: NO_STORE };
    }
    if (out.alarms) logSupplyAlarms(out.alarms);
    if (out.reason === "op-exists") {
      const row = await txn.getOp(op);
      if (row) return row.username === username && row.forWhat === what ? storedReply(row) : refuse(409, "op-mismatch");
    }
    if (out.reason === "exhausted") return exhaustedRefusal(out.exhausted ?? []);
  }
  return refuse(409, "spend-busy");
}

// ── the stand-in transaction (no D1: tests and in-memory deps) ─────────────

const standIns = new WeakMap<object, VoucherSpendTxnStorage>();

/** Serialized, so it has the D1 transaction's observable outcome: all of a spend or none of it. */
class StandInSpendTxn implements VoucherSpendTxnStorage {
  private readonly ops = new Map<string, SpendOpRow>();
  private readonly lastOps = new Map<string, string>();
  private readonly rowOps = new Map<string, string>();
  private chain: Promise<unknown> = Promise.resolve();
  constructor(private readonly d: Pick<VoucherRedeemDeps, "store" | "tiers" | "meter">) {}

  async tierSnapshot(username: string): Promise<TierSnapshot | null> {
    const r = await this.d.tiers.get(username);
    return r ? { tier: r.tier, currentPeriodEnd: r.currentPeriodEnd ?? null, updatedAt: r.updatedAt, lastOp: this.lastOps.get(username) ?? null } : null;
  }
  async rowSnapshot(table: SpendRowCredit["table"], id: string): Promise<SpendRowSnapshot | null> {
    return { paidUntil: null, lastOp: this.rowOps.get(`${table}:${id}`) ?? null };
  }
  async getOp(op: string) {
    return this.ops.get(op) ?? null;
  }
  async spentAmong(nullifiers: readonly string[]) {
    const out = new Set<string>();
    for (const n of nullifiers) if (await this.d.store.isSpent(n)) out.add(n);
    return out;
  }
  commit(c: SpendCommit): Promise<SpendCommitOutcome> {
    const run = this.chain.then(() => this.commitNow(c));
    this.chain = run.catch(() => {});
    return run;
  }
  private async commitNow(c: SpendCommit): Promise<SpendCommitOutcome> {
    if (this.ops.has(c.op)) return { ok: false, reason: "op-exists" };
    if (c.tier) {
      const s = await this.tierSnapshot(c.username);
      const e = c.tier.expect;
      const same = s === null || e === null ? s === e : s.tier === e.tier && s.currentPeriodEnd === e.currentPeriodEnd && s.updatedAt === e.updatedAt && s.lastOp === e.lastOp;
      if (!same) return { ok: false, reason: "race" };
    }
    const res = await this.d.store.spend(c.fresh, c.day);
    const won = c.fresh.filter((_, i) => res.outcomes[i] === "won").map((f) => f.nullifier);
    if (won.length !== c.fresh.length) {
      await this.d.store.unspend(won);
      if (res.outcomes.includes("spent")) return { ok: false, reason: "race", alarms: res.alarms };
      return { ok: false, reason: "exhausted", exhausted: c.fresh.filter((_, i) => res.outcomes[i] === "exhausted").map((f) => f.nullifier), alarms: res.alarms };
    }
    if (c.tier) {
      const prev = await this.d.tiers.get(c.username);
      await this.d.tiers.put({ ...(prev ?? {}), username: c.username, tier: c.tier.next.tier as "hobby" | "maker", currentPeriodEnd: c.tier.next.currentPeriodEnd, updatedAt: c.at });
      this.lastOps.set(c.username, c.op);
    }
    if (c.row) {
      if (!c.row.fallback || !(await c.row.fallback())) {
        await this.d.store.unspend(won);
        return { ok: false, reason: "race" };
      }
      this.rowOps.set(`${c.row.table}:${c.row.id}`, c.op);
    }
    // As the D1 batch: the counter as named, whatever the resource.
    if (c.meter) await this.d.meter.add(c.meter.account, c.meter.resource, c.meter.period, c.meter.amount, c.at);
    this.ops.set(c.op, { op: c.op, username: c.username, forWhat: c.forWhat, result: c.result, rightsRevision: c.rightsRevision, createdAt: c.at });
    return { ok: true, alarms: res.alarms };
  }
}

/** The stand-in for stores without the D1 transaction (tests), for a spend that credits a row only. */
export function standInRowTxn(store: BlindVoucherStorage): VoucherSpendTxnStorage {
  return standInTxn({ store } as VoucherRedeemDeps);
}

function standInTxn(deps: VoucherRedeemDeps): VoucherSpendTxnStorage {
  let t = standIns.get(deps.store);
  if (!t) standIns.set(deps.store, (t = new StandInSpendTxn(deps)));
  return t;
}

/** Parse and verify every voucher of a spend (no store access): the vouchers, or a refusal. */
function verifiedVouchers(deps: Pick<VoucherRedeemDeps, "keys" | "config">, raw: unknown[], now: number): Voucher[] | HandlerResponseWithHeaders {
  if (raw.length === 0) return refuse(400, "malformed");
  if (raw.length > deps.config.maxPerRequest) return refuse(400, "too-many", { max: deps.config.maxPerRequest });
  const out: Voucher[] = [];
  const seen = new Set<string>();
  for (const r of raw) {
    const v = parseVoucher(r);
    if (!v) return refuse(400, "malformed");
    const key = deps.keys.find((k) => k.pub.keyId === v.k && (k.acceptUntil === 0 || now < k.acceptUntil));
    if (!key || !verifyVoucher(key.pub, v)) return refuse(400, "bad-voucher", { nullifier: voucherNullifier(v) });
    const nf = voucherNullifier(v);
    if (seen.has(nf)) return refuse(400, "malformed");
    seen.add(nf);
    out.push(v);
  }
  return out;
}

/**
 * Spend exactly `units` blind vouchers for something `.com` sells outside plan time (a name change: nameChange.ts),
 * through the same nullifier store as `POST /api/vouchers/redeem`. All or nothing: a wrong count, a bad voucher or
 * one already spent spends none (the spent ones are listed, so the wallet can drop them). The caller puts them back
 * with {@link unspendVouchers} if what they paid for fails.
 */
export async function spendVouchersExactly(
  deps: Pick<VoucherRedeemDeps, "keys" | "config" | "store" | "now">,
  raw: unknown[],
  units: number,
): Promise<{ ok: true; nullifiers: string[] } | { ok: false; response: HandlerResponseWithHeaders }> {
  const now = (deps.now ?? Date.now)();
  if (raw.length !== units) return { ok: false, response: refuse(400, "wrong-amount", { units }) };
  const vouchers = verifiedVouchers(deps, raw, now);
  if (!Array.isArray(vouchers)) return { ok: false, response: vouchers };
  const items = vouchers.map((v) => ({ nullifier: voucherNullifier(v), keyId: v.k }));
  const res = await deps.store.spend(items, utcDay(now));
  const { fresh, spent, exhausted } = splitSpend(items, res.outcomes);
  if (noteSpend(res)) {
    await deps.store.unspend(fresh);
    return { ok: false, response: exhaustedRefusal(exhausted) };
  }
  if (spent.length > 0) {
    await deps.store.unspend(fresh);
    return { ok: false, response: refuse(409, "voucher-spent", { spent }) };
  }
  return { ok: true, nullifiers: fresh };
}

/**
 * Exactly `units` valid blind vouchers, checked and NOT spent: their nullifiers for a store that spends them in the
 * same batch as what they pay for (the rename, D1NameChangeStorage). Spent ones are found by that batch.
 */
export function verifyVouchersExactly(
  deps: Pick<VoucherRedeemDeps, "keys" | "config" | "now">,
  raw: unknown[],
  units: number,
): { ok: true; day: string; items: Array<{ nullifier: string; keyId: string }> } | { ok: false; response: HandlerResponseWithHeaders } {
  const now = (deps.now ?? Date.now)();
  if (raw.length !== units) return { ok: false, response: refuse(400, "wrong-amount", { units }) };
  const vouchers = verifiedVouchers(deps, raw, now);
  if (!Array.isArray(vouchers)) return { ok: false, response: vouchers };
  return { ok: true, day: utcDay(now), items: vouchers.map((v) => ({ nullifier: voucherNullifier(v), keyId: v.k })) };
}

/** The refusals of a spend, for a caller that commits the spend itself (the rename's batch). */
export function voucherSpendRefusal(code: "voucher-spent" | "exhausted", spent: string[] = []): HandlerResponseWithHeaders {
  return code === "voucher-spent" ? refuse(409, "voucher-spent", { spent }) : exhaustedRefusal(spent);
}

/** Put back vouchers {@link spendVouchersExactly} spent, when what they paid for failed. */
export async function unspendVouchers(store: Pick<BlindVoucherStorage, "unspend">, nullifiers: string[]): Promise<void> {
  if (nullifiers.length > 0) await store.unspend(nullifiers);
}

/**
 * The org form of `POST /api/vouchers/redeem` (docs/plans-and-backup-offer.md "As built"):
 * `{v: 1, org: <orgId>, for: "business", seats, vouchers}` buys Business time for `seats` paid seats (orgPlan.ts);
 * `{v: 1, org, for: "overage", vouchers}` buys one egress block for the org's pooled allowance. Same privacy as the
 * account form: no credential, nothing about the caller stored, reachable through the OHTTP relay.
 */
async function handleOrgVoucherRedeem(deps: VoucherRedeemDeps, body: Record<string, unknown>): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const cfg = deps.config;
  if (!deps.orgs) return refuse(404, "org-not-found");
  if (body.v !== 1 || typeof body.org !== "string" || !Array.isArray(body.vouchers) || "username" in body) return refuse(400, "malformed");
  const what = body.for;
  if (what !== "business" && what !== "overage" && what !== "texts") return refuse(400, "malformed");
  if (what === "texts" && !deps.textsPerVoucher) return refuse(404, "texts-off");
  const vouchers = verifiedVouchers(deps, body.vouchers, now);
  if (!Array.isArray(vouchers)) return vouchers;
  const orgDeps: OrgDeps = { ...deps.orgs, payments: cfg, now: () => now };
  const prior = await priorRowSpend(deps.spends ?? standInTxn(deps), body.op, `org:${body.org}`, `org-${what}`);
  if (prior) return prior;
  // Texts are prepaid like an overage block: no seat count, and they never move the paid end.
  const check = await checkOrgSpend(orgDeps, body.org, what === "texts" ? "overage" : what, body.seats, now);
  if (!check.ok) return refuse(check.status, check.code as VoucherRefusal, check.extra ?? {});
  if (what === "overage" && vouchers.length !== cfg.overage.blockUnits) return refuse(400, "overage-block-size", { units: cfg.overage.blockUnits });

  if (body.op !== undefined && (typeof body.op !== "string" || !OP_RE.test(body.op))) return refuse(400, "malformed");
  const op = (body.op as string | undefined) ?? randomOp();
  const items = vouchers.map((v) => ({ nullifier: voucherNullifier(v), keyId: v.k }));
  const orgId = body.org as string;
  const seats = body.seats as number;
  const rightsRevision = deps.rights ? await activeRightsPolicy(deps.rights, now).then((a) => (a.ok ? a.active.revision : null)) : null;
  // One D1 batch: the nullifiers, the org's paid end (compare-and-set, 0180) or its egress top-up, and the reply.
  return durableRowSpend(deps.spends ?? standInTxn(deps), { op, owner: `org:${orgId}`, forWhat: `org-${what}`, items, now, rightsRevision }, async (fresh, spent) => {
    if (what === "overage") {
      if (spent.length > 0) return refuse(409, "voucher-spent", { spent });
      const account = check.org.name;
      const amount = cfg.overage.blockGb * GB;
      const topUpBytes = (await egressTopUpBytes({ meter: deps.meter, tiers: deps.tiers, now: () => now }, account)) + amount;
      return {
        reply: { ok: true, for: what, credited: fresh.length, spent, topUpBytes },
        meter: { account, resource: "egress-topup", period: meterPeriodKey(METER_RESOURCES["egress-topup"].period, now), amount },
      };
    }
    if (what === "texts") {
      const texts = fresh.length * deps.textsPerVoucher!;
      const k = orgTextsKey(orgId);
      return {
        reply: { ok: true, for: what, credited: fresh.length, spent, texts },
        meter: { account: k.account, resource: k.bought, period: k.period, amount: texts },
        after: () => deps.orgs!.orgs.appendLog(orgId, "plan-spend", "0".repeat(64), now).then(() => {}),
      };
    }
    const org = await deps.orgs!.orgs.getOrg(orgId);
    if (!org) return refuse(404, "org-not-found");
    const terms = orgTermsOf(cfg, org);
    const paidUntil = orgPaidUntilAfterSpend(cfg, terms, seats, fresh.length, now);
    const st = orgPlanState(cfg, { ...terms, paidSeats: seats, paidUntil }, now);
    const plan = { planTier: "business", seatLimit: org.seatLimit, paidUntil, paidSeats: seats, ...(org.trialEndsAt == null ? { trialEndsAt: terms.trialEndsAt } : {}) };
    return {
      reply: { ok: true, for: what, credited: fresh.length, spent, seats, paidUntil: st.paidUntil, status: st.status },
      row: {
        table: "orgs",
        id: orgId,
        expectPaidUntil: org.paidUntil ?? null,
        set: { plan_tier: "business", seat_limit: org.seatLimit, paid_until: paidUntil },
        orgTerms: { paidSeats: seats, trialEndsAt: org.trialEndsAt == null ? terms.trialEndsAt : null },
        fallback: () => deps.orgs!.orgs.setPlanIf(orgId, plan, org.paidUntil ?? null),
      },
      after: () => deps.orgs!.orgs.appendLog(orgId, "plan-spend", "0".repeat(64), now).then(() => {}),
    };
  });
}

/**
 * `POST /api/vouchers/exchange` (public, OHTTP-shaped): `{v: 1, k, vouchers, blinded}` with as many blinded requests
 * as vouchers → `{k, sigs}`. Spends the vouchers and blind-signs fresh ones, all or nothing. An org wallet uses it
 * after its key rotates, so an admin who left can't spend vouchers they could read. Nothing is stored but the
 * nullifiers, as for any spend.
 */
export async function handleVoucherExchange(
  deps: Pick<VoucherRedeemDeps, "keys" | "config" | "store" | "now"> & { supply: VoucherSupplyStorage },
  body: unknown,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || body.v !== 1 || typeof body.k !== "string" || !Array.isArray(body.vouchers) || !Array.isArray(body.blinded)) return refuse(400, "malformed");
  if (body.blinded.length !== body.vouchers.length) return refuse(400, "malformed");
  if (!body.blinded.every((b): b is string => typeof b === "string" && b.length > 0 && b.length <= 2048 && /^[A-Za-z0-9+/]+={0,2}$/.test(b))) return refuse(400, "malformed");
  if (new Set(body.blinded).size !== body.blinded.length) return refuse(400, "malformed");
  const key = deps.keys.find((x) => x.pub.keyId === body.k && (x.issueUntil === 0 || now < x.issueUntil));
  if (!key) return refuse(409, "no-key");
  const vouchers = verifiedVouchers(deps, body.vouchers, now);
  if (!Array.isArray(vouchers)) return vouchers;
  const sigs: string[] = [];
  for (const b of body.blinded as string[]) {
    try {
      sigs.push(signBlindedVoucher(key.sk, b));
    } catch {
      return refuse(400, "malformed");
    }
  }
  const items = vouchers.map((v) => ({ nullifier: voucherNullifier(v), keyId: v.k }));
  const res = await deps.store.spend(items, utcDay(now));
  const { fresh, spent, exhausted } = splitSpend(items, res.outcomes);
  if (noteSpend(res)) {
    await deps.store.unspend(fresh);
    return exhaustedRefusal(exhausted);
  }
  if (spent.length > 0) {
    await deps.store.unspend(fresh);
    return refuse(409, "voucher-spent", { spent });
  }
  if (!(await deps.supply.addSigned(key.pub.keyId, "voucher", sigs.length))) {
    await deps.store.unspend(fresh);
    return refuse(409, "no-key");
  }
  return ok({ k: key.pub.keyId, sigs }, { "cache-control": "no-store" });
}

// ── the sealed wallet ──────────────────────────────────────────────────────

/** `GET /api/accounts/<u>/voucher-wallet`: the sealed blob (read token of a device of the account), or 404. */
export async function handleVoucherWalletGet(
  deps: { store: Pick<BlindVoucherStorage, "getWallet">; readTokens: AccountReadTokenDeps },
  username: string,
  authorization: string | null,
): Promise<HandlerResponseWithHeaders> {
  const u = username.toLowerCase();
  const read = await requireAccountRead(deps.readTokens, u, authorization, ACCOUNT_KEY_HOLDERS_ONLY);
  if (!read.ok) return read.response;
  const s = await deps.store.getWallet(u);
  if (!s) return { ...refuse(404, "not-found"), headers: { ...ACCOUNT_READ_HEADERS } };
  return { status: 200, body: JSON.parse(s.blob) as unknown, headers: { ...ACCOUNT_READ_HEADERS } };
}

/**
 * `PUT /api/accounts/<u>/voucher-wallet` `{version, nonce, ct}` from a device of the account (device headers):
 * version = stored + 1, else 409 `version-conflict` with the stored blob to merge. `.com` checks only the shape.
 */
export async function handleVoucherWalletPut(
  deps: {
    store: Pick<BlindVoucherStorage, "getWallet" | "putWallet">;
    directory: Pick<AccountDirectoryDeps, "identities" | "nonces" | "now" | "freshnessMs">;
    now?: () => number;
  },
  username: string,
  auth: DirectoryAuthorization | undefined,
  bodyText: string,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const u = username.toLowerCase();
  if (bodyText.length > VOUCHER_WALLET_MAX_BODY) return refuse(413, "too-large");
  const caller = await authorizeActiveDevice(deps.directory, auth, { accountId: u, method: "PUT", path: `/api/accounts/${u}/voucher-wallet` });
  if (!caller) return refuse(403, "forbidden");
  let s: unknown;
  try {
    s = JSON.parse(bodyText);
  } catch {
    return refuse(400, "malformed");
  }
  if (
    !isObj(s) ||
    Object.keys(s).length !== 3 ||
    !Number.isSafeInteger(s.version) ||
    (s.version as number) < 1 ||
    typeof s.nonce !== "string" ||
    !/^[0-9a-f]{24}$/.test(s.nonce) ||
    typeof s.ct !== "string" ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(s.ct) ||
    s.ct.length % 4 !== 0
  ) {
    return refuse(400, "malformed");
  }
  const blob = JSON.stringify({ ct: s.ct, nonce: s.nonce, version: s.version });
  if (!(await deps.store.putWallet(u, s.version as number, blob, now))) {
    const cur = await deps.store.getWallet(u);
    return refuse(409, "version-conflict", { wallet: cur ? JSON.parse(cur.blob) : null });
  }
  return ok({ ok: true, version: s.version });
}
