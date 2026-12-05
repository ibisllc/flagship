// Paid name change — move an account to a new name
// (docs/naming-recovery-and-name-change.md §5–6, decisions of 2026-10-09).
//
//   POST /api/account/name-change/quote   PUBLIC — can this account move to that
//                                          name, and what does it cost?
//   POST /api/account/name-change         the rename itself
//
// The free #93 rename was exploited to squat a reserved name (removed
// 2026-10-08). This endpoint is where squatting will be attempted next, so it
// enforces every item of the §5 ship-blocker checklist:
//   1. a single-use entitlement (voucher), consumed atomically before the
//      rename and put back if the rename fails — two requests with one code
//      yield exactly one rename;
//   2. `validateUserLabel` on the new name (grammar + reserved list);
//   3. a name currently offered to someone at sign-up is refused;
//   4. during the dibs window a name whose `<name>.com` is registered needs a
//      verified dibs claim by THIS account and a $20 dibs voucher;
//   5. a per-account rate limit, keyed by the stable AID and enforced in
//      storage (the edge RATE_LIMITER is only advisory);
//   6. every account field is carried to the new row (storage copies the whole
//      usernames row and moves every account table in one transaction);
//   7. the dead #93 route stays dead — this is a separate route.
//
// The envelope (`flagship/name-change/v1|aid|old|new|issuedAt`) is signed under
// the account's admin authority (admin root when pinned, else the IRK) and is
// bound to the stable AID, so it can't be replayed against another account.
//
// Paid with a single-use code (`voucherCode`, minted by an admin: voucher.ts), or with blind $1 vouchers
// (`vouchers`: `priceUsd / unitUsd` of them, 10 for a name change, 20 for a dibs claim) through the same
// nullifier store as `POST /api/vouchers/redeem` (blindVouchers.ts spendVouchersExactly). The vouchers were bought
// and unblinded without `.com` learning who bought them; spending them here tells `.com` only what the rename itself
// does (this account changed its name and paid). Either payment is taken atomically and put back if the rename fails.
//
// Crash-safe payment (0.5 runbook §10): on a store whose rename takes the payment into its own batch
// (`paymentInBatch`, D1), nothing is taken before the rename. The vouchers are only checked here; their nullifiers
// (under the supply ceiling), the grant (still unredeemed, then deleted), the code (redeemed by the new name) and the
// operation's reply go into the rename's one D1 batch, so a crash anywhere leaves either the paid rename or nothing.
// A rolled-back batch is classified after the fact (a spent nullifier → `voucher-spent`, the grant gone →
// `grant-used`, the code taken → `code-used`). A retry with the same `op` (32 hex) after a lost reply gets the stored
// reply and pays nothing more. Other stores keep the pay-then-rename-then-refund flow.
//
// The names registry (migration 0127) moves in the rename's own batch (names.ts renameOwnerStatements): the new
// name is claimed under its look-alike key and the old one is held for 30 days, redirecting to the new name. A
// first rename within the sign-up window (`SIGNUP_RENAME_WINDOW_MS` of the account's claim) releases the old name at
// once instead: it is the random name `.com` suggested at sign-up, which only its owner has seen (the rename is
// held as usual once the account has a live server, whose names were public), and the apps' "Choose your own account
// name" runs this rename straight after creating the account.
//
// An account with servers moves them in the same batch (`<server>.<old>` → `<server>.<new>`; each box follows on the
// owner's signed order, naming doc §5 "Re-home as built"); its quantum-safe chains are carried by the renaming device.

import { verifyNameChange, voiciNameProblem, type CommandReplayStore, type NameChange, type PaymentsConfig } from "@flagship/protocol";
import type { AuthStateStorage } from "@flagship/storage";
import { comAccountCommandState } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import type {
  VoucherSpendTxnStorage,
  RenamePayment,
  AuditEventStorage,
  BlindVoucherStorage,
  NameRegistryStorage,
  DeviceCapabilityGrantStorage,
  NameChangeStorage,
  NameDibsClaimStorage,
  ServerStorage,
  UsernameAliasStorage,
  UsernameOfferStorage,
  UsernameStorage,
  VoucherStorage,
} from "@flagship/storage";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { HEX64, HEX128, equalHex, hexToBytes } from "./hex.js";
import { validateUserLabel } from "./labels.js";
import { spendVouchersExactly, unspendVouchers, verifyVouchersExactly, voucherSpendRefusal, type VoucherSigningKey } from "./blindVouchers.js";
import { checkNameGrant, returnNameGrant, spendNameGrant, takeNameGrant } from "./nameGrant.js";
import { DIBS_CLAIM_PRICE_USD, dibsWindowState, dotComHold, type DibsFetch, type DibsWindow } from "./nameDibs.js";
import { OFFER_TTL_MS } from "./usernameClaim.js";
import { checkNameVoucher, consumeNameVoucher, NAME_CHANGE_PRICE_USD, releaseNameVoucher } from "./voucher.js";
import { forbidden, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

/** One rename per account per this window. */
export const NAME_CHANGE_COOLDOWN_MS = 30 * 24 * 60 * 60_000;

/** A first rename this soon after the account's claim releases the suggested name at once (see the header). The same
 *  hour the suggestion was reserved for this sign-up (OFFER_TTL_MS); a store purchase sheet fits well inside it. */
export const SIGNUP_RENAME_WINDOW_MS = OFFER_TTL_MS;

/** The blind-voucher rail: the keys and payment numbers of `/api/vouchers/*`, and its nullifier store. */
export interface NameChangeBlindVouchers {
  keys: VoucherSigningKey[];
  config: PaymentsConfig;
  store: BlindVoucherStorage;
}

export interface NameChangeDeps {
  /** The accounts' authorization state and `.com`'s execute-once store, for the command form (0.5 accounts). */
  authState?: { store: AuthStateStorage; replay: (accountId: string) => CommandReplayStore };
  /** After a committed rename: drops what lives outside D1 under the old name (the voi.ci page's R2 index). */
  afterRename?: (oldUsername: string, newUsername: string) => Promise<void>;
  usernames: UsernameStorage;
  nameChanges: NameChangeStorage;
  vouchers: VoucherStorage;
  claims: NameDibsClaimStorage;
  servers: ServerStorage;
  offers?: UsernameOfferStorage;
  aliases?: UsernameAliasStorage;
  /** The names registry: the new name must be free of look-alikes, as at sign-up. */
  names?: Pick<NameRegistryStorage, "isTaken">;
  /** Present when blind vouchers may pay (`vouchers` in the body). */
  blind?: NameChangeBlindVouchers;
  /** The spends' operation rows (0177): a retried rename's stored reply. */
  spendOps?: Pick<VoucherSpendTxnStorage, "getOp">;
  grants?: DeviceCapabilityGrantStorage;
  auditEvents?: AuditEventStorage;
  window: DibsWindow;
  fetch: DibsFetch;
  now?: () => number;
  freshnessMs?: number;
  /** The data apex the account's servers live under; the rename moves them to the new name. */
  apex?: string;
}

type Kind = "name-change" | "dibs-claim";

interface Assessment {
  ok: true;
  kind: Kind;
  priceUsd: number;
}
/** `code` is the machine reason the apps turn into a sentence; `reason` stays the English for logs and old builds. */
type Refusal = { ok: false; status: number; reason: string; code: string; extra?: Record<string, unknown> };

function refusalBody(r: { reason: string; code: string; extra?: Record<string, unknown> }) {
  return { error: r.reason, code: r.code, ...(r.extra ?? {}) };
}

function nowOf(deps: { now?: () => number }): number {
  return (deps.now ?? (() => Date.now()))();
}

/**
 * Everything about the target name that doesn't depend on the signature: is
 * it a valid, free, unreserved name — and if it's held for a .com holder, is
 * this account the verified holder? Shared by the quote and the rename.
 */
async function assessName(
  deps: NameChangeDeps,
  oldUsername: string,
  rawNew: string,
  opts: { liftDibs?: boolean } = {},
): Promise<Assessment | Refusal> {
  // The sign-up format (docs/voici-namespace-spec.md D12) and the account-label grammar + reserved list.
  const problem = voiciNameProblem(String(rawNew));
  if (problem) return { ok: false, status: 400, reason: "not a valid username", code: "invalid", extra: { problem } };
  const label = validateUserLabel(rawNew);
  if (!label.ok) return { ok: false, status: 400, reason: label.reason, code: "invalid" };
  const name = label.label;
  const taken: Refusal = { ok: false, status: 409, reason: "that name is taken", code: "taken" };
  if (name === oldUsername) return { ok: false, status: 409, reason: "that is already your name", code: "same-name" };
  if (await deps.usernames.get(name)) return taken;
  if (deps.aliases && (await deps.aliases.isConsumed(name))) return taken;
  // Taken or too similar to a live name (D8, D9). The account's own current name doesn't count: it is held or
  // released in the rename's batch, which then decides (a held own name still blocks its look-alikes).
  if (deps.names && (await deps.names.isTaken(name)) && voiciKey(name) !== voiciKey(oldUsername)) return taken;
  if (deps.offers && (await deps.offers.isOffered(name, nowOf(deps) - OFFER_TTL_MS))) {
    return { ok: false, status: 409, reason: "that name was just offered to someone signing up — try again later", code: "offered" };
  }
  // A name grant from the owner (nameGrant.ts) lifts only this hold, for only its own name.
  const hold = opts.liftDibs ? null : await dotComHold(deps, name);
  if (hold) {
    const winner = await deps.claims.winner(name);
    if (!winner || winner.username !== oldUsername) {
      // `domain` is the .com that holds the name (maybe the de-hyphenated one); `checked: false` says its lookup
      // failed and the name is held only until it answers. Old store builds read code + heldUntil only.
      return {
        ok: false,
        status: 409,
        reason: hold.checked
          ? `${name} is held for whoever controls ${hold.domain} until the dibs window closes — prove you own it when you create your account`
          : `couldn't check ${hold.domain} just now, so ${name} is held — try again in a minute`,
        code: "dibs-held",
        extra: { heldUntil: dibsWindowState(deps.window, nowOf(deps)).end, domain: hold.domain, ...(hold.checked ? {} : { checked: false }) },
      };
    }
    if (winner.consumedAt !== undefined) return { ok: false, status: 409, reason: "this dibs claim was already used", code: "dibs-used" };
    return { ok: true, kind: "dibs-claim", priceUsd: DIBS_CLAIM_PRICE_USD };
  }
  return { ok: true, kind: "name-change", priceUsd: NAME_CHANGE_PRICE_USD };
}

function voiciKey(n: string): string {
  return n.toLowerCase().replace(/-/g, "").replace(/0/g, "o").replace(/1/g, "l");
}

/** Blind $1 vouchers that pay `priceUsd` (null when the rail is off). */
function unitsFor(deps: NameChangeDeps, priceUsd: number): number | null {
  if (!deps.blind || deps.blind.keys.length === 0) return null;
  return Math.ceil(priceUsd / deps.blind.config.unitUsd);
}

/** `POST /api/account/name-change/quote` — `{ username, newUsername }` →
 *  `{ available, kind, priceUsd }` or `{ available:false, reason }`. Public:
 *  it reveals only what the public username lookup and DNS already do.
 *
 *  Without `username` it is the choose-name screen's precheck, asked as the
 *  person types before any account exists: the same answer about the name
 *  itself (format, taken, offered, the dibs hold, a name grant), without the
 *  account's own checks (same name). */
export async function handleNameChangeQuote(
  deps: NameChangeDeps,
  body: { username?: unknown; newUsername?: unknown; nameGrant?: unknown } | undefined,
): Promise<HandlerResponseWithHeaders> {
  const precheck = body !== undefined && body !== null && body.username === undefined;
  if ((!precheck && typeof body?.username !== "string") || typeof body?.newUsername !== "string") {
    return malformed("username and newUsername are required");
  }
  const old = precheck ? "" : String(body.username).toLowerCase();
  if (!precheck && !(await deps.usernames.get(old))) return notFound("unknown account");
  // A grant is checked, never taken, here.
  let grantPaid = false;
  if (body.nameGrant !== undefined) {
    const g = await checkNameGrant({ vouchers: deps.vouchers, now: deps.now }, body.newUsername.toLowerCase(), body.nameGrant);
    if (!g.ok) return ok({ available: false, reason: g.reason, code: g.code });
    grantPaid = g.paid;
  }
  const a = await assessName(deps, old, body.newUsername, { liftDibs: body.nameGrant !== undefined });
  if (!a.ok) return ok({ available: false, reason: a.reason, code: a.code, ...(a.extra ?? {}) });
  if (grantPaid) return ok({ available: true, kind: a.kind, priceUsd: 0, paid: true });
  const units = unitsFor(deps, a.priceUsd);
  return ok({ available: true, kind: a.kind, priceUsd: a.priceUsd, ...(units !== null ? { units } : {}) });
}

interface NameChangeBody {
  request?: Partial<NameChange>;
  signature?: unknown;
  /** A single-use name-change (or dibs-claim) code. */
  voucherCode?: unknown;
  /** Or blind $1 vouchers, exactly the price's worth. */
  vouchers?: unknown;
  /** The owner's grant for exactly this name (nameGrant.ts): lifts its dibs hold; a free one also pays. */
  nameGrant?: unknown;
  /** 32 hex naming this rename: a retry after a lost reply gets the stored reply (crash-safe payment). */
  op?: unknown;
  /** A 0.5 account: a `com.account-rename` command (pq-suites.md §29.5) by a credential of its state, in place of
   *  `request` + `signature`. */
  command?: unknown;
}

const OP_RE = /^[0-9a-f]{32}$/;

function randomOp(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
const NAME_CHANGE_OP = "name-change";

/** `POST /api/account/name-change` — the rename. */
export async function handleNameChange(
  deps: NameChangeDeps,
  body: NameChangeBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  if (body && typeof body === "object" && "command" in body) return handleNameChangeCommand(deps, body);
  const now = nowOf(deps);
  const r = body?.request;
  if (
    !r ||
    typeof r.aidPubHex !== "string" ||
    !HEX64.test(r.aidPubHex) ||
    typeof r.oldUsername !== "string" ||
    typeof r.newUsername !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed name change");
  }
  if (body.op !== undefined && (typeof body.op !== "string" || !OP_RE.test(body.op))) return malformed("malformed name change");
  const op = (body.op as string | undefined) ?? null;
  // A retry of a rename that committed: its stored reply (the account has its new name by now).
  if (op && deps.spendOps) {
    const prior = await deps.spendOps.getOp(op);
    if (prior) {
      return prior.forWhat === NAME_CHANGE_OP && prior.username === r.newUsername.toLowerCase()
        ? (JSON.parse(prior.result) as { status: number; body: unknown })
        : { status: 409, body: { error: "this operation id was used for something else", code: "op-mismatch" } };
    }
  }
  const code = typeof body.voucherCode === "string" && body.voucherCode.trim() !== "" ? body.voucherCode : null;
  const blindVouchers = Array.isArray(body.vouchers) ? body.vouchers : null;
  const hasGrant = body.nameGrant !== undefined && body.nameGrant !== null;
  // At most one way to pay (none only with a grant that pays; checked below).
  if (code !== null && blindVouchers !== null) return malformed("malformed name change");
  if (code === null && blindVouchers === null && !hasGrant) return malformed("malformed name change");
  if (Math.abs(now - r.issuedAt) > (deps.freshnessMs ?? 5 * 60_000)) return forbidden("stale request");

  const oldUsername = r.oldUsername.toLowerCase();
  const userRec = await deps.usernames.get(oldUsername);
  if (!userRec) return notFound("unknown account");
  if (userRec.isDemo || userRec.accountType === "demo") return { status: 403, body: { error: "a demo account can't change its name", code: "demo" } };
  if (!userRec.aidPubHex || !equalHex(userRec.aidPubHex, r.aidPubHex)) {
    return forbidden("the request isn't bound to this account");
  }

  const claim: NameChange = {
    aidPubHex: r.aidPubHex.toLowerCase(),
    oldUsername: r.oldUsername,
    newUsername: r.newUsername,
    issuedAt: r.issuedAt,
  };
  const sig = hexToBytes(body.signature);
  const authz = await authorizeSensitiveComOp(
    { grants: deps.grants, now: deps.now },
    { username: oldUsername, userRec, verifyWith: (pub) => verifyNameChange(claim, sig, hexToBytes(pub)) },
  );
  if (!authz.ok) return forbidden("invalid signature");

  return renameAfterAuth(deps, { body, claim, oldUsername, userRec, code, blindVouchers, hasGrant, op, now, signatureHex: body.signature.toLowerCase() });
}

/**
 * The 0.5 form: `{ command, voucherCode | vouchers | nameGrant, op? }`. The command (`com.account-rename`, sensitive,
 * permission `order:lifecycle`) goes through `.com`'s command gate against the account's authorization state, so a
 * browser credential renames its account without any account key (Q01 P14). Payment rides beside the command as in
 * the signed-request form; `op` keeps a paid retry from paying twice.
 */
async function handleNameChangeCommand(deps: NameChangeDeps, body: NameChangeBody): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const command = body.command as { op?: unknown; payload?: { from?: unknown; to?: unknown } } | null;
  if (!command || typeof command !== "object" || command.op !== "com.account-rename") {
    return { status: 400, body: { error: "unsupported-version", code: "unsupported-version", got: String((command as { op?: unknown } | null)?.op) } };
  }
  const from = command.payload?.from;
  const to = command.payload?.to;
  if (typeof from !== "string" || typeof to !== "string") return malformed("malformed name change");
  if (body.op !== undefined && (typeof body.op !== "string" || !OP_RE.test(body.op))) return malformed("malformed name change");
  const op = (body.op as string | undefined) ?? null;
  if (op && deps.spendOps) {
    const prior = await deps.spendOps.getOp(op);
    if (prior) {
      return prior.forWhat === NAME_CHANGE_OP && prior.username === to.toLowerCase()
        ? (JSON.parse(prior.result) as { status: number; body: unknown })
        : { status: 409, body: { error: "this operation id was used for something else", code: "op-mismatch" } };
    }
  }
  const code = typeof body.voucherCode === "string" && body.voucherCode.trim() !== "" ? body.voucherCode : null;
  const blindVouchers = Array.isArray(body.vouchers) ? body.vouchers : null;
  const hasGrant = body.nameGrant !== undefined && body.nameGrant !== null;
  if (code !== null && blindVouchers !== null) return malformed("malformed name change");
  if (code === null && blindVouchers === null && !hasGrant) return malformed("malformed name change");
  if (!deps.authState) return { status: 503, body: { error: "authorization state isn't configured" } };

  // The account is the command's accountId (a rename keeps it), so a retry after the rename finds its stored reply.
  const accountId = (command as { accountId?: unknown }).accountId;
  if (typeof accountId !== "string" || !/^[0-9a-f]{32}$/.test(accountId)) return { status: 400, body: { error: "bad-encoding", code: "bad-encoding" } };
  const replay = deps.authState.replay;
  const store = deps.authState.store;
  const state = await comAccountCommandState({ store, replay, now: () => now }, accountId);
  let reply: HandlerResponseWithHeaders | null = null;
  const r = await submitComCommand({ store: replay, now: () => now }, state, command, async (cmd) => {
    const oldUsername = from.toLowerCase();
    const userRec = await deps.usernames.get(oldUsername);
    if (!userRec || (await store.accountIdFor(oldUsername)) !== accountId) {
      reply = forbidden("the request isn't bound to this account");
    } else if (userRec.isDemo || userRec.accountType === "demo") {
      reply = { status: 403, body: { error: "a demo account can't change its name", code: "demo" } };
    } else {
      const claim: NameChange = { aidPubHex: (userRec.aidPubHex ?? userRec.irkPubHex).toLowerCase(), oldUsername: from, newUsername: to, issuedAt: cmd.issuedAt };
      reply = await renameAfterAuth(deps, { body, claim, oldUsername, userRec, code, blindVouchers, hasGrant, op, now, signatureHex: (cmd.sig?.ed ?? "").toLowerCase() });
    }
    return { status: reply.status, body: reply.body };
  });
  if (!r.ok) {
    const status = r.code === "auth-state-unknown" ? 404 : r.code === "bad-encoding" || r.code === "unsupported-version" ? 400 : r.code === "nonce-store-failed" ? 503 : 403;
    return { status, body: { error: r.code, code: r.code, ...(r.got !== undefined ? { got: r.got } : {}) } };
  }
  if (reply) return reply;
  const prior = r.outcome as { status: number; body: unknown } | undefined;
  return prior ? { status: prior.status, body: prior.body } : { status: 409, body: { error: "in-progress", code: "in-progress" } };
}

interface AuthorizedRename {
  body: NameChangeBody;
  claim: NameChange;
  oldUsername: string;
  userRec: { claimedAt: number };
  code: string | null;
  blindVouchers: unknown[] | null;
  hasGrant: boolean;
  op: string | null;
  now: number;
  /** Kept with the rename history (the signed request's signature, or the command's Ed25519 half). */
  signatureHex: string;
}

/** Everything after the signer was authorized: cooldown, grant, name checks, payment, the rename, its reply. */
async function renameAfterAuth(deps: NameChangeDeps, x: AuthorizedRename): Promise<HandlerResponseWithHeaders> {
  const { body, claim, oldUsername, userRec, code, blindVouchers, hasGrant, op, now } = x;
  if ((await deps.nameChanges.countSince(claim.aidPubHex, now - NAME_CHANGE_COOLDOWN_MS)) > 0) {
    return { status: 429, body: { error: "you can change your name once every 30 days", code: "cooldown" } };
  }

  const newUsername = claim.newUsername.toLowerCase();
  const grantDeps = { vouchers: deps.vouchers, now: () => now };
  let grant: { codeHash: string; paid: boolean } | null = null;
  if (hasGrant) {
    const g = await checkNameGrant(grantDeps, newUsername, body.nameGrant);
    if (!g.ok) return { status: g.status, body: { error: g.reason, code: g.code } };
    grant = g;
    if (!g.paid && code === null && blindVouchers === null) return { status: 402, body: { error: "this name still needs paying for", code: "payment-required" } };
  }
  const a = await assessName(deps, oldUsername, claim.newUsername, { liftDibs: grant !== null });
  if (!a.ok) return { status: a.status, body: refusalBody(a) };
  const firstRename = (await deps.nameChanges.countSince(claim.aidPubHex, 0)) === 0;
  // A server's names were public (DNS, certificates), so the old name is held as usual once one is live.
  const hasServers = (await deps.servers.listForUser(oldUsername)).some((x) => !x.revokedAt);
  const signupRename = !hasServers && firstRename && now - userRec.claimedAt >= 0 && now - userRec.claimedAt <= SIGNUP_RENAME_WINDOW_MS;

  if (deps.nameChanges.paymentInBatch) {
    return renamePaidInBatch(deps, { claim, signatureHex: x.signatureHex, oldUsername, newUsername, now, signupRename, kind: a.kind, priceUsd: a.priceUsd, grant, code, blindVouchers, op });
  }

  // (1) Pay, then rename; refund if the rename fails. Both spends are atomic,
  // so of two racing requests with one payment only one reaches the rename.
  const refunds: Array<() => Promise<void>> = [];
  const refund = async () => {
    for (const f of refunds) await f();
  };
  if (grant) {
    const g = grant;
    if (!(await takeNameGrant(grantDeps, g.codeHash))) return { status: 402, body: { error: "this link was already used", code: "grant-used" } };
    refunds.push(() => returnNameGrant(grantDeps, g.codeHash));
  }
  if (grant?.paid) {
    // The grant pays for the rename; a code or vouchers sent with it are not taken.
  } else if (code !== null) {
    const paid = await consumeNameVoucher(deps, { code, kind: a.kind, username: oldUsername });
    if (!paid.ok) {
      await refund();
      return { status: 402, body: { error: paid.reason, code: paid.code } };
    }
    // The voucher row's redeemed_by is untouched by the rename only when the
    // rename rolled back — which is exactly when we release it.
    refunds.push(() => releaseNameVoucher(deps, { codeHash: paid.codeHash, username: oldUsername }));
  } else {
    const units = unitsFor(deps, a.priceUsd);
    if (units === null || !deps.blind) {
      await refund();
      return { status: 402, body: { error: "vouchers aren't accepted here", code: "vouchers-off" } };
    }
    const spent = await spendVouchersExactly({ ...deps.blind, now: () => now }, blindVouchers!, units);
    if (!spent.ok) {
      await refund();
      return spent.response;
    }
    const store = deps.blind.store;
    refunds.push(() => unspendVouchers(store, spent.nullifiers));
  }

  let renamed: { ok: true } | { ok: false; reason: string };
  try {
    renamed = await deps.nameChanges.renameAccount({
      aidPubHex: claim.aidPubHex,
      oldUsername,
      newUsername,
      at: now,
      oldNameHoldMs: signupRename ? 0 : undefined,
      ...(deps.apex ? { serverApex: deps.apex } : {}),
      // Kept so the account's servers and its other devices can follow the rename on the owner's own word.
      requestJson: JSON.stringify(claim),
      signatureHex: x.signatureHex,
    });
  } catch (e) {
    await refund();
    throw e;
  }
  if (!renamed.ok) {
    await refund();
    return renameRefusal(renamed.reason);
  }
  if (grant) await spendNameGrant(grantDeps, grant.codeHash);
  await afterCommittedRename(deps, { oldUsername, newUsername, kind: a.kind, now });
  const history = await deps.nameChanges.history(claim.aidPubHex);
  return ok(renameReply({ oldUsername, newUsername, kind: a.kind, signupRename, previous: history.map((h) => h.oldUsername) }));
}

function renameReply(x: { oldUsername: string; newUsername: string; kind: Kind; signupRename: boolean; previous: string[] }) {
  return {
    ok: true,
    oldUsername: x.oldUsername,
    newUsername: x.newUsername,
    kind: x.kind,
    /** True when the old name was released at once (a sign-up rename), false when it is held for 30 days. */
    oldNameReleased: x.signupRename,
    /** Every name this account has had, oldest first — private-profile blobs
     *  are bound to the account id at write time. */
    previousUsernames: [...new Set(x.previous)],
  };
}

/** After the rename committed: what is outside its batch, each best effort (none of it may undo the rename). */
async function afterCommittedRename(deps: NameChangeDeps, x: { oldUsername: string; newUsername: string; kind: Kind; now: number }): Promise<void> {
  // What lives outside D1 under the old name (the voi.ci page's R2 index) goes dark at once.
  if (deps.afterRename) await deps.afterRename(x.oldUsername, x.newUsername).catch(() => {});
  // The claim row moved with the account (name_dibs_claims.username).
  if (x.kind === "dibs-claim") await deps.claims.markConsumed(x.newUsername, x.newUsername, x.now).catch(() => {});
  await deps.offers?.consume(x.newUsername).catch(() => {});
  try {
    await deps.auditEvents?.append({
      username: x.newUsername,
      eventKind: "account-renamed",
      detail: `${x.oldUsername} → ${x.newUsername}`,
      devicePrefix: "",
      postedAt: x.now,
    });
  } catch {
    /* the rename is committed; a lost audit row must not undo it */
  }
}

function renameRefusal(reason: string): HandlerResponseWithHeaders {
  const code = /taken/.test(reason)
    ? "taken"
    : reason.startsWith("drafts-pending")
      ? "voici-drafts-pending"
      : /quantum|voi\.ci|Messages/.test(reason)
        ? "rename-unavailable"
        : "rename-failed";
  return { status: 409, body: { error: reason.replace(/^drafts-pending: /, ""), code } };
}

/**
 * The crash-safe rename (see the header): check every payment without taking it, then one batch renames and pays.
 */
async function renamePaidInBatch(
  deps: NameChangeDeps,
  x: {
    claim: NameChange;
    signatureHex: string;
    oldUsername: string;
    newUsername: string;
    now: number;
    signupRename: boolean;
    kind: Kind;
    priceUsd: number;
    grant: { codeHash: string; paid: boolean } | null;
    code: string | null;
    blindVouchers: unknown[] | null;
    op: string | null;
  },
): Promise<HandlerResponseWithHeaders> {
  const payment: RenamePayment = {};
  if (x.grant) payment.grantCodeHash = x.grant.codeHash;
  if (x.grant?.paid) {
    // The grant pays for the rename; a code or vouchers sent with it are not taken.
  } else if (x.code !== null) {
    const c = await checkNameVoucher(deps, { code: x.code, kind: x.kind });
    if (!c.ok) return { status: 402, body: { error: c.reason, code: c.code } };
    payment.code = { codeHash: c.codeHash, kind: x.kind };
  } else {
    const units = unitsFor(deps, x.priceUsd);
    if (units === null || !deps.blind) return { status: 402, body: { error: "vouchers aren't accepted here", code: "vouchers-off" } };
    const v = verifyVouchersExactly({ ...deps.blind, now: () => x.now }, x.blindVouchers!, units);
    if (!v.ok) return v.response;
    payment.nullifiers = { day: v.day, items: v.items };
  }
  const previous = [...(await deps.nameChanges.history(x.claim.aidPubHex)).map((h) => h.oldUsername), x.oldUsername];
  const reply = renameReply({ oldUsername: x.oldUsername, newUsername: x.newUsername, kind: x.kind, signupRename: x.signupRename, previous });
  // Always an operation row: a batch whose reply was lost is then told apart from vouchers spent by someone else.
  const op = x.op ?? randomOp();
  payment.op = { op, forWhat: NAME_CHANGE_OP, result: JSON.stringify({ status: 200, body: reply }) };
  const renamed = await deps.nameChanges.renameAccount(
    {
      aidPubHex: x.claim.aidPubHex,
      oldUsername: x.oldUsername,
      newUsername: x.newUsername,
      at: x.now,
      oldNameHoldMs: x.signupRename ? 0 : undefined,
      ...(deps.apex ? { serverApex: deps.apex } : {}),
      requestJson: JSON.stringify(x.claim),
      signatureHex: x.signatureHex,
    },
    payment,
  );
  if (!renamed.ok) {
    switch (renamed.payment) {
      case "op-exists": {
        // The batch committed and only its reply was lost (or the same request raced itself): the stored reply. A
        // retry naming the op was answered at the top, so this is the request that renamed: finish its after-steps.
        const prior = deps.spendOps ? await deps.spendOps.getOp(op) : null;
        if (prior && prior.forWhat === NAME_CHANGE_OP && prior.username === x.newUsername) {
          if (prior.result === payment.op.result) await afterCommittedRename(deps, { oldUsername: x.oldUsername, newUsername: x.newUsername, kind: x.kind, now: x.now });
          return JSON.parse(prior.result) as HandlerResponseWithHeaders;
        }
        return { status: 409, body: { error: "this operation id was used for something else", code: "op-mismatch" } };
      }
      case "voucher-spent":
        return voucherSpendRefusal("voucher-spent", renamed.spent ?? []);
      case "exhausted":
        return voucherSpendRefusal("exhausted");
      case "grant-used":
        return { status: 402, body: { error: "this link was already used", code: "grant-used" } };
      case "code-used":
        return { status: 402, body: { error: "voucher already redeemed", code: "code-used" } };
      case "payment-unavailable":
        return { status: 503, body: { error: "name changes can't be paid for right now", code: "payment-unavailable" } };
      default:
        return renameRefusal(renamed.reason);
    }
  }
  await afterCommittedRename(deps, { oldUsername: x.oldUsername, newUsername: x.newUsername, kind: x.kind, now: x.now });
  return ok(reply);
}
