/**
 * Rate-limit layer for the control-plane endpoints.
 *
 *   POST   /api/username/claim                 5/h per-IP, 1/min per-IRK
 *   POST   /api/auth-code/issue                20/h per-IP, 10/h per-IRK
 *   POST   /api/server/register                10/h per-IP, 5/h per-IRK
 *   GET    /api/recovery/by-username/<hash>    10/h per-IP, 3 per 15min per usernameHash
 *   DELETE /api/recovery/by-username/<hash>    same as GET (pre-auth)
 *   … and the rest of the LIMITS table below.
 *
 * Each endpoint is checked along independent axes (IP, IRK, or the
 * username hash). If *any* axis trips one of its windows, we return 429
 * with `Retry-After`. A flood from one IP exhausts that IP's budget but
 * doesn't affect a different IP, and the same is true per-IRK.
 *
 * Counting lives in the RATE_LIMITS Durable Object namespace
 * (rateLimitCounter.ts): one object per (endpoint, axis, identifier), so
 * each budget is counted once worldwide, with the exact limit and window
 * written here. Cloudflare's `ratelimit` binding was not used for this:
 * it holds one (limit, period) per namespace, periods of 10 or 60 s only,
 * and counts per location.
 *
 * The function returns a result the caller turns into a 429; callers wire
 * this into `route()` *after* body parsing so the IRK can be extracted
 * from the signed request payload before applying the per-IRK axis.
 */

import type { D1Database } from "@flagship/storage";
import { isWindowRules, type HitResult, type WindowRule } from "./rateLimitCounter.js";
import { recordRateLimitEvents, type RateLimitEvent } from "./rateLimitLog.js";

export type { WindowRule } from "./rateLimitCounter.js";

/** Every form report counts against one budget: the "subject" of its daily cap. */
export const SECURITY_REPORT_SUBJECT = "all";
export const SECURITY_REPORTS_PER_DAY = 200;

/** The slice of a Durable Object namespace the limiter uses. */
export interface RateLimitNamespace {
  idFromName(name: string): unknown;
  get(id: never): { fetch(request: Request): Promise<Response> };
}

export interface RateLimitEnv {
  /** Durable Object namespace of RateLimitCounter (wrangler.toml). */
  RATE_LIMITS?: RateLimitNamespace;
  /**
   * Multiplies every limit (default 1). Only the gym sets it, so its
   * scripted runs from one address don't spend a real user's budget.
   */
  RATE_LIMIT_SCALE?: string;
  /** Where refusals and near-limit passes are counted for the owner. */
  DB?: D1Database;
}

export interface WaitUntilLike {
  waitUntil(p: Promise<unknown>): void;
}

/** Endpoint identifier — drives the per-endpoint thresholds + 429 body. */
export type RateLimitEndpoint =
  | "username-claim"
  | "username-suggest"
  // Name dibs initiate + verify: each verify makes outbound DNS/HTTPS lookups,
  // so a flood must not turn the Worker into a lookup amplifier.
  | "name-dibs"
  // The name-change quote, also the choose-name screen's precheck as people type: up to two DNS lookups per call.
  | "name-change-quote"
  // Custom voi.ci name check: up to two DNS lookups per call, and the field asks as people type.
  | "voici-name-check"
  // Setting or clearing an app's voi.ci name (POST /api/users/<u>/apps/<id>/voici-name): signed, verified with the
  // account's keys and written to the names registry. An owner sets a name now and then; per source and per account
  // (the path names it), so a flood is bounded in signature work and registry writes.
  | "voici-name-set"
  | "auth-code-issue"
  | "server-register"
  // Retail box claims (docs/retail-box-setup.md): the phone's box-key pre-registration, and the remote-claim
  // mailbox. A box with a live setup code polls its mailbox (slowly when idle), so reads get a wide budget.
  | "box-claim-key"
  // Enterprise orgs (docs/enterprise-accounts.md): every write verifies a chain of hybrid signatures,
  // so writes are bounded per source and per org; reads are cheaper but re-verify the chain too.
  | "org-write"
  | "org-read"
  // Minting an org read token (orgReadToken.ts): signed by a seat key or an org server's STK.
  | "org-read-token"
  | "box-claim-mailbox-post"
  | "box-claim-mailbox-read"
  // The passphrase-gated wrappedUmk fetch and the record's DELETE: the guessing surface (3 per 15 minutes per account).
  | "recovery-by-username"
  // The record's metadata GET (no secret, no passphrase check): the apps' Home reads it on every open, so it has its
  // own generous budget and never spends the recovery attempts above.
  | "recovery-meta"
  // SEC-REPAIR-001: the challenge a recovery passkey signs. Its own budget, so asking for one never
  // spends the 3-per-15-minutes passphrase attempts; tight enough that it is no free oracle.
  | "recovery-challenge"
  // Recovery re-pair INITIATE — the account-key-rotation schedule.
  // Keyed per-target-username (the path carries it) plus per-IP. The
  // handler requires a recovery credential, so a flood can only ever
  // be 401s; this keeps that flood off the escrow + audit stores and
  // off the owner's push channel. The per-username budget is the
  // tight one: a legitimate recovery initiates ONCE.
  | "re-pair-initiate"
  // The owner's veto of a recovery re-pair (POST /api/users/<u>/re-pair/veto): signed, verified, and on success pushed
  // to the account's devices. Per source and per (source, account), never per account alone: a budget anyone could
  // spend for an account would let them keep its owner from vetoing a hostile recovery.
  | "re-pair-veto"
  // Account master-key rotation (POST /api/users/<u>/account-key-rotation): admin-root-signed, verified, and on
  // success one transaction that revokes devices. Per source and per (source, account), never per account alone,
  // like the veto: a budget anyone could spend for an account would let them keep its admin from rotating.
  | "account-key-rotation"
  // A device's key rotate, receive key and rotation delivery (/api/accounts/<u>/devices/<id>/{key,receive-key,
  // umk-rotation[/ack]}) and the admin-root attestation (PUT /api/users/<u>/admin-root-attestation): signed, per
  // source.
  | "account-key-device"
  | "qr-pipe-upgrade"
  | "builder-pipe-upgrade"
  // TOTP verify (the recovery proof carrier). Keyed per target username:
  // the control-plane's own 5-per-15-min counter lives in one isolate's
  // memory, so this is the cap that holds across Cloudflare's machines.
  | "totp-verify"
  // A box's set-only lock (dead-man, manual): signed with its STK, so a stolen STK could
  // otherwise hammer the boot service. The counter inside an epoch moves one step a write and the
  // owner's resume is a separate epoch, so this only bounds the noise (SECURITY-HARDENING-PLAN 18.10).
  | "boot-suspension-box"
  | "device-grants-revoke"
  | "device-grants-mint"
  // Watch delegate keys (Phase 2c) — same shape as device grants:
  //   list is a public read (per-IP); mint + revoke are IRK-signed but the
  //   wire shape doesn't expose the IRK pub at edge speed, so per-IP only.
  | "watch-delegates-list"
  | "watch-delegates-revoke"
  | "watch-delegates-mint"
  // Per-user-cert ACME account-key grants + mint-reservation lease. Same
  // shape as watch delegates: list is a public read (per-IP); the mutating
  // paths are signed but the wire shape doesn't expose the signer pub at
  // edge speed, so per-IP only. The reservation acquire/release are hotter
  // (a minter may poll across a renewal cycle), so they get a slightly more
  // generous per-IP budget than the one-shot grant mint/revoke.
  | "acme-account-keys-list"
  | "acme-account-keys-revoke"
  | "acme-account-keys-mint"
  // #28 Option B — seal-to-box ACME account-key DELIVERY (deposit / release /
  // revoke). Distinct from the per-admin-device grant mint above: a box has no
  // session at boot, so the deposit is IRK-signed (per-IRK + per-IP, like a
  // grant mint) but the RELEASE is a PUBLIC box poll (per-IP only, generous —
  // a box may poll a few times across a boot). The delivery-revoke is IRK-signed.
  | "acme-key-deposit"
  // Desktop-builder base-ISO manifest poll. Public (the builder has no
  // session) + unsigned, so per-IP only. The builder calls this once per
  // launch; 30/min is generous for a human relaunching while letting us
  // fence a tight-loop client.
  | "iso-manifest"
  // Canonical per-order provisioning-status POST (the box reports each phase
  // once to POST /api/order/<serial>/status). Public — keyed by the order
  // serial (a capability the phone + installer share), not a signature, so
  // per-IP only at the edge. A real install posts ~8 phases over a few
  // minutes; 30/min is generous while fencing a leaked-serial flood (the
  // handler also gates on the serial mapping to a real auth-code).
  | "provision-status"
  // Studio's report of the key a hosted VM showed (POST /api/order/<serial>/server-seen, first
  // contact): once per server install, so a few an hour per address is plenty.
  | "server-seen"
  // #43 — IRK-signed list of the account's in-flight install orders (the
  // authority the phone reconciles its local pending-server cache against).
  // The body identifies the account by `request.username`, not the IRK pub,
  // so we throttle per-IP only at the edge; the handler does the full IRK
  // signature check under the registered key. The phone calls this on
  // account setup + each Home appearance, so the budget is generous.
  | "outstanding-orders"
  | "acme-key-release"
  | "acme-key-delivery-revoke"
  | "mint-reservation-acquire"
  | "mint-reservation-release"
  | "account-resolve"
  | "account-read-token"
  // Phase 3b — vouched cross-device admit. The body carries the admit
  // (admit.username + newDevicePubHex), not the account IRK pub, so we
  // throttle per-IP only; the handler does the full DeviceAdmit
  // signature check under the registered IRK. Mirrors auth-code-issue's
  // posture (a credential-bearing mutating POST).
  | "device-admit"
  // SEC-2 — STK-signed push relay. The body carries `request.targetUsername`,
  // not an IRK/STK pub at the edge, so we throttle per-IP only; the handler
  // does the full STK signature check against the target's registered boxes.
  // A real box relays an unlock-request a handful of times during a boot, so a
  // tight 10/min cap (with a 100/h ceiling) fences a spam loop while leaving
  // legitimate traffic headroom.
  | "push-relay"
  // SEC — IRK-signed push-token REVOKE (DELETE /api/push/<token-id>). The
  // envelope carries `request.tokenId`, not an IRK/STK pub at the edge, so
  // we throttle per-IP only; the handler does the full IRK signature check
  // against the token owner's registered key. A token-id-knower probing for
  // a valid signature, or replaying captured DELETEs, is fenced here.
  | "push-revoke"
  // SEC-3 — LLM promo / BYOK-credit issuance (each issue
  // mints a scoped provider key + bumps the ledger), per-IP at the edge.
  | "llm-promo-issue"
  // Free AI credits: an IRK-signed token mint (one per build start and per
  // reply) or a status read. Minting records nothing, so this only fences
  // signature-check load from one address.
  | "free-ai"
  // Repo adapter index (adapterIndex.ts): anonymous. A submit can cost
  // hundreds of source fetches; three complaints retire an adapter, so they
  // are also budgeted per adapter and per (address, adapter).
  | "adapter-submit"
  | "adapter-complain"
  // Architecture v2 key bindings (PUT /api/server/<host>/pq-key-binding, /boot-key and
  // PUT /api/accounts/<u>/pq-key-bindings) and owner-signed assurance policy changes
  // (POST /api/accounts/<u>/assurance-policy). Each is signed and verified with ML-DSA, the
  // costliest check `.com` runs, and an honest box or device sends one a few times a year;
  // per source and per server or account (the path names it).
  | "pq-binding-put"
  | "assurance-policy-post"
  // An admin device's per-share key attestation (POST /api/users/<u>/share-key-attestation,
  // docs/share-a-server.md §5.1): signed by the account's admin root or an admin-granted device and
  // CA-signed in return. An honest device asks once per share it accepts; per source and per account
  // (the path names it), so a flood is bounded in signature work and can't be aimed at one account.
  | "share-key-attestation"
  // A device's rollover-key attestation after an account-key change (POST /api/accounts/<u>/devices/<id>/
  // rollover-key-attestation, docs/account-key-rotation.md "Other owners' servers"): one per share and per app the
  // account is in elsewhere, so a device sends a burst once per change; per source and per account.
  | "rollover-key-attestation"
  // "Shared with me" inbox: list, add, delete under a key .com can't tie to an account (by design), so the address is
  // the only axis; each add stores up to 8 KiB, so a flood must not fill D1 (security report F1, 2026-11-23).
  | "share-inbox"
  // Invite redeem (POST /api/service-invites/redeem): anonymous apart from the visitor's own signature, and each call
  // writes a bind. The box relays its visitors' redeems (it has its own per-visitor limit), so a box's address carries
  // a party's worth of joins; a caller hammering `.com` directly is fenced (security report F4, 2026-11-23).
  | "service-invite-redeem"
  // Architecture v2 signed time (POST /api/time, signedTime.ts): anonymous, one Ed25519
  // signature each; a box asks at boot and every few hours.
  | "signed-time"
  // Canary update receipts (POST /api/update-receipts, updateReceipts.ts): anonymous by design, so the
  // network is the only axis; a box sends about one per update.
  | "update-receipt"
  // The serving authority (servingAuthority.ts). Every admin device posts its leases each time Flagship
  // is opened, one call for all the account's servers; the policy and delegation writes are rare and
  // admin-signed. Per source and per account (the path names it); each verify is one or two signatures.
  | "serving-lease"
  | "serving-signed"
  // Certificate orders (certificateIssuance.ts): the service keeps its own CA budgets in D1; these only bound
  // the requests themselves. A device orders about twice in 60 days and polls every 5 s while one runs.
  | "issuance-order"
  | "issuance-poll"
  // A box asks which of its certificates the issuance service revoked, a few times a day.
  | "issuance-revoked"
  // voi.ci Messages (docs/voici-and-messages.md §9.4): a device's request for a pseudonym attestation (signed; the
  // per-account daily allowance of new recipients is counted in D1 by the handler), the unattested-tier enrollments
  // per address (charged by the handler), and reports (anonymous; the address is counted here, never stored).
  | "messages-attest"
  | "messages-enroll-unattested"
  | "messages-enroll-device-over"
  | "voici-report"
  // Abuse reports of links and apps (abuseCases.ts, docs/abuse-handling.md): anonymous, the address counted here and
  // never stored; an account's notices read; an admin's signed "done".
  | "abuse-report"
  // Marketplace (docs/marketplace.md): anonymous listing reports; a creator's server uploading bundles; servers and
  // the scanner downloading them.
  | "marketplace-report"
  | "marketplace-bundle-upload"
  | "marketplace-bundle"
  | "abuse-notices"
  | "abuse-notice-done"
  // Vulnerability reports from the website form (securityReports.ts): anonymous, the address counted here and never
  // stored; one shared daily cap so a flood from many addresses cannot fill D1 (the page keeps the email fallback).
  | "security-report"
  // A volunteer's community OHTTP relay registration (ohttpCommunity.ts), per address.
  | "ohttp-relay-register"
  // voi.ci pages and the Messages mailbox (voiciRoutes.ts; §9.4). Charged by voiciRoutes itself, not endpointFor:
  // sends per address (owner replies included); new conversations into one page (subject = pageId); publishes and
  // piece uploads per address and per account (subject = username; the 50 MiB a day is counted in D1); a browser's
  // thread fetches; the owner's inbox, blocks, drafts and state; anonymous page reads.
  | "voici-send"
  | "voici-new-conversation"
  // voi.ci calls (docs/voici-calls.md §6): per address, per caller pseudonym (3 an hour, 10 a day), per page.
  | "voici-call"
  | "voici-call-caller"
  | "voici-call-page"
  // voi.ci call modes (docs/voici-calls.md, owner-approved): anonymous rings into one page (subject = pageId), a
  // caller's ring-back orders per address, the owner's rings per account (subject = username), challenges per address.
  | "voici-call-anon-page"
  | "voici-ring-back"
  | "voici-ring"
  | "voici-call-challenge"
  | "voici-publish"
  | "voici-piece"
  | "voici-thread"
  | "voici-owner"
  | "voici-page-read"
  // A visitor's browser offering a phone-only voi.ci piece to `.com`'s cache (docs/voici-and-messages.md §2.7a).
  | "voici-piece-cache"
  // voi.ci comments (docs/voici-and-messages.md §15.6): sends per address (the per-post caps are D1 counts).
  | "voici-comment"
  // The operator's example voi.ci page of a sample account (POST /api/dev/sample-user/<u>/voici-example-page): admin
  // secret only, and each run signs and writes a whole page. Per source and per account (the path names it), so a
  // leaked secret or a loop can't churn a page or R2.
  | "demo-example-page"
  // Monetization — prepaid Pro voucher redeem. The code is a 100-bit bearer
  // secret, so brute force is already infeasible; the cap is a cheap flood
  // fence (each attempt does two D1 reads + a possible write). Per-IP only —
  // there's no signature/IRK at the edge, just the code in the body.
  | "voucher-redeem"
  // Blind vouchers: spending (RSA verifies + a D1 batch; direct callers only,
  // the OHTTP gateway dispatches inside), the sealed wallet, the gym's free issue.
  | "vouchers-redeem"
  | "vault"
  // The outbound proxy's lane (boxProxyLane.ts): an app leaves an order, a box reports or polls (STK-signed).
  | "box-proxy-lane"
  // Live sync's crown (appSyncCrown.ts): a leading box renews every 30 s per synced app (STK-signed hello).
  | "app-sync-crown"
  | "voucher-wallet"
  | "vouchers-test-issue"
  // The voucher rails (voucherRails.ts): a paid issue checks a proof with Apple's chain, Stripe or Google and signs up
  // to 200 blinded requests; a Stripe checkout calls Stripe. Per address only, counted, never stored.
  | "vouchers-paid-issue"
  | "vouchers-stripe-checkout"
  | "vouchers-apple-notifications"
  // Business (docs/plans-and-backup-offer.md "As built"): an org wallet's voucher exchange after a key rotation, an
  // invoiced batch's Stripe Checkout, and its issue in chunks of 100 signatures (a 5,000 batch is 50 calls).
  | "vouchers-exchange"
  | "vouchers-batch-checkout"
  | "vouchers-batch-issue"
  // Monetization — public per-user allowance read (the #6 dashboard + #7
  // alert data source). Unauthenticated account metadata (same class as the
  // `/pods` directory) keyed by username in the path; per-IP only, generous
  // enough for a polling dashboard while fencing a scrape loop.
  | "user-allowance"
  // Monetization — public Stripe Checkout creation (subscription + app
  // purchase). Each call hits the Stripe API, so per-IP and tight to fence a
  // session-farming loop; a human clicks "pay" a handful of times.
  | "stripe-checkout"
  // Monetization — public install-what-you-own read (#14/#19). Account
  // metadata (same class as /pods), per-IP, generous for a polling client.
  | "user-purchases";

/**
 * Endpoints that refuse when the counter can't be reached: each one gates
 * a guessable secret, where an unmetered minute matters more than a
 * legitimate retry. Everything else lets the request through.
 */
const FAIL_CLOSED: ReadonlySet<RateLimitEndpoint> = new Set<RateLimitEndpoint>([
  "recovery-by-username",
  "recovery-challenge",
  "re-pair-initiate",
  "totp-verify",
]);

interface AxisLimit {
  axis: "ip" | "irk" | "usernameHash" | "subject" | "ipSubject";
  /** Per-axis request budget. */
  limit: number;
  /** Window in seconds. */
  windowSec: number;
}

/**
 * Per-endpoint thresholds per the design-decisions table. Each rule is
 * enforced as written: at most `limit` requests in any `windowSec`.
 */
export const LIMITS: Record<RateLimitEndpoint, AxisLimit[]> = {
  "username-claim": [
    { axis: "ip", limit: 5, windowSec: 3600 },
    { axis: "irk", limit: 1, windowSec: 60 },
  ],
  // Coarse abuse backstop for the suggestion endpoint. The honest-user
  // escalating cooldown is the per-device throttle in control-plane; this just
  // caps a single IP draining/polling the queue (device keys are free to mint).
  "username-suggest": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 200, windowSec: 3600 },
  ],
  "name-dibs": [
    { axis: "ip", limit: 30, windowSec: 900 },
  ],
  "name-change-quote": [
    { axis: "ip", limit: 60, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
  ],
  "voici-name-check": [
    { axis: "ip", limit: 60, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
  ],
  "voici-name-set": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 100, windowSec: 3600 },
    { axis: "usernameHash", limit: 60, windowSec: 3600 },
  ],
  "auth-code-issue": [
    { axis: "ip", limit: 20, windowSec: 3600 },
    { axis: "irk", limit: 10, windowSec: 3600 },
  ],
  "server-register": [
    { axis: "ip", limit: 10, windowSec: 3600 },
    { axis: "irk", limit: 5, windowSec: 3600 },
  ],
  "box-claim-key": [{ axis: "ip", limit: 20, windowSec: 3600 }],
  "org-write": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
  ],
  "org-read": [
    { axis: "ip", limit: 60, windowSec: 60 },
    { axis: "ip", limit: 1200, windowSec: 3600 },
  ],
  // A seat's token lasts 7 days and a server's 24 h, so an honest org mints a few a day per seat and
  // box; per source, and per org so one org's mint can't be hammered from rotating addresses.
  "org-read-token": [
    { axis: "ip", limit: 20, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
    { axis: "subject", limit: 600, windowSec: 3600 },
  ],
  "box-claim-mailbox-post": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
  ],
  "box-claim-mailbox-read": [
    { axis: "ip", limit: 120, windowSec: 60 },
    { axis: "ip", limit: 1500, windowSec: 3600 },
  ],
  "recovery-by-username": [
    { axis: "ip", limit: 10, windowSec: 3600 },
    { axis: "usernameHash", limit: 3, windowSec: 900 },
  ],
  // Fail-open (not in FAIL_CLOSED): it gates no secret, and a counter outage must not lock owners out of Home.
  "recovery-meta": [
    { axis: "ip", limit: 60, windowSec: 3600 },
    { axis: "usernameHash", limit: 30, windowSec: 3600 },
  ],
  "recovery-challenge": [
    { axis: "ip", limit: 20, windowSec: 3600 },
    { axis: "usernameHash", limit: 6, windowSec: 900 },
  ],
  "re-pair-initiate": [
    { axis: "ip", limit: 10, windowSec: 3600 },
    { axis: "usernameHash", limit: 3, windowSec: 900 },
  ],
  "account-key-rotation": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
    { axis: "ipSubject", limit: 20, windowSec: 3600 },
  ],
  "account-key-device": [
    { axis: "ip", limit: 60, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
  ],
  "re-pair-veto": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
    { axis: "ipSubject", limit: 20, windowSec: 3600 },
  ],
  // Each /qr-pipe or /builder-pipe upgrade materialises a relay Durable
  // Object; see checkPipeUpgrade.
  "qr-pipe-upgrade": [{ axis: "ip", limit: 30, windowSec: 60 }],
  "builder-pipe-upgrade": [{ axis: "ip", limit: 30, windowSec: 60 }],
  "totp-verify": [
    { axis: "ip", limit: 20, windowSec: 900 },
    { axis: "usernameHash", limit: 5, windowSec: 900 },
  ],
  "boot-suspension-box": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "device-grants-revoke": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 20, windowSec: 3600 },
  ],
  "device-grants-mint": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 50, windowSec: 3600 },
  ],
  "watch-delegates-list": [{ axis: "ip", limit: 60, windowSec: 60 }],
  "watch-delegates-revoke": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 20, windowSec: 3600 },
  ],
  "watch-delegates-mint": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 50, windowSec: 3600 },
  ],
  // Per-user-cert ACME account-key grants + mint-reservation lease.
  "acme-account-keys-list": [{ axis: "ip", limit: 60, windowSec: 60 }],
  "acme-account-keys-revoke": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 20, windowSec: 3600 },
  ],
  "acme-account-keys-mint": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 50, windowSec: 3600 },
  ],
  // #28 Option B — seal-to-box ACME account-key delivery. Deposit mirrors a
  // grant mint (IRK 50/h + IP 10/min). Release is a PUBLIC box poll — per-IP
  // only, generous (120/min) since a box may poll a few times across a boot.
  // Delivery-revoke is a one-shot kill switch (IRK 20/h + IP 10/min).
  "acme-key-deposit": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 50, windowSec: 3600 },
  ],
  "acme-key-release": [{ axis: "ip", limit: 120, windowSec: 60 }],
  // Desktop-builder base-ISO manifest poll. Per-IP only (no session, no
  // signed body). 30/min is plenty for once-per-launch; the cap fences a
  // tight-loop client from hammering the route.
  "iso-manifest": [{ axis: "ip", limit: 30, windowSec: 60 }],
  // Canonical per-order provisioning-status POST. Per-IP only (no signed
  // body); 30/min covers a real install's ~8 phases with headroom while
  // fencing a tight-loop / leaked-serial flood.
  "provision-status": [{ axis: "ip", limit: 30, windowSec: 60 }],
  "server-seen": [{ axis: "ip", limit: 20, windowSec: 3600 }],
  // #43 — outstanding-orders reconcile read. Per-IP only (the body carries
  // `request.username`, not the IRK pub). 60/min is generous for a phone
  // refreshing Home; the cap fences a tight-loop client.
  "outstanding-orders": [{ axis: "ip", limit: 60, windowSec: 60 }],
  "acme-key-delivery-revoke": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "irk", limit: 20, windowSec: 3600 },
  ],
  // The reservation lease is polled across a renewal cycle by a minter, so
  // the per-IP budget is more generous than a one-shot grant mint. Per-IP
  // only — the lease claim is holder-signed but the wire shape doesn't
  // expose a registered IRK pub at edge speed (the handler does the full
  // signature + requireMinter check).
  "mint-reservation-acquire": [{ axis: "ip", limit: 60, windowSec: 60 }],
  "mint-reservation-release": [{ axis: "ip", limit: 60, windowSec: 60 }],
  // Login/join preflight. The per-IP axis caps username enumeration
  // (the main concern for a 200-always existence oracle); the per-
  // usernameHash axis blunts hammering a single name. Generous enough
  // for a real user retrying their own login.
  "account-resolve": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "usernameHash", limit: 10, windowSec: 900 },
  ],
  // Minting an account read token (docs/account-read-token.md). A token lasts
  // 30 days (device) or 24 h (IRK, box), so a real account mints a handful a
  // day across all its devices and boxes; a client that re-mints on every 401
  // is the worst honest case. Per source, and per account so one account can't
  // be hammered from rotating addresses. The mint is signed: this bounds the
  // verification work a flood costs, not a guess.
  "account-read-token": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
    { axis: "usernameHash", limit: 600, windowSec: 3600 },
  ],
  // Phase 3b — vouched cross-device admit. Per-IP only (the body has no
  // IRK pub at the edge). A real admin admits a handful of devices; the
  // tight 10/min cap stops a captured admit from being replay-flooded
  // before its 5-min freshness window closes, with a 100/h ceiling.
  "device-admit": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 100, windowSec: 3600 },
  ],
  // SEC-2 — STK-signed push relay. Per-IP only (no signer pub at the edge).
  // 10/min covers a box re-asking for an unlock approval across a boot; the
  // 100/h ceiling fences a sustained spam loop.
  "push-relay": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 100, windowSec: 3600 },
  ],
  // SEC — IRK-signed push-token revoke. Per-IP only (the IRK pub isn't on
  // the wire at edge speed; the body carries `request.tokenId`). A human
  // revokes a handful of devices; 10/min + 100/h fences a signature-probe
  // or replay loop while leaving legitimate cleanup headroom.
  "push-revoke": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 100, windowSec: 3600 },
  ],
  // SEC-3 — LLM promo / BYOK-credit issuance. Tighter: 5/h per-IP (token
  // farming is the concern, and a legitimate client issues rarely).
  "llm-promo-issue": [{ axis: "ip", limit: 5, windowSec: 3600 }],
  "free-ai": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
  ],
  // A box adapts a repo with up to 2 fix rounds, each one submit.
  "adapter-submit": [
    { axis: "ip", limit: 5, windowSec: 60 },
    { axis: "ip", limit: 20, windowSec: 3600 },
  ],
  // One address counts once per adapter a day (a box retrying a failed
  // install isn't a second report); one adapter takes at most 10 reports an
  // hour from everyone.
  "adapter-complain": [
    { axis: "ip", limit: 10, windowSec: 3600 },
    { axis: "ipSubject", limit: 1, windowSec: 86_400 },
    { axis: "subject", limit: 10, windowSec: 3600 },
  ],
  "pq-binding-put": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
    { axis: "subject", limit: 20, windowSec: 3600 },
  ],
  "assurance-policy-post": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "subject", limit: 30, windowSec: 3600 },
  ],
  "share-key-attestation": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
    { axis: "usernameHash", limit: 30, windowSec: 3600 },
  ],
  "rollover-key-attestation": [
    { axis: "ip", limit: 60, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
    { axis: "usernameHash", limit: 600, windowSec: 3600 },
  ],
  "share-inbox": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
    { axis: "ip", limit: 1000, windowSec: 86400 },
  ],
  "service-invite-redeem": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
    { axis: "ip", limit: 2000, windowSec: 86400 },
  ],
  "signed-time": [{ axis: "ip", limit: 30, windowSec: 60 }],
  "demo-example-page": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "usernameHash", limit: 10, windowSec: 3600 },
  ],
  "update-receipt": [
    { axis: "ip", limit: 6, windowSec: 3600 },
    { axis: "ip", limit: 24, windowSec: 86_400 },
  ],
  "serving-lease": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "subject", limit: 240, windowSec: 3600 },
  ],
  "serving-signed": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "subject", limit: 60, windowSec: 3600 },
  ],
  "issuance-order": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "issuance-poll": [{ axis: "ip", limit: 240, windowSec: 60 }],
  "issuance-revoked": [{ axis: "ip", limit: 60, windowSec: 3600 }],
  "messages-attest": [
    { axis: "ip", limit: 30, windowSec: 3600 },
    { axis: "usernameHash", limit: 60, windowSec: 3600 },
  ],
  "messages-enroll-unattested": [{ axis: "ip", limit: 1, windowSec: 86_400 }],
  // A second account on a device that already started Messages this month (§9.5): its own count, so a store
  // review network's shared phones don't use up the web tier's one a day.
  "messages-enroll-device-over": [{ axis: "ip", limit: 3, windowSec: 86_400 }],
  "voici-report": [{ axis: "ip", limit: 10, windowSec: 3600 }],
  "voici-send": [{ axis: "ip", limit: 60, windowSec: 3600 }],
  "voici-comment": [{ axis: "ip", limit: 120, windowSec: 3600 }],
  "voici-new-conversation": [{ axis: "subject", limit: 200, windowSec: 86_400 }],
  "voici-call": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "voici-call-caller": [
    { axis: "subject", limit: 3, windowSec: 3600 },
    { axis: "subject", limit: 10, windowSec: 86_400 },
  ],
  "voici-call-page": [{ axis: "subject", limit: 20, windowSec: 3600 }],
  "voici-call-anon-page": [
    { axis: "subject", limit: 10, windowSec: 3600 },
    { axis: "subject", limit: 30, windowSec: 86_400 },
  ],
  "voici-ring-back": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "voici-ring": [{ axis: "subject", limit: 20, windowSec: 3600 }],
  "voici-call-challenge": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "voici-publish": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "subject", limit: 100, windowSec: 86_400 },
  ],
  "voici-piece": [
    { axis: "ip", limit: 600, windowSec: 3600 },
    { axis: "subject", limit: 1000, windowSec: 86_400 },
  ],
  "voici-thread": [{ axis: "ip", limit: 1000, windowSec: 3600 }],
  "voici-owner": [{ axis: "ip", limit: 1000, windowSec: 3600 }],
  "voici-page-read": [{ axis: "ip", limit: 300, windowSec: 60 }],
  "voici-piece-cache": [{ axis: "ip", limit: 120, windowSec: 3600 }],
  "abuse-report": [{ axis: "ip", limit: 10, windowSec: 3600 }],
  "marketplace-report": [{ axis: "ip", limit: 10, windowSec: 3600 }],
  "marketplace-bundle-upload": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "marketplace-bundle": [{ axis: "ip", limit: 120, windowSec: 3600 }],
  "abuse-notices": [{ axis: "ip", limit: 600, windowSec: 3600 }],
  "abuse-notice-done": [{ axis: "ip", limit: 30, windowSec: 3600 }],
  "ohttp-relay-register": [
    { axis: "ip", limit: 2, windowSec: 60 },
    { axis: "ip", limit: 5, windowSec: 86_400 },
  ],
  "security-report": [
    { axis: "ip", limit: 5, windowSec: 3600 },
    { axis: "subject", limit: SECURITY_REPORTS_PER_DAY, windowSec: 86_400 },
  ],
  // Voucher redeem — flood fence over an already-unguessable 100-bit code.
  "voucher-redeem": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 100, windowSec: 3600 },
  ],
  "vouchers-redeem": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
  ],
  "voucher-wallet": [{ axis: "ip", limit: 120, windowSec: 3600 }],
  // Flagship Vault (vaultRoutes.ts): a box asks for one presigned part per 64 MiB, so a 100 GB upload is ~1,600 calls.
  vault: [
    { axis: "ip", limit: 120, windowSec: 60 },
    { axis: "ip", limit: 4000, windowSec: 3600 },
  ],
  // A box polls every ~2 min while its proxy fails; relayed calls are keyed by the server they name.
  "box-proxy-lane": [{ axis: "ip", limit: 60, windowSec: 600 }],
  // Twenty renewals per app in ten minutes from a leading box; a home address may hold a few boxes and apps.
  "app-sync-crown": [{ axis: "ip", limit: 300, windowSec: 600 }],
  "vouchers-test-issue": [{ axis: "ip", limit: 10, windowSec: 3600 }],
  "vouchers-paid-issue": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 300, windowSec: 3600 },
  ],
  "vouchers-stripe-checkout": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
  ],
  "vouchers-exchange": [
    { axis: "ip", limit: 30, windowSec: 60 },
    { axis: "ip", limit: 400, windowSec: 3600 },
  ],
  "vouchers-batch-checkout": [
    { axis: "ip", limit: 5, windowSec: 60 },
    { axis: "ip", limit: 30, windowSec: 3600 },
  ],
  "vouchers-batch-issue": [
    { axis: "ip", limit: 120, windowSec: 60 },
    { axis: "ip", limit: 600, windowSec: 3600 },
  ],
  // Apple's notification servers: generous, Apple retries on a refusal.
  "vouchers-apple-notifications": [{ axis: "ip", limit: 600, windowSec: 60 }],
  // Public allowance read — generous for a polling dashboard, fences a scrape.
  "user-allowance": [{ axis: "ip", limit: 60, windowSec: 60 }],
  // Stripe Checkout creation — each call hits the Stripe API; tight per-IP.
  "stripe-checkout": [
    { axis: "ip", limit: 10, windowSec: 60 },
    { axis: "ip", limit: 60, windowSec: 3600 },
  ],
  // Install-what-you-own read — generous for a polling client, fences a scrape.
  "user-purchases": [{ axis: "ip", limit: 60, windowSec: 60 }],
};

export interface RateLimitInput {
  endpoint: RateLimitEndpoint;
  /** `CF-Connecting-IP` if present, else null. Mandatory for the ip axis. */
  ip: string | null;
  /** Hex IRK pubkey (extracted from the request body). */
  irkPub?: string;
  /** Username hash (last path segment) for the recovery endpoint. */
  usernameHash?: string;
  /** The thing acted on (an adapter's file hash). */
  subject?: string;
}

export interface RateLimitedResult {
  limited: true;
  endpoint: RateLimitEndpoint;
  axis: AxisLimit["axis"];
  retryAfterSec: number;
}

export interface AllowedResult {
  limited: false;
}

/**
 * Apply rate-limit checks for an endpoint. Returns a `RateLimitedResult`
 * when any axis trips — the caller turns that into a 429 — or
 * `AllowedResult` when the request should proceed.
 *
 * Without the RATE_LIMITS namespace (unit tests that don't wire it) this
 * is a no-op. When the counter is unreachable, FAIL_CLOSED endpoints
 * refuse for a minute and the rest pass.
 */
export async function checkRateLimit(
  env: RateLimitEnv,
  input: RateLimitInput,
  ctx?: WaitUntilLike,
): Promise<RateLimitedResult | AllowedResult> {
  const { result, events } = await evaluateRateLimit(env, input);
  if (events.length > 0 && env.DB) {
    const recorded = recordRateLimitEvents(env.DB, events);
    if (ctx) ctx.waitUntil(recorded);
    else await recorded;
  }
  return result;
}

async function evaluateRateLimit(
  env: RateLimitEnv,
  input: RateLimitInput,
): Promise<{ result: RateLimitedResult | AllowedResult; events: RateLimitEvent[] }> {
  const allowed = { result: { limited: false } as AllowedResult, events: [] };
  const ns = env.RATE_LIMITS;
  if (!ns) return allowed;
  const scale = limitScale(env);
  const byAxis = new Map<AxisLimit["axis"], WindowRule[]>();
  for (const rule of LIMITS[input.endpoint]) {
    const rules = byAxis.get(rule.axis) ?? [];
    rules.push({ limit: Math.ceil(rule.limit * scale), windowSec: rule.windowSec });
    byAxis.set(rule.axis, rules);
  }
  const checks: Promise<{ axis: AxisLimit["axis"]; hit: HitResult }>[] = [];
  for (const [axis, rules] of byAxis) {
    const id = identifierFor(input, axis);
    if (id === null) continue; // axis not applicable (e.g., missing IRK for unsigned endpoint)
    checks.push(hitCounter(ns, `${input.endpoint}|${axis}|${id}`, rules).then((hit) => ({ axis, hit })));
  }
  let outcomes: { axis: AxisLimit["axis"]; hit: HitResult }[];
  try {
    outcomes = await Promise.all(checks);
  } catch (err) {
    console.error(`rate limit counter unreachable for ${input.endpoint}:`, err);
    const events: RateLimitEvent[] = [{ endpoint: input.endpoint, axis: "counter", kind: "unreachable" }];
    if (!FAIL_CLOSED.has(input.endpoint)) return { ...allowed, events };
    const axis = byAxis.keys().next().value ?? "ip";
    return { result: { limited: true, endpoint: input.endpoint, axis, retryAfterSec: 60 }, events };
  }
  const events: RateLimitEvent[] = [];
  let worst: { axis: AxisLimit["axis"]; hit: HitResult } | undefined;
  for (const o of outcomes) {
    if (o.hit.ok) {
      if (o.hit.near) events.push({ endpoint: input.endpoint, axis: o.axis, kind: "near" });
      continue;
    }
    events.push({ endpoint: input.endpoint, axis: o.axis, kind: o.hit.firstRefusal ? "first-refusal" : "refusal" });
    if (!worst || o.hit.retryAfterSec > worst.hit.retryAfterSec) worst = o;
  }
  if (!worst) return { result: { limited: false }, events };
  // A refused request costs nothing: the axes that let it through give their pass back, so one axis's refusal
  // (an account's 3 per 15 minutes) never spends another's (the caller's network's hourly budget).
  const passed = outcomes.filter((o) => o.hit.ok && typeof o.hit.at === "number");
  if (passed.length > 0) {
    await Promise.all(passed.map((o) => refundCounter(ns, `${input.endpoint}|${o.axis}|${identifierFor(input, o.axis)}`, o.hit.at!)));
    const refunded = new Set(passed.map((o) => o.axis));
    for (let i = events.length - 1; i >= 0; i--) {
      if (events[i]!.kind === "near" && refunded.has(events[i]!.axis as AxisLimit["axis"])) events.splice(i, 1);
    }
  }
  return {
    result: {
      limited: true,
      endpoint: input.endpoint,
      axis: worst.axis,
      retryAfterSec: worst.hit.retryAfterSec,
    },
    events,
  };
}

export function limitScale(env: RateLimitEnv): number {
  const n = Number(env.RATE_LIMIT_SCALE);
  return Number.isFinite(n) && n >= 1 ? n : 1;
}

async function hitCounter(
  ns: RateLimitNamespace,
  key: string,
  rules: WindowRule[],
): Promise<HitResult> {
  if (!isWindowRules(rules)) throw new Error(`bad rate-limit rules for ${key}`);
  const stub = ns.get(ns.idFromName(key) as never);
  const res = await stub.fetch(
    new Request("https://rate-limits.internal/hit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rules }),
    }),
  );
  if (!res.ok) throw new Error(`rate-limit counter answered ${res.status}`);
  const body = (await res.json()) as Partial<HitResult>;
  if (typeof body.ok !== "boolean") throw new Error("rate-limit counter answered without a verdict");
  return {
    ok: body.ok,
    retryAfterSec: Number(body.retryAfterSec) || 0,
    ...(body.near === true ? { near: true } : {}),
    ...(body.firstRefusal === true ? { firstRefusal: true } : {}),
    ...(typeof body.at === "number" && Number.isSafeInteger(body.at) ? { at: body.at } : {}),
  };
}

/** Gives back the pass logged at `at` in every window of one counter. Best effort: a failure keeps the pass counted. */
async function refundCounter(ns: RateLimitNamespace, key: string, at: number): Promise<void> {
  try {
    await ns.get(ns.idFromName(key) as never).fetch(
      new Request("https://rate-limits.internal/refund", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ op: "refund", at }) }),
    );
  } catch (err) {
    console.error(`rate limit refund failed for ${key}:`, err);
  }
}

/**
 * Gives one pass back to a subject budget (`${endpoint}|subject|${id}`): from each of its windows, the pass logged
 * nearest `at`. Used only for voi.ci rings of answered calls (docs/voici-calls.md §6). Answers whether a window gave
 * one back; any failure is no refund (never retried).
 */
export async function refundSubjectRateLimit(env: Pick<RateLimitEnv, "RATE_LIMITS">, endpoint: RateLimitEndpoint, subject: string, at: number): Promise<boolean> {
  const ns = env.RATE_LIMITS;
  if (!ns) return false;
  if (!LIMITS[endpoint].every((r) => r.axis === "subject")) return false;
  try {
    const key = `${endpoint}|subject|${subject}`;
    const res = await ns.get(ns.idFromName(key) as never).fetch(
      new Request("https://rate-limits.internal/refund", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ op: "refund", at }) }),
    );
    if (!res.ok) return false;
    const body = (await res.json()) as { refunded?: unknown };
    return typeof body.refunded === "number" && body.refunded > 0;
  } catch {
    return false;
  }
}

function identifierFor(input: RateLimitInput, axis: AxisLimit["axis"]): string | null {
  if (axis === "ip") return input.ip;
  if (axis === "irk") return input.irkPub ?? null;
  if (axis === "usernameHash") return input.usernameHash ?? null;
  if (axis === "subject") return input.subject ?? null;
  if (axis === "ipSubject") return input.ip && input.subject ? `${input.ip}|${input.subject}` : null;
  return null;
}

/**
 * Build the 429 response:
 *   { error: "rate-limited", endpoint, limit: "<axis>", retryAfterSec, message }
 *
 * `retryAfterSec` (and `Retry-After`) is when the full window frees a
 * slot. `message` is a sentence the apps may show as is; they word their
 * own from `limit` and `retryAfterSec` where they can.
 */
export function rateLimitedResponse(result: RateLimitedResult): Response {
  return new Response(
    JSON.stringify({
      error: "rate-limited",
      endpoint: result.endpoint,
      limit: result.axis,
      retryAfterSec: result.retryAfterSec,
      message: rateLimitedMessage(result.axis, result.retryAfterSec),
    }),
    {
      status: 429,
      headers: {
        "content-type": "application/json",
        "retry-after": String(result.retryAfterSec),
        // Don't let the edge serve a cached 429 to other clients —
        // each client must be reassessed against its own budget.
        "cache-control": "no-store",
      },
    },
  );
}

/** "Too many tries from your network. Try again in about 12 minutes." */
export function rateLimitedMessage(axis: AxisLimit["axis"], retryAfterSec: number): string {
  const who =
    axis === "ip" || axis === "ipSubject"
      ? "from your network"
      : axis === "irk"
        ? "from this account"
        : axis === "usernameHash"
          ? "for this account name"
          : "for this one";
  return `Too many tries ${who}. Try again ${retryAfterPhrase(retryAfterSec)}.`;
}

export function retryAfterPhrase(sec: number): string {
  if (sec < 60) return "in a minute";
  const min = Math.ceil(sec / 60);
  if (min < 60) return `in about ${min} minute${min === 1 ? "" : "s"}`;
  const h = Math.max(1, Math.round(min / 60));
  return `in about ${h} hour${h === 1 ? "" : "s"}`;
}

/**
 * Map a (method, path) to the endpoint identifier we apply limits for.
 * Returns `null` for anything that isn't one of the four protected
 * routes — the caller passes those straight through.
 */
/** The server or account a PQ binding or policy write (or a re-pair veto) is about (its rate-limit subject). */
export function bindingSubject(endpoint: RateLimitEndpoint, pathname: string): string | undefined {
  if (endpoint === "security-report") return SECURITY_REPORT_SUBJECT;
  if (endpoint === "account-key-rotation") {
    const v = /^\/api\/users\/([^/]+)\/account-key-rotation$/.exec(pathname);
    if (!v) return undefined;
    try {
      return `users:${decodeURIComponent(v[1]!).trim().toLowerCase()}`;
    } catch {
      return `users:${v[1]!.toLowerCase()}`;
    }
  }
  if (endpoint === "org-read-token") {
    const o = /^\/api\/orgs\/([0-9a-f]{32})\/read-token$/.exec(pathname);
    return o ? `orgs:${o[1]}` : undefined;
  }
  if (endpoint === "re-pair-veto") {
    const v = /^\/api\/users\/([^/]+)\/(?:re-pair|admin-root-recovery)\/veto$/.exec(pathname);
    if (!v) return undefined;
    try {
      return `users:${decodeURIComponent(v[1]!).trim().toLowerCase()}`;
    } catch {
      return `users:${v[1]!.toLowerCase()}`;
    }
  }
  if (endpoint !== "pq-binding-put" && endpoint !== "assurance-policy-post" && endpoint !== "serving-lease" && endpoint !== "serving-signed") return undefined;
  const m = /^\/api\/(server|accounts)\/([^/]+)\//.exec(pathname);
  return m ? `${m[1]}:${decodeURIComponent(m[2]!).toLowerCase()}` : undefined;
}

export function endpointFor(method: string, pathname: string): RateLimitEndpoint | null {
  const m = method.toUpperCase();
  if (m === "PUT" && /^\/api\/server\/[^/]+\/(?:pq-key-binding|boot-key)$/.test(pathname)) return "pq-binding-put";
  if (m === "PUT" && /^\/api\/accounts\/[^/]+\/pq-key-bindings$/.test(pathname)) return "pq-binding-put";
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/device-grants\/[^/]+\/pq-signature$/.test(pathname)) return "pq-binding-put";
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/assurance-policy$/.test(pathname)) return "assurance-policy-post";
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/serving-leases$/.test(pathname)) return "serving-lease";
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/(?:serving-policy|renewal-delegations)$/.test(pathname)) return "serving-signed";
  if (m === "POST" && /^\/api\/orgs\/[0-9a-f]{32}\/read-token$/.test(pathname)) return "org-read-token";
  if (/^\/api\/orgs(?:\/|$)/.test(pathname)) return m === "GET" ? "org-read" : "org-write";
  if (m === "POST" && pathname === "/api/app-sync/crown") return "app-sync-crown";
  if (m === "POST" && pathname === "/api/certificates/orders") return "issuance-order";
  if (m === "GET" && /^\/api\/certificates\/orders\/[0-9a-f]{32}$/.test(pathname)) return "issuance-poll";
  if (m === "POST" && pathname === "/api/certificates/revoked") return "issuance-revoked";
  if (m === "POST" && pathname === "/api/time") return "signed-time";
  if (m === "POST" && /^\/api\/dev\/sample-user\/[^/]+\/voici-example-page$/.test(pathname)) return "demo-example-page";
  if (m === "POST" && pathname === "/api/update-receipts") return "update-receipt";
  if (m === "POST" && pathname === "/api/username/claim") return "username-claim";
  if (m === "POST" && pathname === "/api/accounts") return "username-claim";
  if (m === "POST" && pathname === "/api/username/suggest") return "username-suggest";
  if (m === "POST" && (pathname === "/api/name-dibs/initiate" || pathname === "/api/name-dibs/verify")) return "name-dibs";
  if (m === "GET" && /^\/api\/users\/[^/]+\/voici-name-check$/.test(pathname)) return "voici-name-check";
  if (m === "POST" && /^\/api\/users\/[^/]+\/apps\/[^/]+\/voici-name$/.test(pathname)) return "voici-name-set";
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/messages-attestation$/.test(pathname)) return "messages-attest";
  if (m === "POST" && pathname === "/api/voici/reports") return "voici-report";
  if (m === "POST" && pathname === "/api/abuse/reports") return "abuse-report";
  if (m === "POST" && /^\/api\/marketplace\/[^/]+\/[^/]+\/report$/.test(pathname)) return "marketplace-report";
  if (m === "PUT" && /^\/api\/marketplace\/[^/]+\/[^/]+\/bundle$/.test(pathname)) return "marketplace-bundle-upload";
  if (m === "GET" && /^\/api\/marketplace\/[^/]+\/[^/]+\/bundle$/.test(pathname)) return "marketplace-bundle";
  if (m === "POST" && pathname === "/api/security/report") return "security-report";
  if (m === "POST" && pathname === "/api/ohttp/relays/register") return "ohttp-relay-register";
  if (m === "GET" && /^\/api\/users\/[^/]+\/abuse-notices$/.test(pathname)) return "abuse-notices";
  if (m === "POST" && /^\/api\/users\/[^/]+\/abuse-notices\/[0-9a-f]{32}\/done$/.test(pathname)) return "abuse-notice-done";
  if (m === "POST" && pathname === "/api/account/name-change") return "name-dibs";
  if (m === "POST" && pathname === "/api/account/name-change/quote") return "name-change-quote";
  if (m === "POST" && pathname === "/api/auth-code/issue") return "auth-code-issue";
  if (m === "POST" && pathname === "/api/server/register") return "server-register";
  if (m === "POST" && pathname === "/api/box-claim/key") return "box-claim-key";
  if (/^\/api\/box-claim\/mailbox\/[0-9a-f]{64}\/(?:to-box|to-phone)$/.test(pathname)) {
    if (m === "POST") return "box-claim-mailbox-post";
    if (m === "GET") return "box-claim-mailbox-read";
  }
  // Recovery re-pair initiate. NOT /re-pair/object or /re-pair/complete:
  // both are bounded by the single pending row they act on, and rate-
  // limiting a finalization would strand a legitimate recovery.
  if (m === "POST" && /^\/api\/users\/[^/]+\/re-pair$/.test(pathname)) {
    return "re-pair-initiate";
  }
  if (m === "POST" && /^\/api\/users\/[^/]+\/re-pair\/veto$/.test(pathname)) return "re-pair-veto";
  // Recovering the admin key (docs/account-key-rotation.md): asking is a recovery initiate, a veto a recovery veto;
  // the wait screen's read, the asker's cancel and the release are bounded by the one request they act on.
  if (m === "POST" && /^\/api\/users\/[^/]+\/admin-root-recovery$/.test(pathname)) return "re-pair-initiate";
  if (m === "POST" && /^\/api\/users\/[^/]+\/admin-root-recovery\/veto$/.test(pathname)) return "re-pair-veto";
  if (/^\/api\/users\/[^/]+\/admin-root-recovery(?:\/(?:cancel|release))?$/.test(pathname) && m !== "OPTIONS") return "account-key-device";
  if (m === "POST" && /^\/api\/users\/[^/]+\/account-key-rotation$/.test(pathname)) return "account-key-rotation";
  if (/^\/api\/accounts\/[^/]+\/devices\/[^/]+\/(?:key|receive-key|umk-rotation(?:\/ack)?)$/.test(pathname) && m !== "OPTIONS") return "account-key-device";
  if (m === "PUT" && /^\/api\/users\/[^/]+\/admin-root-attestation$/.test(pathname)) return "account-key-device";
  if (m === "POST" && pathname === "/api/boot/suspension/box") return "boot-suspension-box";
  if (m === "POST" && /^\/api\/users\/[^/]+\/totp\/verify$/.test(pathname)) {
    return "totp-verify";
  }
  // The admin's code check on the recovery download: turning it on carries a code (the same 5 per 15 min per
  // account as every other code check); a begin mints a secret and stores nothing, so it rides the challenge budget.
  if (m === "POST" && /^\/api\/users\/[^/]+\/recovery-totp$/.test(pathname)) return "totp-verify";
  if (m === "POST" && /^\/api\/users\/[^/]+\/recovery-totp\/begin$/.test(pathname)) return "recovery-challenge";
  if (/^\/api\/recovery\/by-username\/[^/]+$/.test(pathname)) {
    if (m === "GET") return "recovery-meta";
    if (m === "DELETE") return "recovery-by-username";
  }
  if (m === "POST" && /^\/api\/recovery\/by-username\/[^/]+\/challenge$/.test(pathname)) {
    return "recovery-challenge";
  }
  // The passkey-gated wrappedUmk fetch shares its budget (3 per 15 min per usernameHash) with the record's DELETE,
  // so a guesser can't rotate between them to double their attempts (a fetch that carries a code also spends the
  // `totp-verify` budget, route.ts). The metadata GET checks nothing and returns no secret, so it is on `recovery-meta` instead: the apps' Home reads it on every open and
  // used to empty this budget before the owner ever tried to recover.
  if (
    m === "POST" &&
    /^\/api\/recovery\/by-username\/[^/]+\/fetch$/.test(pathname)
  ) {
    return "recovery-by-username";
  }
  // v2 device-addressing (S3.3). Order matters: the longer `/revoke`
  // suffix must hit BEFORE the bare `/device-grants` literal.
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/device-grants\/revoke$/.test(pathname)
  ) {
    return "device-grants-revoke";
  }
  if (m === "POST" && /^\/api\/users\/[^/]+\/device-grants$/.test(pathname)) {
    return "device-grants-mint";
  }
  // Watch delegate keys (Phase 2c). Same ordering: `/revoke` before the bare.
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/watch-delegates\/revoke$/.test(pathname)
  ) {
    return "watch-delegates-revoke";
  }
  if (m === "GET" && /^\/api\/users\/[^/]+\/watch-delegates$/.test(pathname)) {
    return "watch-delegates-list";
  }
  if (m === "POST" && /^\/api\/users\/[^/]+\/watch-delegates$/.test(pathname)) {
    return "watch-delegates-mint";
  }
  // Per-user-cert ACME account-key grants. Same ordering: `/revoke` before bare.
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/acme-account-keys\/revoke$/.test(pathname)
  ) {
    return "acme-account-keys-revoke";
  }
  if (m === "GET" && /^\/api\/users\/[^/]+\/acme-account-keys$/.test(pathname)) {
    return "acme-account-keys-list";
  }
  if (m === "POST" && /^\/api\/users\/[^/]+\/acme-account-keys$/.test(pathname)) {
    return "acme-account-keys-mint";
  }
  // #28 Option B — seal-to-box ACME account-key delivery. ONE path
  // (`/api/server/<domain>/acme-account-key`, singular — distinct from the
  // plural per-user grant routes above) discriminated by method.
  if (/^\/api\/server\/[^/]+\/acme-account-key$/.test(pathname)) {
    if (m === "POST") return "acme-key-deposit";
    if (m === "GET") return "acme-key-release";
    if (m === "DELETE") return "acme-key-delivery-revoke";
  }
  // Per-user-cert mint-reservation lease. `/release` before the bare acquire.
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/mint-reservation\/release$/.test(pathname)
  ) {
    return "mint-reservation-release";
  }
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/mint-reservation$/.test(pathname)
  ) {
    return "mint-reservation-acquire";
  }
  if (m === "GET" && /^\/api\/account\/resolve\/[^/]+$/.test(pathname)) {
    return "account-resolve";
  }
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/read-token$/.test(pathname)) {
    return "account-read-token";
  }
  if (m === "POST" && /^\/api\/users\/[^/]+\/share-key-attestation$/.test(pathname)) {
    return "share-key-attestation";
  }
  if (m === "POST" && /^\/api\/accounts\/[^/]+\/devices\/[^/]+\/rollover-key-attestation$/.test(pathname)) {
    return "rollover-key-attestation";
  }
  if (m === "POST" && pathname === "/api/share-inbox") {
    return "share-inbox";
  }
  if (m === "POST" && pathname === "/api/service-invites/redeem") {
    return "service-invite-redeem";
  }
  // Phase 3b — vouched cross-device admit.
  if (m === "POST" && /^\/api\/users\/[^/]+\/devices\/admit$/.test(pathname)) {
    return "device-admit";
  }
  // Desktop-builder base-ISO manifest poll.
  if (m === "POST" && pathname === "/api/iso-manifest") {
    return "iso-manifest";
  }
  // Canonical per-order provisioning-status POST. (The GET read isn't rate-
  // limited here — only the mutating POST the box hits.)
  if (m === "POST" && /^\/api\/order\/[^/]+\/status$/.test(pathname)) {
    return "provision-status";
  }
  if (m === "POST" && /^\/api\/order\/[^/]+\/server-seen$/.test(pathname)) {
    return "server-seen";
  }
  // #43 — IRK-signed outstanding-orders reconcile read (POST-with-signed-body).
  if (
    m === "POST" &&
    /^\/api\/users\/[^/]+\/outstanding-orders$/.test(pathname)
  ) {
    return "outstanding-orders";
  }
  // SEC-2 — STK-signed push relay.
  if (m === "POST" && pathname === "/api/push/relay") {
    return "push-relay";
  }
  // SEC — IRK-signed push-token revoke. DELETE /api/push/<token-id>. The
  // `relay` and `register` sub-paths are matched above / are POSTs, so a
  // DELETE on /api/push/<id> is unambiguously the revoke.
  if (m === "DELETE" && /^\/api\/push\/[^/]+$/.test(pathname)) {
    return "push-revoke";
  }
  // SEC-3 — LLM-promo issuance.
  if (m === "POST" && pathname === "/api/llm-promo/issue") {
    return "llm-promo-issue";
  }
  // The shim's /api/free-ai/allowance check comes from Cloudflare's own
  // addresses on every model call, and is token-authenticated: not limited.
  if (m === "POST" && (pathname === "/api/free-ai/token" || pathname === "/api/free-ai/status")) {
    return "free-ai";
  }
  // Monetization — voucher redeem + public allowance read.
  if (m === "POST" && pathname === "/api/voucher/redeem") {
    return "voucher-redeem";
  }
  if (m === "POST" && pathname === "/api/vouchers/redeem") return "vouchers-redeem";
  if (m === "POST" && (/^\/api\/vault\/(open|writers|request)$/.test(pathname) || /^\/api\/accounts\/[^/]+\/vault-included$/.test(pathname))) return "vault";
  if (/^\/api\/server\/[^/]+\/proxy-(?:order|alert)$/.test(pathname)) return "box-proxy-lane";
  if (m === "POST" && pathname === "/api/vouchers/test-issue") return "vouchers-test-issue";
  if (m === "POST" && pathname === "/api/vouchers/paid-issue") return "vouchers-paid-issue";
  if (m === "POST" && pathname === "/api/vouchers/stripe/checkout") return "vouchers-stripe-checkout";
  if (m === "POST" && pathname === "/api/vouchers/exchange") return "vouchers-exchange";
  if (m === "POST" && pathname === "/api/vouchers/stripe/batch-checkout") return "vouchers-batch-checkout";
  if (m === "POST" && pathname === "/api/vouchers/batch-issue") return "vouchers-batch-issue";
  if (m === "POST" && pathname === "/api/vouchers/apple/notifications") return "vouchers-apple-notifications";
  if (/^\/api\/accounts\/[^/]+\/voucher-wallet$/.test(pathname)) return "voucher-wallet";
  if (m === "GET" && /^\/api\/users\/[^/]+\/(?:allowance|plan-attestation|overlay)$/.test(pathname)) {
    return "user-allowance";
  }
  if (m === "POST" && (pathname === "/api/stripe/checkout" || pathname === "/api/stripe/app-checkout")) {
    return "stripe-checkout";
  }
  if (m === "GET" && /^\/api\/users\/[^/]+\/purchases$/.test(pathname)) {
    return "user-purchases";
  }
  return null;
}

/**
 * Pull the IRK pubkey hex out of a parsed request body. Each endpoint
 * keeps the IRK in a different slot — we accept the variation rather
 * than fighting it since the handlers themselves already know where
 * to look. Returns `undefined` if the body is missing/garbage; the
 * caller falls back to per-IP rate-limiting alone.
 *
 * The hex shape is sanity-checked but NOT fully Ed25519-validated —
 * a malformed value just produces a different rate-limit bucket. The
 * downstream handler does the proper signature verification.
 */
export function extractIrkPub(endpoint: RateLimitEndpoint, body: unknown): string | undefined {
  if (!body || typeof body !== "object") return undefined;
  const b = body as Record<string, any>;
  let candidate: unknown;
  if (endpoint === "username-claim") candidate = b.request?.irkPub;
  else if (endpoint === "auth-code-issue") candidate = b.code?.userPubKey;
  else if (endpoint === "server-register") candidate = b.request?.authCode?.userPubKey;
  else if (endpoint === "device-grants-mint") {
    // The grant body itself doesn't carry the user IRK pub directly —
    // the signer IS the user IRK, but the wire shape exposes the
    // grant's devicePubKey, not the IRK. Per-IRK throttling here
    // would need a username→IRK lookup we don't want at edge speed.
    // We fall back to per-IP (the bucket's first axis); the per-IRK
    // axis effectively no-ops when extractIrkPub returns undefined.
    candidate = undefined;
  } else if (endpoint === "device-grants-revoke") {
    // Same shape — the revoke envelope identifies the user by
    // `request.username`, not by IRK pub. Per-IP suffices at the
    // edge; the handler does the full IRK signature check.
    candidate = undefined;
  } else if (
    endpoint === "watch-delegates-mint" ||
    endpoint === "watch-delegates-revoke"
  ) {
    // Watch delegates mirror device grants: the wire shape identifies the
    // user by `grant.username` / `request.username`, not by IRK pub. Per-IP
    // suffices at the edge; the handler does the full IRK signature check.
    candidate = undefined;
  } else if (
    endpoint === "acme-account-keys-mint" ||
    endpoint === "acme-account-keys-revoke" ||
    endpoint === "acme-key-deposit" ||
    endpoint === "acme-key-delivery-revoke"
  ) {
    // Per-user-cert ACME account-key grants + #28 seal-to-box delivery mirror
    // device grants / watch delegates: the wire shape carries `grant.username`
    // / `request.username`, not the IRK pub. Per-IP suffices at the edge; the
    // handler does the full IRK signature check. (acme-key-release is a public
    // box poll — never reaches here; it's per-IP only by its LIMITS entry.)
    candidate = undefined;
  } else return undefined;
  return typeof candidate === "string" && /^[0-9a-fA-F]{64}$/.test(candidate)
    ? candidate.toLowerCase()
    : undefined;
}

/** The account an own-account route names (`/api/users/<u>/...`, `/api/accounts/<u>/...`), lowercased. */
export function accountNameInApiPath(pathname: string): string | undefined {
  const m = pathname.match(/^\/api\/(?:users|accounts)\/([^/]+)/);
  if (!m) return undefined;
  try {
    return decodeURIComponent(m[1]!).trim().toLowerCase();
  } catch {
    return m[1]!.toLowerCase();
  }
}

/**
 * Count one account-not-found answer (docs/account-gone.md) against the same
 * budget, per source and per name, as the public `account/resolve` lookup, so
 * the 404 is no cheaper to enumerate than resolve is. A real account is never
 * charged: only the missing-account answer calls this.
 */
export async function chargeAccountGone(
  env: RateLimitEnv,
  input: { ip: string | null; name: string | undefined },
  ctx?: WaitUntilLike,
): Promise<RateLimitedResult | AllowedResult> {
  return checkRateLimit(
    env,
    { endpoint: "account-resolve", ip: input.ip, ...(input.name ? { usernameHash: input.name } : {}) },
    ctx,
  );
}

/** Pull the username hash out of the recovery path (`/api/recovery/by-username/<hash>[/fetch]`). */
export function extractUsernameHash(pathname: string): string | undefined {
  const m =
    pathname.match(/^\/api\/recovery\/by-username\/([^/]+)$/) ??
    pathname.match(/^\/api\/recovery\/by-username\/([^/]+)\/fetch$/) ??
    pathname.match(/^\/api\/recovery\/by-username\/([^/]+)\/challenge$/) ??
    pathname.match(/^\/api\/account\/resolve\/([^/]+)$/) ??
    // Re-pair initiate is keyed by its TARGET account, so one handle
    // can't be hammered from a rotating source address.
    pathname.match(/^\/api\/users\/([^/]+)\/re-pair$/) ??
    pathname.match(/^\/api\/users\/([^/]+)\/admin-root-recovery$/) ??
    pathname.match(/^\/api\/users\/([^/]+)\/totp\/verify$/) ??
    pathname.match(/^\/api\/users\/([^/]+)\/recovery-totp(?:\/begin)?$/) ??
    pathname.match(/^\/api\/accounts\/([^/]+)\/read-token$/) ??
    pathname.match(/^\/api\/users\/([^/]+)\/share-key-attestation$/) ??
    pathname.match(/^\/api\/accounts\/([^/]+)\/devices\/[^/]+\/rollover-key-attestation$/) ??
    pathname.match(/^\/api\/dev\/sample-user\/([^/]+)\/voici-example-page$/) ??
    pathname.match(/^\/api\/users\/([^/]+)\/apps\/[^/]+\/voici-name$/) ??
    pathname.match(/^\/api\/accounts\/([^/]+)\/messages-attestation$/);
  if (!m) return undefined;
  // One budget per account however the path spells it (case, escapes).
  try {
    return decodeURIComponent(m[1]!).trim().toLowerCase();
  } catch {
    return m[1]!.toLowerCase();
  }
}

/**
 * Bound `/qr-pipe` and `/builder-pipe` WebSocket upgrades per client IP.
 * Each accepted upgrade materialises a relay Durable Object that pays
 * storage + alarm overhead even with hibernation; unauthenticated
 * /qr-pipe traffic is what burned the DO free-tier duration before the
 * hibernation fix landed. Generous enough for legitimate users (page
 * reloads, ~4-minute pre-expire renewals while engaged), tight enough
 * that one source can't fan out thousands of DOs. The two pipes count
 * separately. Without an IP there is nothing to key on, so it passes.
 */
export async function checkPipeUpgrade(
  env: RateLimitEnv,
  pipe: "qr-pipe-upgrade" | "builder-pipe-upgrade",
  ip: string | null,
): Promise<RateLimitedResult | AllowedResult> {
  if (!ip) return { limited: false };
  return checkRateLimit(env, { endpoint: pipe, ip });
}

const relayedRequests = new WeakSet<Request>();

/** Mark a request the OHTTP gateway decrypted (no header, so a client can't claim it). */
export function markRelayed(request: Request): Request {
  relayedRequests.add(request);
  return request;
}

/**
 * The identifier for the "ip" axis. A request that came through the private
 * relay has no address of its own (every one arrives from the relay's), so it
 * is keyed by what it names or who signed it; one with neither shares a single
 * relay bucket rather than going unmetered (docs/outbound-proxy.md §OHTTP).
 */
export function clientKey(
  request: Request,
  endpoint: RateLimitEndpoint,
  pathname: string,
  irkPub: string | undefined,
  body?: unknown,
): string | null {
  if (!relayedRequests.has(request)) return clientIp(request);
  const serial = endpoint === "provision-status" ? /^\/api\/order\/([^/]+)\/status$/.exec(pathname)?.[1] : undefined;
  if (serial) return `relay:order:${serial}`;
  // Every phone's spend arrives from the relay: one shared bucket would refuse real payments at scale, so a
  // relayed spend is keyed by the account it pays for. A made-up name gets its own bucket, so each such request
  // still costs at most one request's RSA checks (maxPerRequest vouchers).
  if (endpoint === "vouchers-redeem") {
    const u = (body as { username?: unknown } | undefined)?.username;
    if (typeof u === "string" && /^[a-z0-9-]{1,64}$/i.test(u)) return `relay:redeem:${u.toLowerCase()}`;
  }
  if (endpoint === "box-proxy-lane") {
    const d = /^\/api\/server\/([^/]+)\//.exec(pathname)?.[1];
    if (d) return `relay:lane:${d.toLowerCase()}`;
  }
  if (irkPub) return `relay:irk:${irkPub}`;
  return "relay";
}

/** Read the client IP from CF-Connecting-IP, falling back to X-Forwarded-For first hop. */
export function clientIp(request: Request): string | null {
  const cfip = request.headers.get("cf-connecting-ip");
  if (cfip) return cfip;
  const xff = request.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return null;
}
