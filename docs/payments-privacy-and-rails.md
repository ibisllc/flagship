# Payments: rails, privacy and the recommended mix

## Owner decision — configurable feature rights

The owner chose signed, account-bound feature entitlements on 2026-12-03. This is planned work, not yet
implemented. This decision supersedes the older instructions below to keep the tier-only plan attestation
unchanged. Anonymous payment vouchers still pay for plan time. A separately signed entitlement records the
effective feature rights and limits, the paid-through time and the shorter entitlement expiry. The issuer
derives the rights from a changeable server-side policy when issuing each entitlement. A device fetches and
verifies the entitlement, and uses its rights for features it already implements. Unknown rights are ignored
and unsupported features require a software update.

Bind the entitlement to the account's cryptographic identity, with proof of possession at independently
controlled services. Design for account-key rotation, account name reuse, replay and concurrent refresh.
Preserve verification through the existing CA trust chain and define a safe migration from v1 attestations
before enforcing the new format. Free accounts need signed rights too. Keep paid-through time distinct from
entitlement expiry and specify offline behavior and the effect on already-paid customers before rollout.

A user controls their own box and can change its local feature checks. Flagship-operated services independently
verify authorization before supplying their resources. Vault's current blinded included-space grants and
vault-specific identity must retain their unlinkability to the account. Do not attach the account entitlement
to Vault requests without a privacy-preserving design and verification. Preserve the existing limits until
the new policy is live. Audit every tier-based gate, all clients, organization plans, policy propagation,
release compatibility and the effects of changing prices on already-purchased time.

### Implementation plan — 0.5, 2026-12-03

**Status:** design only. The owner permits a breaking change for existing clients and boxes. The engineering
team should remove the v1 authorization path at the coordinated cutover, not erase accounts or wallet balances.
No claim below means that configurable rights have already shipped.

**Trust and scope.** A person with root on their own box can bypass its local gate; signing prevents forgery to
honest boxes and independently controlled services. A signed bearer document can be copied, so each
Flagship-operated service that relies on it must authenticate a currently authorized principal and bind its
request to the entitlement's account or organization. Shared credentials or an owner deliberately allowing
another party to act as them cannot be distinguished cryptographically. The entitlement is account-level
and must never be exposed to apps or visitors, because it would let separate apps correlate the owner.
Feature IDs and policy values must not carry owner identity into AI prompts or model-visible logs.

**Policy catalog.** Add one typed, validated server-side policy document, with a monotonic revision, activation
time and complete rights for Free, Pro, Pro Max and Business. Put the active policy and revision in an atomic,
durable control-plane record. Updates are authenticated, audited, validated before publication and activated
atomically; avoid relying on a cached Worker environment update as an instantaneous global switch. Keep
`PAYMENTS_CONFIG` for price and spending numbers until the same revisioned administration path owns those
values. An invalid, incomplete or stale policy is an operational failure, never an implicit grant. Record
the policy revision used at each decision. Seed the catalog with the exact existing rights.

Use named, versioned capabilities, each with a type and unit. At minimum cover app sync's active app count,
cluster backup and its eligible peer count, custom-domain count, co-manager share count, separate per-server
access lists, outbound proxy, included Vault blocks, public egress and AI allowances, and the Business
features and seat limits currently enforced by org plan gates. Represent a limit as an explicit finite
nonnegative integer or an explicit unlimited tag. Missing or malformed rights cannot mean unlimited.
Keep the three account ranks and their security rules independent of payment. Audit all tier comparisons,
plan helpers and client assumptions before declaring the list complete. Prices and capability rights are
separate policy fields so changing one never silently changes the other.

**Wire format and issuer.** Introduce a new tagged protocol version with explicit subject kind (account or
organization), a stable account or org identifier, the current authorized account-key binding or org authority
epoch, plan label for display, paid-through timestamp, issued-at, expiry, policy revision and the complete
typed capability set. Specify canonical UTF-8 bytes, ordering, integer ranges and domain separation before
coding; reject duplicates, unknown versions, malformed fields and overlong validity. Unknown capability names
may be ignored by an older verifier but never create authorization. The CA signs the exact canonical bytes
using the existing maintainer pin, CA chain and live lease. Sign free entitlements as well as paid ones.
The issuer reads subscription state, authoritative current identity and one atomic active policy snapshot.
It must not accidentally pair rights from one revision with another revision number under concurrent updates.
Paid-through, grace and expiry are distinct fields with one documented effective-plan rule across issuer,
meter and box; today `effectiveTierOf` applies 72-hour grace while `PlanCheck.tier()` compares the raw
paid-through time, which can disagree.

**Identity and replay.** Personal issuance must obtain the current authenticated account key from the
authoritative username record and bind the account incarnation as well as the username, so reclaiming a
name cannot revive an old entitlement. Explicitly define whether the stable subject is a new immutable ID
or an already anchored account root after examining rename, reclaim and legacy rows; never assume a username
alone is an immutable identity. Validate a box's existing membership and read-token flow and the current
STK before returning its account rights. For services receiving an entitlement, authenticate the caller
with a fresh signed challenge that includes audience, operation, request digest, expiry and nonce, then
check authority against the current membership and the entitlement subject. Reject nonce reuse, wrong
audience, a transferred token for another subject, removed devices and boxes, and an old identity epoch.
Do not put an account-wide identifier on app-facing or visitor-facing channels.

Account-key rotation must atomically update the binding or follow the verified rotation chain already used by
boxes; a newly removed device must not obtain fresh rights. Ensure an old but unexpired entitlement cannot
authorize a new request after revocation on Flagship infrastructure by checking current identity epoch or
revocation state. Boxes offline during rotation retain only their locally verified state until refreshed.
Prevent rollback of a cached entitlement using persisted subject incarnation, policy revision, issue time and
identity epoch; specify how the box accepts a legitimate policy rollback as a *new higher revision*. Protect
against concurrent refresh overwriting newer state and against clock skew or rollback. Persist atomically.

**Refresh, offline and changes.** Reuse the box's authenticated `BoxReadToken` fetch and CA verification,
with a provisional three-hour refresh and 26-hour entitlement lifetime matching v1. Refresh immediately
after a successful spend, plan change, authority rotation, reconnect or policy-change notification, with
backoff and jitter. A notification is only a hint; the signed fetch is authoritative. During an outage keep
the last valid entitlement only until its signed expiry. On expiry report unknown, block new uses of paid
Flagship resources and keep existing data and already-created user access intact. Per-feature transitions
must explicitly specify how running work stops or remains available; cluster copies, backups and app data
must never be deleted by a lapse. Keep receipt of free rights possible after reconnect. Do not interpret an
unreachable server as a signed downgrade to Free. The exact maximum offline grace and customer notice policy
remain owner decisions; current v1 grace is a starting assumption, not a new owner decision.

Policy changes take effect for new online authorization immediately after atomic activation and for boxes
when they obtain a fresh entitlement, at latest when their previously signed entitlement expires. Offline
boxes cannot receive a change. Existing prepaid time is a stored absolute end and must not be rewritten
when price changes. A new voucher spend uses the policy active at the transaction's linearization point;
persist the revision with its receipt for audit, ensure retry and concurrent spend idempotency, and define
pricing of plan changes separately. Before reducing benefits or raising prices, decide notice and any
grandfathering explicitly. Update store product prices separately where required. A device cannot acquire
new executable functionality without a software update, but can enable a capability it already understands.

**Design review and shipping criteria.** Adopt centrally resolved rights for existing features. The benefit
is that one policy change can update the offer, enforcement and UI together. A hard-coded egress meter
beside a configurable advertised allowance is already a concrete reason to do this. The cost is a new
policy authority and more failure modes during renewal and outages. Use a single resolver inside the
authenticated control plane. Issue a signed snapshot where another component must verify a decision
independently or offline. Reuse an existing authenticated operation when it already binds the current
caller to the subject and request. Use a distinct proof only where that binding is missing.

Before enabling automatic spend under mutable prices, address these durability and consent issues:

- Personal redemption in `blindVouchers.ts` reads the tier, records spent nullifiers, then writes an absolute
  end date through `grantTier`. Those writes can separate on interruption, and two independent spends can
  calculate from the same old end date. Commit spent markers and the credit together, conditional on the
  account version. Provide an idempotent retry result without creating a persistent link to the original
  voucher purchase. Test simultaneous spends and interruption before and after durable commit.
- A spend currently names the target account and plan. Preserve the ability to gift credit while requiring
  the beneficiary's authorization for an operation that changes its existing plan or converts prepaid time.
  Let the wallet specify a minimum credit or maximum effective price with its spend. Refuse a changed quote
  before consuming value. A public catalog refresh alone is insufficient consent to a higher auto-pay rate.
- Vault included issuance signs blinded requests, marks the month issued and returns the signatures. A lost
  reply can strand the month's grant. Support an authenticated retry for the identical blinded batch and
  reject a different second batch. Keep grant redemption unlinkable. A redeemed allowance is capacity,
  not authority to read or write objects. Retain vault owner and writer checks at their existing endpoints.
- A copied entitlement must grant no additional service access or capacity. Define whether each limit
  applies per account, org, vault or box. Enforce shared scarce resources with atomic reservations or the
  existing meter at the service boundary. Two boxes can each satisfy a local count check while together
  exceeding an account-wide cap. Describe box-only limits as cooperative when independent accounting is
  infeasible or would reveal private app usage. Local data export and recovery must work during a billing outage.

For the first cut, exercise one centrally metered allowance and one box feature through the full policy
change, rotation and outage paths before converting the remaining gates. Retain the existing blind Vault
allowance for that trial. Its bounded transferability is a product decision. A general anonymous credential
system would add complexity without removing the possibility of deliberate credential sharing. Check live
rights expansion with a Free account, then a reduction with existing data, pending writes and two active
devices. A policy rollback needs a fresh higher revision; it must preserve money already spent and resources
already reserved. Apply the published Vault retention policy separately from entitlement refresh failures.

**Enforcement inventory and ordered work.**

1. Add the validated policy storage, atomic update/admin operations and capability resolver shared by
   `.com` decisions and the attestation issuer. Wire price numbers to actual enforcement as well as display:
   `packages/control-plane/src/meter.ts` currently hard-codes egress and AI tier tables, while
   `paymentsConfig.ts` publishes configurable included GB. Reconcile all quota paths and relay batch checks.
2. Implement canonical personal and organization entitlement protocols, shared vectors and rejection cases
   in `packages/protocol/src/planAttestation.ts` and consumers. Preserve independent account and org
   subjects. Business rights derive from org plan state, seat count and org authority, never a personal
   account's paid status. Enforce admin-only rank changes and current organization protections independently.
3. Update `packages/control-plane/src/planAttestation.ts`, `orgPlan.ts`, routes and storage to sign
   resolved rights from the authenticated subject. Replace tier gates in `customDomainEntitlement.ts`,
   `customDomain.ts`, `customDomainVerifier.ts`, `customDomainRedirections.ts`, `serverShares.ts`,
   `orgServers.ts`, `orgs.ts`, `orgConnectors.ts` and metering with the shared resolver. Keep custom
   domain suspension grace, existing shares and the relay's quota behavior explicit.
4. Replace tier-derived checks in box `accessScope.ts`, `accessScopeHttp.ts`,
   `appSync/service.ts`, `clusterBackup/source.ts`, `shares/coManagerCap.ts`,
   `outboundProxy/http.ts`, `orgPlanCheck.ts` and their `index.ts` wiring. Pass precise typed
   entitlements, including Business rights, into sync instead of treating every org as unconditionally
   entitled. Audit the remaining repository and feature branches for all tier and price checks.
5. Update web, iOS, Android, watch and Studio displays and tests to show the effective signed limits and
   server refusals, with localized generic feature descriptions that do not promise an old tier. Keep UI
   display separate from server authorization. Refresh the generated web bundle and sign its shell at release.
6. Preserve Vault's blinded included-space issuance in `vault.ts`: determine the block count from resolved
   rights at issue time and issue once per account and period with atomic, retry-safe accounting. Redeem the
   unblinded grants against the vault ID. Use vault-specific owner and writer keys for protected Vault operations. Never send the account
   entitlement to Vault. **Tradeoff:** these blind tokens are bearer instruments and are transferable. Account
   proof of possession at issuance prevents another account claiming the allocation, but the owner can give a
   token away. Strict non-transferability at redemption plus account-to-vault unlinkability requires a
   separately designed and reviewed anonymous credential, or a conscious privacy tradeoff. Do not claim the
   existing mechanism supplies both. Free users may still buy Vault blocks, per the current owner decision.
7. Coordinate a breaking rollout: build signed releases and migrations, deploy the policy and issuer, publish
   updated phones and boxes, then enforce the new format in every independently hosted service in the deploy
   order. Existing clients can fail at cutover as authorized, but no bulk account wipe. Give clear update
   notice, preserve wallet balances, paid-through dates, encrypted Vault objects and existing access records.
   Re-sign, publish, verify current keys and exercise rollback before changing production policy. A rollback
   restores implementation and policy under a higher revision; it must not restore spent vouchers or reduce
   persisted epochs.

**Verification and release gates.** Add protocol vectors across TS, Swift and Kotlin for valid/invalid
signatures, changed rights, different subjects, key rotation, reclaimed name, expired/future token, duplicate
or malformed capability, old revision and wrong audience. Verify policy changes propagate without updating
devices, Free-to-paid-to-Free transitions, offline/reconnect, expiry and clock rollback, interrupted writes,
concurrent redeem/policy change and rollback. Test one set of real client entry points for each changed
surface. In the gym use a single fleet to exercise authenticated issuance, changing policy for Free/Pro/Pro
Max/Business, resource-side authorization and account rotation; isolate groups whose fixtures mutate the
same app. Test Vault's blind issuance, redemption and unlinkability separately, including replay and issuance
limits. Check existing paid-through time and voucher balances remain intact across the price change.

**Decisions needed before production:** stable identity/epoch representation after inspecting the actual
rotation and reclaim paths; maximum offline allowance; notice and grandfathering for reductions; and whether
the owner accepts transferable blind Vault grants or wants a separately reviewed unlinkable credential.

### Owner decisions, 2026-12-04: offline, reductions, Business cluster backup

**Offline.** A box keeps paid features that are ALREADY RUNNING (live sync of an app that syncs, cluster backup to the
holder it already has, a proxy in use, existing shares) on the last valid signed rights it holds until the account's
paid-through + 7 days, even when the 27-hour document has expired and `.com` can't be reached. The document signs this
end as `runningUntil` (`FEATURE_RIGHTS_RUNNING_AFTER_PAID_MS`; Free and a lapsed org: `runningUntil = expiresAt`; an
operator comp with no end: the document's expiry + 7 days). Starting anything NEW (sync for another app, a new cluster
holder, a new proxy, a new share or domain) still needs a fresh, unexpired document. Expiry is never Free, and no data
is ever touched: past `runningUntil` a running sync is held back with "can't check the plan" (data and copies stay).
Box: `RightsCheck.runningLimit/runningFlag/runningEnded` (`rightsCheck.ts`); verifier: `verifyFeatureRights(..., {
allowRunning: true })` returns `fresh: false` for such a document.

**Reductions.** Plans are bought month by month and a spend never puts a plan more than `maxAheadDays` (35,
`paymentsConfig.ts`) ahead; wallet vouchers are plain currency, not bound to benefits. So no per-purchase revision
tracking: a policy revision that lowers any right (a smaller finite limit, unlimited to finite, a flag off, a removed
capability or plan) is published only if it activates at least the payments config's current `maxAheadDays` + 2 days
after publication (`publishRightsPolicy`: 409 `reduction-too-soon` with `earliest`; exactly at the boundary is
accepted). Every plan bought before the publication then ends before the reduction applies. Non-reducing revisions are
unchanged (they may activate at once). From publication until activation the reduction is shown to the apps: the
public `GET /api/rights/policy` carries `pendingChange` (`revision`, `publishedAt`, `activatesAt`, `reductions[]` of
`{plan, id, from, to}`), and each feature-rights document carries an unsigned `pendingChange` for its own plan. Raising
`maxAheadDays` in `PAYMENTS_CONFIG` (an environment secret, so there is no publish to refuse) can't bypass this: while
a reduction is pending every spend's lead limit is `min(configured, (activatesAt − publishedAt) in days − 2)`
(`effectiveMaxAheadDays`, applied once at the top of `handleVoucherRedeem` for personal, org and Vault spends), and a
publish under a raised config needs the raised notice.

**Business cluster backup.** Business gets cluster backup like Pro Max (every server in server order). Published as
rights policy revision 2 by D1 **0179** (`RIGHTS_POLICY_REVISION_2`, digest `e67d3688…59cb3`), on top of the 0176
seed, which is not edited. An org's box reads the ORG's signed rights for cluster backup and never falls back to the
operating account's personal plan (`clusterBackup/source.ts` `orgBox`).

### Rights inventory — as enforced on `release/0.5`, 2026-12-04

The seed for the policy catalog (§11 A of the 0.5 resume runbook). Every number is the one the code enforces today;
nothing here changes a price or an allowance. Internal tiers: Free `free`, Pro `hobby`, Pro Max `maker`; Business is an
org plan (`orgs.plan_tier = business`). "Unlimited" is the explicit tag, never a missing value. The capability ids are
the ones `packages/protocol/src/featureRights.ts` declares.

| Capability id | Type, unit | Subject (scope) | Free | Pro | Pro Max | Business | Enforced at | Shown in the apps | On downgrade or lapse |
|---|---|---|---|---|---|---|---|---|---|
| `egress.monthly-bytes` | limit, bytes a calendar month | account (org: pooled) | 25 GiB | 250 GiB | 500 GiB | none per account (see next row) | `.com` `meter.ts` `METER_RESOURCES.egress` judged on every relay batch (`meterReportBatch`); the `.services` relay throttles | webapp/iOS/Android Plan: Free's "25 GB" is hard-coded text, paid from `/api/payments/config` `plans.*.includedGb` | throttled to 256 kbit/s past the allowance plus prepaid top-ups; never cut |
| `egress.monthly-bytes-per-seat` | limit, bytes a month per paid seat | org (pooled) | – | – | – | 100 GiB | `.com` `orgEgressBytesFor` (config `business.egressGbPerSeat`) | org Plan screen | throttled like Free |
| `ai.monthly-tokens` | limit, tokens a month | account | 1,000,000 | 5,000,000 | 20,000,000 | – | `.com` `llmPromo.ts` `meterCheck("ai-tokens")` before a free-AI pass | counts only, no plan text | no new free-AI pass until the month resets (placeholder numbers, `meter.ts`) |
| `sync.apps` | limit, apps with live sync on | account (cooperative, box) | 0 | 1 | unlimited | unlimited (every org box is treated as entitled) | box `appSync/service.ts` `planAllows` | sync switch refusal sentence | the switch is held back; data and the copy stay; an unknown plan never stops a running sync |
| `cluster-backup.servers` | limit, the first N servers in server order | account (cooperative, box) | 0 | 3 | unlimited | unlimited since revision 2 (0179; org boxes read the org's rights) | box `clusterBackup/source.ts` + `protocol/clusterBackup.ts` `clusterMembers` | Backups section state `needs-pro` / `outside-plan` | sending stops; copies already held stay with the holder |
| `custom-domains.count` | limit, domains | account | 0 | 1 | unlimited | – | `.com` `customDomainEntitlement.ts` (`customDomain.ts`, verifier, redirections) | domain screens, refusal strings | a lapsed domain is parked for 30 days (`CUSTOM_DOMAIN_GRACE_MS`), then released |
| `co-manager.shares` | limit, active shares (one person on one server) | account (`.com` + box) | 5 | 10 | 25 | – (the `enterprise` row, unlimited, is unreachable) | `.com` `serverShares.ts`, box `shares/coManagerCap.ts`, both `protocol/coManagerCap.ts` | refusal `co-manager-cap` with `plan` and `cap` | every existing share stays; none added until under the cap |
| `access-lists.per-server` | flag | account (box) | off | on | on | – | box `accessScope.ts` `PlanCheck.state() === "pro"` | the per-server list option | a verified lapse merges every app into its lead server's list, with a push |
| `outbound-proxy` | flag | account (box) | off | on | on | – | box `outboundProxy/http.ts` `proxyAvailable` (only a verified Free refuses) | the proxy row, "part of Pro" | a running proxy keeps working; a new one is refused once Free is verified |
| `vault.included-blocks` | limit, 50-GB blocks a month | account at blind issuance only (the vault never sees the account) | 0 | 1 | 4 | – | `.com` `vault.ts` `handleVaultIncludedIssue` (`config.vault.includedBlocks`; issued before marking the month: a lost reply strands it) | Vault screen "{n} GB included" | blocks end with the month; Vault read-only after 30 days unpaid, deleted after 60 (`vault.readOnlyDays`/`deleteAfterDays`) |
| `voici.names` | limit, custom voi.ci names held | account | 5 | 25 | 100 | – | `.com` `voiciNames.ts` `VOICI_NAME_LIMITS` | link field `limit` | names held stay; no new one over the limit |
| `voici.name-claims` | limit, claims a rolling 30 days | account | 10 | 100 | 500 | – | `.com` `voiciNames.ts` `VOICI_CLAIM_BUDGETS` | link field `nextChangeAt` | budget shrinks at once |
| `org.seats` | limit, live seats | org | – | – | – | the org's paid seats, or its trial `seat_limit` (10 for 30 days); min billed 3 | `.com` `orgPlanGate("new-seat")` | org seats screen | lapse: no new seats; existing seats kept |
| `org.lapse-gated` | flag set: new seat, raise role, add server, add admin, start connector | org | – | – | – | on while paid or in trial | `.com` `orgs.ts`, `orgServers.ts`, `orgConnectors.ts` | refusal `org-plan-lapsed` | removal, freezes, offboarding, export, log, directory, connector pause/retire and existing apps keep working |

Grace: personal plans keep their tier 72 h past `currentPeriodEnd` at `.com` (`PLAN_GRACE_MS`, not overridable),
but the box's `PlanCheck.tier()` compared the raw `paidUntil`: the signed rights carry one `graceUntil`. Prices and
spending rules stay in `PAYMENTS_CONFIG` (§11 of the runbook keeps them apart from rights).

### Client contract for the rights UI (0.5 runbook §11 B6; server side built 2026-12-04)

What the iOS, Android and webapp job builds against. The server side is on `release/0.5`; the clients were built
2026-12-04 (webapp `lib/featureRights.js` + `lib/rightsText.js`, shell v305; iOS `FlagshipCore/FeatureRights.swift` +
`FlagshipUI/Services/RightsText.swift`; Android `core/FeatureRights.kt` + `ui/screens/RightsText.kt`; parity rows
`feature-rights-display`, `voucher-spend-op`, `rights-refusals`). As built: a client verifies under the CA key its own
maintainer-chain check authorizes and the `caLeasePq.bindings` of `/api/maintainer-blessing`, with no audience (display);
it keeps the newest verified document per subject (never an older one) and shows it until `expiresAt`; the price a device
agreed to is kept on that device (a raise, served or refused `quote-changed`, waits for "Pay the new price"); an op is
kept with the exact vouchers it names until `.com` answers, and an unanswered one goes again first at the next tick.
Every user-visible sentence goes through `i18n/<surface>/*.json` (owner rule); the codes are not strings.

**Routes**

| Route | Auth | Answer |
|---|---|---|
| `GET /api/rights/policy` | none | `{ revision, digest, activatesAt, policy: { v: 1, plans: { free, pro, "pro-max", business } }, pendingChange? }`; 503 `rights-policy-unavailable`. `pendingChange` (from a reduction's publication until it activates): `{ revision, publishedAt, activatesAt, reductions: [{ plan, id, from, to }] }` (`to` null = removed). Describe each plan from this (not from hard-coded text: Free's 25 GB is `plans.free["egress.monthly-bytes"]`). Unsigned: display only. |
| `GET /api/users/<u>/feature-rights` | account read token (`authorization: Bearer`) | The signed `FeatureRights` document (featureRightsDocument.ts) with `audience` = the token's signer (`d:<deviceId>`, `irk`, `demo`). 503 `rights-issuer-unavailable` / `rights-policy-unavailable`; 401 as every read. |
| `GET /api/orgs/<id>/feature-rights` | org read token | The org's document (`plan` `business` or `business-lapsed`, `org.seats`, audience `o:<seatId>` or `s:<box>`). |
| `POST /api/vouchers/redeem` (account form) | none, or body `auth` | New body fields, all optional for old wallets: `op` (32 lowercase hex, random per spend, reused on retry), `quote` (`{ unitMs, maxPaidUntil }` for a plan, `{ blockGb, blockUnits }` for overage: the numbers the wallet showed), `auth` (an account read token, required when the spend converts the account's running plan to another plan). |
| `POST /api/vouchers/redeem` (org and vault forms) | none | New optional body field `op` (32 lowercase hex, random per spend, reused on retry): the org's seats or overage block and the vault's paid or included blocks now commit in one D1 batch with the nullifiers and the reply (0177 + 0180); a retry of `op` after a lost reply returns the stored reply (checked before the lead limit) and spends nothing. Same codes as the account form (`op-mismatch`, `spend-busy`). |
| `POST /api/accounts/<u>/vault-included` (Vault included issue) | account read token (a key holder) | Unchanged shape; `blocks` now comes from `vault.included-blocks`; the identical blinded batch after a lost reply returns the same `sigs`. |

**Showing rights.** Verify the document as the box does (`verifyFeatureRights`: CA lease chain, `caPq` statement under
the pinned ca-track key, hybrid signature, subject, time; vectors `test-vectors/feature-rights`, `ca-key-pq`), then
show `rights` (known capability ids only), `plan`, `paidThrough` and `graceUntil` ("paid until", "kept until" during the
grace), and `expiresAt` only as freshness. `runningUntil` (signed) is the box's offline end for features already running;
the apps don't need to show it. **Notice of a reduction:** when the document carries `pendingChange` (unsigned, display
only: `{ revision, activatesAt, rights: [{ id, from, to }] }` for the document's own plan), show "On {date} your plan
changes: {right}: {from} → {to}" (one line per right, values described as the plan cards are) until `activatesAt`; never
use it for a decision. Refresh after a spend, at app start and when an answer says a right was
refused. Offline: show the held document until `expiresAt`, then "can't check your plan right now"; never show Free
for an unknown state. Unknown capability ids: ignore.

**Refusal codes to map to sentences** (new): `quote-changed` (price changed: show the new `unitMs` / `blockGb` and ask
again), `over-spending-cap`, `conversion-needs-account` (switching plans needs this account's device), `op-mismatch`,
`spend-busy` (try again), `voucher-key-exhausted` (existing), `rights-policy-unavailable`, `rights-issuer-unavailable`,
`crown-issuer-unavailable`, `sync-plan-limit` (`limit`, `syncing`: "Live sync for another app isn't part of this
plan"), `org-plan-right`, and for the operator tool only `reduction-too-soon` (`earliest`). The box's held-back
sentences are plan-neutral since 2026-12-04 and already mapped in the three apps (webapp `BOX_BLOCKED`, iOS
`AppSyncStrings.blockedMessage`, Android `AppSyncViewModel.blockedText`; shell v303): "Live sync for another app isn't
part of this account's plan." and "This server can't check this account's plan right now. Live sync for this app
starts once it can."

**Strings needed** (all surfaces, 7 languages): plan cards from the policy ("{n} GB a month", "{n} apps with live
sync" / "Every app", "{n} custom domains" / "Unlimited custom domains", "{n} people to share with", "{n} GB of Vault
included"), "Paid until {date}", "Kept until {date}", "Checking your plan…", "Can't check your plan right now", the
refusal sentences above, and "The price changed: {new}. Pay this instead?", and the reduction notice "On {date} your plan changes" with one line per
right.

**Parity.** Rows `feature-rights-display`, `voucher-spend-op` (op + quote + auth), `rights-refusals` (added
2026-12-04); the Swift, Kotlin and webapp readers of the `feature-rights` and `ca-key-pq` vectors exist and their
allowlist entries are gone. Web shell v305; sign it at release.

Status: **design 2026-11-13; payments steps 1-3 built 2026-11-17** on
`0.4/payments` (voucher core, phone-held wallet with trickle spending, Plan
screens); steps 4 and 5 (the Stripe web shop, App Store and Play in-app
purchases, packs only) built 2026-11-17 on `0.4/payments-rails`. Release 0.4,
item F2 "Subscriptions". Section 5.11 replaces the server-held stash of 5.3
and 5.4 with the owner's decision of 2026-11-17; section 11 says how the
rails are built; the owner's setup is `docs/runbooks/payments-setup.md`.

The owner's decision (2026-11-13): "Everything launches now. We need to weigh
the privacy and convenience of mixing Apple/google/stripe and
vouchers/crypto." "Everything" is the marketplace, Pro and Pro Max, custom
domains, custom names (dibs and paid name change) and the outbound proxy.

This doc weighs each way to pay, says what every party learns, checks the
store rules, and recommends one mix. It builds on `docs/anonymous-vouchers.md`
(the $1 blind-signed voucher, owner decisions of 2026-10-13) and
`billing/docs/spec/vouchers-v1-draft.md`, and replaces their open points where
it says so.

Read with: `docs/monetization-free-tier-first.md` (what we charge for),
`docs/naming-recovery-and-name-change.md` §6, §7 and §16 (name change and
dibs), `docs/metering.md` (the egress meter), `docs/outbound-proxy.md` (Pro
gate, OHTTP), `docs/service-access-gating.md` "Separate lists per server
(Pro)" (plan attestation).

## 1. The recommendation in short

1. **One currency.** Everything is priced in $1 blind-signed vouchers. An
   account never holds a payment, a card, a receipt or a store id. It holds
   only a plan and a paid-until date, which `.com` needs to meter the relay.
2. **Every rail is a voucher shop.** Apple in-app purchase, Google Play
   Billing, Stripe on the web and crypto (Monero first, Bitcoin over
   Lightning next) all sell the same vouchers. At redemption they look the
   same, so all buyers hide in one crowd.
3. **Subscriptions are a voucher drip.** A store or Stripe subscription
   mints a month of vouchers per paid period to whoever holds a random claim
   secret (the server). The payer's subscription and the account's plan are
   never joined in our data.
4. **The server pays its own bill.** The account's lead server holds the
   stash, spends 10 (Pro) or 20 (Pro Max) a month, and buys overage, a name
   change or an app from it. Issuing and redeeming go through the OHTTP relay
   the outbound-proxy branch already uses, so `.com` sees no IP at either end.
5. **The plan reaches the box as today:** the CA-signed
   `flagship/plan-attestation/v1`, whose only writer becomes voucher
   redemption. The username-linked Stripe path, the email-matched Monero
   flow and cash by mail on `feat/marketplace` go away.

## 2. What the branches hold today

`feat/marketplace` (tip `3908d2bb0`, 317 files over `main`), and its children
`feat/custom-names`, `feat/custom-domains`, `feat/outbound-proxy`.

| Piece | Where | Keep, change or drop |
| --- | --- | --- |
| `grantTier`, the single tier writer; `TierStorage` with `currentPeriodEnd` | `control-plane/src/tierGrant.ts` | Keep as the writer. Drop the `stripeCustomerId` / `stripeSubscriptionId` fields it stores on the account. |
| `effectiveTierOf` (a lapsed period reads free) | `control-plane/src/metering.ts` | Keep. Metering, custom domains and the proxy gate all read it. |
| Plan attestation: canonical bytes, vectors, `GET /api/users/<u>/plan-attestation` (read token), the box's `accessScope.ts` | `protocol/src/planAttestation.ts`, `control-plane/src/planAttestation.ts`, `server-daemon/src/accessScope.ts` | Keep unchanged. It already says only "account X is plan T until D". |
| Custom domain Pro gate (Free 0, Pro 1, Pro Max unlimited) | `control-plane/src/customDomainEntitlement.ts`, `customDomain.ts`, `customDomainVerifier.ts` | Keep. |
| Outbound proxy Pro gate (daemon-status `tier`, `403 pro-required`) and the OHTTP gateway in `.com` | `feat/outbound-proxy`, `control-plane/src/ohttpGateway.ts` | Keep. Reuse the OHTTP gateway and relay for voucher issue and redeem (section 5.4). |
| Stripe Checkout + webhook, subscriptions and paid apps | `control-plane/src/stripe.ts` | **Rework.** It stamps the username into the session and subscription metadata, so Stripe and our D1 both hold "this card pays for account X". Becomes a voucher shop (section 5.2). |
| Code vouchers (`FLAG-XXXXX-...`, SHA-256 of the code, kinds `tier`, `name-change`, `dibs-claim`, migrations 0052, 0093) | `control-plane/src/voucher.ts` | **Replace** with blind-signed $1 vouchers. Codes are issued by an admin after a payment, so the issuer can link payment, code and redeeming account. |
| Paid name change, consumes a voucher atomically, puts it back on failure | `feat/custom-names` `control-plane/src/nameChange.ts`, migration 0094 | Keep the checks. Change the payment input from a code to 10 (or 20 for dibs) blind vouchers. |
| Marketplace listings, prices (`flagship/set-app-price`), `grantAppPurchase`, install check by username, `app_sales` ledger with `buyer_account`, developer console | `control-plane/src/marketplace.ts`, `appPurchase.ts`, `developer.ts`, migrations 0090, 0091 | **Change.** Drop `buyer_account` from the ledger; licences unbound from the account (section 5.6). |
| `/pro` page: hand-operated, "send cash or Monero and email us your username", Stripe form asks for the username, code redeem form | `apps/web/public/pro.html` | **Rewrite.** Every flow on it links a payer to an account. |
| Allowance read, `TierStatusScreen` on iOS and Android, webapp `proBanner.js` | branch + `docs/mobile-monetization-spec.md` | Keep the read side. The mobile spec's rule "no purchase UI in the iOS app" is replaced by section 6. |
| Voucher core library | `billing/docs/spec/vouchers-v1-draft.md` | Draft only. Build it as `@ibisllc/billing-vouchers`. |

Two older docs disagree: `anonymous-vouchers.md` sells voucher packs by IAP;
`mobile-monetization-spec.md` and `monetization-free-tier-first.md` say the
apps never sell or redeem anything. This doc settles it in section 4.4.

## 3. The rails

Fees and terms below are from memory and public pages as of 2026-11-13.
Every figure marked "(check)" must be confirmed against the provider's
current price list before launch.

### 3.1 Apple in-app purchase and subscriptions

- **How.** StoreKit 2. Consumable products (voucher packs) and
  auto-renewable subscriptions (Pro, Pro Max). We verify the signed
  transaction (JWS) and follow renewals with App Store Server Notifications
  V2 and the App Store Server API.
- **Apple learns and keeps:** the Apple ID, its payment method, its country
  and billing details, that this Apple ID bought from Flagship, which
  product, when, every renewal and cancellation. Apple does not learn the
  Flagship account unless we tell it. We never set `appAccountToken`.
- **We learn:** a transaction id and an original transaction id (stable for
  the life of a subscription), the product, price, currency, the storefront
  country, renewal and refund events. No name, no email, no card.
- **Fees:** 30% standard; 15% under the Small Business Program (under $1M a
  year) and on subscriptions after the first year (check).
- **Refunds:** Apple decides, not us. We can answer consumption requests but
  cannot stop a refund. A refunded pack's vouchers cannot be clawed back.
- **Tax:** Apple is the merchant of record. It collects and remits VAT and
  US sales tax. Nothing for us to file per buyer.
- **Fraud:** Apple carries card fraud. Our exposure is refund abuse
  (buy, spend, ask for a refund).
- **Convenience:** the best on iPhone. Face ID, no card typed, manage or
  cancel in Settings.

### 3.2 Google Play Billing

- **How.** Play Billing Library. One-time consumable products and
  subscriptions. We verify with the Play Developer API
  (`purchases.products`, `purchases.subscriptionsv2`) and follow renewals by
  Real-time Developer Notifications (Pub/Sub). Purchases must be
  acknowledged within 3 days or Google refunds them.
- **Google learns and keeps:** the Google account, payment method, country,
  every purchase and renewal. We never set `obfuscatedAccountId` or
  `obfuscatedProfileId`.
- **We learn:** an order id, a purchase token (stable for a subscription),
  the product, price, region code, renewal and refund events.
- **Fees:** 15% on the first $1M a year and on subscriptions. Google
  announced lower rates in some regions for 2026; reports conflict (check).
- **Refunds, tax, fraud, convenience:** as Apple. Google is the merchant of
  record.

### 3.3 Stripe (cards, Apple Pay and Google Pay on the web)

- **How.** Stripe Checkout on `flagshipserver.com`, one-time payments for
  packs, Stripe Billing for subscriptions.
- **Stripe learns and keeps:** the card number, name on the card, card
  country, often the billing postcode, an email (Checkout collects one;
  whether it can be left out needs checking), IP address and device signals
  (Radar). With Apple Pay or Google Pay, a device token instead of the card
  number, but still a name and the issuing bank. The card network and the
  bank keep "this person paid Flagship".
- **We learn:** whatever Stripe passes to us: email, card country, last four
  digits, amounts. We can choose to keep almost none of it.
- **Fees:** about 2.9% + $0.30 for US cards, plus about 1.5% for
  international cards and 1% for currency conversion; Stripe Tax about 0.5%
  per transaction; $15 per dispute (check). The fixed $0.30 makes $1 or $10
  purchases expensive; packs of 30 or more are the sensible web products.
- **Refunds and chargebacks:** a buyer can dispute a charge for months. We
  lose the money and the dispute fee, and the vouchers are already spent.
- **Tax:** **we are the merchant of record.** We owe VAT to EU and UK
  consumers from the first sale (a non-EU seller has no threshold; EU
  non-Union OSS registration), and US sales tax where we pass a state's
  threshold. Stripe Tax computes it; we register and file. A
  merchant-of-record reseller (Paddle; Stripe's own managed offering) would
  take this over but sees the buyer's email and country and may refuse
  bearer vouchers (check).
- **Fraud:** **bearer vouchers bought with stolen cards are a classic
  carding target** (buy, resell, the real cardholder disputes). Needs Radar,
  3-D Secure, per-card limits and a cap per purchase.
- **Policy risk:** Stripe restricts some prepaid and stored-value
  businesses. Whether selling closed-loop prepaid vouchers is allowed must
  be confirmed with Stripe before we build on it (check).
- **Convenience:** good on the web and desktop; Apple Pay and Google Pay in
  the browser make it one tap.

### 3.4 Anonymous vouchers (not a rail, the currency)

- **How.** RFC 9474 RSA blind signatures, as in `anonymous-vouchers.md`. The
  buyer's device makes random tokens, blinds them, we sign blind after a
  rail confirms payment, the device unblinds. Redemption records each
  token's hash (a nullifier) once.
- **We learn at issue:** "a payment on rail R for N vouchers". At
  redemption: "N valid vouchers were spent for account X on plan T". We
  cannot join the two, by mathematics, not by policy.
- **What can still link them:** network address (fixed by OHTTP, section
  5.4), timing (a buy at 10:02 and a redemption at 10:03), and odd amounts.
  Early on, with few buyers, timing alone may single someone out. Volume
  fixes it; until then we say so plainly.
- **Fees:** none of their own. Key management and a nullifier table.
- **Refunds:** none possible once issued. A store refund costs us the
  vouchers.
- **Tax:** see section 7. Vouchers move the tax point in some regimes.
- **Fraud:** double spend is stopped by the nullifier insert. Theft is like
  cash: whoever holds the file can spend it, so stashes live encrypted on
  the box and in the phone keystore.

### 3.5 Crypto

**Monero (XMR), self-hosted.** Already specified in
`anonymous-vouchers.md`: a self-serve page, a fresh subaddress per order, a
view-only wallet on its own small Fly machine, sign after about 10
confirmations.
- **Learned:** nobody learns the payer's identity. We see an amount arrive at
  a subaddress. The chain hides sender, receiver and amount.
- **Fees:** network fee only (cents), plus the Fly machine.
- **Refunds and chargebacks:** none. No return address. Whole vouchers only.
- **Tax:** no buyer country. Accountant question (section 7).
- **Fraud:** none on payment. Price moves inside the one-hour quote.
- **Risk:** exchanges keep delisting Monero, and the EU anti-money-laundering
  rules from 2027 bar EU crypto providers from handling privacy coins
  (check). Converting XMR to dollars may get harder over time.
- **Convenience:** poor for most people, essential for the few who need it.

**Bitcoin, over Lightning, through self-hosted BTCPay Server.**
- **Learned:** on-chain Bitcoin is a public ledger: anyone, including us,
  can trace coins back towards the exchange that sold them, which knows the
  buyer. Lightning hides much more (the payer is not on chain), but our
  node and channel partners are visible.
- **Fees:** BTCPay self-hosted takes nothing; we pay hosting and channel
  costs. Hosted processors (Coinbase Commerce, OpenNode, BitPay) charge
  about 1% (check), require company KYC and often collect the buyer's email.
- **Refunds, chargebacks, tax:** as Monero.
- **Convenience:** better than Monero for people who already hold Bitcoin.
  Running a Lightning node is real operations work. BTCPay also has a
  Monero plugin, so one BTCPay instance could serve both.

### 3.6 Comparison

| | Apple IAP | Google Play | Stripe | Monero | Lightning (BTCPay) |
| --- | --- | --- | --- | --- | --- |
| Who knows the payer | Apple | Google | Stripe, card network, bank | nobody | exchange that sold the coins, partly |
| What we learn | txn id, country | order id, region | email, card country, last 4 | an amount | an amount |
| Links payer to account in our data (with vouchers) | no | no | no | no | no |
| Our cut of $10 | $8.50 (small business) | $8.50 | about $9.40 on a $10 charge, better on packs | about $10 | about $10 |
| Refund / chargeback risk | refunds, Apple decides | refunds, Google decides | disputes for months | none | none |
| Merchant of record | Apple | Google | us | us | us |
| Fraud exposure for bearer vouchers | low | low | high | none | none |
| Convenience | best on iPhone | best on Android | good on web | poor | fair |

## 4. Store rules

### 4.1 Apple (read from the live guidelines page, 2026-11-13)

What the current App Review Guidelines say, in substance (check the exact
wording again at submission):

- **3.1.1:** unlocking features or functionality inside the app, including
  subscriptions, must use in-app purchase. Apps may not use their own
  unlock mechanisms "such as license keys, augmented reality markers, QR
  codes, cryptocurrencies and cryptocurrency wallets". **Digital gift cards,
  certificates, vouchers and coupons redeemable for digital goods or
  services may only be sold in the app through in-app purchase.**
- **3.1.1(a):** apps may apply for an entitlement to link to another
  purchase method. **On the United States storefront no entitlement is
  needed** for buttons, external links or other calls to action. In every
  other storefront, apps may not include buttons, links or calls to action
  to other purchase methods (except under the entitlements).
- **3.1.3(a) Reader apps:** only magazines, newspapers, books, audio, music
  and video. **Flagship is not a reader app**; this route is closed.
- **3.1.3(b) Multiplatform services:** an app may let users use content,
  subscriptions or features acquired on other platforms or the web,
  "including consumable items in multi-platform games", **provided those
  items are also available as in-app purchases within the app.**
- **3.1.3(e):** goods and services consumed outside the app must use other
  payment methods. Relay bandwidth and a box's features are digital services;
  we should not argue they fall under 3.1.3(e).
- **3.1.3(f) Free stand-alone apps:** a free companion to a paid web-based
  tool for VoIP, cloud storage, email or **web hosting** need not use in-app
  purchase, **provided there is no purchasing inside the app and no calls to
  action for purchase outside it.**

The US position comes from Epic v. Apple. The April 2025 injunction removed
Apple's commission and limits on US link-outs. The Ninth Circuit (December
2025) upheld the contempt finding but sent the commission question back to
the district court, saying Apple may charge a commission tied to its real
costs. Stays were refused in 2026. **Whether Apple now charges anything on US
link-out purchases, and what, is unsettled; check the current guidelines and
Apple's developer news before launch.** The EU (Digital Markets Act
alternative terms), Japan (smartphone act, in force from December 2025) and
South Korea have their own link-out or alternative-payment schemes with
their own fees; none is worth doing for launch.

### 4.2 Google

Google Play's Payments policy requires Play Billing for digital goods and
services bought inside the app. After Epic v. Google, Google runs a US
"external content links" programme and US alternative billing, with
enrolment, reporting and service fees whose current level is reported
inconsistently (fees of 10% to 20% on Google's help pages, some reports that
fees are not assessed yet, a reporting deadline of 1 December 2026). EEA and
some other regions have user choice billing. **All of this must be checked
on Google's Play Console help pages before launch.** Whether Google treats
redeeming outside-bought vouchers in the app like Apple does is also to
check.

### 4.3 What this means for vouchers

- Selling vouchers in the iOS or Android app: allowed only through IAP or
  Play Billing. Fine: they are consumable products.
- Typing a code, scanning a QR code or importing a stash file in the iOS app
  to unlock something: this is the 3.1.1 "own mechanism" Apple names. **Do
  not.** The one exception (owner decision for 0.4): the "Load into Flagship"
  voucher link the web shop shows after a card purchase, which the app opens
  and adds under 3.1.3(b), since the same packs are sold as IAP; the app never
  links or steers to the web shop (`anonymous-vouchers.md` "Voucher links").
- Showing and spending a balance the box already holds, from the app: 3.1.3(b)
  allows using consumables acquired elsewhere if the same items are sold as
  IAP in the app. Since our vouchers are sold as IAP, spending the box's
  balance from the app looks allowed. **Not certain; check with App Review
  (or ask in the review notes) before relying on it.** If Apple disagrees,
  the fallback is that the iOS app spends only vouchers it bought itself,
  and other spends happen on the web.
- Linking to the web shop: US storefront yes, with no scare screen; elsewhere
  no button, no link, no mention.
- A store subscription that delivers vouchers each month (like a monthly
  currency pass in games) is a normal pattern. Check that Apple and Google
  accept a subscription whose benefit is consumable credit.

### 4.4 Two ways to ship the phone apps

- **Option A, sell in the app (recommended).** IAP packs and subscriptions
  on iOS and Android; US users also see "Buy on the web". Most convenient,
  and 3.1.3(b) then covers spending a balance bought elsewhere. Costs 15% on
  store sales and an App Review round per product.
- **Option B, free companion.** Under 3.1.3(f) (web hosting companion) the
  app sells nothing and says nothing about buying, outside the US. Users buy
  on the web or in Studio. No store fee, but outside the US the app cannot
  even say where to buy, and Apple may not see Flagship as a "web hosting
  companion". This is the fallback if Option A is refused.

## 5. The recommended mix

### 5.1 One currency, and what an account holds

- The $1 voucher is the only thing anyone pays with: Pro 10 a month, Pro Max
  20, a name change 10, a dibs claim 20, overage blocks, marketplace apps at
  their price.
- `.com` keeps per account: plan, paid-until, nothing else about money. That
  is what metering and the Pro gates already read.
- `.com` keeps per voucher key: the spent-token nullifiers. Per rail order:
  an order hash and how many vouchers were signed for it (for retries and
  store refund notices), never an account.
- No IP addresses on the issue or redeem paths, and both run behind OHTTP so
  `.com` does not see them in the first place (5.4).

### 5.2 Every rail is a voucher shop

| Rail | Products | Who makes the blinded tokens | Proof of payment the issuer checks |
| --- | --- | --- | --- |
| Apple | consumable packs 10, 30, 120; Pro and Pro Max monthly and yearly subscriptions | the iOS app | signed transaction (JWS), App Store Server API |
| Google | the same | the Android app | purchase token, Play Developer API |
| Stripe | packs 30, 120 (one-off); Pro and Pro Max subscriptions | the browser on the buy page | Checkout session paid (webhook), no username anywhere |
| Monero | any whole number | the browser | view wallet sees the amount at the order's subaddress |
| Lightning | any whole number | the browser | BTCPay invoice settled |

Issuing is idempotent per order: the issuer keeps `hash(order id)` with the
count signed and the blinded messages' hash, so a retry with the same tokens
gets the same signatures and a different set is refused. Store transactions
are finished (Apple) or consumed and acknowledged (Google) only after the
device holds the unblinded vouchers.

### 5.3 Subscriptions without linking the payer to the account

The voucher doc chose packs over subscriptions because a store subscription
is one long-lived record per payer. That record stays with Apple, Google or
Stripe either way. What matters is that we never join it to an account. The
drip does that:

1. **Start.** The buyer subscribes in the app (or on the Stripe page). The
   device sends the proof of payment to the issuer over OHTTP. The issuer
   returns a random **claim secret** and keeps only
   `hash(claim secret) -> subscription id (Apple original transaction id,
   Google purchase token, Stripe subscription id), product, last period
   claimed`.
2. **Hand-over.** The phone gives the claim secret to the account's lead
   server over the paired session (box TLS; `.com` cannot read it). The
   phone keeps a sealed copy.
3. **Each period.** The server claims: claim secret plus 10 or 20 blinded
   tokens, over OHTTP. The issuer checks with the rail that the period is
   paid and not yet claimed, records the period, and signs. A store refund
   or cancellation stops later claims; it cannot reach vouchers already
   issued.
4. **Spending** happens separately (5.4), on the server's own schedule.

What each party learns: the rail knows the payer and that they subscribe to
Flagship. We know "subscription S claimed period P", and separately "account
X paid for period Q". Joining them takes timing, which the server blurs: it
claims when the period opens and spends at a random time in the last week
before its paid-until date, so the two events are days apart and mixed with
every other account's.

Whoever holds the claim secret gets the vouchers, so a subscriber can pay for
someone else's server by handing over the secret. That is a feature.

Packs stay for people who prefer one purchase a year, and are the only
choice on Monero and Lightning (no auto-renewal on crypto).

### 5.4 Redemption: the server pays, through OHTTP

- **Who pays.** The account's lead server (server order) holds the stash and
  spends it. Other servers keep a copy in their backups but do not spend
  while the leader is up. The phone keeps a sealed copy too, so a lost box
  does not lose the money; a spent token simply fails a second time.
- **What a redemption is.** `spend N vouchers for account X, plan T,
  period Q`. It needs **no account credential**: anyone may pay anyone's
  bill, so no device key, read token or server key is shown at redemption.
  `.com` extends paid-until by one month per 10 or 20 vouchers, and refuses
  without consuming when the account is already paid more than 35 days ahead
  (two boxes cannot both pay).
- **Network privacy.** Issue and redeem requests are encapsulated with OHTTP
  (RFC 9458) to `.com`'s gateway through the third-party relay that
  `feat/outbound-proxy` chose (Oblivious Network planned). The relay sees an
  IP and an opaque blob; `.com` sees the request and the relay's address.
  Without this, a phone buying on home Wi-Fi and a box redeeming from the
  same public address would be linked by IP alone. The apps need an OHTTP
  client (Swift: CryptoKit HPKE; Kotlin; the box reuses the branch's TS
  code). Browsers need a JS OHTTP client and a relay that allows CORS
  (check); until then the web shop states that it sees your IP and keeps none
  of it, and works over Tor.
- **First activation** is the weak point: someone buys and wants Pro now.
  The default spends at once (honest copy: "We can see that a purchase and
  an upgrade happened close together"). A switch "Start Pro at a random time
  in the next 24 hours" is offered for those who care.
- **Low balance.** The server raises an Activity entry and a content-free
  push ("Your server's prepaid months are running low") a month before the
  stash runs out, and never spends without a stash: the plan just lapses to
  Free (slowed, never cut, as today).

### 5.5 Overage is prepaid

`monetization-free-tier-first.md` prices overage at $0.05/GB after the
included 250 or 500 GB, billed after the fact. A bill after the fact needs a
payer on file for the account, which is exactly the link we refuse. So:

- Over the included quota, a paid account is slowed like Free, **unless** its
  server has bought top-up blocks: 1 voucher = 20 GB ($0.05/GB), spent
  automatically when the relay's lease nears the quota, within a monthly cap
  the owner sets (default: off, or a small cap; owner question).
- The metering core already supports per-plan "throttle" past the allowance;
  the top-up adds bytes to the account's allowance for the month.

### 5.6 What each feature spends

- **Pro, Pro Max:** monthly redemptions (5.4).
- **Custom domains, outbound proxy, separate lists per server:** no payment of
  their own. They read the plan (Pro gates already built).
- **Name change ($10) and dibs ($20):** `nameChange.ts` keeps every check; the
  entitlement input becomes 10 or 20 blind vouchers, consumed in the same
  transaction and put back (nullifiers deleted) if the rename fails. The
  rename itself shows `.com` old and new names; that is inherent.
- **Marketplace apps.** Today `app_sales` records `buyer_account` and
  installs check "does this username own this app". Change:
  - The server spends the price in vouchers plus a fresh random licence key;
    `.com` CA-signs `flagship/app-licence/v1|<listing>|<licence key>|<issuedAt>`
    and records a sale for the listing only (gross, cut, net; no buyer).
  - The box presents the licence (and proves the key) when it fetches the app
    from the developer's pipe. Neither `.com` nor the developer learns which
    account bought it. This also keeps the per-app identity rule: no id that
    follows a person between apps.
  - If the install path cannot be made anonymous for 0.4, ship the account
    link for paid apps and say so; it is the one place this mix would leak.
  - **Developer payouts** need the developer's legal identity (tax forms,
    bank details). That is a seller's choice and lives with the payout
    provider (Stripe Connect Express is the likely one) or by hand, never in
    the buyer path. Store fees mean a voucher nets us $0.85 to $1.00; the 15%
    default cut barely covers an Apple-bought voucher (owner question).

### 5.7 How the plan reaches the box

Unchanged from `feat/marketplace`: the box fetches
`flagship/plan-attestation/v1|<username>|<tier>|<paidUntil>|<issuedAt>|<expiresAt>`
with its read token, verifies it under the CA chain, and treats a failed
check as "plan unknown", never "lapsed". The outbound proxy keeps reading
`tier` from daemon-status. Changes:

- Voucher redemption (and an admin comp, logged) becomes the only caller of
  `grantTier`. The Stripe webhook no longer calls it.
- The box re-fetches the attestation right after its own redemption, so a new
  Pro takes effect within seconds.
- The attestation carries no money detail and never will.

### 5.8 What each party learns under this mix

| Party | Learns | Never learns |
| --- | --- | --- |
| Apple / Google | the payer, their country, that they buy Flagship vouchers or subscribe | the Flagship account, its servers, what was spent on |
| Stripe, card network, bank | the cardholder, that they paid Flagship | the account |
| Monero / Lightning | (Lightning: our node, partly the route) | the payer (Monero), the account |
| OHTTP relay | an IP talked to Flagship | the content |
| `.com` | per account: plan, paid-until, names, custom domains, marketplace sales totals per listing; per order: rail, count, store country; per subscription: periods claimed | which payer pays which account, IPs on money paths |
| The box | its own stash, claim secrets, licences | the payer's identity |
| A model (the box's AI or an IDE agent) | nothing about money | anything (5.10) |

### 5.9 What still links, said plainly

- Timing at first activation and small crowds at launch.
- Odd amounts (a 7-voucher app).
- A user who pays by card has told their bank they use Flagship; one who pays
  in the app has told Apple or Google. Vouchers keep it out of our data, not
  out of theirs. Monero is the answer for those who need that.
- Pro Max spends 20 a month: the amount reveals the plan, which `.com`
  already knows.
- The wallet write after a purchase (5.11): `.com` sees an account's sealed
  wallet change version soon after a voucher signing. Padding hides the
  amount, not the moment. The apps write the wallet after every spend and
  setting too, so writes are common, but a purchase followed within a minute
  by a write is still a hint. A fix for a later step: hold new vouchers on the
  buying device and sync them with the next routine write at a random time.

### 5.10 Owner rules

- **An AI never learns who or where the owner is.** Stashes, claim secrets,
  receipts, store country and plan state never enter a prompt, a tool result
  or an AI staging copy; the stash file is excluded from staging, and any
  box text about payments a model could read passes `buildModelRedactor`.
- **Per-app identity.** Unbound marketplace licences (5.6); no payment id is
  shown to an app or a visitor.
- **No identity to `.com` beyond need.** Plan per account is needed for
  metering; nothing else is kept.
- **Only admins change ranks** is untouched; who may spend the stash is an
  owner setting on the box (admin devices by default; an auto-pay setting for
  the monthly bill).
- **No hard-coded English.** All new text in `i18n/<surface>/*.json`,
  including store product names and push text.

### 5.11 The phones hold the wallet and spend in a trickle (owner, 2026-11-17)

Owner decision: "Vouchers need no server to spend: the phones (and box) hold
and spend them." The owner also prefers "a trickle of spending" and $10
prices. This replaces "the server pays its own bill" (5.4) and the server-held
claim secret (5.3): a box no longer has to be up, or even exist, for an
account to pay.

- **Who holds them.** The account's admin devices. The wallet is one sealed
  blob per account at `.com` (`flagship/voucher-wallet/v1`), synced the way
  the call hours are (`voiciCallSettings.ts`, D1 0150): AES-256-GCM under
  HKDF(UMK seed, "flagship/voucher-wallet/v1"), compare-and-set on a version,
  a conflict merges (vouchers and spent nullifiers are unions, spent wins;
  settings by the newer `updatedAt`). `.com` stores ciphertext only. The
  plaintext is padded to 4 KiB × 2^i so its size says little about the
  balance. The aad carries the version but not the name, so an account
  rename (which moves the row) keeps the wallet readable.
- **Admin only, honestly.** The wallet key comes from the UMK, which every
  device of the account holds, so "only admin devices spend" is a rule the
  apps keep (spend controls show only where the admin root is held), not one
  the cryptography enforces. A key from the admin root would enforce it, but
  iOS never holds the admin root open, so no automatic spend could run.
  Owner question 12.
- **The trickle.** Instead of 10 or 20 vouchers once a month, a device spends
  one voucher at a time at a random moment while the plan is less than
  `highWaterDays` (10) ahead; below `lowWaterDays` (3) it catches up at once.
  One voucher is a fixed slice of a month: 3 days of Pro, 36 hours of Pro Max
  (`planUnitMs`). Each spend is one $1 voucher at a random time, the same
  shape for every account and every plan, so a spend reveals nothing but the
  account it pays for. `trickleStep` is a pure function with shared vectors.
- **Grace.** A plan keeps its tier 72 hours past its end (`PLAN_GRACE_MS`),
  and a spend inside the grace continues from the old end (it pays for the
  gap, it is not free time). A phone that was off for a day never lapses the
  plan. Past the grace a spend starts from now.
- **Two devices.** Both may tick. `.com` refuses (without spending) a plan
  spend that would put the plan more than `maxAheadDays` (35) ahead, and a
  voucher both devices sent is spent once (the second gets `voucher-spent`
  and drops it).
- **Switching plans.** The time left converts at the ratio of the two plans'
  unit lengths (6 days of Pro become 3 days of Pro Max), so nothing is lost.
- **First activation.** At once by default (`.com` can see a purchase and a
  first spend close together; the apps say so). "Start at a random time in
  the next 24 hours" sets `startAt` and nothing is spent before it.
- **Overage** is a prepaid block: 5 vouchers buy 100 GB for the month,
  bought automatically when less than 10 GB is left, up to the owner's
  monthly cap (default $10). Past the allowance and the blocks a paid account
  is slowed like Free, never billed. Free accounts never buy blocks.
- **Biometric.** Automatic spends (the trickle, overage within the cap) need
  no prompt, but run only while the app session is unlocked; background
  work defers rather than prompts. Choosing a paid plan, which spends at
  once, asks Face ID / biometric once.
- **Spending privacy.** `POST /api/vouchers/redeem` carries no credential,
  cookie or device header and the OHTTP gateway accepts it, so once the
  phones speak OHTTP the spend shows no address either (owner question 13).
  `.com` keeps per spent voucher its nullifier, key id and UTC day; never the
  account, never an address, never a time finer than the day.
- **The box.** It reads the plan from `flagship/plan-attestation/v1` exactly
  as before. It holds no vouchers in this step. A box-held copy (so a box can
  keep paying when every phone is gone) would need the wallet key on the box,
  which today only UMK holders derive; left for later (owner question 14).
- **The apps take outside vouchers only through a voucher link.** No code
  field, QR scan or file import on iOS (Apple 3.1.1); a "Load into Flagship"
  link from the web shop is the one way in (3.1.3(b), `anonymous-vouchers.md`
  "Voucher links"), besides the store rail the app runs and, in the gym, the
  free test issue.

## 6. The UX in each app

**iOS (reference client).** Settings, "Plan":
- Plan and paid-until; the lead server's balance ("7 months left");
  auto-pay on or off; overage top-up cap.
- "Get Pro" opens a StoreKit sheet: Pro and Pro Max (monthly, yearly) and
  packs of 10, 30, 120. US storefront only: a plain "Buy on the web (card,
  crypto)" link. Elsewhere nothing about the web.
- After a purchase the app gets the vouchers (or claim secret) over OHTTP and
  hands them to the lead server; if the server is off, it keeps them in the
  Keychain and retries. "Manage subscription" opens Apple's sheet.
- Spends (name change, dibs, an app, a top-up) say "Uses 10 from your
  server's balance" and ask Face ID once.
- Never: a code field, a QR scan or a file import for vouchers. An incoming
  "Load into Flagship" voucher link is the one way in for web-bought vouchers.

**Android.** The same with Play Billing; "Buy on the web" in the US only if
the external content links rules allow it at launch (check), otherwise not.

**Webapp and website.** `flagshipserver.com/pro` (rewritten): plans,
privacy notes per rail, and the shop: Stripe (packs, subscriptions),
Monero, Lightning. No sign-in needed. The browser makes the tokens, then
offers "Send to my server" when the signed-in webapp opened it (hand-off
through the owner session, end to end to the box) or a stash file and QR
code to keep. The webapp's Plan section matches iOS and can import a stash
file.

**Studio (Mac, Windows, Linux).** Import a stash file into a server; a link
to the web shop.

**Box.** Holds the stash (encrypted, in its backup), pays monthly, buys
top-ups within the cap, writes Activity entries (paid, low balance, lapsed),
and refuses to spend while the owner has auto-pay off except on an admin
device's signed order.

## 7. Tax, law and refunds (for an accountant and counsel)

- **Store sales:** Apple and Google are merchant of record; their reports are
  enough.
- **Stripe sales:** we are merchant of record. EU/UK VAT from the first sale
  (non-Union OSS), US state sales tax past thresholds. Decide: Stripe direct
  with Stripe Tax, or a merchant-of-record reseller.
- **Vouchers and VAT:** under the EU voucher rules a voucher whose place of
  supply is not known at sale is a multi-purpose voucher, taxed at
  redemption, when we do not know the country either. Ask whether taxing at
  sale on the card country works for Stripe sales, and what to do with crypto.
- **Crypto:** no buyer country. Options: treat all as US sales, geo-limit,
  or ask. Also how to hold or convert XMR as exchanges delist it.
- **Gift-card law:** US rules generally forbid gift certificates expiring in
  under 5 years. Recommendation: vouchers never expire; each yearly signing
  key is accepted for at least 5 years after it retires.
- **Unclaimed property:** some US states claim unspent prepaid balances.
  With bearer vouchers there is no owner address. Ask how this applies to
  IBIS LLC.
- **Prepaid access rules:** closed-loop prepaid usable only with us is
  usually outside money-transmitter rules under daily limits. Confirm.
- **Refunds:** "no refunds, vouchers never expire", except that Apple and
  Google refund under their own rules. Card purchases capped (for example
  120 vouchers per purchase, a monthly cap per card) to limit carding.
- **Terms, Privacy and store labels:** Terms §3/§4, Privacy §2.4, App
  Privacy "Purchases, not linked to you", Play Data safety, the FAQ "Money"
  section (`docs/faq-money-section.html`, which still describes hardware and
  proration and must be rewritten).

## 8. Work breakdown

### 8.1 Exists on the branches (reuse)

Plan attestation end to end; `grantTier` and `effectiveTierOf`; tier-aware
metering; custom domain and outbound proxy Pro gates in all three apps;
OHTTP gateway; name change and dibs checks; marketplace listings, prices,
developer console; allowance read and the Tier status screens; the
`billing/` metering core and the voucher draft spec.

### 8.2 New

1. **`@ibisllc/billing-vouchers`**: RFC 9474 issue and verify (Workers),
   client blind/unblind in TS (browser and box), Swift and Kotlin, shared
   vectors, nullifier store with a conformance suite, yearly key sets
   published and pinned.
2. **`.com` issuer**: issue, claim and redeem routes behind OHTTP; D1
   migrations for nullifiers, order hashes, claim secrets; no IP logging;
   rate limits per order, not per caller.
3. **Rail adapters**: App Store Server API and Notifications V2; Play
   Developer API and RTDN; Stripe Checkout and Billing without any username;
   Monero view wallet machine; BTCPay (Lightning) if chosen.
4. **Box**: stash store (encrypted, backed up), auto-pay, claim schedule,
   random spend timing, top-up purchases, low-balance Activity and push,
   licence store.
5. **Apps**: OHTTP client; StoreKit 2 and Play Billing flows; Plan screens;
   spend confirmations; hand-off to the lead server; the web shop and
   webapp Plan section; Studio import. All strings through i18n.
6. **Rework**: drop username metadata and Stripe ids; replace code vouchers
   and the admin "flip by hand" path; name change takes blind vouchers;
   `app_sales` without `buyer_account`; app licences; prepaid overage in the
   egress lease policy.
7. **Legal and store setup**: products in App Store Connect and Play Console,
   review notes explaining vouchers, Terms, Privacy, labels, tax
   registration.
8. **Tests and gym**: vectors in four ports; a live gym group "payments"
   (sandbox Apple and Google purchases, Stripe test mode, a Monero stagenet
   order, redemption, plan attestation on a box, lapse to Free, a name
   change, a paid app install).

### 8.3 Order to launch (all in 0.4, built in this order)

1. **Decisions** (section 9) and the checks in section 10, with counsel and
   an accountant. Start App Store and Play product review early; the old
   note "blocked until current reviews close" must be rechecked.
2. **Fold the branches** onto `release/0.4` (F2: marketplace, then
   custom-names, custom-domains, outbound-proxy), keeping the Pro gates and
   the OHTTP gateway.
3. **The voucher core and redemption**, plan from vouchers, box stash and
   auto-pay, with admin-issued test vouchers. This alone switches on Pro,
   Pro Max, custom domains, the outbound proxy, name change and dibs.
4. **Web shop with Stripe** (packs first, then subscriptions with claim
   secrets).
5. **Store IAP** on iOS and Android (packs, then subscriptions).
6. **Monero** page and view wallet; Lightning after, if chosen.
7. **Paid marketplace apps** with unbound licences and the payout ledger.
   Free listings can go live at step 3.

If time forces a cut, steps 6 and 7 slip, not the privacy properties of
steps 3 to 5.

## 9. Open questions for the owner

1. **Store subscriptions as a voucher drip** (5.3), or packs only as the
   voucher doc said?
2. **iOS Option A** (sell vouchers and subscriptions by IAP, 15%) or
   **Option B** (free companion, web only)?
3. **Card sales:** Stripe direct (we file VAT and sales tax) or a
   merchant-of-record reseller (sees email and country)?
4. **Crypto at launch:** Monero only, or Monero plus Lightning through
   BTCPay? Hold or convert? Who runs the node?
5. **Overage:** prepaid top-up blocks (recommended) with what default cap?
   This changes "overage applies" on the Pro page.
6. **Refunds and limits:** "no refunds, never expire", and the card caps.
7. **Marketplace:** the platform cut given store fees; payout method;
   unbound licences in 0.4 or the account-linked fallback.
8. **First activation:** default immediate with the 24-hour random option?
9. **Drop cash by mail** and every email-matched flow (yes is recommended).
10. **Who may spend the stash** besides auto-pay: admin devices only?
11. **Prices in stores:** Apple and Google price points ($9.99 versus $10)
    and whether store prices carry the 15% (same voucher, higher price in
    the app) or we absorb it. Provisional (2026-11-17): $10 / $20
    everywhere, fee absorbed.
12. **Wallet key** (5.11): UMK-derived (every device of the account could
    open it; the apps keep spending to admin devices) or a key only admin
    devices hold (enforced, but no automatic spend on iOS)?
13. ~~**OHTTP in the apps** for the spend~~: built for 0.4 (owner, 2026-11-17),
    see "As built: OHTTP spends" below. Open: which third-party relay.
14. **A box-held copy of the wallet**, so a server can keep paying with no
    phone left?

### As built: OHTTP spends (0.4, 2026-11-17, branch `0.4/outbound-proxy`)

- `POST /api/vouchers/redeem` goes through the private relay on the webapp
  (`lib/ohttp.js`, `lib/plan.js`), iOS (`FlagshipCore`, `PaymentsCom.swift`,
  `VoucherWalletEngine.swift`) and Android (`core/ohttp/`,
  `PaymentsClient.kt`, `PaymentsCenter.kt`), one client per platform against
  the shared vectors `packages/protocol/test-vectors/ohttp/`. The relay list
  and the gateway key come from `.com` (`ohttp` in `GET /api/payments/config`,
  also `GET /api/ohttp/config`), so the provider changes without an app
  release. A relay on Cloudflare (or under the control apex) is dropped by
  every client and by `.com` itself.
- **Failure rule** (owner, 2026-11-17: our infrastructure failing must never
  break anything): the trickle waits and retries (5 min doubling to 6 h)
  while the relay is down and goes direct, marked, once the plan would lapse
  within a day; the plan the owner just chose goes direct at once; overage
  blocks wait. `docs/outbound-proxy.md` "Failure handling" has the table.
- **Wording** (all three apps, the same sentences): who runs the relay, or
  that the interim relay is Flagship's own and "isn't an independent operator
  yet", or that there is no relay and `.com` sees the address and keeps none
  of it; and, neutrally, that payments wait or that the last one went direct.
- **Relay operator:** until the owner signs with a third party, the interim
  relay in `infra/ohttp-relay/` (not on Cloudflare; not a non-collusion
  guarantee). The webapp needs a relay that answers CORS for its origin; the
  interim relay does.
- Not yet: issuing and claiming vouchers over OHTTP (the rails' steps 4 to 7
  add those routes; the gateway's allow list will need them).

## 10. To check with current official sources before building

- Apple App Review Guidelines 3.1.1, 3.1.1(a), 3.1.3(b), 3.1.3(f), and the
  current US link-out commission after the Epic v. Apple remand.
- Whether Apple accepts spending a web-bought balance from the app (3.1.3(b))
  and a subscription that delivers consumable credit.
- Google Play Payments policy, US external content links and alternative
  billing (enrolment, fees, the 1 December 2026 reporting date), EEA user
  choice billing.
- Apple Small Business Program and Google fee rates for 2026.
- Stripe: restricted businesses (prepaid, stored value), whether Checkout
  can skip the email, fees, Stripe Tax, managed merchant of record.
- Processor fees and KYC for any crypto processor; EU AMLR rules on privacy
  coins and exchange delistings.
- OHTTP relay terms (Oblivious Network): browser CORS, volume, cost.
- US gift-card rules, unclaimed property, prepaid access rules; EU voucher
  VAT rules.

## 11. As built: the rails (steps 4 and 5, branch `0.4/payments-rails`, 2026-11-17)

Three rails sell the same $1 vouchers: Stripe Checkout on the web (the webapp's Plan section), Apple in-app
purchase (StoreKit 2) on iPhone and iPad, Google Play Billing on Android. Packs only (`config.packs`, 10, 30 and 120
by default); subscriptions (5.3) are a later step. Prices are the voucher count in dollars on every rail; the store
fee is absorbed. Owner setup: `docs/runbooks/payments-setup.md`.

**One rule for every rail:** a payment buys the right to N blind signatures, never an account link. The device makes
N voucher requests (`newVoucherRequest`) and keeps them (nonce, prefix, blinding inverse) until the signatures are
back and the voucher wallet is saved; only then does it finish the store transaction. `.com` checks the proof of
payment, signs, and records only that the payment was used: `voucher_payments` (D1 **0153**) holds
`SHA-256("flagship/voucher-payment/v1|" + rail + "|" + payment id)`, the rail, the units, the key, the SHA-256 of the
blinded set, the UTC day and a state (`signed` | `refunded`). Never an account, an address, an email, a store
country or a time finer than the day. The issue call carries no credential, cookie or device header.

### The issue call (all rails)

`POST /api/vouchers/paid-issue`

```
{ "v": 1, "rail": "apple" | "google" | "stripe", "proof": {…}, "k": "<keyId>", "blinded": ["<base64>", …] }
  apple   proof { "jws": "<the signed transaction, VerificationResult.jwsRepresentation>" }
  google  proof { "productId": "com.flagshipserver.app.vouchers.30", "purchaseToken": "…" }
  stripe  proof { "sessionId": "cs_…" }
200 { "k", "sigs": ["<base64>", …], "units" }
```

- `blinded.length` must equal the units the payment bought (pack × quantity), at most 200 per call, so store
  products are set up without multi-quantity (the apps buy one pack at a time). A refusal before signing
  (`wrong-count`, `no-key`) leaves the payment unused: the device may send a fresh set.
- Idempotent: the same payment with the same blinded set returns the same signatures (a device that lost the answer
  asks again); a different set for a used payment is refused `payment-used`.
- Refusals (`code`): `malformed`, `too-many`, `rail-off` (404, rail not configured), `no-key` (409),
  `payment-invalid` (400: the proof doesn't verify, another app, an unknown product, a test purchase in production),
  `payment-unpaid` (402: Stripe session not paid yet, Play purchase pending; retry later), `payment-refunded` (409),
  `payment-used` (409), `wrong-count` (409, with `units`), `rail-unreachable` (502: Stripe or Google didn't answer;
  retry).
- Rate limit `vouchers-paid-issue`: 30 a minute, 300 an hour per address (counted, never stored).

`GET /api/payments/config` now also answers
`"rails": {"stripe": bool, "apple": bool, "google": bool}` and
`"products": [{"units": 10, "productId": "com.flagshipserver.app.vouchers.10"}, …]` (one per pack). Product ids are
`com.flagshipserver.app.vouchers.<units>` on both stores (`voucherPackProductId`, `voucherPackUnits`).

### Stripe (the webapp)

1. The browser makes the N requests, keeps them in `localStorage` (`flagship.shop.pending`, deleted once the wallet
   is saved) and asks `POST /api/vouchers/stripe/checkout` `{v: 1, units, k, commit}` where
   `commit = SHA-256 hex of "flagship/voucher-order/v1|" + k + "|" + blinded.join("|")` (`voucherOrderCommit`).
2. `.com` creates a Checkout Session (payment mode, one line: product "Flagship", $1 × units, Stripe Tax on,
   `metadata: {flagship_kind: "vouchers", flagship_units, flagship_key, flagship_commit}`; no customer, no username, no
   `client_reference_id`) and returns `{url, sessionId}`. Success returns to
   `https://webapp.<apex>/?shop=stripe&session_id={CHECKOUT_SESSION_ID}`; cancel to `?shop=cancel`.
3. Back in the webapp (unlocked), `paid-issue` with `{sessionId}`: `.com` retrieves the session from Stripe and needs
   `status: complete`, `payment_status: paid`, the metadata, the subtotal = units × $1 in USD, livemode as configured,
   and `voucherOrderCommit(k, blinded)` = `flagship_commit` (so a leaked session id is useless to anyone else).
4. `POST /api/stripe/webhook` (the existing endpoint and secret) also takes `charge.refunded` and
   `charge.dispute.created`: it finds the voucher session of the payment intent and marks its row `refunded` (or
   writes a refused row when nothing was signed yet). Other events go to the older handler as before.

### Apple (iOS, StoreKit 2)

- Consumables `com.flagshipserver.app.vouchers.10|30|120`. Never `appAccountToken`. The iOS app sells only through
  in-app purchase and shows no web-shop link anywhere (owner choice for 0.4, also outside the US; 4.1 allows a plain
  link on the US storefront, which a later release may add).
- `.com` verifies the JWS itself: ES256, the `x5c` chain to Apple Root CA - G3 (pinned by SHA-256
  `63343abf…3e9179`), the intermediate's marker 1.2.840.113635.100.6.2.1 and the leaf's 1.2.840.113635.100.6.11.1,
  each certificate's dates; then `bundleId` (`APPLE_BUNDLE_ID`), `type: Consumable`, a known product, no
  `revocationDate`, `environment` in `APPLE_IAP_ENVIRONMENTS` (production: `Production`; gym: `Sandbox`). Payment id:
  `transactionId`; units = pack × `quantity`.
- `POST /api/vouchers/apple/notifications` (App Store Server Notifications V2, same verification of
  `signedPayload` and its `signedTransactionInfo`): `REFUND` and `REVOKE` mark the payment `refunded`.

### Google (Android, Play Billing)

- In-app products `com.flagshipserver.app.vouchers.10|30|120`, consumed after the wallet holds the vouchers. Never
  `setObfuscatedAccountId` / `setObfuscatedProfileId`.
- `.com` asks the Play Developer API (`purchases.products.get`) with a service-account token
  (`GOOGLE_PLAY_SERVICE_ACCOUNT_JSON`, scope `androidpublisher`): `purchaseState` 0, no obfuscated ids,
  `purchaseType` absent (a real purchase) unless `GOOGLE_PLAY_ALLOW_TEST=1` (gym, licence testers). Payment id: the
  purchase token; units = pack × `quantity`. It then acknowledges the purchase (best effort) so Google does not refund
  it after three days if the phone dies before consuming.
- Refunds: not followed yet (Voided Purchases API or RTDN later); the loss is accepted as below.

### Refunds without an account

A store refund or a card dispute cannot reach vouchers already signed: `.com` cannot tell which vouchers a payment
produced, by design. Accepted loss at these prices (owner rule: no refunds of our own; Apple and Google refund under
their rules). What limits it: `.com` refuses to sign for a payment it already knows is refunded; the stores' own refund
abuse controls; and each phone caps its own store purchases at 240 vouchers in 30 days (on iOS in the Keychain, which
survives a reinstall; on Android in encrypted app preferences, which a reinstall clears). Refund counts per day are visible to the owner
in the D1 rows' `state` (no per-buyer data exists to act on).
