# Naming, recovery & paid name-change

Status: **SPEC (pre-build)**. Owner-directed 2026-06-22. Supersedes the
no-credential "grace takeover" recovery path and the 90-day GC reclaim.

## 1. The model (decided)

1. **Account creation assigns a RANDOM name** (`happy-turtle-4821`-style). Free,
   instant, unsquattable, leaks nothing about who you are.
2. **You can change your name any time — it costs money** ($10 flat), paid
   through the **unlinkable entitlement rails** so payment never links to the
   name or identity.
3. **A name change RE-HOMES all your boxes** (new FQDNs, certs, DNS,
   entitlements, routing). It is a same-owner **namespace migration**, not a DB
   rename — it reuses the `feat/transfer-a-box` machinery.
4. **Launch dibs:** for a fixed window after launch (default **12 months**), a
   name that matches a domain you control is claimable **only** via
   domain-control proof (DNS/`.well-known`) — squatters can't pay to front-run a
   brand. After the window, custom names open to paid first-come; a domain holder
   can still claim a *free* matching name forever (never a taken one).
5. **Names are FOREVER.** No GC, no admin stripping, no no-credential takeover.
   Lose every credential with no backup → the name stays **reserved to you,
   unusable** (which is why we push enrolling a recovery factor at sign-up).
6. **Recovery is self-custody — credential-only:** cloud-recovery passkey,
   key-file import, or device-pair (scan a code from a signed-in device). Nothing
   recovers an account without a credential.
7. **`flagship.services` names are functional + custodial; brand/permanent links
   are your own domain** (the sovereignty tier — Flagship can't seize what it
   doesn't root).

## 2. Principles (why)

- **Allocation, not seizure.** We choose what we *allocate* (random assignment,
  reserved words, dibs). We never *take back* an allocated name. A blocklist at
  claim time is allocation policy; reclaiming a live name would be seizure — we
  don't do it. This removes the precedent/pressure lever entirely
  (`docs/login-and-account-redesign.md` discussion).
- **A live credential always wins.** Anything that could touch a name is bounded
  to names nobody can cryptographically defend (= none, since we don't reclaim).
- **Privacy: no payment↔name↔identity link.** The name-change fee is an
  unlinkable entitlement (the Pro `push-token-as-join-key` mechanism), not a
  Stripe row carrying your handle. Random-default needs no payment at all, which
  is why it's the free base.
- **The fee is the anti-squat mechanism.** ≥$5 per name kills bulk squatting *and*
  funds the product, and it touches only the population that wants a vanity name.

## 3. Username grammar & reserved names

**Grammar — DASHES ALLOWED (decided 2026-06-22, superseding the earlier
dashless call).** Usernames move to `^[a-z0-9]([a-z0-9-]{1,28}[a-z0-9])?$` (3–30,
no leading/trailing dash, no `--`). This is enabled by switching the slug↔creator
composite delimiter to a **double dash `--`** so the composite still parses
unambiguously — full propagation spec in **`docs/service-addressing-double-dash.md`**.
So **random names are `<adjective>-<noun>-<NNNN>`** (e.g. `happy-otter-4821`),
readable and ≤30 chars.

**Reserved / blocklist (new).** A claim (random OR custom) must reject:
- **Infra/impersonation labels:** `admin, root, www, api, boot, recovery,
  support, help, flagship, flagshipserver, mail, ns, dns, status, abuse,
  security, billing, pay, official` (+ a maintained list).
- **Profanity / slurs** for *random generation* (never auto-assign an offensive
  name) and for *custom claims* (allocation policy; note that names-forever means
  the blocklist only gates the initial claim, never a reclaim — acceptable and
  consistent).
- **Confusables/homoglyphs** — out of scope for v1; flagged (impersonation via
  lookalikes is a known gap).

## 4. Account creation → random name

Replace "pick a username" at sign-up with **server-assisted random assignment**:

1. Client requests a candidate: `GET /api/username/random` → returns an
   available, non-reserved **`<adjective><noun><NNNN>`** (CONCATENATED, dashless —
   see §3; server picks short curated words; numeric suffix gives a wide space so
   collisions are rare; server re-rolls on a taken candidate). Returns a few
   candidates so the user can "shuffle".
2. Client claims it exactly as today — the standalone IRK-signed
   `flagship/claim-username/v1` (`openAccount.claimUsername`), idempotent (409 =
   already this IRK). The claim is **free** (no payment).
3. The wordlist ships in `packages/control-plane` (so the Worker generates) +
   mirrored client-side only for display "shuffle" (server is the allocator of
   record).

**Wordlist + generator** is a new artifact: ~1k adjectives × ~1k nouns curated
for non-offensiveness, deterministic availability check against `usernames`.

## 5. Name change = namespace migration (the core build)

Changing `oldname → newname` re-homes everything bound to the handle. **What's
bound to the username string:**

| Bound to `<username>` | Where |
|---|---|
| Box FQDN `<server>.<username>.flagship.services` (+ `*.<server>.<username>`) | services-zone, daemon `serverFqdn` |
| Per-box cert SANs `[<server>.<username>, *.<server>.<username>]` | daemon ACME (A′ model) |
| Per-box DNS A/AAAA + `_acme-challenge` | Cloudflare services zone |
| RootEntitlement `podCanonical` (IRK-signed) | box `entitlements.json`, hub HELLO |
| Routing / SNI match | hub registry, RCK/STK |
| Tier-1 `<label>.<server>.<username>`, tier-2 `<service>.<username>` + service certs | daemon, voi.ci targets |
| The `usernames` row | D1 |

**Account identity does NOT change** — IRK + AID stay. **Invariant to verify
(audit):** all account state (devices, paired sessions, cloud-recovery record,
device-capability grants, tier rows) is keyed by **AID/IRK**, never the username
string; if anything keys on the string it must be migrated. This is the
difference that makes a name change *cheap* vs transfer-a-box: **the IRK is
unchanged, so the LUKS disk key stays sealed to the same key — NO disk re-seal**
(transfer-a-box's hardest step is unnecessary here).

> **⚠️ Read before building this endpoint — a free rename was already exploited
> once.** The legacy #93 `POST /api/username/rename` checked only the account's
> own IRK signature, so anyone could rename onto any handle for free, including
> reserved infrastructure labels (one prod account took `e2e`). It was reported
> externally and removed 2026-10-08 (`b3d6852b`; listed in the /security Hall of
> fame). Because it costs money to change a name, this endpoint is where squatting
> will be attempted, so treat each of these as a ship-blocker with its own
> negative test:
>
> 1. **The entitlement is mandatory, single-use, and redeemed in the same
>    transaction as the allocation.** Two concurrent requests with one
>    entitlement must yield exactly one rename. A rename without a redeemed
>    entitlement is refused before any write.
> 2. **`validateUserLabel` runs on the new name** (grammar + the reserved list,
>    which includes the test-environment apexes `gym`/`test`/`e2e`/`qa`/`ci`/
>    `staging` and the gossip labels). Payment never buys a reserved name.
> 3. **Refuse a name currently on the suggestion roster** (`UsernameOfferStorage`,
>    unexpired) — otherwise a paid rename can snatch a handle another person was
>    just offered mid-signup.
> 4. **During the dibs window, a name with a matching `.com` domain needs the
>    domain proof (§7)**, not just payment.
> 5. **Per-account rate limit**, checked against prod rather than assumed.
> 6. **Carry every account field to the new row** — admin root, AID, account
>    type, TOTP enrollment, recovery wipe policy. The legacy handler copied only
>    the IRK, silently downgrading the account.
> 7. **Keep `apps/com/test/usernameRenameRemoved.test.ts` green.** The legacy
>    route stays dead; the paid flow is a new route, never a revival of
>    `usernameHandover.ts`. The feature branches still carry that file, so check
>    it doesn't come back in a rebase.

**Migration sequence (`POST /api/account/name-change`):**

1. **Authorize:** IRK-signed `flagship/name-change/v1|aid|oldname|newname|issuedAt`
   envelope + a redeemed name-change entitlement (§6). Verify newname is
   available, non-reserved, and (in the dibs window) domain-proven if applicable.
2. **`.com` half (atomic-ish, reuses transfer-a-box namespace migration):**
   rename the `usernames` row (or claim newname + retire oldname, preserving
   AID); re-home every server `<server>.<oldname>` → `<server>.<newname>` in the
   servers/routing tables; publish new per-box DNS, schedule old-record teardown;
   audit row.
3. **Per-box re-home (phone + daemon, reuses the entitlement relay/deposit):**
   - the **phone re-mints** an IRK-signed RootEntitlement for each box bound to
     the NEW `podCanonical` and deposits it (`entitlement-deposit` lane) — exactly
     the Box Request Inbox deposit, keyed to the new canonical;
   - the **daemon**, on learning its new canonical (config push or it polls
     `/pods`/registration), claims the new entitlement, **re-derives its cert
     SANs** (A′ already auto-discards+re-mints on FQDN change — the same path that
     handles model-C→A′), re-runs ACME for the new SANs, and re-registers routing.
4. **Cutover: NONE (decided).** The moment the transaction finalizes, the new
   identity is live and **the old name is relinquished immediately** — no
   dual-route grace. Old FQDNs go dark at once (DNS removed, routing dropped);
   `oldname` becomes claimable by anyone. Surface this hard in the confirm UI
   ("your old URLs stop working immediately and the old name is released").
5. **Offline boxes:** the deposit + registry change persist; a box re-homes when
   it next checks in. The name change completes at `.com` immediately; a box
   that's offline at finalize re-homes on its next check-in (its old URL is
   already dark).

**Reuse map:** transfer-a-box (`serverTransfer.ts`, migration `0059`,
namespace-migration re-home + DNS + routing) · A′ cert SAN re-derivation
(daemon) · entitlement relay/deposit (`entitlementRelay.ts`, `entitlement-deposit`
lane) · per-box DNS publisher (`services-zone`). **New:** the name-change order +
the orchestration that drives all boxes through re-home under one request.

### Re-home as built (0.5, in progress)

Built on `release/0.5` (2026-11-28):

- **The owner's order is the box's consent.** `.com` keeps each rename's signed
  `flagship/name-change/v1` order (D1 **0168**, `name_changes.request_json` /
  `signature_hex`). A box moves only on those orders: it verifies each under the
  authority it pins (admin root or an admin by grant, else the owner IRK:
  `authorizeSensitiveOrder`), walks the chain from its own account
  (`walkRenameChain`, `packages/protocol/src/accountRename.ts`) and works out its
  new name itself (`renamedServerDomain`). `.com`'s own answer must agree. No new
  signed bytes; vectors `test-vectors/name-change/` (TS; webapp, Swift, Kotlin read
  the order bytes).
- **Who learns the new name.** Nobody gets a public "old → new" record. A device
  asks `GET /api/accounts/<old>/renamed` with the directory request it already
  signs, for the old name; a box asks `POST /api/server/<old host>/rename` with its
  box read-token request for the old name. `.com` answers only a live device of the
  renamed account, or the box whose key matches, and otherwise exactly the
  unknown-name `404 account-not-found` (`packages/control-plane/src/accountRenamed.ts`).
  A name that changed hands after its hold is followed only while the AID stays
  the same.
- **Box** (`packages/server-daemon/src/accountRenameRehome.ts`): asks at start-up
  (a box that was off through the rename) and whenever `.com` first says the
  account is gone (`AccountGoneGate.onGone`), writes transfer-a-box's re-home marker
  (new canonical, same owner IRK, no admin change) and restarts into it; the A′
  certificate logic re-issues for the new names and the entitlement self-heal asks
  the owner's phone for an entitlement under the new canonical through the box
  request inbox (the phone re-signs it there).
- **Clients** (webapp `lib/accountRenamed.js`, Android `core/AccountRenamed.kt`, iOS
  `FlagshipCore/AccountRenamed.swift`): before "This account was removed" shows,
  the device asks; on the answer it moves its key slots to the new profile, keeps
  the device key `.com` knows (one derived from the old name is stored under the
  new profile), mints a read token and shows the account under the new name.

- **`.com` moves the servers in the rename batch** (D1 **0169**, `packages/storage/src/accountRename.ts`): every
  server-scoped `username` column and every column holding a server name (`RENAMED_SERVER_DOMAIN_COLUMNS`:
  `servers`, `routing.subdomain`, leases, deposits, shares, peer backup, health, ...) moves `<server>.<old>.<apex>` →
  `<server>.<new>.<apex>`; a previous holder's leftovers under the new names are cleared first; records signed over
  the old names (`server_orders`, serving policies and leases, renewal delegations) are dropped for the renaming
  device to sign again (`DROPPED_ON_RENAME_COLUMNS`); boot-key bindings, direct-access orders and direct names stay
  under the name they were signed for. `accountRename.test.ts` fails on any new server-name column in neither list.
  The relay log gets a `box-register` row for each live server under its new name.
- **Boot alias (decision 2026-11-28): both a D1 alias and the box rewriting `/boot/server-domain`.** The rename
  writes `server_renames(old_domain → new_domain)` for every server (a later rename moves `new_domain` on, so a chain
  resolves in one read). The boot routes (`InProcessDirectoryClient.canonicalDomain`, `BootRouteDeps.canonicalDomain`)
  look a name up there only when no server is registered under it, so a later holder of an old name is never
  shadowed; signatures stay bound to the name the signer used and only the storage key follows (a lease is handed out
  under the name the box asked with). This is what lets a box that was off through the rename unlock: its initramfs
  runs before the daemon can follow. Once the daemon has re-homed, it rewrites `/boot/server-domain` to the new name
  (`syncServerDomainFile`, boot-key boxes only) and binds its boot key again under it (`ensureBootKeyBinding`), so
  later start-ups and new leases use the new name; a lease signed for the old name stops opening then, so that first
  start-up asks the phone once. The pending-request mailbox keeps the name the box asked under (the phone checks the
  box's signature over it).

- **What the renaming device signs again (webapp `lib/chooseName.js` `settleRenamedAccount`; iOS and Android
  `AccountRenameReHome` + `AccountRenameCarrier`, the same steps):** before the rename it reads, under the old name,
  each server's serving policy and the direct-access and direct-name orders, and the server order it holds (`carryOf`;
  `AccountRenameCarry` on the phones), kept with the pending choice so a resume has them; afterwards it signs each
  policy again for the server's new name (one `policyGen` up, scope hash of the new name list: `boxScopeSha256`; the
  first lease with it, later leases and the renewal delegation follow by themselves), each direct-access order for the
  new server name, each derived direct name `<slug>--<old>` as `<slug>--<new>`, and the server order under the new
  name. A box drops a held policy signed for the old account at load, so it serves with no time limit until the new
  policy arrives. The phones re-sign everything the webapp does, so Settings, "Change your account name" sends no
  account to the webapp. A rename the app was interrupted in after `.com` applied it resumes with the same settle
  (from Settings: grants read again under the new name, profiles already under it left alone, then the carry), never
  the sign-up finisher.
- **Pins and sessions (all three apps):** a device that renames or follows a rename copies its pin of every
  `<server>.<old>` to `<server>.<new>` (the old name keeps it, for a start-up request the box sent under its old name)
  and moves its box session; an untrusted server stays untrusted. The re-homed box's entitlement request under its new
  name is then judged against the same pin, so no first-contact prompt (`AccountRenamed.carryServers`, iOS/Android;
  `carryServerPins`, webapp; vectors `renamedDomains`).
- **voi.ci page and Messages:** `.com` moves `voici_pages`, `voici_pieces` and `messages_state` and deletes the old
  name's R2 index at once (`afterRename`). The renaming device signs the index again for the new name, one seq up
  (same pageId, keys and pieces; the share card, which shows the old name, waits for the next edit), and seals the
  Messages state and call hours again under the new name (`carryVoiciToNewName`, `lib/voiciOwner.js`; the phones'
  `AccountRenameCarrier`). Draft posts are
  signed and sealed for the old name by the device that sent them, so `.com` refuses a rename while any wait
  (`voici-drafts-pending`, with its own sentence).
- **Members:** built as below (`renamedMembers.ts`; `linkChanged` on the member list; Link changed / Send a new invite
  / Send new invites to all in all three apps).

- **Quantum-safe keys and the policy chain (2026-11-28).** The account-irk and admin-root bindings sign the account
  name, so they are signed again under the new name with the same ML-DSA key: the phone that holds the account-irk
  seed moves it to the new subject when it follows the rename (iOS `PqKeyStore.moveAccount`, Android
  `PqKeyStore.moveAccount`) and binds it at once; the renaming browser binds the admin root
  (`lib/renameQuantumSafe.js`). `.com` keeps the old rows and refuses a binding under the new name whose ML-DSA key
  differs from the one bound for the same Ed25519 key under an earlier name (`pq-key-changed`). Device bindings name
  only the device and stay. Each server's assurance-policy chain moves with its scope in the rename batch (rows keep
  the bytes signed under the old name) and goes on through one carry per scope (`flagship/assurance-policy-carry/v1`,
  `packages/protocol/src/assurancePolicyCarry.ts`): the first entry under the new name, naming the old head
  (generation, digest), the old scope id and the rename order's digest, keeping the profile, generation one up.
  `.com` serves the rename order with the entry, takes a carry only with an order it holds for the account and at the
  old head, and refuses a plain change until the carry is in (`carry-required`); the renaming browser lists what to
  carry (`GET /api/accounts/:u/assurance-policy-carries`) and signs each, hybrid with its bound key (a strict scope
  without it waits for an admin phone). An admin phone does the same after the binding pass that follows the rename
  and from Settings, Quantum-safe protection: as `admin-root` when it holds the root's bound PQ half, else as
  `admin-device` with its own device key and PQ key, accepted only while its grant under the new name is an
  admin-root-signed admin grant (`forRename` vectors in the same file). A strict box keeps its state through the re-home (no gap) and follows a carry only with a rename
  order it verifies under its pinned authority; phones and the webapp replay carried chains the same way. Vectors
  `test-vectors/assurance-policy/carry.json` (TS, webapp, Swift, Kotlin).
- **Direct access after the re-home.** A box that had not re-homed when the renaming device re-signed its
  direct-access order ignores that copy; `.com` serves each server's signed order with the account's direct-access
  state, and the box takes one newer than its own on its regular read, after verifying it.
- **Lifted (2026-11-28):** `has-servers` and the quantum-safe refusal. An account with a live server keeps its old
  name held (its servers' names were public), even on a sign-up rename. Live gym group `rename` (two boxes, one off
  through the rename).

### App members after a rename (decided 2026-11-28: new invites)

A visitor's per-app id is derived from the hosting account's zone
(`flagship/app-aid/v2|<account>.<apex>|<appRef>`, service-access-gating.md
"Per-app identity"), so a rename gives every member a new id. **Members join again
through fresh invites** from the owner; their old grants simply stop matching.
Why not B10's rollover (an old-zone id signing over to the new-zone id):

1. The visitor can learn the new name only from the owner: there is no public
   old → new record (§5b, and `.com` answers only the account's own devices). So
   the owner sends every member a new link in any case, which is §5b's "URL
   changed, resend".
2. The visitor's client would have to accept a box's word that it "used to be"
   the old zone, checked only against a pin of the old box's key that plain-browser
   visitors and older app builds don't hold. So the re-invite path has to exist
   anyway.
3. A zone move would not let the owner link a visitor across apps (each move
   names one app, with keys that appear nowhere else), so it stays possible later
   as a convenience that keeps a member's rank and the app's data for them. It is
   not in 0.5.

Built (2026-11-28): when the box applies a rename it notes the members each app holds
(`renamed-members.json` beside the access state, so Migrate carries it), the member list
(`GET /api/screens/services/:id/members`) marks them `linkChanged`, and the three apps show
"Link changed" with "Send a new invite" per member and "Send new invites to all", which fills in
each name in turn for the usual one-signature-per-invite flow.

## 5b. Restricted-service access continuity across a rename

**Authorization survives a rename with NO work** — grounded in
`serviceInvites.ts`: a service grant binds the grantee's **stable AID**
(`deriveAccountId(UMK)`), is **enforced by the box itself** (it holds the owner
AID pubkey and verifies the signed create), and **`.com` is a blind carrier**.
None of that references the username/URL, and a rename leaves the AID, box STK,
service, and grants untouched. **The capability does not break.** What breaks is
only the URL the grantee navigates to.

- **App-mediated grantees → re-resolve, leak-free.** The stored invite holds the
  stable reference (`serviceRef` + owner identity), **not** a URL. The client
  re-queries `.com` for the service's *current* URL by **stable identity, never by
  the old name**, so no public `oldname→newname` record is created — only an
  already-authorized grantee learns the new name. **Build requirement: invites/
  clients must resolve the live URL from the stable handle and must NOT cache the
  URL.**
- **Plain-browser-bookmark grantees → cannot re-resolve.** With no cutover, the
  old URL is dead and any redirect would itself be the leak (or be served by
  whoever next claims `oldname`). **So: after a rename, flag every grantee
  "URL changed — resend" in service > users, with per-grantee + "resend to all"
  actions.** The owner re-sends out of band — which is also the *privacy-correct
  default* (the owner controls who learns the new name, and silently skips anyone
  they renamed away from).

**Honest ceiling — rename ≠ unlinkability.** The box STK is public (`/pods` is
unauthenticated) and FQDNs are in CT logs, so an observer who recorded the old
STK can correlate it under the new name. The stable identity that makes access
survive is the same thing that links the names — you can't have both. A rename is
a **rebrand**, not anonymity. True disassociation is a *different* operation:
**revoke the grants** (already built) + a **fresh box identity** (re-key/re-burn,
which intentionally breaks all carry-over). The UI must say plainly that renaming
does not hide that this is the same box.

## 6. Payment — the name-change entitlement (unlinkable)

- A name change requires a redeemed **name-change entitlement**, purchased
  through the **same unlinkable rails as Pro** (`project_unlinkable_entitlement`:
  client-side unlock, push-token-as-join-key — Flagship + the payment processor
  cannot link payment → account → identity).
- **Product:** one-time, single-use, bound to the *name-change action* (not
  transferable to other entitlements). Redemption is **IRK-signed** so only the
  account holder consumes it.
- **Pricing (decided 2026-10-09): $10 flat**, **no premium/short-name tiers** —
  the genuinely premium names are all already held as `.com` domains and so are
  reachable only through dibs, not an open market, so there's nothing to tier.
  **A dibs claim is $20** — a bit higher than a normal change (a "we kept the
  name warm for you" premium), not lower.
- **Methods:** card via processor + a privacy method (Monero) for the
  no-link-at-all path (mirrors `pro.html`).
- **No refunds** (a name change does real work — a box re-home). State at point
  of sale.
- **New:** the entitlement SKU + redeem endpoint + the binding of "this
  entitlement authorizes exactly one name-change". Reuses the Pro entitlement
  machinery; does not reuse a Stripe-row-keyed-by-username (forbidden).

## 7. Dibs — domain-proof claim

**Window:** `DIBS_WINDOW = [launchAt, launchAt + 12 months]` (Worker config).

**Mechanism (ACME-style domain-control proof):** to claim `<name>` you prove
control of a domain whose registrable label = `<name>`:
- **DNS-01 style:** publish TXT `_flagship-claim.<domain>` = `flagship-claim:<challenge>`
  where `challenge = b64url(sha256("flagship/name-dibs/v1|" + name + "|" + irkPubHex + "|" + nonce))`.
- **HTTP-01 style:** serve `https://<domain>/.well-known/flagship-claim` = the same challenge.
- The challenge **binds to the claiming IRK**, so a published record can't be
  replayed by a different key. Server verifies via a DNS lookup / HTTPS fetch
  (reuse `cloudflareDns`/an HTTP fetch with the SSRF guard).

**Window rule:** during `DIBS_WINDOW`, **custom-name claims are domain-proof
ONLY** (paid arbitrary first-come is disabled). This fully protects brands —
nobody can pay to grab `nike` before `nike.com` proves it — at the cost that a
non-brand user who wants `coffeelover` waits until the window closes. After the
window: paid first-come opens, and domain-proof still works on **free** names
forever (never a taken one).

**Conflicts** (`nike.com` vs `nike.de`, same label): **first verified claim wins,
no human tiebreak** (per the no-adjudication decision).

**Pricing of a dibs claim (decided 2026-10-09): $20 flat**, against $10 for an
ordinary change — two price points in all. No free initial claim: a brand creates
an account (random name), proves the `.com`, and pays $20 to switch to its name,
which runs the same §5 migration if it already has boxes.

**New:** `POST /api/name-dibs/initiate` (returns challenge) + `POST
/api/name-dibs/verify` (checks the record, allocates) + the window config + the
domain→label normalization (eTLD+1 via a public-suffix list).

**Where it happens (owner, 2026-12-01): only at account creation.** Naming happens when an account is created, so
there is no "Claim your .com name" in Settings and no dibs notice on Home (webapp shell v280, iOS, Android). On
"Choose your own account name", a name held by its **own** `.com` (the hold names `<name>.com` and `.com` could
check it) offers **Prove you own `<name>.com`**:

1. The account opens under the suggested name (as for any chosen name), and the app asks `POST
   /api/name-dibs/initiate` for the code, signed with the new account's IRK under the suggested name.
2. The same screen shows the code in its two places (DNS TXT at `_flagship-claim.<name>.com`, or the file at
   `https://<name>.com/.well-known/flagship-claim`) with Copy, and **Check now** (`POST /api/name-dibs/verify`).
3. Once proven, the status line reads "You've proven you own `<name>.com`. This name costs $20." and Pay becomes
   **Pay $20**: the quote (`kind: "dibs-claim"`, `units: 20`) and the rename are the ordinary ones. By card the apps
   buy ten-voucher packs until the wallet holds the price (two for $20; vouchers already held count); a dibs voucher
   code or the owner's name grant also pays. Keep `<suggested>` leaves the account at its suggested name.

The refusals carry a `code` the apps turn into their own sentence (`no-proof`: "We couldn't find the code yet…",
`proven-elsewhere`: "Another account has already proven it owns …", `lookup-failed`, `taken`; also
`window-closed`, `same-name`, `not-registered`, `expired`, `key-changed`, `rate-limited`). A name held by its
de-hyphenated `.com` (`clou-dflare` for `cloudflare.com`) can't be proved this way (a claim is for the name as typed):
only the owner's name grant lifts it, and "Why?" says to email us. If the person leaves before the proof is found,
the account keeps the suggested name; a claim already proven stays theirs on `.com`, but there is no later path to
use it from an existing account (naming is at sign-up only). A service's custom voi.ci name keeps its own proof on
the service page (`kind: "link"`, docs/named-links.md).

## 8. Recovery — self-custody (mostly REMOVALS)

**Remove:**
- The **no-credential grace takeover** — `rePair.ts` single-device
  auto-complete path (`handleCompleteRePair` silence-as-consent), the
  `re-pair/object` self-cancel, the grace-model derivation in `accountResolve`
  for the no-credential case.
- The **90-day admin GC reclaim** (`POST /api/admin/username/:u/reclaim`) +
  `usernames.last_active` GC use (keep `last_active` only if some other feature
  needs it; otherwise drop).
- The **trademark mailto** (`lib/trademarkClaim.js` + the wizard "name taken"
  panel) — replaced by dibs/domain-proof.

**Keep (credential-only recovery — already built):** cloud-recovery passkey +
passphrase (`recovery.js`; fix the `recovery.flagshipserver.com` DNS gap),
key-file import (`keyfileImportTakeover.js`), device-pair / scan-a-code
(`crossDevicePairing.js`, `join.js`). These remain the *only* ways back in.

**Frozen-name state:** lose every credential + no backup → the `usernames` row
persists, claimed, forever; the account is unusable; no one else can ever take
it. No new code — the absence of GC *is* the behavior.

**Enrollment posture (DECIDED): REQUIRE a backup at sign-up.** At least one
recovery factor (key-file download is the zero-infra option, or a passkey) must
be set before the account is "complete", with a clear "this is the only way back
in — we cannot recover it for you" screen. (Names-forever + credential-only
recovery means there is genuinely no fallback.) Move the existing tier-2-sign-out
recovery gate earlier, to sign-up.

## 9. Cover / UX changes (all surfaces)

**Sign-up (changed):** no name entry. "Create account" → passphrase/device key →
**random name assigned** (with a "shuffle" + "you can change this later for $5"
note) → recovery enrollment (§8) → done. *This reverses the username-first create
path just shipped in `bootstrap.js`.*

**Sign-in / recover (mostly built):** the username field is now **sign-in only**:
enter your existing name → `resolveAccount` → the **3 credential paths** (recover
/ scan / keyfile — grace already removed). Unknown name → "no account by that
name" (not a create entry).

**Name change (planned, never built in Settings; owner deciding, 2026-12-01):** Settings → "Change your name" → type desired name → live
availability + reserved/dibs check → (domain-proof if in window) → pay (unlinkable)
→ **confirm sheet warning: re-homes your boxes, old URLs stop working
IMMEDIATELY, the old name is released, and this does NOT hide that it's the same
box** → migration progress (per-box re-home status, reuse the ActiveOperations
sliver).

**Post-rename — re-issue access links (new).** After a rename, the **service >
users** list flags every grantee **"URL changed — resend"**, with per-grantee
**Resend** + a **Resend to all**. App-mediated grantees re-resolve automatically
(§5b) and need nothing; the flag + resend covers browser-bookmark grantees and is
the owner-controlled (privacy-correct) way to disclose the new name.

**Framing copy:** "`<name>.flagship.services` is your handle — yours forever, and
free. For a permanent branded link, connect your own domain." Position
**bring-your-own-domain** as the sovereignty tier wherever names are shown.

Surfaces: **webapp · iOS · Android** (+ `.com` backend + daemon). The cover flip
+ name-change UI ship on all three.

## 10. Protocol & canonical bytes (new, cross-platform vectors)

- `flagship/name-change/v1 | aid | oldName | newName | issuedAt` — IRK-signed.
- `flagship/name-dibs/v1 | name | irkPubHex | nonce` — the dibs challenge preimage.
- Name-change entitlement redeem envelope (reuse the Pro entitlement shape).
- Pin byte-identical vectors in TS · Swift · Kotlin (the lockstep rule).

## 11. Storage & migrations

- `name_changes` (audit: aid, oldName, newName, at, entitlementRef) — workspace
  table, stays on `main`.
- `name_dibs_claims` (name, domain, irkPubHex, verifiedAt, method) — dibs ledger
  (and a **public transparency view** if we ever publish reclaims; here it's
  allocations).
- Name-change-entitlement records (reuse Pro entitlement storage).
- Reserved-words list (config or a small table).
- Migration to extend the username grammar constraint (if DB-enforced).

## 12. Backend (`.com`) endpoints

- `GET /api/username/random` — candidate generator (rate-limited).
- `POST /api/account/name-change` — authorize + drive §5 migration.
- `POST /api/name-dibs/initiate` · `POST /api/name-dibs/verify`.
- Name-change entitlement purchase/redeem (reuse Pro).
- Reserved/blocklist enforcement in `handleUsernameClaim` + random + dibs.
- Rate limits: random, resolve (the documented gap — fix it), dibs verify,
  name-change.

## 13. Daemon (box) changes

- **Learn a new canonical** (`FLAGSHIP_SUBDOMAIN` / install-blob update, or
  derive from a re-registration) and **re-home**: claim the new IRK-entitlement,
  re-derive cert SANs, re-run ACME, re-publish/await DNS, re-register routing,
  retire the old canonical. Most of this is the A′ "SANs re-derived at startup →
  auto-discard+re-mint" path already in the daemon; the new bit is reacting to a
  canonical change at runtime (not just first boot).

## 14. Removals (net simplification)

`rePair.ts` no-credential completion · `re-pair/object` · admin GC reclaim ·
`last_active` GC · `trademarkClaim.js` + wizard "name taken" panel · the
grace branch in `accountResolve`/`loginTakeover` · the create-takes-a-name cover
path.

## 15. Rollout / ops

- **Grandfather** existing chosen-name accounts (they keep their names; no forced
  random; they only pay if they *change*).
- **Launch sequencing:** ship random-assign + grammar + reserved list + the cover
  flip; set `launchAt`; open the 12-month dibs window; announce the dibs to
  `.com`/brand holders.
- **Window close:** after 12 months, flip custom-name claims to paid first-come;
  keep domain-proof for free names permanently.
- **Recovery DNS fix** (`recovery.flagshipserver.com`) is a prerequisite for the
  passkey path to actually work in prod.

### Choosing a name at sign-up (0.4, owner 2026-11-23)

The apps' sign-up offers "Choose your own account name" under the suggested name. `.com` has no free choice of
name at sign-up, so the app opens the account under the suggested name and at once runs the paid rename above
(`POST /api/account/name-change`), paid with a name-change code or with ten $1 vouchers (the 10-voucher pack, bought
on the platform's rail). A first rename within an hour of the account's claim releases the suggested name at once
(no 30-day hold: nobody but the owner saw it). The app then signs again what `.com` can't move (the device grant,
the two profiles), keeps its device key, moves its local copy to the new name, and only then binds the quantum-safe
keys. Client details: `apps/web/public/webapp/lib/chooseName.js` and its iOS and Android twins.

### Giving a friend a name

A friend asks for a name that is held for its `.com` holder (the dibs window), or you want to give one as a present.

1. On your laptop, with the production admin secret:
   ```sh
   FLAGSHIP_ADMIN_SECRET=… node scripts/name-grant.mjs <name>            # they still pay $10 (or a code)
   FLAGSHIP_ADMIN_SECRET=… node scripts/name-grant.mjs <name> --free     # you pay: the link covers the price
   FLAGSHIP_ADMIN_SECRET=… node scripts/name-grant.mjs <name> --hours 24 # shorter (default 72 h, at most 30 days)
   ```
   It prints one link, `https://flagshipserver.com/app/choose-name#n=<name>&g=<code>&e=<end>[&f=1]`. Nothing is kept
   on your laptop; `.com` keeps only a hash of the code bound to the name and the end time.
2. Send the link to the friend. They install the app, then open the link: "Choose your own account name" opens with
   the name filled in and "This name has been set aside for you." When they create their account it becomes theirs.
   On an account they already have it works only while that account has one device and nothing that blocks a rename
   (a voi.ci page, a server, quantum-safe keys); otherwise the app says to open the link when they create their account.
3. What the link does: it lifts only the dibs hold on exactly that name until it ends. Every other rule stays (a taken
   or look-alike name, a reserved word, the registry). It works once: a rename that fails puts it back, one that
   succeeds deletes it, so nothing on `.com` marks their account afterwards (the audit line is the same as any
   rename's). Anyone else holding the link can only take that one name, before the friend does.
4. A link that expired or was lost: run the command again (the old one simply stops working when it ends).

Code: `packages/control-plane/src/nameGrant.ts` (`POST /api/admin/name-grant`, stored as a `name-grant` /
`name-grant-paid` row of the vouchers table, no migration), `nameChange.ts` (`nameGrant` in the quote and the rename).

## 16. Open decisions

DECIDED (2026-10-09, owner) — these supersede §7's window rule and items 3–5 + 8
below where they conflict:
- **Paid name change is open DURING the dibs window**, for any available name
  EXCEPT one whose `<name>.com` is registered — that label stays reserved for the
  `.com` holder to claim via dibs. (Registered = the `.com` has NS records / an
  RDAP registration; checked at purchase time.)
- **Dibs scope: `.com` only.** Other TLDs get no special claim. A dotted form
  (`website.net.flagship.services`) is impossible: addresses parse as
  `<server>.<user>.flagship.services`, so it would read as server `website` of
  user `net`.
- **After the window, everything is open to everyone** — no lasting domain-proof
  privilege; a `.com` holder who didn't claim in time has no special claim later.
- **Window: one year, starting this month (October 2026)** — exact start date to
  be set as `DIBS_WINDOW` config at launch.
- **Prices: a name change is $10 flat; a dibs claim is $20.** No other price
  points (no free first claim, no per-name premium).
- **Custom domains are a Pro feature** (`docs/monetization-free-tier-first.md`
  §3): Pro $10/mo includes one, Pro Max $20/mo unlimited; proving ownership of the
  domain is part of adding it.
- Settled by the above: open items 3, 4, 5 and 8 below.

DECIDED (2026-06-22): **require a backup at sign-up** · **one flat price, no
premium tiers**, **dibs priced a bit higher** (kept-warm) · **no cutover —
instant relinquish on finalize** · name-change is a **rebrand, not
unlinkability** (true disassociation = revoke + fresh box identity).

Still open:
1. **Username grammar:** confirm hyphens allowed + the `--` ban + audit no tier-2
   parser collides (mostly an engineering audit — I can do it).
2. **Random format:** `adjective-noun-NNNN`? suffix length? wordlist source.
3. ~~**Dibs claim price**~~ — $20 (2026-10-09).
4. ~~**Post-window matching-name claim by a domain holder**~~ — no special claim after the window (2026-10-09).
5. ~~**Dibs scope**~~ — `.com` only (2026-10-09).
6. **Profanity policy** source + appeal (none, by design?).
7. **Payment methods** at launch (card + Monero?) and the no-refund copy.
8. ~~**Dibs window length**~~ — one year from October 2026 (2026-10-09).

## 17. Build checklist (everything to realize the vision)

**Protocol/shared:** username grammar (TS/Swift/Kotlin/webapp) · reserved list ·
`name-change` + `name-dibs` canonical bytes + vectors · wordlist + generator.

**Backend (`.com`):** random endpoint · name-change orchestrator (reuse
transfer-a-box migration) · dibs initiate/verify (DNS/HTTP proof + PSL) ·
name-change entitlement (reuse Pro/unlinkable) · reserved enforcement · rate
limits · `name_changes`/`name_dibs_claims` storage · audit · window config.

**Daemon:** runtime canonical-change re-home (entitlement claim + cert re-SAN +
DNS + re-register + old-canonical retire).

**Clients (webapp · iOS · Android):** sign-up random-assign + shuffle · recovery
enrollment gate (required) · cover flip (username field = sign-in only) ·
name-change Settings flow (availability + dibs proof + unlinkable pay + re-home
warning + progress) · **service-invite clients resolve the live URL from the
stable handle, never cache the URL (§5b)** · **service > users "URL changed —
resend" flag + per-grantee/all resend** · BYO-domain positioning copy.

**Service-access (§5b):** ensure invites/grants carry only the STABLE reference
(`serviceRef` + owner identity), and add a stable-handle → current-URL resolve so
app grantees reconnect after a rename with no public old→new record.

**Removals:** grace takeover · GC reclaim · trademark mailto · grace branch in
resolve/login · create-takes-a-name path.

**Ops:** grandfathering · launch + dibs window dates · recovery DNS fix · the
`.com`/brand dibs announcement.

**Tests:** grammar + reserved (all langs) · random availability/collision ·
name-change migration (re-home all boxes, IRK unchanged, old URL retired, offline
box eventually re-homes) · dibs proof (valid/replayed/wrong-key/conflict) ·
entitlement redeem (single-use, IRK-bound, unlinkable) · recovery still
credential-only · cover flip.
