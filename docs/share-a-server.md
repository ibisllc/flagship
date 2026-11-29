# Share this server

Owner decision, 2026-10-13 (launch MVP item 7, `launch-mvp.md`). One account
is one person, so a household shares **servers** between accounts instead of
putting another person's phone on your account. This spec replaces story 2 of
`device-admin-tier-spec.md` D-4 ("owner adds another PERSON"): adding a
device is now only for your own devices, and the add-device copy points
other people here.

Words used below: **A** is the owner of server **S**; **B** is the account
A shares S with. "Sensitive key" is the box's sensitive-order authority
(`authorizeSensitiveOrder`, `adminAuthorityLocal.ts`): A's admin root when S
pins one, else A's IRK. On `.com` the same rule is `authorizeSensitiveComOp`.

## 1. What a share is

A share is one A-signed grant naming one of B's keys and a level:

| | Can view | Can manage |
|---|---|---|
| Server status, health, monitoring, update status | yes | yes |
| Apps list and app detail | yes | yes |
| Build with AI on staging, finish and go live | | yes |
| Accept an app update held for review | | yes |
| Update the server to a release Flagship's maintainers endorsed (§5.6) | | yes |
| Edit an app's internet access list, answer its requests | | yes |
| Invite people to its apps at Member, withdraw their own invites (§5.7) | | yes |
| **See app data** (opt-in): the Database section, read only | opt-in | opt-in |
| Change app data (signed statement in the Database console) | | opt-in |
| **Unlock at boot** (opt-in): approve S's start-up, and be pushed when S waits (§5.4) | opt-in | opt-in |

Always A's only, at every level: delete, wipe, transfer, replace, migrate,
power and lock, dead-man, front page, preferred server, endorsements,
custom domains, app uninstall, app copy, app API keys, app
env values, app members and app access mode, companions, paired devices,
peer backup, diagnostics/journal, and **who S is shared with**. Every
`device-admin-tier-spec.md` §2 sensitive row stays A's: they verify against
A's keys, which B never holds.

Either side can end a share at any time: A revokes, B leaves.

## 2. Threat model

| Adversary | What they could try | Defence |
|---|---|---|
| `.com` (curious, breached, rogue operator) | learn who shares with whom; insert itself as B; read the disk key | `.com` stores an opaque share id, a token hash and ciphertext. It never sees the link secret, B's account, A's name for B, or the level until A turns on unlock at boot. B's key toward S is pairwise. It cannot forge A's grant (box verifies A's sensitive key) nor B's signatures. Boot unlock material is sealed to B's pairwise key and to the box STK, never in clear. |
| Someone who sees the link before B opens it | accept the share in B's place | A confirms a 6-digit code that B's phone shows (SAS over the link secret and the accepting key) before signing the grant. A thief's acceptance shows a different code. One acceptance per link. |
| B, or B's stolen phone | do owner things on S | every route is level-gated on the box, default deny; owner-only routes verify A's keys; B's manage actions that need a signature verify B's pairwise key **chained to A's grant**. |
| B after the share ends | keep acting | the box tombstones the share id and drops B's sessions at once (A revokes on the box) or on the next poll of `.com` (≤5 min). A revoked share id can never be granted again. |
| A server owner (A, or any other owner B is shared with) | link B across servers or apps | B's key toward S is `HKDF(UMK_B, "flagship/server-share-member/v1|<shareId>")`: per share, so per server. B's account name, global AID, IRK and admin root never reach S. The activity log names B by A's label only. The proof that an admin device accepted names B's per-share admin key `HKDF(UMK_B, "flagship/server-share-admin/v1|<shareId>")`, which `.com` serves to nobody and which differs on every share (§5.1, AT-LNK-10). |
| B's own non-admin device (or a thief holding one) | accept a share for B's account; owner rule 2026-10-16: only an admin device may | S takes a first grant only with #12 signed by B's per-share admin key and `.com`'s CA attestation of that key (§5.1). `.com` attests it only on a request (#13) signed by B's sensitive key: the admin root or an admin-granted device, the IRK only for an account that pins no admin root. A non-admin device holds no admin root. |
| An AI on S | learn who B is | B's label never enters a prompt; AI-facing text keeps going through `buildModelRedactor`. |

Residual risks, stated plainly:

- **Unlock at boot hands B the disk key during an approval.** B's phone opens
  its sealed copy to re-seal it for the box. Turning the opt-in off or ending
  the share deletes B's copy on `.com`, but a B who kept the plaintext could
  still open a disk image. The cut is complete only after a disk-key rotation,
  which no flow does yet (§10, Later).
- **The box does not authenticate boot approvers** (true for A too today:
  `boot-core/gate.ts` is the authority, plus who can open the sealed key).
  B's approval is gated the same way: `.com` checks B's pairwise key against
  the A-signed unlock deposit.
- `.com` sees that A has shared S (the offer row names S and A), when, how
  often the link is read, and B's IP when B's app talks to it. It does not see
  who B is.
- **Start-up notices tell `.com` which device helps with S.** When B turns
  them on (§5.4), `.com` stores that device's push token against the share
  id. Apple, Google or the browser's push service can tie that token to B's
  device, so together they can learn that this device helps with S. The
  switch says so, and the token goes with the unlock deposit.
- The SAS loop defeats a leaked link only if A actually compares the code.
- **S learns B's admin root public key** (never B's name: the attestation
  names no account, and S asks `.com` nothing). It is long-lived, so two
  owners who compare the keys their servers hold could tell they share with
  the same account. This is the price of S enforcing the admin-only rule
  itself (owner decision 2026-10-16); the member key stays per share.
- **The attestation is `.com`'s word.** A rogue `.com` could attest a key B
  doesn't hold; it still can't accept without the link and A's SAS check, so
  this only weakens the admin-only rule, not who gets in. An attestation for
  a root B has since rotated away stays usable until it expires (14 days).

## 3. Keys and identity

All HKDF is SHA-256 with an empty salt; all AEAD is AES-256-GCM with a fresh
12-byte nonce, carried as lowercase hex `nonce || ciphertext+tag`.

| Name | Derivation | Who holds it |
|---|---|---|
| `shareId` | 16 random bytes, 32 lowercase hex | A mints it |
| link secret `k` | 32 random bytes | the link fragment only (A's devices keep it sealed in the owner record) |
| share token | `HKDF(k, "flagship/server-share/token/v1", 32)`; `.com` keeps `sha256hex(token)` | anyone with the link: reads the offer, posts one acceptance |
| link key | `HKDF(k, "flagship/server-share/link-key/v1", 32)` | seals the offer and the acceptance |
| member key (B's identity toward S) | Ed25519 seed `HKDF(UMK_B, "flagship/server-share-member/v1|<shareId>", 32)` | every device of B; S knows only its public half |
| inbox key | Ed25519 seed `HKDF(UMK_B, "flagship/share-inbox/v1", 32)`; inbox id = its public key, hex | B's devices (B's "Shared with me" list) |
| inbox seal key | `HKDF(UMK_B, "flagship/share-inbox-key/v1", 32)` | B's devices |
| owner record key | `deriveHouseholdKey(UMK_A)` | A's devices |
| B's sensitive key | B's admin root; B's IRK only when B's account pins no admin root (`authorizeSensitiveOrder`'s rule) | B's admin devices (a demo account's lives on `.com`) |

SAS (shown on both phones):
`n = uint32_be(sha256("flagship/server-share/sas/v1|<shareId>|<memberPubHex>|<kHex>")[0..4]) mod 1000000`,
six digits zero-padded, displayed `123 456`.

Why the member key is per share and not per owner (`deriveContactAccountId`
is per owner): the per-app identity rule (`AGENTS.md`) forbids a long-lived
id shared between contexts. A per-owner id would let A link B across A's own
servers. A per-share key is unlinkable everywhere, survives B's IRK rotations
and new devices (it comes from the UMK), and changes only with B's account.
When B changes its account key, B's devices move the share to the new member key with
`flagship/server-share-member-rollover/v1` (`POST /api/shares/rollover` on S; docs/account-key-rotation.md
"Other owners' servers"); S takes only the new key from then on.

## 4. Envelopes

Every envelope is the UTF-8 `|`-join of its fields, signed with Ed25519.
String fields reject `|` and control characters (`legacyFieldGuard`); hex
fields are lowercase; times are Unix ms, non-negative safe integers.
`test-vectors/server-share/vectors.json` is the cross-platform reference
(TS, webapp, Swift, Kotlin), including cases every builder must refuse.

| # | Tag | Canonical fields | Signer | Checked by |
|---|---|---|---|---|
| 1 | `flagship/server-share/v1` | `serverDomain\|shareId\|memberPubHex\|level\|unlockAtBoot\|seeAppData\|label\|issuedAt` | A's sensitive key | S |
| 2 | `flagship/server-share-revoke/v1` | `serverDomain\|shareId\|issuedAt` | A's sensitive key | S, `.com` |
| 3 | `flagship/server-share-accept/v1` | `serverDomain\|shareId\|memberPubHex\|acceptedAt` | B's member key | A's app, S |
| 4 | `flagship/server-share-leave/v1` | `serverDomain\|shareId\|memberPubHex\|issuedAt` | B's member key | S, `.com` |
| 5 | `flagship/server-share-session/v1` | `serverDomain\|shareId\|memberPubHex\|nonceHex\|issuedAt` | B's member key | S |
| 6 | `flagship/server-share-offer/v1` | `username\|serverDomain\|shareId\|tokenHash\|offerSha256\|ownerSha256\|expiresAt\|issuedAt` | A's sensitive key | `.com` |
| 7 | `flagship/server-share-list/v1` | `username\|issuedAt` | any of A's account keys (IRK, AID or admin root): it only reads ciphertext | `.com` |
| 8 | `flagship/server-share-unlock/v1` | `serverDomain\|shareId\|memberPubHex\|sealedSha256\|issuedAt` | A's sensitive key | `.com` |
| 9 | `flagship/share-inbox/v1` | `inboxPubHex\|op\|entryId\|ctSha256\|issuedAt` | B's inbox key | `.com` |
| 10 | `flagship/server-share-push/v1` | `serverDomain\|shareId\|memberPubHex\|op\|platform\|tokenSha256\|issuedAt` | B's member key | `.com` |
| 11 | `flagship/server-share-update/v1` | `serverDomain\|shareId\|memberPubHex\|targetCommit\|fromCommit\|nonce\|issuedAt` | B's member key | S |
| 12 | `flagship/server-share-accept-admin/v1` | `serverDomain\|shareId\|memberPubHex\|acceptedAt\|keyKind\|keyPubHex` (`keyKind` is `share`) | B's per-share admin key | S |
| 13 | `flagship/share-key-attestation-request/v1` | `username\|keyPubHex\|issuedAt` | B's sensitive key | `.com` |
| A | `flagship/account-key-attestation/v1` | `keyKind\|keyPubHex\|issuedAt\|expiresAt` (`keyKind` is `share`) | `.com`'s CA key | S (maintainer CA chain) |

Field rules:

- `level` is `view` or `manage`. `unlockAtBoot` and `seeAppData` are `0` or `1`.
- `label` is A's name for B on S ("Sam"): 1–64 characters after trimming, no
  `|` or control characters. It reaches S (the activity log) and A's devices
  (sealed); never `.com`, never B.
- `shareId` is 32 hex; `memberPubHex`, `tokenHash`, `inboxPubHex` 64 hex;
  `nonceHex` 64 hex; `offerSha256`, `ownerSha256`, `sealedSha256`,
  `ctSha256` are SHA-256 hex of the hex string sent beside the envelope.
- `sealedSha256` is the literal `off` to withdraw B's boot copy.
- `op` is `put`, `list` or `delete`; `entryId` is 32 hex or empty for
  `list`; `ctSha256` is empty except for `put`.
- In #10, `op` is `put` or `delete`, `platform` is `apns`, `fcm` or
  `webpush`, and `tokenSha256` is SHA-256 hex of the provider token's UTF-8
  (the token itself travels beside the envelope on `put`).
- In #11, `targetCommit` and `fromCommit` are 40 lowercase hex and `nonce`
  is 64 lowercase hex. It shares no tag with A's `flagship/server-update/v1`,
  so neither order can stand in for the other.
- In #12, `keyKind` is `share` and `keyPubHex` is B's per-share admin key;
  the other four fields equal #3's. In #13, `username` is B's account (no
  `|` or control characters), `keyPubHex` the per-share admin key.
  `test-vectors/server-share-accept-admin/vectors.json` is the
  cross-platform reference for #12, #13 and the key derivation (TS, webapp,
  Swift, Kotlin).
- Attestation A is `.com`'s CA signature that `keyPubHex` (`keyKind: share`)
  was vouched for by the sensitive key of some account. It names no account
  and no key `.com` serves by name.
  It lives 14 days and is checked like every CA artifact: the baked
  maintainer pin, the forward ca-track chain, a live CaEndorsement lease
  (the box reads both from its own checkout), then the signature and TTL.
- Distinct tags keep every signature single-purpose: an accept can't replay
  as a leave or a session, a grant can't replay as an unlock deposit.

A grant is replaced by a newer grant for the same `shareId` (higher
`issuedAt`, same `memberPubHex`): that is how A changes the level, the
opt-ins or the label. A revoke or leave ends the share id forever.

Sealed payloads (JSON inside AEAD; no canonical form needed):

| Payload | Key | AAD | Plaintext |
|---|---|---|---|
| offer | link key | `flagship/server-share/offer/v1\|<shareId>` | `{v:1, serverDomain, serverName, stkPubHex, level, unlockAtBoot, seeAppData, expiresAt}` |
| acceptance | link key | `flagship/server-share/acceptance/v1\|<shareId>` | `{v:1, accept:{serverDomain, shareId, memberPubHex, acceptedAt}, signature, admin:{admit:#12, signature, attestation:A}}` |
| owner record | household key (A) | `flagship/server-share/owner/v1\|<shareId>` | `{v:1, secretHex, label, level, unlockAtBoot, seeAppData}` |
| inbox entry | inbox seal key (B) | `flagship/share-inbox/entry/v1\|<entryId>` | `{v:1, shareId, secretHex, serverDomain, serverName, acceptedAt}` |
| boot copy | `sealForEd25519Recipient(diskKey, memberPub)` | (seal tag) | the LUKS key bytes |

## 5. Flows

### 5.1 Share (A) and accept (B)

```
A's phone                        .com                          B's phone                 S
 pick label, level, opt-ins
 mint shareId, k
 offer  = AEAD(link key, …)
 owner  = AEAD(household, …)
 sign #6 ───────────────────▶ POST /api/users/A/server-shares
                              (row: id, A, S, tokenHash, offer, owner)
 show link + QR  https://flagshipserver.com/share#s=<shareId>&k=<kHex>
                                   ◀──── GET /api/server-shares/<id>  (x-flagship-share-token)
                                                             open offer, show "A's server S, Can view"
                                                             biometric → derive per-share admin key,
                                                             admin root signs #13
                                   ◀──── POST /api/users/B/share-key-attestation {#13}  → attestation A
                                                             per-share admin key signs #12
                                                             derive member key, sign #3
                                   ◀──── POST …/<id>/accept {acceptance (sealed)}  first write wins
                                                             put inbox entry (#9)
                                                             show SAS
 list (#7) ────────────────▶ POST /api/users/A/server-shares/list
 open owner record → k, open acceptance, verify #3
 show SAS "Does Sam's phone show 123 456?"
 Face ID/biometric → sign #1 (+ #8 if unlock) ─────────────────────────────────────────▶ POST /api/screens/shares
                                                                                          {grant, signature, accept, acceptSignature}
                                                                                          S checks #12 + A, then the grant
                                                             GET /api/shares/nonce ─────▶
                                                             sign #5 ─ POST /api/shares/session ─▶ token (12 h)
```

- **Only an admin device of B's account accepts** (owner decision
  2026-10-16), and S enforces it with no blind tokens and without learning
  who B is. Behind one biometric (the webapp: one fresh unlock,
  `lib/freshUnlock.js`) B's device derives its **per-share admin key**
  `deriveShareAdminKey(UMK, shareId)` = `HKDF(UMK, "flagship/server-share-admin/v1|<shareId>")`,
  signs #13 naming that key with the account's admin root, and posts it to
  `POST /api/users/B/share-key-attestation`. `.com` checks #13 like any
  sensitive order (`authorizeSensitiveComOp`: the admin root or an
  admin-granted device; the IRK only for an account that pins no admin
  root; otherwise 403 `accept-not-admin`, shown as "Only an admin device of
  your account can accept a co-manage invitation.") and returns attestation
  A of the key with `keyKind: share`. B signs #12 with the per-share key and
  seals `{admit, signature, attestation}` into the acceptance next to #3.
  `.com` relays it unread. A's app forwards it to S as `acceptAdmin`; before
  the first grant for a share id S checks that #12 names the same share,
  server, member key and time as #3, that its kind is `share`, that it
  verifies under `keyPubHex`, that A names that key and verifies under the
  CA chain S ships with, and that it is fresh. S keeps the proof with the
  share.
- **Why a per-share key (AT-LNK-10, 2026-10-24).** Until then #12 was signed
  by B's admin root (or IRK) and A attested that key. `GET /api/username/:u`
  serves both keys to anyone (pre-sign-in recovery and the DNS broker need
  them), so A could confirm a guessed account name, and two owners sharing
  with B could link B by the identical key. The per-share admin key appears
  nowhere else: `.com` sees it once, in #13, but never sees the share id or
  the acceptance (sealed), and never sees it again; S sees a different key on
  every share; it is not the member key, which `.com` sees in unlock
  deposits. The old `GET /api/users/:u/account-key-attestation` (which
  attested an account's stable key to anyone who named it) and
  `POST /api/dev/sample-user/:u/share-accept` are gone, and S refuses a proof
  of kind `admin-root` or `irk` (400 "malformed admin proof"). A proof S kept
  from before is dropped on its next load; the share stays.
  Refusals (403 unless noted, `{error, code}`; A's app shows `error` as is):
  - `accept-not-admin`: no proof, or a proof of another kind than `share`.
    "Only an admin device of their account can accept a co-manage
    invitation. Cancel this link and send a new one for them to open on an
    admin device."
  - `accept-signature`: #12 doesn't match #3, doesn't verify, or A isn't
    the CA's or names another key. "Their acceptance isn't signed by their
    account's admin key, so this server can't trust it. Cancel this link and
    send a new one."
  - `accept-stale`: A has expired, `acceptedAt` is more than 14 days old or
    more than 5 minutes ahead. "Their acceptance is too old to check. Cancel
    this link and send them a new one."
  - `accept-unverifiable` (503): S has no live CA lease. "This server can't
    check the acceptance right now because its list of trusted Flagship
    keys is out of date. Update the server, then confirm again."
- A **demo account** has an admin root, but its devices don't hold it (the
  operator runs the account): they ask `POST /api/dev/sample-user/:u/share-key-attestation {keyPubHex}`,
  and `.com` signs #13 with the demo account's derived root and answers with
  attestation A, exactly as for any account. The device signs #12 with its
  per-share admin key itself. No biometric on a demo account.
- A non-admin device never offers Accept: the link shows "Only an admin
  device of your account can accept a co-manage invitation." (all three apps).
- Shares S held before this rule stay; a later grant change needs no proof.
- The offer lives 7 days; after that `.com` refuses reads and the acceptance.
- A can finalize from any of A's devices: the owner record carries `k`.
- If S is offline, A's app keeps the share as "Waiting for S" and retries
  when the server page next loads. A share needs S reachable to start.
- B's other devices find the share in B's inbox, re-derive the member key,
  and sign in the same way.
- A link opened in a browser lands on the webapp (`/share` is served like
  `/transfer`), which runs the same flow when B is signed in there.

### 5.2 Using S as B

B's apps reach S at its normal address with `x-flagship-session: <share token>`.
The box looks up the share live on every request, so a level change or a
revoke applies at once. Signed actions B takes at manage level are the same
envelopes A signs (`flagship/app-access/v1`, `flagship/app-db-write/v1`),
signed with B's member key. The box accepts them only from a share session
whose grant allows it, verifies them against that session's member key, and
stores B's signature together with A's grant so the chain re-verifies after a
restart even if the share later ends.

### 5.3 Ending a share

- **A revokes:** sign #2. A's app posts it to S (`POST /api/screens/shares/revoke`)
  and to `.com` (`POST /api/users/A/server-shares/<id>/revoke`), which ends
  the row and deletes B's boot copy.
- **B leaves:** sign #4. B's app posts it to S (`POST /api/shares/leave`) and
  to `.com` (`POST /api/server-shares/<id>/leave`), and deletes the inbox entry.
- S polls `GET /api/server/<S>/share-ends?since=` every 5 minutes, verifies
  each revoke against A's sensitive key and each leave against the held
  grant's member key, and tombstones the share id. Either path alone is
  enough; S offline at the time catches up on its next poll.
- B's app sees the end as a 403 `share-ended` from S and as `ended` on `.com`,
  and removes S from "Shared with me".

### 5.4 Unlock at boot (opt-in)

Today an approval works because the phone can open `sealed_luks_keys` (sealed
to A's IRK) and re-seal it for the box STK, and `.com`'s boot gate lets only
A's IRK (or A's watch delegate) post the reply. For B:

1. **A turns it on** (at share time or later). A's phone fetches the sealed
   disk key (`GET /api/server/<S>/sealed-luks-key`), opens it with A's key,
   seals it to B's member key (`sealForEd25519Recipient`), and signs #8 over
   `sha256(sealedHex)`. `POST /api/users/A/server-shares/<id>/unlock` stores
   `{memberPub, sealed, deposit, signature}` after `authorizeSensitiveComOp`.
   The grant's `unlockAtBoot` bit is also set, so S and B's app agree.
2. **S asks to start** exactly as today (`/api/boot/request`); A's devices are
   pushed as today.
3. **B's app** (the shared server's card or page, polled while open) calls the
   boot gate with a new role `share`, signed by the member key:
   `GET /api/boot/share/pending/<S>` lists pending `unlock-key` requests and
   `GET /api/boot/share/key/<S>` returns B's sealed copy. B's phone checks the
   request's STK signature against the **STK pinned in the offer** (A put it
   there; `.com` can't change it), shows "S is starting. Unlock it?", and on
   biometric opens its copy and re-seals it for the STK
   (`buildSealedSecretResponse`), then `POST /api/boot/response` with role
   `share`.
4. **The gate** accepts role `share` for S only when the signer equals the
   member key of an unlock deposit for S whose share has not ended.
5. **Off:** A signs #8 with `sealedSha256 = off`; ending the share deletes the
   copy too.
6. **Start-up notices (B's side of the opt-in).** While the grant has
   `unlockAtBoot`, B's server page has a switch per device, "Notify this
   device when it needs to start", that says turning it on lets Flagship's
   service know this device helps with this server. On: B signs #10 `put`
   and `POST /api/server-shares/:id/push {push, signature, providerToken}`
   with the link token. `.com` keeps the token (table `server_share_push`,
   migration 0097) only while an unlock deposit for the same share names the
   same member key (403 `unlock-not-shared` otherwise), at most 10 devices a
   share. Off: #10 `delete`. Withdrawing the deposit, revoking or leaving
   drops every token of the share with the deposit.
7. **The push.** When S asks to unlock its disk (`/api/boot/request`,
   purpose `unlock-key`), `.com` pushes A's devices as before and each
   registered B device with the same category (`secret-request`) and alert,
   an empty sealed payload and `kind: share-start-up`; Web Push carries only
   `{kind, body}`. It names no server. B's apps open Home on it, where
   "Shared with me" shows the Approve button; they don't open A's approvals
   list.

### 5.5 See app data (opt-in)

With `seeAppData = 1`, the Database section's reads (`GET …/db`, tables,
CSV export, read-only `POST …/query`) work over B's session. A statement that
changes data needs manage level **and** the opt-in, plus B's member-key
signature over `flagship/app-db-write/v1`. Without the opt-in every database
route answers 403 `app-data-not-shared`.

### 5.6 Server updates at manage level

B at "Can manage" may move S to an endorsed release. The endorsement is the
safety check; the person ordering only picks when. B's page lists releases
from `GET /api/screens/updates` (view level), shows the newest newer one and,
on confirm, signs #11 with `fromCommit` = server-detail's `currentCommit` and
a fresh nonce, and posts `POST box/api/shares/update {update, signature}` over
the share session. The box:

1. resolves the share session (401 otherwise) and requires manage level
   (403 `manage-only`; view level never gets here);
2. checks #11 names this share and its member key, verifies the signature,
   and re-verifies A's grant against A's sensitive key at manage level (a
   revoked or left share has no session and no grant);
3. refuses while an update is staged or being applied (409 `pending-verify`,
   `busy`);
4. runs A's own gates (`admitUpdateOrder`): this box, fresh, unused nonce,
   `fromCommit` = HEAD (`wrong-domain`, `stale`, `replayed-nonce`,
   `from-commit-mismatch`), burning the nonce;
5. answers 202, logs `server.update` under B's label, and applies with
   `applyEndorsedUpdate`: fetch, the maintainer endorsement and lineage gate
   (an unendorsed target is refused before any checkout), checkout, rebuild,
   restart under the boot health gate. A refusal there lands in
   `update-outcome.json`, which server-detail reports as `lastUpdate`.

The order goes to the box, never to `.com`. `GET /api/shares/me` answers
`canUpdate` (manage level on a box that runs from a checkout), and only then
do the apps show the Update control.

### 5.7 Apps on S

B is Manager in every app of S by default (an admin may change that per app
with `flagship/app-rank/v1` on `share:<shareId>`, or refuse B there), signing
in with the member key; the apps list and app detail carry `accessMode`, and
B's page says "Members only. As a co-manager you can open it." next to a
members-only app.

At "Can manage", while manager-class in an app, B invites people to it at
Member and withdraws B's own invites (owner decision 2026-10-16): B signs the
invite with the member key, the box checks B's standing and relays it to
`.com` with its STK, so `.com` still never learns who B is. A demotion to
Member, a refusal, a downgrade to "Can view" or the share's end stops B's
links letting new people in; whoever joined stays until withdrawn or
removed. Design, wire and strings: `service-access-gating.md` "Co-manager
invites".

### 5.8 How many people an account shares with (co-manager cap)

Owner decision 2026-11-14 (`enterprise-accounts.md` "Owner decisions"): Free 5,
Pro 10, Pro Max 25, Enterprise unlimited (`packages/protocol/src/coManagerCap.ts`).
App visitors are never capped. An account already over its cap keeps every
share; it adds none until it is under.

- **Unit: one active share.** One person on one server is one co-manager; the
  same person on two servers counts twice. The member and admin keys are per
  share (§3, AT-LNK-10) and the owner rule forbids linking a person across
  servers, so no server can tell two shares are the same account. Ended shares
  free their slot at once.
- **The box enforces it** when a first grant goes live (`ShareStore.put`, after
  the admin proof). New grants on one box go live one at a time. The plan comes
  from the CA-signed `flagship/plan-attestation/v1` the box already holds
  (`PlanCheck.tier`); none, an expired one or a lapsed paid period is Free. On
  a refusal the box re-reads the plan once (an upgrade a minute ago counts).
- **The account's servers agree by summing.** A share lives on exactly one
  server, so the account's count is this box's active shares plus each other
  server's. The box asks each of the account's servers (`/pods`) with
  `POST /api/access-sync/shares`, MAC'd under the cloud gossip key like the
  one-list hand-over, answer `{active}`; `.com` sees neither. A server that
  doesn't answer counts with its last answer (kept in
  `<dataDir>/share-cap-peers.json`); one gone from the account's list for a
  week stops counting. Two boxes accepting at the very same moment could each
  take the last slot; the `.com` backstop makes that rare.
- **`.com` backstop.** `POST /api/users/:u/server-shares` refuses a new link
  once the account's open links (unexpired, not accepted) plus accepted shares
  not ended reach the cap. It counts only the owner's own rows (server and
  opaque id), which reveal nothing about who the shares are with.
- **Refusal** (both): 403 `{error: "co-manager-cap", code: "co-manager-cap",
  count, cap, plan}`. Each app shows its own sentence by plan, e.g. "On the
  Free plan your servers can have up to 5 co-managers in all. Remove one
  first, or move to Pro for more." (Pro → Pro Max, Pro Max → Enterprise).
- **Shared with card:** `GET /api/screens/shares` carries `coManagers: {count,
  cap, plan}` (`cap` null: unlimited; the other servers are asked at most once a
  minute for it) and every app shows "n of N co-managers across your servers".

## 6. Route map

### 6.1 Box (daemon)

A share session can reach only the routes listed as `view` or `manage`; any
other route returns 403 `owner-only` (default deny; share tokens live in their
own store, so every handler gated by `pairedSessions.check` refuses them
automatically). `data` means the see-app-data opt-in. Companion sessions are
unchanged.

| Route | Level |
|---|---|
| `GET /api/shares/nonce`, `POST /api/shares/session`, `POST /api/shares/leave` | public (signature is the auth) |
| `GET /api/shares/me` | view |
| `POST /api/shares/update` (B-signed #11, §5.6) | manage |
| `GET /api/shares/invites?service=` (B's standing and own invites, §5.7) | view |
| `POST /api/shares/invites` (a B-signed invite create), `POST /api/shares/invites/withdraw` (B's own) | manage (box-checked standing) |
| `GET /api/screens/server-detail`, `apps-list`, `app-detail/:id`, `server-metrics/:podId`, `release-status`, `updates`, `peer-backup/status`, `lan-hint` | view |
| `GET /api/screens/access-requests`, `GET /api/screens/services/:id/access`, `GET …/egress` | manage |
| `POST /api/screens/services/:id/access` (B-signed `app-access/v1`), `POST …/access/dismiss`, `POST …/access/draft/dismiss` | manage |
| `POST /api/screens/vibe-code/start`, `GET /api/screens/vibe-code/name-check`, `GET /api/screens/vibe-code/:id`, WS `/api/screens/vibe-code/:id/stream` | manage |
| `GET /api/screens/llm/sessions/:id`, `POST /api/screens/llm/sessions/:id/reply` | manage |
| `GET /api/screens/lineage-resolve`; `POST` with `decision: accept` | manage |
| `POST /api/screens/lineage-resolve` with `decision: revoke` (uninstalls) | owner |
| `GET /api/screens/services/:id/env` (names only), `GET /api/screens/browser-tabs/list/:id`, WS `/api/screens/events` | manage |
| `GET /api/screens/services/:id/db`, `…/db/:store/tables/:t`, `…/export.csv`, read-only `POST …/query` | view + data |
| `POST …/query` with a B-signed `app-db-write/v1` | manage + data |
| `GET/POST /api/screens/shares`, `POST /api/screens/shares/revoke`, `GET /api/screens/activity` | owner |
| Everything else under `/api/screens/*` (companion, paired sessions, url-controller, api-keys, copy, env set/unset, app-invite, peer-backup toggle, app-backup, orders/send, install-events, post-recovery, adapter-report, `POST …/egress`) | owner |
| `/api/build/*`, `/mcp/build/*`, `/api/llm/sessions*` (IDE and legacy builds) | owner (v1; §10, Later) |
| `/api/power`, `/api/deadman/*`, `POST /api/front-page`, `/api/journal`, `/api/service-access*`, `/api/service-certs/*`, `/api/services*`, `/api/orders-from-user`, `/api/identity/pending`, `/api/phone/alerts*` | owner (A-signed or owner session) |

New box routes:

| Route | Body → answer |
|---|---|
| `GET /api/shares/nonce` | `{nonce}` (single use, 2 min) |
| `POST /api/shares/session` | `{session, signature}` → `{token, expiresAt, level, unlockAtBoot, seeAppData}`; 403 `not-shared` / `share-ended` |
| `GET /api/shares/me` | → `{shareId, level, unlockAtBoot, seeAppData, serverDomain, canUpdate}` |
| `POST /api/shares/update` | `{update, signature}` → 202 `{ok, accepted, targetCommit}`; `{error, code}` otherwise (§5.6) |
| `POST /api/shares/leave` | `{leave, signature}` → `{ok}` |
| `GET /api/screens/shares` | → `{shares:[{shareId, label, level, unlockAtBoot, seeAppData, memberPubHex, issuedAt, sharedAt, lastSeenAt}], ended:[{shareId, label, endedAt, reason}], coManagers?:{count, cap, plan}}` (`memberPubHex` lets A re-sign a change; `coManagers` §5.8) |
| `POST /api/screens/shares` | `{grant, signature, accept?, acceptSignature?, acceptAdmin?}` → `{ok, share}`; the first grant for an id must carry B's acceptance and its admin proof (§5.1, refusal codes there) |
| `POST /api/screens/shares/revoke` | `{revoke, signature}` → `{ok}` |
| `GET /api/screens/activity?limit=` | → `{entries:[{ts, actor:{kind:"owner"} \| {kind:"share", shareId, label}, action, target?, ok}]}` |

### 6.2 `.com`

| Route | Auth | Purpose |
|---|---|---|
| `POST /api/users/:u/server-shares` | #6, sensitive (`authorizeSensitiveComOp`); S must be `:u`'s, live | create the offer row |
| `POST /api/users/:u/server-shares/list` | #7, any of A's account keys | A's rows with acceptances (sealed) |
| `POST /api/users/:u/server-shares/:id/revoke` | #2, sensitive | end the row, keep the signed revoke, drop B's boot copy |
| `POST /api/users/:u/server-shares/:id/unlock` | #8, sensitive | put or withdraw B's boot copy |
| `GET /api/server-shares/:id` | share token | offer, sealed acceptance, state, `unlock` flag |
| `POST /api/server-shares/:id/accept` | share token | first acceptance wins (409 after) |
| `POST /api/server-shares/:id/leave` | share token + #4 | end the row, drop B's boot copy |
| `POST /api/server-shares/:id/push` | share token + #10, an unlock deposit for that key | put or drop one device's start-up push token (§5.4) |
| `GET /api/server/:domain/share-ends?since=` | none (signed envelopes; box verifies) | revokes and leaves for S |
| `POST /api/users/:u/share-key-attestation` | #13, sensitive (`authorizeSensitiveComOp`), fresh within 5 minutes | attestation A of the per-share admin key #13 names (`keyKind: share`), naming no account (§5.1); 403 `accept-not-admin` otherwise |
| `POST /api/dev/sample-user/:u/share-key-attestation` | a demo username (the capability, as for pairing) | `.com` signs #13 for the demo account with its derived admin root; then as above |
| `POST /api/share-inbox` | #9 | B's "Shared with me" entries: put / list / delete |
| `GET /api/boot/share/pending/:domain`, `GET /api/boot/share/key/:domain`, `POST /api/boot/response` | boot gate role `share` | §5.4 |
| `POST /api/users/:u/service-invites` with `relay` | S's STK over `flagship/service-invite-co-manager/v1` + B's member-key create | B's invite, relayed by S (§5.7); stored at tier `co-manager` with the member key, nothing about the share |

Every other `.com` account route stays A's: each verifies A's own keys.

D1 migration **0087_server_shares.sql**: `server_shares` (id, owner, server,
token hash, sealed offer/owner/acceptance, state, end envelope, times),
`server_share_unlocks` (share id, server, member pub, sealed copy, signed
deposit), `share_inbox` (inbox id, entry id, ciphertext, time). Migration
**0097_server_share_push.sql**: `server_share_push` (share id, server, member
pub, token hash, platform, provider token, time). `.com` stores no label, no
level (except through the unlock deposit's existence), and no B account.

## 7. Activity log

S keeps `<dataDir>/activity.jsonl` (mode 0600, newest 2000 entries). Every
write a session makes under `/api/screens/*` and `/api/shares/*`, every share
sign-in, grant, change, revoke and leave appends
`{ts, actor, action, target?, ok}`. `actor` is `{kind:"owner"}` or
`{kind:"share", shareId, label}`; `action` is a stable id from the route map
(`ai.start`, `app.access.edit`, `app.update.accept`, `db.write`, `server.update`,
`share.signed-in`, `share.granted`, `share.changed`, `share.revoked`,
`share.left`, …); `target` is a service id where there is one. Reads aren't
logged. Bodies, SQL, prompts and tokens never are. Only A reads the log
(`GET /api/screens/activity`), on S's page.

## 8. UI

**A, on S's page:** a **Shared with** card, placed after Preferred server
(clear of Monitoring and the Danger zone). It lists each person by label with
their level, the two opt-ins and "Remove". **Share this server** opens:
label → level (Can view / Can manage, with one line each) → the two
opt-ins, off, each with its consequence → link + QR + Share sheet. Unlock at
boot also says, wherever A turns it on: "Only give this to someone you'd give
a house key. Ending the share deletes their copy, but they could have kept
one." Once B
accepts: "Sam's phone shows 123 456?" → Confirm (biometric) → active.
Changing level or an opt-in re-signs the grant. An **Activity** card shows the
log, B's actions under B's label.

**B:** the link opens "A shared a server with you: *S* · Can view" →
Accept → the 6-digit code to read to A → "Waiting for the owner to confirm" →
done. The home list gains a **Shared with me** section under the servers.
B's server page shows only what B's level allows (destructive sections are
absent, not disabled): status, monitoring, apps; at manage, the AI builder
entry, update reviews, access lists and **Update** (§5.6); with app data, the
Database section; with unlock at boot, the "Notify this device" switch and a
start-up approval card when S waits; a members-only hint on such apps. At the
bottom, **Leave**.

**Add a device** (all three apps) says it is for your own phones and tablets,
and points to Share this server for other people.

## 9. Client contract (all three apps)

`apex` is the control origin (`https://flagshipserver.com` in production),
`boot` the boot host (`https://boot.flagshipserver.com`), `box` the server
(`https://<serverDomain>`). Box calls use `x-flagship-session` as today:
A's paired-session token, or B's share token (`fss_…`).

**A shares** (server page → Share this server):
1. Pick label, level, unlock at boot, see app data. Mint `shareId`, `k`.
2. `offerHex = seal(linkKey(k), "offer"|shareId, {v:1, serverDomain, serverName, stkPubHex, level, unlockAtBoot, seeAppData, expiresAt: now+7d})`;
   `stkPubHex` is the server's `identityPubKey` from `/api/users/:u/pods`.
3. `ownerHex = seal(householdKey, "owner"|shareId, {v:1, secretHex:k, label, level, unlockAtBoot, seeAppData})`.
4. Sign #6 with the sensitive key (biometric) and
   `POST apex/api/users/:u/server-shares {offer, signature, offerHex, ownerHex}`.
5. Show `https://flagshipserver.com/share#s=<shareId>&k=<kHex>` as text, QR and share sheet.

**A's "Shared with" card** (loads with the page):
1. `GET box/api/screens/shares` → `{shares, ended}` (the truth for who has access).
2. Sign #7 with any account key; `POST apex/api/users/:u/server-shares/list {list, signature}`
   → `{shares:[{shareId, serverDomain, state, owner, acceptance, …, unlock}]}`.
   Keep rows for this server. Open `owner` (household key) → `k`, label, level, opt-ins.
3. A row `accepted` whose id isn't active on the box: open `acceptance` with
   `linkKey(k)`, check `accept` names this server and share, verify its
   signature with `accept.memberPubHex`, show "**<label>** accepted. Does their
   phone show **123 456**?" (`shareSas`). Confirm → sign #1 (sensitive key,
   biometric) → `POST box/api/screens/shares {grant, signature, accept, acceptSignature, acceptAdmin}`
   (`acceptAdmin` is the acceptance's `admin`; on a 403/503 with an
   `accept-*` code show the box's `error`);
   then, if unlock at boot, deposit (below).
4. A row `offered`: "Waiting for <label> to open the link" with Copy link and Cancel.
5. An active share: level and the two opt-ins are editable (a new #1, same
   share id and key, later `issuedAt`; no acceptance needed). Remove → #2 →
   `POST box/api/screens/shares/revoke {revoke, signature}` and
   `POST apex/api/users/:u/server-shares/:id/revoke {revoke, signature}` (a 404 there is fine).
   Cancel of a pending offer is the `.com` revoke only.
6. **Unlock deposit:** `GET apex/api/server/<S>/sealed-luks-key`, open it with A's key
   exactly as boot approval does, `sealed = sealForEd25519Recipient(diskKey, memberPub)`,
   sign #8 over `sha256hex(sealedHex)` → `POST apex/api/users/:u/server-shares/:id/unlock {unlock, signature, sealedKey}`.
   Off: #8 with `sealedSha256: "off"` and no `sealedKey`.
7. An **Activity** card: `GET box/api/screens/activity?limit=50` → entries; a share's
   lines read "<label> · <action>".

**B accepts** (link, QR scan, or paste):
1. Parse the link; `token = shareTokenFromSecret(k)`.
2. `GET apex/api/server-shares/:id` with `x-flagship-share-token: token`
   → `{serverDomain, state, offer, …}`; open `offer`. 404 = bad link, 410 = an unaccepted link that expired; `state: "ended"` = the share is over.
3. Accept (admin devices only; others show "Only an admin device of your
   account can accept a co-manage invitation." instead of the button) →
   one biometric; `shareAdmin = deriveShareAdminKey(UMK, shareId)`; sign #13
   `{username, keyPubHex: shareAdmin.pub, issuedAt}` with the admin root and
   `POST apex/api/users/:u/share-key-attestation {request, signature}` →
   `{attestation}` (demo: `POST apex/api/dev/sample-user/:u/share-key-attestation {keyPubHex}`;
   403 `accept-not-admin` = refuse as above); check `attestation.keyPubHex`;
   `admit = {...accept, keyKind: "share", keyPubHex}`; sign #12 with
   `shareAdmin`; `member = deriveShareMemberKey(UMK, shareId)`; sign #3;
   seal `{v:1, accept, signature, admin:{admit, signature, attestation}}`
   with `linkKey(k)`, AAD "acceptance"|shareId;
   `POST apex/api/server-shares/:id/accept {acceptance}` (409 = someone else used the link).
4. Save to the inbox: random `entryId`; `ct = seal(inboxSealKey, "entry"|entryId, {v:1, shareId, secretHex, serverDomain, serverName, acceptedAt})`;
   sign #9 `put` with the inbox key; `POST apex/api/share-inbox {request, signature, ct}`.
5. Show the SAS and "Read this code to the owner", then try to sign in until it works.

**B signs in to S:** `GET box/api/shares/nonce` → sign #5 → `POST box/api/shares/session {session, signature}`
→ `{token, expiresAt, level, unlockAtBoot, seeAppData}`. `403 not-shared` = the
owner hasn't confirmed yet; `403 share-ended` = gone. Re-sign-in on a 401.

**B's "Shared with me":** sign #9 `list` → entries → open each. For each, sign
in (above) to learn the level; on `share-ended` (or `.com` state `ended`)
delete the inbox entry (#9 `delete`) and drop it.

**B's server page:** `GET box/api/shares/me`, `server-detail`, `apps-list`,
`server-metrics/:podId`; at manage the access lists (B signs `app-access/v1`
with the member key) and the AI builder; with app data the Database section;
**Leave** → #4 → `POST box/api/shares/leave {leave, signature}` and
`POST apex/api/server-shares/:id/leave {leave, signature}` (share token header),
then delete the inbox entry.

**B's start-up notices** (unlock at boot on): the device's push token (APNs,
FCM, or the browser's Web Push subscription JSON); #10 `put` with
`tokenSha256 = sha256hex(token)` → `POST apex/api/server-shares/:id/push
{push, signature, providerToken}` (share token header); remember
`{platform, tokenSha256}` per share on the device. Off: #10 `delete` with the
remembered values. Leave forgets them. A push with `kind: share-start-up`
opens Home.

**B updates S** (manage, `me.canUpdate`): `GET box/api/screens/updates`, pick
the newest newer release, sign #11 (`fromCommit` = server-detail
`currentCommit`, 32 random bytes of nonce) → `POST box/api/shares/update
{update, signature}`; the verdict shows in server-detail's `lastUpdate`.

**B approves a start-up** (unlock at boot on, the server's card says it's waiting):
the boot gate header is the usual `Authorization: Flagship-Boot-v1 <b64url JSON>` with
`role: "share"`, signed by the member key over
`flagship/boot-auth/v1|share|<S>|<METHOD>|<path>|<memberPubHex>|<nonceHex>|<issuedAt>`.
`GET boot/api/boot/share/pending/<S>` → `{requests:[{request:{serverDomain, stkPub, purpose, nonce, issuedAt}, signature}]}`;
check `stkPub` equals the offer's `stkPubHex` and the request signature;
`GET boot/api/boot/share/key/<S>` → `{sealedKey}`; open it with the member key,
`buildSealedSecretResponse(diskKey, request)`, and
`POST boot/api/boot/response {response:{serverDomain, requestNonceHex, purpose:"unlock-key", sealed, issuedAt}}`.

## 10. Decisions and open questions

v1 aims at a family: one person runs the server, a partner co-manages it. Two
scenarios must work: "the power went out and I'm away" (B approves S's
start-up) and day-to-day upkeep without A. Owner decisions, 2026-10-14:

1. **Push for B's start-up approvals: yes, as part of the unlock-at-boot
   opt-in** (§5.4 steps 6–7). B's device registers its push token for that
   one share, signed with the member key, and the switch says plainly that
   this lets Flagship's service know this device helps with this server.
   Content-free, same category and alert as A's. Turning it off, A
   withdrawing the deposit, revoking or leaving deletes the token.
2. **B sees only their own effect, not S's activity log.** v1 keeps the log
   A's. An activity log co-managers can see is on the Later list (offices).
3. **Disk-key rotation is not in v1.** A's opt-in carries the honest warning
   (§8) instead; rotation is on the Later list.
4. **IDE and git builds stay A's in v1** (they hand out a long-lived MCP key).
   On the Later list.
5. **Apps on S see B as Manager** (owner, 2026-10-15; an admin may change
   it per app), and since 2026-10-16 B invites people at Member while
   manager-class there (§5.7).
6. **Server updates at manage level: yes** (§5.6). The release endorsement is
   the safety check; B only picks when. View level can't.
7. **Only B's admin devices accept a share, and S enforces it** (owner
   decision 2026-10-16, replacing the apps-only rule of the same morning):
   no blind tokens, and `.com` learns nothing new. B's admin root signs #12
   and `.com`'s CA attests the key without naming B (§5.1), so S checks it
   with the maintainer CA chain alone; S does learn B's admin root public
   key (§2, residual). Creating, taking over and restoring are
   server-enforced too (`service-access-gating.md` "Adding a server").

### Later

- **Succession.** A names a successor who can claim ownership of S if A's
  dead-man switch lapses, after a waiting period A can cancel.
- **Disk-key rotation when an unlock share ends**, so ending it is complete
  (§2).
- **An activity log co-managers can see**, for office use.
- **IDE and git builds for co-managers**, with MCP keys scoped to the share
  and revoked with it.
- **Offices as a target**, which needs the three above.
