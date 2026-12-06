# Q01 re-review packet, round 2 (spec R2, open to review; P01-P06, P11, P12 built against R1)

For the external reviewer of [q01-review-hybrid-signing.md](q01-review-hybrid-signing.md). Round 1 of this packet
(2026-12-04) went out while P00 had frozen the spec for implementation; your answer of 2026-12-05 is kept verbatim in
[q01-rereview-2026-12-05.md](q01-rereview-2026-12-05.md). This round answers it. **Status:** the specification is
[pq-suites.md](../architecture-v2/pq-suites.md) **§26-§35, revision R2** (every changed rule marked **[R2]**, index in
§26.0). It is **not frozen**: the authorization, enrolment, boot and recovery interfaces stay open to your next answer.
P01, P02, P03, P04, P05, P06, P11 and P12 were built against R1 and are being reworked (delta plan:
[q01-plan-v2.md](q01-plan-v2.md) §3.R2); nothing is wired into a user flow yet.

## 1. Read in this order

1. pq-suites §26.0 (what R2 changed), §26 (common rules, the cutover rule and approved departures, identifiers, UMK
   derivations, refusal codes, vector layout, **§26.7 head receipts**, §26.8 parsing rules and caps).
2. §27 credentials, §28 authorization state (**§28.10 effective head**, §28.11 historical validation and
   publication), §29 commands (**§29.4 operation reservation**, §29.5 the op table with the F column).
3. §30 unlock v3 (§30.8 request claim, §30.9 lease verifier), §31 backups (§31.2 manifest, §31.6 install trust path),
   §32 recovery (**per-person factors**, §32.3, §32.6, §32.7), §33 revocation and rotation, §34 QR pipe v3 and enrolment
   (§34.5 secret-by-permission matrix), §35 custody.

## 2. Review requirements and where they are now specified

| Review | What we do | Spec |
|---|---|---|
| §1 trace | Done before the redesign (trace §1-§5). The box holds no locally protected disk key, so case 1 is not selected. | trace §1.5 |
| §2 account backup recipient | Your derivation exactly (zero salt, `flagship/disk-backup/x-wing/v1`, X-Wing draft-11 seed interface); the public key is taken from the verified state. **R2:** each disk-key copy also carries a box-signed manifest (generation, digest, passphrase commitment), verified under the server key from the effective head, and is reopened by a UMK holder before the disk is called recoverable. | §31.1-§31.2 |
| §3 per-device keys | Each enrolled device has its own credential (random Ed25519 + ML-DSA-65, two distinct X-Wing keys); custody is a disclosed label. One versioned command format; **R2:** every op carries an `opId` reserved with the nonce in one durable transaction. | §27, §29 |
| §4 unlock | Case 2 for phones, the watch and co-managers; case 3 for enrolled browsers. **R2:** request and reply bind the projected version, state hash and share generation (exact agreement); per-entry expiry checked at boot; an independent lease verifier with consume-before-release; atomic request claim. | §30 |
| §5 enrolment, revocation, recovery | Exact key pair and permissions approved with proof of possession. **R2:** freshness is a hard bound from `.com` head receipts; recovery factors are per admin individual with a 72 h wait on starting; staged crash-safe rotation. | §26.7, §27.4, §28, §32, §33 |
| §6 browser boundary | Recovery origin and RP ID `recovery.<apex>`, its own Worker. **R2:** a secret-by-permission matrix (an unlock-only browser gets only its own keys and boot wraps), the browser ceiling on every ordinary-origin request, the full challenge/response exchange, the Worker privilege boundary per object with a live check. | §26.3, §32.5, §34, §34.5 |
| §6 migration | **Not applicable by owner decision:** a clean cutover; old backups become unreadable. **R2:** the deletion of the Ed25519 account derivation (which your original review asked to preserve) is recorded as an approved departure, and the O-2 claim as the one bounded exception to "every old version is refused". | §26.1, §28.9 |

## 3. Your eight findings: answers

**Finding 1, freshness (§§28.7-28.8, 29.3; R-8, R-13).** The owner chose the **hard bound**. `.com` signs short-lived
head receipts with a dedicated receipt key certified by the cold CA key for at most 90 days; boxes and devices stop
every sensitive (`F`) action without a receipt younger than 24 h for their effective head; withholding stalls and never
leaves stale authority usable (§26.7, §26.7.3). Assumption stated: `.com` non-equivocation, detected. Every holder
passes its newest receipt on (commands, heartbeats, sibling gossip), and two incompatible receipts or decisions are a
transferable proof that stops sensitive work and alerts every admin (§26.7.2). A credential's own fresh signature no
longer proves freshness. Re-derived from this: device checkpoints, the checkpoint key and the `checkpoint` permission
are deleted (§28.7). Time: receipt age and recovery waits use a rollback-resistant elapsed clock (the TPM clock where
present), receipts from before a reboot do not count, and with no trustworthy time `F` actions stop visibly (§26.7.4).
Routine privileges were reviewed one by one: database writes, app installation, env, egress and access lists, API-key
creation, copies and approvals are now `F`; revocations and withdrawals are not (§29.5 column F, a reason per row).

**Finding 2, recovery (§§28.3, 30.4-30.6, 32.1-32.4, 34.4; R-9, R-12).** Four results: signature-valid, pending,
cancelled, effective. A pending recovery is never in the chain; it is applied as a per-person delta when `.com`
decides it effective, and a box adopts it only after its own wait (§28.3, §28.10). Every authority-consuming path reads
the effective head, including restore and the server bindings used before `P` is released, enrolment, every secret
delivery and descendants (§28.10, §30.6). Authenticated cloud decisions (`flagship/recovery-decision/v1`, receipt key)
are cross-checked like receipts. An offline box reaches an effective ancestor and its descendants after its own wait and
no longer needs the exact cloud head (§32.3). A cancel counts by receipt at `.com` by the deadline, and the canceller
gets the signed decision back as confirmation. Concurrent writes: compare-and-set on the pending row; a cancel and the
effect cannot both qualify. History is append-only and kept apart. `proposalHash` excludes `rp3`, and `rp3` is a
single-use factor grant bound at use, so a clean device can download, unwrap, propose and submit in that order (§32.2,
§32.7).

The two policy choices, as the owner decided them: **the recovery factors are the authority** ("we believe anyone who
has all the factors"). Factors are **per admin individual** (passkey + passphrase, + TOTP when that person turns it on),
bound to that person in the state. One admin person's full factors start a recovery, which restores that person's
access only (in a business account the other admins are untouched); **any admin person's full factors cancel**; admin
devices never cancel; a cancel deletes the initiating passkey and retires that factor set, so there is no back-and-forth
(the 30-day retry rule is gone). Several escrow records wrap the same UMK through per-person escrow KEM keys, so a
rotation needs nobody's passphrase (§32.1). Replacing one's own factors from an admin device is immediate, with notices
to every admin: the only delay kept is the 72 h on starting a recovery, which is what lets the real owner stop a thief.
Accepted and stated: a thief with an unlocked admin device can change that individual's factors at once (as they could
revoke devices), and whoever holds all of an admin's factors is treated as that admin (§32.4).

Browser-only owners: the key-surface admin key is device-local; a lost profile means the normal 72 h recovery, disk
unlock stays immediately possible, and escrow never restores an admin signing key. The restore UI keeps the two
actions apart (§30.6).

**Finding 3, boot (§§28.1, 30.3-30.7, 35.2).** Expiry in each projected entry, checked against `bootNow` = max(RTC,
floor, CA time when reachable), with the assumption stated (§30.3). Request and reply bind projected version, state
hash and share generation; exact agreement is required (`projection-mismatch`); a newer client answers an older box only
for the box's projection and never revives a revoked credential (§30.5). Leases have their own verifier: recipient,
mode (unattended consent in the projection), issuer, exact generation, validity, `maxUses ≤ 16`, durable consume before
release, and the rollback model per custody (§30.9). Automatic redeposit only under effective consent (§30.7). Atomic
claim of the live request by rename, 6 h expiry and cleanup, logical single use separate from erasure (§30.8).

**Finding 4, the sender id is a label (§§4, 30.2, 31.1-31.4, 34.4; R-1).** A box-signed disk-backup manifest binds
account, server, recipient, epoch, per-server `keyslotGen`, ciphertext digest and a passphrase commitment; it is
verified under the server key from the effective head; the expected generation comes from box heartbeats and
receipt-signed status; the recovery behaviour when the newest evidence is withheld is defined; a copy is reopened before
the disk is called recoverable (§31.2). Enrolment secrets are bound to their result if they ever leave the channel
(§31.5). Archive restore binds archive digest, destination, key envelope and command (§31.4). The install-time trust
path runs from the owner's device chain over a SAS-compared channel to the installer's pin (§31.6).

**Finding 5, unlock-only browser (§§26.3.1, 28.4, 29.5, 32.5, 34.4).** A secret-by-permission matrix with a `use:*`
permission per sub-root; an unlock-only browser gets its own keys and its boot-share wraps only (§34.5). Ending access
after delivery: rotation for sub-roots, spend-and-reissue for wallet vouchers, automatic for boot shares, stated for old
backups (§33.1). The recovery origin enforces kind, custody and the browser ceiling on every ordinary-origin request
whatever it claims; the exchange is spelled out with origins, window, transaction binding into the passkey ceremony, the
outgoing challenge and KEM ciphertexts, and sealed results (§32.5).

**Finding 6, execute-once (§§26.6.2, 29.4-29.5; R-10).** Operation-level reservation: every op has an `opId` with an
intent time; a binding over account, target, op and payload digest; nonce and op reserved in one durable write;
`op-conflict` and `op-expired`; unknown outcomes survive re-signing; reconciliation where the effect can answer;
retention tied to request age. At most once per verifier and window, and zero executions are possible (§29.4).
`server.power` carries an `opId`.

**Finding 7, rotation (§§30.1, 30.7, 31.2-31.3, 32.1, 33.1-33.4).** Staged per server: a new slot, verified against the
real slot, a backup sealed and reopened, wraps committed, and only then the old slot retired. The box journal is checked
against the real system and `.com` is a hint. Authenticated UMK delivery (old and new) to existing admin phones lets any
of them resume after the initiator is lost. Per-archive checkpoints; archive exposure tracked apart from the live key;
derive-and-compare before "recovery ready"; old material destroyed only when every step is done (§33.2-§33.4).
Re-deriving sub-roots at every rotation re-identifies visitors (rebind statements); see §8, owner question 1.

**Finding 8, custody versus biometric (§§18, 26.3, 27.1-27.4, 28.4, 32.3; R-11).** The owner removed every
biometric-based guarantee: a recovery cancel is proved by an admin person's factors, never by a device, so the record's
`uv` field is deleted and nothing in the spec, this packet or the apps promises a live biometric at each signature.
`custody` stays a disclosed enrolment attribute (and the owner's optional `minCustody` policy). The §26.3 wording and
O-1's software-custody admin phones are reconciled in §35.3. The physical-device record (model, OS, exact key operation,
fallback, software exposure) is in §6 below.

## 4. Your questions R-1 to R-13: what we did

| | Disposition | Where |
|---|---|---|
| R-1 envelope context | Accepted as you wrote it: context from the opener's own trusted expectations, no AAD duplication; producer authentication, generation and freshness added where needed. | §26.3, §31.2 |
| R-2 derived ML-DSA proof key | Accepted, with the exceptions to §4.2/§5.1 recorded; FIPS 204 seed interface. | §26.3, §28.1 |
| R-3 credential id | **32 bytes** everywhere (`credId`, `signerKeyId`, HMAC info, label AAD, sender id, stores, wire checks, vectors); the fingerprint stays a display aid. | §26.2 |
| R-4 XOR boot share | Kept; a retained old share with its old mask is classified as disk-secret exposure (§33.4); the TPM policy-change path is stated. | §30.1 |
| R-5 encrypt-then-sign | Accepted; the statement now also binds the projected state hash; linkability accepted. | §30.5 |
| R-6 QR SAS and counters | Accepted under your conditions: one committed attempt, comparison on both devices, invalidation on mismatch, a new QR after interruption, 10-minute expiry, counter rules. | §34.3 |
| R-7 KEM confirmation | Accepted as evidence of access only; distinct keys, single-use challenges, ciphertext digests bound in the confirmation. | §27.1, §27.4 |
| R-8 freshness | The 24 h claim is now backed by receipts with the assumption stated; withholding stalls. | §26.7 |
| R-9 recovery race | Cloud coordination with its powers stated; effective-ancestor catch-up, no pending descendants, receipt by deadline, elapsed-clock waits. | §28.10, §32.3 |
| R-10 execute-once | Operation-level reservation. | §29.4 |
| R-11 who may cancel | No self-asserted flag gates anything: cancels need an admin person's full factors (owner decision); `uv` deleted. | §28.4, §32.6 |
| R-12 uncancellable retry | O-12's retry rule deleted: a cancel deletes the initiating passkey, so a retry with those factors is impossible; that person sets new factors from an admin device at once. | §32.3 |
| R-13 checkpoint key | Superseded: checkpoints and the checkpoint key are deleted; receipts carry freshness. | §28.7 |

**Other changes table:** all taken. Deterministic historical validation and the escrow anchor (§28.11); compare-and-set
publication, rebase, receipt-only adoption so boxes cannot hold siblings, and what survives losing both state files
(§28.5, §28.11); share own-wrap reads, lease holders' wraps, one generation at a time during redeposit, source access on
copies (§29.3, §29.5, §30.2); the O-2 wallet transfer in the claim's single transaction (§28.9); malformed signature
codes, deterministic record delivery, duplicate JSON members, caps and the vector result schema (§26.2, §26.6, §26.8,
§27.2); the recovery Worker privilege boundary (§32.5); the packet fixes in this document.

**Earlier questions.** pq-suites §8 Q1-Q11 still apply with two restatements. **Q9** assumed verification-only web
JavaScript; since D1 the browser signs with its own credential (and the recovery surface creates the UMK), so Q9 now
asks whether the browser credential's at-rest wrap (§27.3, non-extractable AES-GCM) is acceptable as `software`
custody. **Q11** (legacy rollout) is retired by the clean cutover. §19.6 Q24 (reply key in the initramfs's `/run` for
up to 6 h) is answered by §30.8 (tmpfs, claim, expiry). Q25-Q28 stay closed.

## 5. Owner decisions recorded

- D1 browser, D3 per-device backup wraps, D4 recovery authority: plan §0. O-1 (rotation offered on admin-phone
  revocation), O-2 (claim with the old admin key), O-3 (declined re-encryption label), O-4 (no UMK sync), O-5 (recovery
  Worker in the same account, own token, YubiKey-signed releases), O-6 (browser-only admin on the recovery surface), O-8
  (old-UMK statement), O-9 (`wallet` permission), O-10 (org seats as credentials), O-11 (automatic lease redeposit; R2:
  only under effective consent), O-14 (visitor ids from the visitor root).
- **Superseded by R2:** O-7 (24 h checkpoint prompt: moot), O-12 (custody + `uv` cancel rule, and the retry rule), O-13
  (checkpoint key).
- **2026-12-05 (this round):** the hard freshness bound via `.com` receipts; recovery factors per admin individual;
  start and cancel by an admin person's full factors; a cancel deletes the initiating passkey; admin devices never
  cancel; an admin device changes its own person's factors immediately; the 72 h wait only on starting; browser-only
  admin keys device-local; findings 3-7, R-1..R-13 and the other changes as you wrote them, with 32-byte ids.

## 6. Evidence we will bring before release

Your table is adopted as P44's acceptance list (plan §4): a withheld revocation past 24 h at a phone and a box (old
admin commands refused, time uncertainty visible); two holders seeing a recovery, a cancel and later hops at different
times (no pending descendant consumed, a reconnecting box keeps its wait, outcomes survive reboot); power-off past
expiry, an exhausted lease and concurrent reply helpers, in TPM and software configurations including a PCR change; a
second phone, a phone-offline browser, a covered co-manager and a browser-only owner with minimum secrets, plus an
ordinary-origin attack session; a clean-device restore after several keyslot changes in one epoch (substitution, an old
generation, a wrong server and a wrong root all fail first); concurrent retries under fresh nonces with crashes on both
sides; interrupted factor changes and every rotation step with the initiator lost and the cloud mirror withheld;
physical custody records and a live check that ordinary deploy identities cannot replace or reroute the recovery
surface. The next round of this packet will also include a real cold-boot and restore trace excerpt (file/function,
first plaintext, wire secret, trust pin), a pinned release commit, and links to the exact vector results per port,
separating observed outcomes, reference vectors and pending work.

**Port coverage, stated precisely** (round 1 overstated Go): `credential` in TS, Rust, Go, Swift, Kotlin and the
webapp; `auth-state` in TS, Rust, Swift, Kotlin and the webapp, and Go for the `/boot` projection only; `command-v1` in
TS, Rust, Swift, Kotlin and the webapp (no Go). §26.6 is the table of record.

## 7. Implementation readings that still hold (P01-P03), and those R2 replaced

Still hold: `sig.cred` not naming the keys verified is `signer-unknown`; a watch record carrying `kemBackupPub` is
`bad-encoding`; genesis with `umkEpoch ≠ 1` is `auth-state-scope`; a duplicate server domain is `bad-encoding`; `admin`
implies no other permission; `wrong-server` for a `com` op at a box and a box op at `.com`; string limits count UTF-8
bytes; hosts are DNS names with an optional `*.`; `valueHash` iff `set`, `secretDigest` iff enabled;
`members.invite-withdraw` is refused to shares until P30/P33 name a server.

Replaced by R2: malformed signature fields (non-hex is `bad-encoding`, wrong length `bad-signature`, §26.2); `freshness`
over checkpoints (now receipts, §26.7.3); "a hop's `records` are the records not yet in the verifier's store" (now
deterministic, §26.8); "the projection leaves out credentials expired at its `issuedAt`" (now per-entry `expiresAt`
checked at boot, §30.3); op ids kept until `expiresAt + window + SKEW` (now §29.4 retention).

## 8. Questions for you, and decisions still with the owner

For you:
- **Server join amendment (pq-suites §28.12, added after R2; built).** A `server-join` transition authorised by no
  admin signature at fill time, but by a slot the admin's create-time `change` reserved and the box's STK. Please check:
  the slot rules (24 h cap, `by` still admin, `replaces`), that the transition can change nothing else, that the
  enrolment key shares its seed with the first-contact HMAC secret (separate HKDF info), that `.com`'s extra
  registration check is defence in depth only, and the stated powers of a stolen unused recipe. Evidence:
  `test-vectors/auth-state` `server-join*` and `join-slot*` cases (TS, Rust, Swift, Kotlin, webapp),
  `control-plane/tests/serverJoin.test.ts`, `server-daemon/tests/installJoin.test.ts`.
- **Q-R2-1.** Is a CA-certified hot receipt key in the `.com` Worker, with transferable equivocation proofs exchanged
  by holders, an acceptable basis for the hard bound, or do you want a second, independent receipt signer (a quorum)?
- **Q-R2-2.** The box's recovery wait counts only time the box was running (TPM clock or a persisted uptime
  accumulator) as well as wall time. Is the conservative choice (a box that was off waits longer) right?
- **Q-R2-3.** Per-person escrow KEM keys let any UMK holder reseal the UMK for every admin without their passphrases. A
  malicious admin can therefore break (not read) another admin's recovery by sealing garbage, caught only at that
  person's next "Check my recovery". Acceptable?
- **Q-R2-4.** A `recovery-replace` applied as a per-person delta onto whatever head exists at effect (other admins may
  keep working): any hazard in recomputing `S'` at every holder?

Owner decisions still open (plan-v2 §6, RESUME §7):
1. Whether UMK rotation keeps re-deriving sub-roots (re-identifying every app member at each rotation) or decouples them
   onto a separately rotated random root (§33.2).
2. If the live privilege-boundary check fails inside one Cloudflare account, move the recovery Worker to its own account
   (O-5 option (a)).
3. The receipt key's custody (a hot Worker secret, certified quarterly by the cold CA YubiKey).

## 9. Documented limits

- No measured boot: whoever can write the disk can replace the premount; `/boot` integrity protects only against
  parties who cannot.
- Routine operations run on the last effective head; only `F` operations are bounded by receipts. A software-only box
  rolled back by its disk writer regains routine authority only.
- Whoever holds all of an admin person's factors is treated as that admin; with every device lost there is no notice
  channel; with no factors left and every admin device lost, the account cannot be recovered.
- A compromised app origin can use what its browser credential was granted (unlock exposes `S`, not `P`).
- The old UMK still opens account-recipient copies and archives made before a rotation; only a keyslot change and
  re-encryption (disk) or a new backup (archives) protects them.
