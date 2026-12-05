# Q01 re-review packet (sent before P02 freezes)

For the external reviewer of [q01-review-hybrid-signing.md](q01-review-hybrid-signing.md). Written 2026-12-04 on
`release/0.5` (package P00 of [q01-plan-v2.md](q01-plan-v2.md)). It says what changed since the trace
([q01-trace-and-plan.md](q01-trace-and-plan.md) §1-§6), where each review requirement is now specified, and what we
would like you to look at. Nothing here is built yet: the specification is
[pq-suites.md](../architecture-v2/pq-suites.md) **§26-§35** (normative), and the shared primitives it builds on are
§2-§5 of the same file (envelope header, `flagship/hybrid-seal/v1`, `flagship/hybrid-sig/ed25519-mldsa65/v1`).

## 1. Read in this order

1. pq-suites §26 (common rules, the cutover rule, identifiers, UMK derivations, refusal codes, vector layout).
2. §27 credentials, §28 authorization state, §29 commands: the three pieces built first, in parallel.
3. §30 unlock v3, §31 backups, §32 recovery authority, §33 revocation and UMK rotation, §34 QR pipe v3 and
   enrolment, §35 custody.

## 2. Review requirements and where they are now specified

| Review | What we do | Spec |
|---|---|---|
| §1 trace | Done before the redesign (trace §1-§5). The box holds no locally protected disk key, so case 1 is not selected. | trace §1.5 |
| §2 account backup recipient | Exactly your derivation (zero salt, `flagship/disk-backup/x-wing/v1`, X-Wing draft-11 seed interface). The public key and its id sit in the hybrid-signed authorization state, so the installer and the box take it from there, never from the relay. Used only for restore and catch-up. Envelope binding: see R-1. | §31.1-§31.2 |
| §3 per-device keys | Every enrolled device has its own credential: random Ed25519 + ML-DSA-65 (pinned together by the credential id), plus two X-Wing keys (unlock wraps, backup wraps). Custody label from a runtime probe. One canonical, versioned command format binding op, account, target server, signer, authorization version and state hash, payload digest, nonce and window; burned-before-execute nonces and op ids for execute-once. | §27, §29 |
| §4 unlock | Case 2 for phones, the watch and co-managers; case 3 for enrolled browsers (per-credential wrap of a boot share, limited to granted servers). The reply is signed over the full sealed blob (encrypt-then-sign) and bound to the boot challenge, the reply key and the boot-share generation. The ephemeral reply key is erased before `luksOpen`. A wrap or a reply alone never yields the passphrase: `S = P XOR K_boot`, with `K_boot` on the box's `/boot` (TPM-sealed where present). | §30 |
| §5 enrolment, revocation, recovery | An admin approves the exact key pair, custody and permissions; the new device proves possession of all four private keys bound to the approver's challenge and the channel transcript. A browser can never hold `admin`. The box persists the highest `(version, hash)` and refuses rollback and forks across reboot; sensitive operations need an admin checkpoint newer than 24 h (the cloud can relay, not mint). Total loss: the recovery authority (random, only inside the passkey+passphrase escrow) **plus** the UMK proof key sign a replacement that every box holds pending for 72 h; any admin of the current state cancels. Device revocation is separate from UMK rotation; UMK rotation has a resumable per-server migration record and an `exposed` status until rekey and re-encryption. | §27.4, §28, §32, §33 |
| §6 browser boundary | The recovery surface is a separate origin and WebAuthn RP ID (`recovery.<apex>`), a separate Worker with its own scoped deploy token and YubiKey-signed releases; it posts only public results to the app origin. The app origin holds only its own credential and purpose sub-roots, never the UMK, a PRF output or the passphrase. Classical second-device and QR channels are replaced by QR pipe v3 (X-Wing, commitment in the QR, SAS from the X-Wing secret). | §26.3, §32.5, §34 |
| §6 migration | **Not applicable by owner decision:** a clean cutover. Every old version is refused (`unsupported-version`); existing production accounts get a one-time re-genesis claim (fresh UMK, same account row) and old backups become unreadable. | §26.1, §28.9 |

## 3. Differences from the plan's sketch (decided in the spec; listed so nobody is surprised)

1. Signature checks look the signer up before verifying (you cannot verify without its keys); the plan listed
   `mixed-credential` before `signer-unknown`. Codes unchanged. `mixed-credential` = exactly one half verifies.
2. The state lists each credential by `recordHash`; full public keys travel in a hop's `records` and are kept in a
   record store. This keeps a hop at a few KB instead of ~9 KB per credential.
3. Hop signatures sit beside the body with a role (`credential`, `recovery-authority`, `umk-proof`,
   `umk-proof-new`) instead of a single `signerId` in the body, because three transitions need two or three signers.
4. `studio` is not a credential kind (Studio holds no authority).
5. Rank changes, access mode and member removal need `admin`, not `order:members` (the standing owner rule "only
   admins change ranks" wins over the plan's vocabulary line).
6. The boot reply signs `sha256(sealed)` (the whole blob) rather than `sha256(header ‖ enc)`, and adds `kind` and
   `shareGen` to the statement.
7. The recovery escrow's Argon2id salt uses the random account id, not the username (renames keep recovery).
8. `rp3` is a `.com`-only MAC; boxes never see it.
9. A `K_boot` rotation (at every revocation) also invalidates leases (lease v4 binds `shareGen`).
10. The watch credential has no backup KEM key.
11. A `recovery-replace` takes effect at each holder 72 h after **its own** first sight; an ordinary admin change
    in the meantime voids it.

## 4. Questions for you

Earlier open questions that still apply: pq-suites §8 Q1-Q11 (primitives), §19.6 Q24 (reply key in the
initramfs's `/run` for up to 6 h). Closed by this design: Q25 (approval now bound to the ciphertext), Q26 (lease v4
has no outer classical signature), Q27 (QR v3 authenticates with the X-Wing secret), Q28 (the derived account-key
half is deleted).

- **R-1. Envelope binding of the account and server id.** In `flagship/hybrid-seal/v1` the header (purpose =
  format version, recipient key id) is both in the KDF info and the AEAD AAD, but the account id and the server id
  are context fields: in the info (so in every derived AEAD key), not in the AAD. Is info-only binding enough for
  your "authenticate … as part of the envelope", or do you want a v3 envelope header with two more TLVs so they are
  also AAD? (§31.2, also §30.2, §31.3.)
- **R-2. A derived ML-DSA key.** The UMK proof key's ML-DSA-65 seed is `umkDerive("flagship/umk-proof/mldsa65/v1")`,
  departing from §4.2's "PQ seeds are never derived": it must be re-derivable from a recovered UMK so a takeover
  proves the passphrase (D4). It signs only two transitions. Acceptable?
- **R-3. Credential id length.** `credId` is the first 16 bytes of SHA-256 over both public keys (64-bit collision
  resistance), while our key ids elsewhere are 32 bytes. A credential's holder could grind two of its own
  credentials to one id; we see no gain from it because every check resolves the full keys from the state. Keep 16,
  or move to 32?
- **R-4. Boot share.** `S = P XOR K_boot`, with `K_boot` rotated at every revocation and every wrap re-issued. Any
  concern with the XOR split (e.g. an old `S` from a revoked device plus an old `/boot` image), versus a KEM-based
  two-of-two?
- **R-5. Encrypt-then-sign for the reply.** The signature (and so the answering credential id) is visible to `.com`.
  We accept that metadata. Agreed?
- **R-6. QR pipe v3.** Only the scanner encapsulates; the displayer's key is committed in the QR; the 6-digit SAS
  is derived from the X-Wing secret and the transcript. Is a single 20-bit comparison sufficient given the
  substituting relay cannot learn the scanner's code? Is the nonce scheme (counter per direction under a
  per-direction key) acceptable?
- **R-7. KEM confirmation.** HMAC under `HKDF(ssU ‖ ssB, salt, accountId ‖ credId ‖ challenge)` over the record hash
  (§27.4). Sufficient proof of possession for X-Wing keys?
- **R-8. Freshness.** Routine operations run on the last accepted state; sensitive ones need an admin checkpoint
  under 24 h old; an admin-signed command is its own checkpoint. Is 24 h a reasonable bound, and is anything missing
  for the offline case?
- **R-9. Recovery race.** Per-holder first sight plus "an admin change voids it" (§32.3) can make a box and `.com`
  disagree when a cancel arrives between their two effect times; the box then alerts a fork. Better rule?
- **R-10. Execute-once.** The nonce is burned before execution; a crash in between answers `outcome-unknown`, and
  non-idempotent ops dedupe on an `opId` for their window (§29.4). Any hole?

## 5. Owner decisions recorded (2026-12-04)

- D1 browser, D3 per-device backup wraps, D4 recovery authority with a 72 h box-enforced delay, the defaults and the
  two clarifications: plan §0.
- **O-1** revoking an admin phone: recommend a UMK rotation for hardware custody, force it for software custody or a
  reported compromise.
- **O-2** 0.4 production accounts: a one-time claim signed with the old admin key gives the same account a fresh UMK
  (name, rights and wallet kept); no legacy backup reader.
- **O-3** declined re-encryption: the "exposed" label stays with the calm wording in §33.4.
- **O-4** the UMK is no longer synced by iCloud Keychain or Google Block Store.
- **O-5** the recovery Worker stays in the same Cloudflare account, deployable only with its own narrowly scoped
  token; every release YubiKey-signed and verified before it goes live.
- **O-6** browser-only owners do admin actions on the recovery surface. **O-7** the 24 h checkpoint prompt for
  browser-only owners. **O-8** the old-UMK statement after a rotation.

## 6. Documented limits (unchanged by design)

- No measured boot: whoever can write the disk can replace the premount, so `/boot` integrity (floor, TPM counter)
  protects only against parties who cannot.
- A withheld state is invisible to routine operations until the box sees a newer one; sensitive operations learn
  of it within 24 h.
- With every device lost there is no notice channel; the 72 h wait protects nothing against a holder of every
  recovery factor.
- A compromised app origin can use what its browser credential was granted (unlock exposes `S`, not `P`).
- The old UMK still opens account-recipient copies made before a rotation; only re-encryption protects the disk.
