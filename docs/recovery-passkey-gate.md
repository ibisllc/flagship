# Cloud recovery: the passkey gates the download (0.5)

Owner decision, 2026-12-04. Replaces the passphrase-derived fetch token (Task #74) and the passphrase-only path
for records made before SEC-REPAIR-001.

## What changed and why

Before 0.5 the cloud-recovery download was gated by `fetchToken = HKDF(Argon2id(passphrase), "flagship.recovery.fetch.v1")`:
`.com` stored `SHA-256(fetchToken)` (and `SHA-256(prfSalt)`) and released the wrapped key only for the matching token.
Those two hashes are passphrase verifiers: whoever holds `.com`'s rows (Flagship, or anyone with a database dump or
backup) could test passphrase guesses offline, at Argon2id's cost per guess and without the passkey.

Now:

1. **The recovery passkey's assertion alone gates the download**, for every record. `.com` keeps the passkey's public
   key (from the attestation object at setup) and releases the wrapped key only for a signature over a challenge it
   issued for that account (single use, a few minutes). A record without the passkey's public key (set up before the
   passkey check) is never released: the apps say "set up cloud recovery again" (`409 recovery-set-up-again`, metadata
   `passkeyMissing: true`). Every new record must name its passkey (`400 passkey-attestation-required`).
2. **`.com` stores nothing derived from the passphrase.** The record claim is `flagship/recovery-record/v3` (v2 minus
   `fetchTokenHashHex` and `prfSaltHashHex`; shared vectors `packages/protocol/test-vectors/recovery-record`), the
   columns are dropped (D1 0183), and rows signed under v2 were made unsigned ("legacy") by the same migration so no
   stored claim carries the hashes; the owner's next setup writes a v3 record over them. D1 backups taken before 0183
   still hold the old hashes until they age out of the backup bucket.
3. **The passphrase only selects the PRF salt, on the device**: `prfSalt = HKDF(Argon2id(passphrase, "flagship.recovery.argon2.v1|<username>"), "flagship.recovery.salt.v1")`,
   evaluated by the passkey (WebAuthn PRF). The wrapped key is AES-256-GCM under `HKDF(PRF output, <domain salt>)`.
   Decrypting needs the passkey AND the passphrase; a wrong passphrase picks another salt, another PRF output, and the
   GCM tag fails on the device ("Wrong passphrase"). A guess can only be tried by asking the authenticator again
   (user verification, online, rate-limited by the platform), never offline against `.com`'s data. There is no
   client-side salt check against `.com` any more: the salt never leaves the device, so there is nothing `.com` could
   swap.
4. **Optional admin code check (TOTP) on the download.** An admin turns it on or off with an admin order; while on, the
   fetch needs the passkey's assertion AND a current 6-digit code from an authenticator app. No email factor.

Kept: the rate limits (`recovery-by-username`, 3 per 15 min per account, on every fetch), the recovery proof minted on
a successful fetch for the re-pair and the admin-key recovery (`recoveryProof.ts`, now `rp2`, bound to the SHA-256 of
the stored wrapped key instead of the token hash, so a new setup retires outstanding proofs), the Activity lines for
every record change, and the recovery sub-origin (`recovery.<apex>`): the passphrase, the PRF output and the unwrap stay
on that origin.

## The code check

- `POST /api/users/:u/recovery-totp/begin` (no body, `recovery-challenge` budget): a fresh 160-bit secret shown once
  (`secret`, `otpauthUrl`, `qrPngBase64`) and `pending`, the same secret encrypted under `FLAGSHIP_TOTP_KEK` with the
  account and the time. Nothing is stored; a pending is good for one hour and only for its account.
- `POST /api/users/:u/recovery-totp` (`totp-verify` budget, 5 per 15 min per account):
  `{ change, signature, pqSignature?, pending?, code? }`, where `change = { username, enabled, secretDigestHex, issuedAt, nonceHex }`
  and the signed bytes are
  `flagship/recovery-totp/v1|<username>|<on|off>|<secretDigestHex|none>|<issuedAt>|<nonceHex>`
  (`packages/protocol/src/recoveryTotp.ts`, vectors `test-vectors/recovery-totp`). `secretDigestHex` is SHA-256 of the
  secret's base32 text, so the admin's signature names the exact secret it turns on.
  - Signed by the admin root or an admin-granted device (`authorizeSensitiveComOp`); an account that pins no admin
    root (legacy, demo) keeps its account key. Refusal `recovery-totp-admin-only`.
  - Hybrid: when the signer has a bound ML-DSA key (`pq-key-binding`, role `admin-root` or `device`), the companion
    over the same bytes is required and verified (`verifyCriticalSignature`, strict).
  - On: needs `pending` (opened and checked against the signed digest) and one current code from that secret, so a
    typo never locks the owner out. Off: the admin's signature alone.
  - Each change must be newer than the stored one (`changedAt`), so an old "off" can't be replayed.
  - Activity: `recovery-totp-on` / `recovery-totp-off`.
- The fetch: while on, `totpCode` must be a current code (TOTP window ±1 period; recovery codes do not count), checked
  after the passkey's assertion and before the challenge is spent. `recovery-totp-required`, `recovery-totp-invalid`;
  `503 recovery-totp-unavailable` while the KEK is missing (never released without the code). A fetch carrying a code
  also spends the `totp-verify` budget (`apps/com/src/route.ts`).
- The public metadata GET says `totpRequired: true` and nothing else about it.
- **`.com` holds the authenticator secret** (D1 `recovery_totp`, AES-GCM under `FLAGSHIP_TOTP_KEK`). It only gates the
  download; it never decrypts anything. A `.com` compromise can switch the gate off but gains no decryption ability:
  the wrapped key still needs the passkey and the passphrase.
- It is separate from "Code protection" (account TOTP for re-pair, `totp.ts`): another secret, no recovery codes, no
  change to the account type.

## Surfaces

- `.com`: `packages/control-plane/src/webauthnRecovery.ts` (`handleGatedRecoveryFetch`), `recoveryTotp.ts`,
  `recoveryProof.ts`; storage `recoveryTotp.ts`; D1 0183.
- Recovery sub-origin (`apps/web/public/recovery/recovery.js`): derives only the PRF salt; asks for the code when the
  metadata says so; posts the seed and the proof to the webapp, never anything passphrase-derived.
  Since Q01 P11 it is served by its own static Worker `flagship-recovery` (signed releases,
  docs/runbooks/recovery-subdomain.md), and `recovery.<apex>` is the only RP ID `.com` accepts for a recovery
  passkey, from the phones too (iOS `webcredentials:recovery.<apex>`, Android assetlinks on that host).
- Webapp: Cloud recovery card + "Ask for a code when recovering" (`lib/recoveryTotp.js`, `views/recovery.js`).
- iOS and Android: the same in Account security next to cloud recovery, and in their recovery flows.

## Open question (raised with the owner)

The recovery proof now attests the passkey (and the code when on), not the passphrase. On a single-device account the
proof is the credential for a re-pair initiate (an account-key rotation after the grace window, with pushes and the
admin's veto). Someone holding only the synced passkey can therefore start a re-pair they could not before, although
they still can't decrypt anything. A fix that keeps the old strength: require, beside the proof, a signature over the
re-pair bytes by the key the recovered UMK derives (the record's `irkPubHex`), which proves the passphrase too.
