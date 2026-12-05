# Q01 hybrid signing and disk-key recovery: trace, gap analysis, plan

Answer to the Q01 review ([q01-review-hybrid-signing.md](q01-review-hybrid-signing.md), received 2026-12-04).

> **Superseded plan.** §7-§9 below (the work packages and owner decisions) are replaced by
> [q01-plan-v2.md](q01-plan-v2.md), which records the owner's decisions of 2026-12-04, including the clean cutover.
> The trace (§1-§6) stays the reference for how the code works today.
This is section 1 of the review, the trace, plus a gap analysis and a scoped plan. It was read off `release/0.5` at
`cd3812ae8` by source inspection only: nothing was built, run on a device or changed. Line numbers are as of that
commit. Owner rule: 0.5 is the last security-architecture release, so the plan implements the review in full within 0.5.

**Short answer.**
- **Which §4 case applies.** The box holds no locally protected disk key (§1.5), so a client must deliver the key:
  that is review §4 case 2. Today any holder of the UMK delivers it, the browser included, by decrypting the cloud
  copy on `.com` (the account backup). That is a §4 case 3 path, run with the UMK on the web origin, which is what
  the review rules out.
- **Selected flow.**
  - Phones and the watch use **case 2**: per-device credentials and a per-device wrap of the disk key.
  - Enrolled browsers use **case 3**: an unlock-only browser credential, with a per-server wrap to that browser's own
    recipient. This keeps the phone-offline browser unlock that exists today.
  - The UMK-derived account recipient is used only for backup restoration and for catching up a new device, and only
    on trusted surfaces.
  - The auto-unlock lease stays as an explicit unattended mode.
- **Estimate.** About 85 engineer-days for the whole plan; roughly 60-70 of them are new beyond the PQ inventory items
  the plan absorbs. Owner decisions are in §8.

## 1. Cold-boot unlock trace

The shipping path is the generated premount (`packages/boot-chain/src/unlockPremount.ts:buildUnlockPremountScript`)
plus the Go helper (`installer/unseal-helper`). The Rust `flagship-boot` crate is a candidate that does not ship, but
it mirrors the same steps (`rust/crates/flagship-boot/src/unlock/flow.rs`).

### 1.1 Approve mode (the phone relays the key)

1. **The box builds the request.** In the premount's `unlock_via_relay` (generated script, about lines 448-520):
   - Each round makes a fresh 32-byte nonce from `/dev/urandom`.
   - The Go helper's `--v2-request` (`main.go run()`, case `v2Request`, lines 218-249) makes a fresh X-Wing
     **reply-key seed**. It writes the seed with `O_EXCL`, mode 0600, to `/run/flagship-reply.key` (tmpfs).
   - The helper prints the body built by `unseal.SignRequestV2` (`internal/unseal/v2.go:470-490`):
     `{request:{serverDomain, stkPub: boot key, purpose:"unlock-key", nonce, issuedAt}, signature, pq:{v:2, replyKemPubHex, signature}}`.
   - It carries two signatures:
     - Ed25519 by the boot key (`/boot/flagship-boot-key.pem`) over `flagship/secret-request/v1|…`.
     - Hybrid by the boot key's Ed25519 and ML-DSA halves (`/boot/flagship-boot-mldsa.key`) over
       `flagship/secret-request/v2|domain|bootPub|unlock-key|nonce|kemKeyId(replyKem)|issuedAt`.
   - The HTTP header `Flagship-Boot-v1` is a boot-key signature.
   - The request is re-signed with a new nonce and a new reply key every 6 h. The box reboots after 7 days.
2. **`.com` stores it.** `POST /api/boot/request` → `packages/boot-core/src/routes.ts:handlePostRequest` (508-668),
   mounted by `apps/com/src/bootInProcess.ts`.
   - The gate accepts the boot key only through its v1 binding under the current STK.
   - It verifies the v1 request signature.
   - It only **shape-checks** the hybrid `pq` signature, then parks it (D1 0114 `boot_request_pq`).
   - It pushes the owner.
3. **The client fetches it.** Phones: `POST /api/secret-requests` (`control-plane/src/secretMailbox.ts:handleGetSecretRequests`,
   295-329), authorised by an IRK-signed endpoint claim. Another route takes a read token (`handleReadSecretRequests`).
4. **The client authenticates the box.** iOS: `FlagshipCore/SecretRequestCoordinator.swift:fetchVerifiedRequests`,
   226-304. Android: `core/SecretRequestCoordinator.kt` and `core/pq/BootUnlockV2.kt`. Webapp:
   `lib/bootApproval.js:fetchVerifiedRequests`, 239-366.
   - The anchor is the **pinned STK** (`ServerKeyPins`). Before any pin exists, the anchor is the STK `.com` lists on
     `/pods`: trust on first use, with the confirmation code shown (`requireShownKey`).
   - Under that anchor the client checks, in order:
     - the STK's `box-stk` PQ binding;
     - the boot-key binding v1 (`flagship/boot-key-binding/v1`, by the STK);
     - the v3 binding, by the STK's hybrid key: `flagship/boot-key-binding/v3|domain|bootPub|bootHybridKeyId|leaseKemKeyId|custody|issuedAt`
       (`protocol/src/bootUnlockV2.ts:verifyBootPq`, 174-220);
     - the v1 request signature under the boot key;
     - the hybrid request signature (`verifySecretRequestV2`, 258-289), which yields the authenticated **reply key**.
   - Together these authenticate the server ID, the boot challenge (nonce) and the fresh recipient key.
   - Not checked: the age of the request's `issuedAt`.
5. **Where the plaintext disk key first appears on the client.**
   - It comes from `.com`'s deposit (`GET /api/server/:host/sealed-luks-key`, `control-plane/src/luksKeys.ts:handleGetSealedLuksKey`,
     134, account read token).
   - The deposit is opened with the **account receive key derived from the UMK** (§2.1).
   - The plaintext appears at:
     - iOS: `SecretRequestCoordinator.swift:buildUnlockReply`, about 704-708 (`DiskDeposit.open`; the seed from
       `Keystore.deriveAccountKemSeed`, `ios/Sources/Flagship/Keystore.swift:452`, which unwraps the UMK);
     - Android: `SecretRequestCoordinator.kt:buildUnlockReply`, about 680-683;
     - webapp: `lib/bootApproval.js:readDiskKey` (494) → `lib/diskDeposit.js:openDiskKeyCopy` (99).
   - A pre-0.5 X25519 copy opens with the IRK seed and is moved once to the hybrid form.
6. **The reply.**
   - Signer: the **account key (IRK) hybrid key**, meaning the Ed25519 IRK plus an ML-DSA-65 seed derived from the IRK
     seed (pq-suites §25; iOS `QuantumSafetyService.ownerPqSigner`, Android `keystore/PqKeyCustody.kt:205`, webapp
     `lib/accountIrkPq.js:55`). It is not a device key and not the admin root.
   - Signed bytes: `flagship/boot-reply/v2|domain|bootPub|unlock-key|nonce|kemKeyId(replyKem)|hex(sha512(diskKey))|issuedAt`.
   - The plaintext is `u16be(n) || diskKey || signature`. It is hybrid-sealed (X-Wing, `flagship/hybrid-seal/v1`) to
     the reply key, with purpose `flagship/boot-reply/v2` and context `[domain, bootPub, "unlock-key", nonce]`. The
     header's session nonce is the request nonce. Built by `buildBootReplyV2`, 330-350.
   - It is posted to `POST /api/boot/response` (`handlePostResponse`, 708-782; write-once).
7. **The box opens it.**
   - The poll is `GET /api/boot/response/:domain/:nonce`. `consumeResponse` is single-use
     (`storage/src/d1.ts:1706-1733`).
   - The premount extracts `sealed` with `sed` and calls the helper with `--response-json … --reply-kem-key`.
   - `main.go` (286-334) runs `BoxAcceptsVersion` first: strict, whenever `/boot/flagship-owner-pq.pub` exists.
   - Then `unseal.OpenBootReplyV2` (`v2.go:336-365`): hybrid open, nonce check, and the owner signature under
     `/boot/flagship-owner-pq.pub`.
   - The reply key is overwritten and unlinked (`main.go:326-328`).
   - **Where the plaintext first appears on the box:** `v2.go:344-349` (`hybridOpen` → `unpackKeyAndSig`). It is then
     written raw to stdout and piped straight into `cryptsetup luksOpen --key-file -` (premount, about 351-354).

**What crosses the network.** Only public data and ciphertext:
- the request and its two signatures;
- `.com`'s deposit: X-Wing to the account recipient;
- the reply: X-Wing to the per-boot reply key, with the owner signature inside.

`.com` cannot read the disk key, but it can withhold or delay any of these.

### 1.2 Auto-unlock lease mode

- **What the lease is.** An outer `AutoUnlockLeaseV2` JSON. Its `sealedKey` is a v3 hybrid seal to the box's **lease
  key**, with purpose `flagship/auto-unlock-lease/v3` and context `[domain, bootPub, leaseId]`. Inside are the disk key
  and the IRK hybrid signature over
  `flagship/auto-unlock-lease/v3|domain|bootPub|leaseKemKeyId|leaseId|sha512(key)|issuedAt|expiresAt|maxUses`
  (`bootUnlockV2.ts:sealLeaseV3`, 403-437).
- **The outer signature.** Signed by the IRK on all three clients (Android since `64df9098c`). `.com` checks it
  (`handleDepositLease`, 220-313). The box ignores it for v3 (pq-suites §19.6 Q26).
- **Where leases come from.**
  - Phones deposit about a year's lease right after an approval (`depositAutoUnlockLease`).
  - The webapp deposits 7-day leases (`lib/leases.js enableLongLived`).
  - Stored in D1 `box_sealed_leases`.
  - `release()` returns nothing while the server is suspended, and enforces `maxUses`.
- **The lease key.** An X-Wing seed, held in one of these places (`server-daemon/src/bootPq.ts`, `bootPqTpm.ts`):
  - TPM-sealed under PolicyPCR (PCRs 0, 2, 4, 7, 8, 9 where measured), or
  - in software at `/boot/flagship-lease-kem.key`.
  - Either way it is also escrowed inside the encrypted root, so it can be resealed after a boot-chain change.
- **At boot.**
  - Only an exact `auto` mode takes this path: premount `unlock_via_box_lease`.
  - The premount fetches `GET /api/boot/lease/:domain` and gets the lease seed (TPM unseal or the key file).
  - The Go helper `OpenLeaseV3Sealed` (`v2.go:379-408`) checks the domain, the boot key, the owner signature, and
    expiry against the clock raised to the time floor. The key then goes to cryptsetup through the same pipe.
  - Any failure falls back to the phone relay.
- **No challenge.** The lease is a static blob that can be used again. `maxUses` and revocation are enforced only by
  `.com`.
- **Exposure.** With software custody, a copy of `/boot` plus a captured lease unlocks the disk offline.

### 1.3 Watch path (built, cannot unlock a current box)

- **Enrolment.** The phone makes a boot-only **X25519** decryption key (Keychain this-device-only, or AndroidKeyStore
  XDH). `WatchBootKeyFlows.swift:turnOn` (113-150) opens `.com`'s deposit and builds a per-server copy:
  - the **disk key** sealed with classical `sealForRecipient` to that X25519 key;
  - signed by the IRK over `flagship/watch-boot-delegate/v1|…` (`protocol/src/watchBootDelegate.ts`, 90-103);
  - stored at `PUT /api/boot/watch-key`.
- **Answering.** `WatchBootApprover.approve` (220-287) opens the copy and builds a **v1** reply to the pinned **STK**.
- **Why it fails today.**
  - It requires the request's signer to be the pinned STK, but premount requests are signed by the boot key, so it
    stops at `.keyMismatch`.
  - A v1 reply is refused under strict anyway.
- **Exposure.** `.com` holds a classical, harvestable copy of each opted-in disk key (Q-B1-4, and gap G5 below).

### 1.4 Replay

**Approve mode is sound.** It has:
- a fresh unpredictable nonce and a one-use reply key per request;
- the reply bound three ways: the AEAD context, the header nonce, and the signed statement (nonce, reply key ID and
  key hash);
- the reply key erased after one open;
- single-use consumption on `.com`.

**Open items:**
- The signed statement does not bind the envelope header or the encapsulation (Q25). The approval is therefore bound
  to the request, but not to the exact ciphertext the review asks for.
- `.com` does not verify the hybrid request signature.
- The reply key sits in `/run` for up to 6 h (Q24).

**Lease mode has no challenge** by design.

### 1.5 Does the box hold a locally protected disk key?

**No.**
- The disk key (64 random bytes, made at install in `flagship-builder/src/userdata.ts:buildLuksBootstrapBlock`) is
  never stored on the box, sealed or otherwise.
- The TPM seals only the lease KEM seed.
- After the premount the box keeps no copy. The one exception is the transient `diskRekey.ts` journal inside the
  encrypted root.

**So review §4 case 1 does not apply as built.** Making it apply would need all of these:
- a TPM-sealed disk key whose release policy covers a **measured** initramfs that enforces the hybrid authorisation.
  Measured `/boot` and a UKI are not built (BO02); a TPM cannot verify ML-DSA itself, so the check must sit inside the
  measured code;
- a TPM, which Studio-hosted VMs and many small boxes lack;
- hardware runs.

Estimated at 12-15 days and covering only part of the fleet, so it is **not selected** for 0.5. It stays the long-term
direction for TPM metal.

### 1.6 Browser unlock with the phone offline: exists today

- **The webapp holds the UMK.** It is wrapped in IndexedDB under PBKDF2-SHA256 600k of the browser passphrase
  (`webapp/keystore.js:215-252`), with an optional PIN copy (`lib/pinLock.js`). In memory it lives in
  `lib/state.js:unlockSession`.
- **It answers unlocks alone** (`lib/bootApproval.js:respondUnlock`, 544-619) and deposits leases (`lib/leases.js`).
- **The rule.** Any capability the plan keeps must be kept without the UMK on the web origin.

### 1.7 What each §4 option would cost here

| Option | What changes | Capability | Cost |
|---|---|---|---|
| 1. Local key, signed authorization only | TPM-sealed disk key; the policy covers a measured initramfs that checks a fresh hybrid authorization; UKI | Browser unlock independent and needs no disk key; only on TPM metal with measured boot | 12-15 d + metal; not for VMs |
| 2. Phone delivers, browser relays | Per-device credential signs; the phone opens its own per-device wrap and seals to the reply key; the browser only forwards | **Loses phone-offline browser unlock** | 8-10 d (WP5) |
| 3. Browser recipient per server | As 2, plus an unlock-only browser credential and a per-server disk-key wrap to the browser's own recipient | Keeps phone-offline browser unlock; JS on that origin can use the granted unlock authority during a session | 2 + 5-6 d (WP5 + WP6) |

**Selected:** 2 for phones and the watch, 3 for browsers an admin enrolled for named servers, and the lease kept as an
owner-chosen unattended mode with its documented limits.

## 2. Backup restoration and cloud recovery

### 2.1 The disk-key deposit on `.com`, compared byte for byte with review §2

| Item | Today (`protocol/src/diskDeposit.ts`, pq-suites §24) | Review §2 | Match |
|---|---|---|---|
| HKDF salt | `new Uint8Array(0)` | 32 zero bytes | **Same PRK.** An HMAC key shorter than the block size is zero-padded, so an empty salt and 32 zero bytes give byte-identical HKDF-Extract output (RFC 5869 also defines the absent salt as HashLen zeros) |
| IKM | UMK (32 B) | UMK | yes |
| info | `flagship/account-kem/v1` | `flagship/disk-backup/x-wing/v1` | **no**: a new key, so the deposit needs a new format |
| Output and use | 32 B → `ml_kem768_x25519.keygen(seed)` (`pqHybrid.ts:320`) | 32 B seed → the documented private-key interface | yes |
| X-Wing implementation and spec | draft-connolly-cfrg-xwing-kem-11 pinned; noble 0.7.1 (TS and webapp vendored), RustCrypto `x-wing 0.1.1` (non-contributory rejection), own X-Wing over mlkem-native (Swift) and BouncyCastle 1.86 (Kotlin), circl (Go). Draft-11 App. C KATs pass (TS, Rust) | maintained implementation, pinned version, vectors | partly: Swift and Kotlin are our own combiners (vector-checked); circl's KAT run should be recorded |
| AEAD envelope | `flagship/hybrid-seal/v1`: HKDF-SHA512 over the KEM shared secret with full transcript info, AES-256-GCM, AAD = header \|\| enc | AEAD built for the KEM | yes in kind |
| Format version authenticated | envelope v2 header, suite, purpose `flagship/luks-deposit/v2` | yes | yes |
| Recipient key ID authenticated | `recipientKeyId` in the header, the info and the AAD | yes | yes |
| Server ID authenticated | context `[serverDomain]` (in the info, not transmitted) | yes | yes (the domain, not a stable server ID) |
| **Account ID authenticated** | **absent** (only implied by the recipient key ID) | yes | **no** |
| Authentic recipient key under a malicious relay | `flagship/account-kem-binding/v1` signed by the **IRK, Ed25519 only**; the installer pins the IRK from the recipe (`scripts/install-helper.ts:sealDeposit`); the box pins `cfg.irkPublicKey` (`diskRekey.ts:fetchAccountKemPub`) | must hold against a malicious relay | **partly**: classical against a quantum relay; trust rests on recipe integrity |
| Cross-client vector with a public dummy UMK | `packages/protocol/test-vectors/disk-deposit/vectors.json` (UMK `0x51…`; its IRK seed is independent of the UMK) | yes | yes for the current format |
| Legacy kept | the pre-0.5 X25519 copy is readable until 2027-06-30 for the one move | preserve existing backups | yes |

### 2.2 Server backups (`.flagship-backup`)

- **Account slot.** `deriveServerArchiveKey = HKDF-SHA256(UMK, "", "flagship/server-archive/v1|<archiveId>")`
  (`protocol/src/keys.ts:167`), AES-GCM with AAD `flagship/server-backup-slot/v2|account|<archiveId>`. It is symmetric
  and PQ-neutral; an admin device pre-mints archive keys for the box (`archiveKeys.ts`).
- **Passcode slot.** Argon2id.
- **Peer backup.** `PBK = HKDF(SWK, "flagship/peer-backup-key/v1")` with `SWK = HKDF(UMK, "flagship.swk.v1|<serverId>")`.
- **What this means.** Restoring a backup needs the UMK (or a retired one) or the passcode. Today all three clients
  open it, the webapp included. Every device holds the UMK, so every device can open every backup.

### 2.3 Cloud recovery (passkey PRF)

- **The page.** `apps/web/public/recovery/*`, served only at `recovery.<apex>` (`apps/com/src/route.ts:serveRecovery`).
  Strict CSP, `frame-ancestors 'none'`.
- **Derivation** (`recovery.js:derivePassphraseSecrets`, 610-647):
  - `master = Argon2id(passphrase, "flagship.recovery.argon2.v1|<user>")`;
  - `fetchToken = HKDF(master, "flagship.recovery.fetch.v1")`;
  - `prfSalt = HKDF(master, "flagship.recovery.salt.v1")`;
  - wrap key = `HKDF(PRF output, salt "flagship/recovery-wrap/v1")`;
  - blob = `nonce || AES-GCM(UMK)`, **with no AAD**.
  - The admin root is escrowed the same way (salt `…/recovery-admin-root-wrap/v1`): Ed25519 seed only.
- **`.com`** (`control-plane/src/webauthnRecovery.ts`):
  - `GET by-username` is public, but metadata only.
  - `POST …/fetch` releases the ciphertext only for `SHA-256(fetchToken)` plus a passkey assertion over a single-use
    challenge.
- **Can ordinary webapp-origin JS get the PRF output or the envelope?**
  - **For web-enrolled passkeys, not directly.** The rpId is `recovery.<apex>` (`recovery.js:64-67`, 449, 481), which
    `webapp.<apex>` cannot claim. There is no related-origins file.
  - **But the webapp receives the plaintext UMK by design.** `runSubOriginFlow` (`webapp/lib/recovery.js:510-575`)
    opens the popup. On recover the popup posts `flagship-recovery-recover-result` with **`umk` in plaintext**, the
    `adminRootSeed`, the recovery proof, and **`adminRootWrapKey`**, a key derived from the PRF output (L377-391).
  - On enrol the webapp hands the popup the UMK and uploads the ciphertext itself.
  - The origin checks are correct on both sides (`ev.origin` pinned, targetOrigin pinned). What the webapp receives is
    the problem, not who can listen.
- **Mobile-enrolled passkeys use rpId `flagshipserver.com`.**
  - Sources: iOS `FlagshipUI/Components/PlatformWebAuthnProvider.swift:49` (`Endpoints.controlHost`); Android
    `keystore/PasskeyRecoveryManager.kt:274,316`.
  - `.com` accepts `rpIds: [apex, recovery.apex]` and `origins: [https://apex, https://recovery.apex, android…]`
    (`control-plane/src/passkeyAssertion.ts:recoveryPasskeyPolicy`, 49-53).
  - So script running on the marketing apex `https://flagshipserver.com` (an XSS there, or a compromised static asset)
    can get an assertion with PRF for a mobile-enrolled credential, and `.com` accepts its origin. It still needs
    `prfSalt` (the passphrase) for passphrase-salted records.
  - **Legacy fixed-salt records** (`flagship/recovery/v1`; iOS `RecoveryViewModel.swift:413` via Wipe & restart,
    Android `Recovery.kt:29`) give their PRF output to any `*.flagshipserver.com` origin with no passphrase. Their
    ciphertext is not fetchable today (409, no fetch token: `wipeRestart.ts:316-324`, `webauthnRecovery.ts:557-562`).
- **Passphrase entry.** On the web, only on `recovery.*`. Natively, in `RecoveryDerivation.swift` and
  `RecoveryDerivation.kt`. The webapp then re-wraps the received UMK under its local browser passphrase.

## 3. Second-device provisioning

- **Protocol.** `protocol/src/devicePairingPq.ts` (B-2, pq-suites §22).
  - The QR carries the admin's ephemeral X25519 key.
  - The incoming hello is `X25519 || X-Wing`; a v1 hello is refused.
  - `kEnc` and a 6-digit SAS come from the X25519 secret, committing to the X-Wing key ID.
  - Leg 2 is AES-GCM(`kEnc`) around `hybridSeal(X-Wing, flagship/device-pairing-bundle/v2, …)`.
  - Implementations: web `lib/pairingRelay.js`, iOS `LivePairingRelayClient.swift`, Android `LiveDevicePairingRelay.kt`.
- **The bundle.** `{umkSeedHex, admit, admitSig, admitSignerPubHex, irkPubHex, grant, grantSignature, adminRootPubHex}`,
  plus `grantPqSignature` from iOS and Android (`crossDevicePairing.js:559-568`, `AddDeviceViewModel.swift:241-265`,
  `AddDeviceViewModel.kt:266-281`).
  - **Every new device, browser or phone, receives the UMK.**
  - The admin root is no longer sent, but a legacy `wrappedAdminRoot` is still accepted on receive.
- **Is the content still classical-only?** No. Reading a recorded bundle needs both X25519 and ML-KEM-768 broken.
- **Authenticity is classical.** The SAS is computed over X25519. A live CRQC attacker controlling the relay can
  compute the incoming device's secret, grind a substitute hello to the same 6 digits (about 10^6 tries), and receive
  the UMK. This is active and real-time only (Q01 question 27).
- **Other `/qr-pipe` uses still on v1 (X25519 only) that carry secrets:**
  - voi.ci sign-in: `lib/voiciSignIn.js:approveSignIn` seals a UMK-derived **thread seed**; iOS `VoiciSignInScreen.swift`,
    Android `QrSession.kt`;
  - voi.ci call handoff: `lib/voiciCallHandoff.js`, carrying a P-256 delegate private key;
  - the Remote companion ticket (`lib/companionDockStart.js`; single-use, short-lived);
  - Studio builder pairing (B-3).
- **Proof of possession.**
  - The new device sends only its Ed25519 device key.
  - `.com` checks a self-profile signed by that key (`push.ts:handleVouchedDeviceAdmit` 356, `verifyDeviceSelfProfile`
    480). It is not bound to a fresh challenge.
  - The admin gets no proof of possession; it relies on the SAS.
  - The device's ML-DSA key is bound later, by a background PUT accepted under the live device key (first key wins).
- **The browser's permissions.**
  - Member scopes `["browse","install-service","vibe-code","view-directory"]`, 90 days; or every scope when promoted.
    In either case it holds the full UMK.
  - A webapp admin sends no `grantPqSignature`, so a device it adds is not counted on a strict box.

## 4. Total device loss

**What `.com` and the box accept to replace the admin set:**

- **Re-pair** (`control-plane/src/rePair.ts:handleInitiateRePair`, 300).
  - Credentials: TOTP or a recovery code (multi-device), a passkey-checked `recoveryProof` (single device), or, on an
    admin-pinned account, an `adminSignature`. The old IRK alone is no credential there.
  - Waits: 24 h for multi-device accounts, 3 days for a single device. Any admin can veto (`handleVetoRePair`).
  - It swaps only the IRK on `.com`. The box adopts a re-pair only from a proof it can verify itself
    (`postRecovery/rePairWatcher.ts`): a dual signature (not on admin-pinned boxes), an account-key hop under the admin
    root, or an admin-root rotation made after the re-pair began.
- **Admin-root recovery** (`protocol/src/adminRootRecovery.ts`, `control-plane/src/adminRootRecovery.ts`;
  docs/account-key-rotation.md "Lost the device…").
  - Start: passphrase plus passkey (gated fetch, `recoveryProof`), and a fresh request key.
  - Then a 3-day wait with push to every device, during which any admin can veto.
  - Release: the PRF-wrapped root seed, sent to the request key.
  - The client then rotates the admin root (signed by the recovered root) and the account key. Boxes replay the chain
    from their pin (`adminRootRotationConsumer.ts:applyRotationChain`). The first rotation to land wins.
  - **Broken under strict.** The escrow holds only the Ed25519 seed. Under strict, a hop without the old root's hybrid
    companion stops the box's replay, and a recovered root cannot rebind its ML-DSA key (pq-suites §20.1 "Escrow").
    Leaving strict is withdrawn, and every box is strict from genesis. **An account that loses every device holding
    the admin root's ML-DSA seed therefore cannot rotate its admin root on its servers.**
- **No escrow.** Nobody can mint a new admin root; the remedy is backing up each server and restoring it into a new
  account.
- **TOTP** is a `.com` re-pair credential only; boxes never see it.
- **Notice.** Once every device is lost, nothing can receive the veto push. There is no email. The 3-day wait then
  protects nothing against a thief who holds the passphrase and the passkey.

**What a copied UMK can do after its device is revoked** (until an account-key change, which only the bare admin root
authorises):

- Derive the IRK and its §25 ML-DSA half, so it holds **strict account-key authority**.
- **Unlock every server:**
  - open every `.com` disk deposit (UMK-derived recipient);
  - sign v2 unlock replies and v3 leases that every box accepts.
- Open every server backup's account slot, peer backups, the directory and thread keys.
- **Self-add a member device with no admin and no wait.** It sends an IRK-signed member grant
  (`control-plane/src/deviceCapabilityGrants.ts` `selfAdded`, about line 269); the only response is an audit row and a
  push. It can also sign that grant's hybrid companion with the derived IRK half, so the device counts even on strict
  boxes.
- **Sign env changes, installs and uninstalls on every box.** `servicePlatform.ts:verifyHostAuthority` (about 356)
  accepts the IRK, Ed25519 only, with no admin gate and no PQ gate.
- Sign IRK-carried ops that a device-channel transport lets through (`pqAuthority.ts` `carriedBy`: a device channel
  acts for the IRK).

What it **cannot** do:
- admin-gated orders on admin-pinned accounts (`adminAuthorityLocal.ts:authorizeSensitiveOrder`;
  `.com` `adminAuthorityGate.ts:authorizeSensitiveComOp`);
- admitting devices at `.com`;
- minting an admin root.

**After an account-key change**, the old UMK still opens every deposit and backup captured before the change. The
disk passphrases do not change unless a keyslot change runs. The LUKS volume key never changes without a full
re-encryption (§6, G14).

## 5. Authorization state on the box

All state below is written with `durableFile.ts` (fsync, rename, fsync of the directory).

| State | File, code | Rollback across reboot | Gaps |
|---|---|---|---|
| Assurance policy chain | `assurance-policy.json` + `.floor` (`assurancePolicySync.ts` load 140, refresh 189) | the higher generation wins; both unreadable fails closed to strict; `effectivePolicy` is strict from genesis whatever the files say | none for the downgrade itself |
| Admin-root pin and rotation chain | `admin-root-pin.json` (`fileAdminRootPinStore`) | a corrupt pin writes a `lost` marker and admin orders are refused until the chain is replayed | that replay runs before the policy is wired and can take classical hops (pq-suites §20.1) |
| Account-key epoch | `account-key-pin.json` | lost means IRK requests are refused | — |
| Server order | `server-order.json` (`serverOrderHolder.ts` offer 107) | adopted only with a newer `issuedAt` | a missing or corrupt file resets to none, so an older verified order is taken again; no nonce |
| Update orders | `update-used-nonces.json` (`updateConsumer.ts`) | corruption makes it refuse anything issued before now | 14-day window on `Date.now`, not `trustedNow`; if `mark` fails the update still runs (best effort) |
| Env changes | `data/app-env-used-nonces.json` | persisted | falls back to memory when there is no `dataDir`; ±5 min on `Date.now` |
| Service-access mode | per-target newest `issuedAt` (`serviceAccess.ts:710-714`) | persisted | — |
| Phone orders | `orders.ts:148`, ±5 min | **none** | can be replayed within the window |
| Decommission | `decommissionConsumer.ts:117-120` | marker file | the nonce is signed but not consumed; no `issuedAt` check |
| Self-delete | `selfDeleteConsumer.ts:125-128` | — | no age limit |
| Time | `trustedClock.ts`: `max(system, floor, CA time)`; floor in `time-floor.json` and `/boot/flagship-time-floor` | never goes back | used for grant expiry, not for most `issuedAt` windows |
| `/boot` unlock material | `/boot/flagship-owner-pq.pub`, `flagship-unlock-policy` | **no integrity**: a disk holder can delete or replace them | there is no TPM NV counter |

**There is no authorization-state version or epoch.** The device book is rebuilt from `.com`'s grant list (a
read-token GET) and verified grant by grant against the pinned root. A withheld revocation or grant change is
invisible, and nothing persists "the newest device-book state accepted".

**Offline behaviour.** The box keeps running on its last state: the system clock raised to the floor, and the last
device book.
- Nothing restricts sensitive operations when freshness cannot be shown.
- At boot, approve mode needs `.com`'s relay anyway.
- Lease mode works without contact, except the lease fetch from `.com`.

## 6. Gap analysis against the review

Labels: **M** matches, **P** partial, **G** gap (numbered).

**§1 Trace**
- **M**: this document.

**§2 Account backup recipient**
- **M**: UMK as the IKM; the extract salt gives the same PRK; X-Wing from a 32-byte seed; an AEAD built for the KEM;
  the format version, recipient key ID and server binding are authenticated; a cross-client dummy-UMK vector exists;
  legacy copies are kept.
- **G1**: the info label differs (`flagship/account-kem/v1`), so the review's key needs a new deposit format.
- **G2**: the account ID is not authenticated in the envelope.
- **G3**: the recipient-key binding is IRK Ed25519 only, and it is anchored in the recipe's IRK. Under a quantum relay
  it can be forged; it needs a hybrid signature by a pinned root, and the box should re-verify it.
- **G4**: the deposit is the routine unlock path (opened on every approval, in the browser too), not a backup.
- **P**: the Swift and Kotlin X-Wing combiners are our own (vector-checked); record the circl KAT run.
- **G**: no test exercises restoration on a clean second device.

**§3 Per-device keys**
- **P**: device credentials exist (device Ed25519 plus a bound ML-DSA key: iOS 26 `SecureEnclave.MLDSA65`, otherwise a
  hardware-wrapped software seed; Android Keystore-wrapped seeds). Order gates already require both halves from one
  binding (`verifyCriticalSignature`, binding `ed25519PubHex == signer`), which rejects mixed-device pairs.
- **G5**: unlock replies and leases are signed by the **UMK-derived IRK hybrid key** (§25), not a device credential.
  The watch path is classical (X25519 disk copy).
- **G6**: there is no runtime capability check with custody recorded in enrolment policy. Android has no hardware
  ML-DSA at all; there the label must say "software, Keystore-wrapped".
- **G7**: recovered phones may use a UMK-derived device key (docs/multi-device.md "A recovered device").
- **G8**: command bytes vary per order. None binds an **authorization epoch**. Several bind neither the target server
  nor the signer ID. Replay protection is inconsistent (§5: phone orders, decommission, self-delete, the server-order
  reset). Env, install and uninstall bypass both the admin and PQ gates.
- **G9**: `.com`'s `authorizeSensitiveComOp` is Ed25519 only.

**§4 Unlock flow**
- **P**: approve mode already meets the case-2 phone requirements: a pinned identity authenticates the server ID,
  challenge and fresh recipient together; X-Wing plus AEAD; a single-use challenge; the ephemeral secret erased.
- **G10**: the approval is not bound to the ciphertext (Q25).
- **G11**: the browser unlocks with the UMK and the cloud deposit, which the review forbids. There is no browser
  recipient limited per server.
- **G**: the phone shows the server, but the "verified server" display is not tied to the pin result in every client;
  check it in WP5.

**§5 Enrollment, revocation, recovery**
- **G12**:
  - The admin approves via SAS without seeing the exact key pair.
  - There is no proof of possession of both private keys bound to the approval.
  - **IRK self-add of member devices without an admin.**
  - A browser holds the UMK whatever its scope, so a "member" browser holds strict account-key authority.
- **G13**: there is no persisted highest authorization-state version, so revocation is invisible to the box, and there
  is no offline freshness rule.
- **G14**: device revocation does not cut a UMK holder out. Every device holds the UMK, so every revocation needs an
  account-wide rotation. A UMK rotation does not change disk passphrases unless a keyslot change runs, and never the
  LUKS volume key. Nothing reports which disks need **real re-encryption**.
- **G15**: strict admin-root recovery is impossible (Ed25519-only escrow). There is no independently trusted recovery
  authority that the box itself resolves; competing requests resolve as "first rotation to land wins".
- **G16**: once every device is lost there is no veto channel left (no email), and nothing documents it.

**§6 Browser boundary and migration**
- **G17**: the webapp origin receives the plaintext UMK, the admin-root seed and a PRF-derived wrap key from the
  recovery popup, and stores the UMK.
- **G18**: mobile recovery passkeys use the apex rpId, and `.com` accepts the apex origin; legacy fixed-salt records
  exist.
- **P**: a forged login session alone cannot enrol an admin (`.com` admit needs admin signatures) or replace server
  keys (pinned STK; trust on first use only before the first pin). But a UMK holder can self-add a member (G12).
- **G19**: the classical `/qr-pipe` SAS authenticity (Q27) plus four v1 pipes.
- **G20**: there is no per-server migration state.
  - Strict is enforced from genesis, but over `TransportAuthority.browser` (B-5) and `verifyHostAuthority`.
  - The box therefore still accepts Ed25519-only orders over a paired browser session, and env/install everywhere.
  - Nothing verifies "a working hybrid admin and a working recovery path" before enforcing.

## 7. Plan

The design in one paragraph:
- **The UMK becomes the account's recovery and backup secret only.** It is held by admin phones and the trusted
  recovery surface, never by the ordinary webapp, never used to sign routine commands.
- **Every signer is a per-device hybrid credential** listed in an admin-root-signed, versioned **authorization state**
  that each server persists and will not roll back.
- **The disk key reaches a client through a per-credential wrap** that the running box's keyd produces for exactly the
  unlock-capable credentials in its verified authorization state. The box knows the state and the recipient keys
  first-hand, so a malicious relay cannot substitute a recipient. The UMK-derived account recipient remains as the
  backup copy.
- **A cold boot is approved by any listed credential** over the existing per-boot challenge.

### Work packages (in order; engineer-days)

**WP0. Spec, vectors skeleton, Q01 re-review (3 d).**
- Write `pq-suites` §26-§30 for WP1-WP10.
- Get Q01's review of the composed design before the code freezes.

**WP1. Account backup recipient v3: review §2 exactly (4-5 d).**
- Seed: `HKDF-Extract(32 zero bytes, UMK)` → `Expand(info "flagship/disk-backup/x-wing/v1", 32)` → X-Wing keygen.
- Purpose `flagship/disk-backup/v3`. Context, in the info and also as AAD fields:
  `[account id (stable, not the display name), server id (the STK key ID, stable across renames), format "3", recipient key id]`.
- Recipient binding `flagship/account-backup-recipient/v1`:
  - hybrid-signed by the **admin root**, carried in the recipe;
  - re-verified by the installer and by the box under the admin root they pin, so a malicious `.com` cannot swap it.
- `.com` keeps the v2 (`account-kem`) copy and the classical copy readable for the one move.
- Cross-client vector with a public dummy UMK (TS, webapp recovery surface, Swift, Kotlin, installer helper, box
  `diskRekey.ts`).
- A clean-second-device restore test before any legacy material retires.

**WP2. Per-device credentials (4 d).**
- Each signer has a device Ed25519 key, always random and never UMK-derived (removes G7), and an ML-DSA-65 key.
- Runtime capability probe:
  - iOS 26: `SecureEnclave.MLDSA65`, label "hardware";
  - iOS 18-25: SE-wrapped software seed, label "software, hardware-wrapped";
  - Android: Keystore-wrapped seed, label "software, hardware-wrapped" (no hardware ML-DSA in Keystore yet);
  - browser: label "software".
- The label goes into the enrolment record, and policy can require a minimum per permission.
- Credential ID = `keyId(hybrid public key)`; both halves are pinned together.

**WP3. Authorization state (6-8 d).**
- `flagship/auth-state/v1`:
  - `{account id, version (u64, +1 per change), umkEpoch, adminRootKeyId, credentials[{id, edPub, mldsaPub, kemPub, role, permissions, servers, custody, expires}], recoveryAuthority, issuedAt}`;
  - hybrid-signed by the admin root (or by the recovery authority under WP10's rule).
- `.com` stores the chain.
- The box verifies and persists the highest version (encrypted root + `.floor` copy), refuses lower versions, and
  pushes an unlock subset to `/boot` (`flagship-unlock-authority`).
- On TPM boxes the `/boot` copy is bound to a TPM NV counter. On others, rollback by someone holding the disk is a
  documented limit.
- Device grants and the device book derive from it (it replaces per-grant companions).
- **Offline freshness rule (owner decision D7):**
  - routine commands are accepted on the last state;
  - enrolment, recovery, decommission, rank or permission changes and disk rekey need a state head that `.com` signed
    together with CA time within 24 h;
  - a version counter cannot reveal a revocation `.com` withholds (documented).

**WP4. One canonical command format and replay (10-14 d, the largest).**
- Format: `flagship/command/v1|<op>|<account id>|<server id or "*">|<signer credential id>|<auth-state version>|<sha256(payload)>|<nonce>|<issuedAt>`,
  hybrid by one credential.
- The box refuses:
  - a version below its own;
  - a signer not in its state;
  - a permission not granted;
  - a mismatched server;
  - a nonce already seen.
- Each op has a persisted replay store on the box (op-scoped nonce set with a window on `trustedNow`, burned
  **before** execution and fail-closed if the burn fails). Where an op has natural idempotence, the op ID doubles as
  the dedupe key.
- Move every owner order to it: update, server order, rank, access mode, env, install, uninstall (removes the
  `verifyHostAuthority` bypass), decommission, self-delete, restore, migrate, phone orders, debug grant, share and
  co-manager orders, SWK/CGK delivery signatures, policy changes, API keys, egress.
- `.com`'s `authorizeSensitiveComOp` verifies hybrid.
- Absorbs inventory B-4 (IRK authority) and B-5 (browser-wide authority).

**WP5. Unlock v3 (8-10 d).**
- The running box's keyd keeps the LUKS passphrase inside the encrypted root.
- For each credential with the `unlock` permission for this server, keyd deposits `flagship/disk-unlock-wrap/v1`:
  - X-Wing to the credential's `kemPub` taken from the verified state;
  - AAD: account, server, format, recipient ID, auth-state version.
  - It deletes the wraps of credentials the state dropped. Revocation therefore removes the key path at the next state
    the box sees.
- Reply `flagship/boot-reply/v3`:
  - signed by the **device credential**;
  - binds the request (nonce, reply key ID), `sha256(header || enc)` of the reply envelope (closes Q25) and the
    auth-state version;
  - the premount verifies it against `/boot/flagship-unlock-authority` and refuses versions below its floor.
- Leases v4 are signed by a credential with the `lease` permission.
- Retire §25 (the IRK's derived ML-DSA half) as an unlock signer.
- The watch becomes an unlock-only credential with its own X-Wing recipient (replaces the X25519 copy; Q-B1-4).
- The co-manager boot copy (B-12b) becomes a credential of the sharing account with permission `unlock:<server>`.
- Ports: Go helper, Rust, premount, TS, Swift, Kotlin, webapp.

**WP6. Browser unlock-only credential (5-6 d).**
- An admin phone enrols a browser over the v3 QR (WP9) with permissions `unlock:[server ids]` and nothing else.
- The browser holds a software Ed25519, ML-DSA and X-Wing set under a non-extractable WebCrypto AES key in IndexedDB.
  It also wraps that set with a webapp-origin passkey PRF where available.
- It receives WP5 wraps for its servers.
- `.com` and the boxes refuse anything else it signs: enrolment, recovery, orders.
- Documented: script running on that origin can use the granted unlock authority during a session.

**WP7. The UMK off the ordinary web origin (10-15 d).**
- The recovery popup stops returning `umk`, `adminRootSeed` and `adminRootWrapKey`.
- UMK unwrap, passphrase entry and the account acts that need the UMK move to the trusted surface (`recovery.<apex>`,
  renamed "key surface"; minimal code, strict CSP, no third-party script). That covers account creation, backup
  account slots, the recovery record, account-key rotation and restoring a new device.
- The ordinary webapp keeps only its enrolled credential.
- The stored `wrappedUmk` is deleted after the browser is enrolled.
- Each UMK-using webapp feature (directory key, voi.ci thread keys, SWK derivation for deliveries, peer restore) gets
  either a per-purpose key delivered to the credential or a move to the key surface or the phone. **Owner decision
  D1.**

**WP8. Passkey rpId (3 d plus store builds).**
- Native recovery passkeys move to rpId `recovery.<apex>` (`apple-app-site-association` webcredentials and
  `assetlinks.json` served on that host).
- After the migration, drop the apex rpId and origin from `recoveryPasskeyPolicy`.
- Retire fixed-salt records (wipe-restart moves to the passphrase-salted record).
- Existing mobile passkeys must be re-enrolled (D8).

**WP9. Enrolment with proof of possession; v3 pairing (5-6 d).**
- The QR also carries a commitment to the admin's X-Wing key. The incoming device encapsulates to it, and the SAS
  derives from the X-Wing secret: closes the CRQC man-in-the-middle (Q27).
- The new device returns `{edPub, mldsaPub, kemPub, custody, deviceId}` and a hybrid signature over the admin's
  challenge and those keys.
- The admin screen shows the exact identity, custody and permissions; the admin signs the next auth-state version.
- Removes `.com`'s IRK `selfAdded` path and the legacy `wrappedAdminRoot` receive.
- The bundle carries the UMK **only to admin phones** (D3).
- Moves voi.ci sign-in, call handoff, the Remote ticket and Studio pairing to v3 (absorbs B-3).

**WP10. Recovery, revocation, UMK rotation (8-10 d).**
- **Recovery authority:** a dedicated hybrid credential whose Ed25519 and ML-DSA seeds are escrowed under the passkey
  PRF and the passphrase (fixes G15). It may sign only one state transition, "replace the admin set".
- **The box enforces that transition itself:**
  - it takes effect `RECOVERY_DELAY` (proposed 72 h, on `trustedNow`) after the box first sees it;
  - any current admin credential cancels it in the meantime;
  - two competing requests: the earlier one first seen by the box wins, the later is refused until the first resolves
    or is cancelled.
- **Device revocation** is a new state version and needs no UMK rotation, because member devices and browsers never
  hold the UMK.
- **UMK compromise** follows the review's sequence:
  - generate a fresh random UMK (exists: docs/account-key-rotation.md);
  - advance `umkEpoch` in the state;
  - replace the recovery envelopes;
  - reseal the WP1 backups;
  - track a **per-server migration record** (`pending → state-advanced → wraps-rotated → backup-resealed → keyslot-changed → reencrypted?`),
    resumable after a restart on either side.
- **Disk re-key report.** Every disk whose WP1 or legacy copy the old UMK could open needs a keyslot change. If its
  passphrase or LUKS header may have been copied, it needs a full `cryptsetup reencrypt`. Rewrapping alone is
  insufficient, and the report says so per server.

**WP11. Migration state and enforcement (4-5 d).**
- Per server: `legacy → prepared` (a working hybrid admin credential proven by a signed probe command, and the
  recovery path proven by a dry-run fetch of the recovery record) `→ enforcing`, persisted with the auth state and
  never lowered.
- After `enforcing` the box rejects:
  - Ed25519-only commands;
  - mixed-device pairs;
  - stale versions;
  - the browser transport;
  - `verifyHostAuthority`;
  - IRK authority;
  - legacy enrolment;
  - v2 unlock replies.
- No silent downgrade on an unsupported client or after a reboot. Existing accounts re-enrol devices (allowed by
  0.5-RESUME §13); data, recovery material, balances and vault are preserved.

**WP12. Acceptance (6-8 d plus device time).**
- Shared positive and refusal vectors through TS, Rust, Go, browser, Swift and Kotlin for: a missing signature,
  signatures from different devices, a replayed approval, a substituted server recipient key, a wrong-server backup,
  a revoked signer after a state update, stale state after a reboot, a compromised browser session's real privileges,
  and an old-UMK holder's real privileges.
- Gym scenarios:
  - cold-boot unlock from a second phone;
  - the browser unlock with the phone offline;
  - a clean-device backup restore;
  - an interrupted UMK migration resumed.
- Physical runs: an iPhone on iOS 26 and on 18-25, an Android 10 and 14 phone, a watch, and a TPM metal box.

**Total: about 80-95 engineer-days (midpoint about 85).** It absorbs these open inventory items, worth about 20-25
days already counted in the 0.5 backlog: B-1's watch remainder, B-3, B-4, B-5, B-12b and Q-B1-4. So roughly 60-70 days
are new. The critical path runs WP0 → WP2/WP3 → WP4 and WP5 → WP11 → WP12; WP1, WP8 and WP9 can run in parallel.
iOS, Android and the webapp each carry about a third of WP4-WP9.

### 8. Owner decisions (each flags a capability or UX change)

1. **D1, the webapp without the UMK.**
   - (a) The webapp becomes an unlock-only and day-to-day client; every UMK act is phone-only. **Loss:** browser-only
     owners can no longer create an account, open backups' account slots or do account administration in a browser.
   - (b) Recommended: those acts move to the isolated key surface on `recovery.<apex>`. They stay possible in a
     browser, with one more page hop and the passphrase per act.
2. **D2, phone-offline browser unlock.** Kept only for browsers an admin enrolled per server (case 3). Code on that
   origin can use the unlock authority during a session. Alternative: drop it (case 2 only) and save about 5 days.
3. **D3, who holds the UMK.** Recommended: admin phones and the key surface only. **Loss on member devices:** opening
   backups and peer restore.
4. **D4, the recovery authority and delay.**
   - Accept the passkey plus passphrase escrow as the independent recovery authority, with a box-enforced 72 h delay
     that any surviving admin can cancel.
   - Accept that, with every device lost, there is no notice channel (no email), so the delay protects nothing against
     a holder of both factors.
   - Accept that a copied UMK alone **no longer** re-enrols anything.
5. **D5, disk re-key after a UMK compromise.** Offer a full online `cryptsetup reencrypt` (hours of I/O, the server
   stays up) where the passphrase may have been copied, or only report it.
6. **D6, existing accounts.**
   - Every device re-enrols a credential.
   - Pre-0.5 random IRK ML-DSA bindings and §25's derived half retire.
   - Webapp sessions must be re-enrolled from a phone.
7. **D7, the offline freshness rule (WP3).** 24 h for sensitive ops; routine ops continue on the last state.
8. **D8, re-enrolling cloud recovery on phones** for the rpId move. Until then mobile passkeys keep the apex rpId.
9. **D9, TPM.** Bind `/boot`'s unlock authority to a TPM NV counter where present. Accept that non-TPM boxes (VMs) can
   have `/boot` rolled back by whoever holds the disk.
10. **D10, lease mode.** Keep the unattended lease (no per-boot challenge; software custody means `/boot` plus a lease
    opens the disk), labelled as such; or restrict it to TPM boxes.
11. **D11, scope.** About 85 days does not fit beside the rest of 0.5 unless 0.5's date moves. Confirm that 0.5 waits
    for it, or name what moves to a dot release. The owner rule says nothing moves.

### 9. Immediate fixes worth doing now (small, independent of the redesign)

None of these is done yet. Each closes a hole that exists today:
- remove `.com`'s IRK `selfAdded` member grant: require an admin (G12; about 0.5 d);
- put env, install and uninstall through `authorizeSensitiveOrder` and `gateSigner` (G8; about 1 d);
- burn the decommission nonce, add age limits to self-delete and phone orders, and make a failed update-nonce
  `mark` fail closed (§5; about 1 d);
- stop the recovery popup sending `umk` and `adminRootWrapKey` once WP7 lands; until then, nothing (it would break
  browser recovery).
