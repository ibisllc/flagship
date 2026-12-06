# Q01 plan v2: per-device credentials, authorization state, unlock v3, recovery authority (0.5)

Revised plan for the Q01 review ([q01-review-hybrid-signing.md](q01-review-hybrid-signing.md)). It replaces §7-§9 of
[q01-trace-and-plan.md](q01-trace-and-plan.md); that document's trace (§1-§6) stays the reference for how things work
today. It also absorbs every OPEN row of [pq-inventory-0.5.md](../pq-inventory-0.5.md) and the trace's §9 quick fixes.
Written 2026-12-04 against `release/0.5` at `7a8541d6a`, by reading source only. No code was changed.

Use it package by package. Every package in §3 is sized for one agent (at most about 5 engineer-days). Each one can be
tested and pushed on its own, and names the review acceptance tests (§4) it closes.

## 0. Owner decisions this plan implements (2026-12-04)

They are copied to [0.5-RESUME §7](../runbooks/0.5-RESUME.md#7-decided-do-not-reopen). The text below keeps the
owner's intent; the plan's wording of each one is in brackets.

- **CLEAN CUTOVER.** Give this paragraph to **every implementation agent**, verbatim:

  > "Treat this as a clean protocol cutover across the phone, browser, and server. Skip legacy readers, dual-signing
  > modes, key backfills, and migration tests. Old clients, enrollments, and backups may be incompatible. Reject
  > unsupported protocol versions explicitly. Existing test installations can be reprovisioned. Generate a fresh UMK at
  > account creation. Only admin phones and the isolated recovery surface may hold it. Give each enrolled device its
  > own hybrid signing credential. Keep revocation and future compromise recovery in scope. Dropping migration means
  > there is no need to rotate a legacy UMK at launch."

  [So the plan has no migration work. §5 lists the legacy code to delete, and every package deletes its share of it. An
  unknown or old version gets an explicit refusal (`unsupported-version`, naming the version it received), never a
  fallback. Demo accounts are reprovisioned too. **Never touch `playstore-test-0725` live; it must be recreated on the
  new protocol before the next store review** (P42).]
- **D1, browser.**
  - Each browser profile gets its own revocable signing credential (Ed25519 + ML-DSA-65).
  - An existing admin approves the exact public-key pair and the permissions requested.
  - Routine unlocks and owner orders use that credential without loading the UMK.
  - A passkey-protected browser key counts as a software signer unless hardware binding is verified.
  - Browser signup and backup recovery stay available. They run on a dedicated recovery origin with its own WebAuthn
    RP ID and independently controlled code deployment, on a sibling host: `recovery.flagshipserver.com` with RP ID
    `recovery.flagshipserver.com`. A popup at `<app origin>/recovery` is **not** acceptable, because it shares the app
    origin.
  - On signup the recovery surface creates and escrows the UMK, and confirms enrolment of the first browser credential.
  - On disk-key restore it verifies the target server and the boot request, confirms with the user, and seals the disk
    key to that server.
  - The ordinary app receives only the public enrolment result, the operation status, or the sealed reply. The UMK, the
    recovery PRF output and the plaintext disk key stay inside the recovery surface.
  - Test with the app origin assumed compromised. It may use permissions already granted to its browser signer. It must
    be unable to obtain the recovery credential's usable PRF output, to silently enrol a replacement admin, or to
    redirect a restored disk key to a server of its choosing.
  - Also: phone-enrolled recovery passkeys must use the recovery RP ID, not the apex.
- **D3, members: kept, per device.**
  - Devices authorized to open backups get a separate decryption key pair.
  - Each backup's encryption key is wrapped only to the account recovery recipient and to the granted devices.
  - Test: with the admin phone offline, an enrolled member restores an authorized backup to a destination where they
    have restore permission. Show denial for an ungranted backup, an unauthorized destination and a revoked signer.
- **D4, recovery.**
  - Cloud recovery (passkey + passphrase, + TOTP when on) is the recovery authority.
  - It has a 72 h delay that the box enforces; any surviving admin device can cancel.
  - Folded in: the recovery proof no longer stands alone. A takeover also needs a signature by a key derived from the
    recovered UMK, so it again needs passkey + passphrase.
- **Defaults accepted.**
  - Phone-offline browser unlock for enrolled browsers. Documented: code running on the app origin can use that
    granted unlock authority.
  - One-time re-enrolment of everything (moot under the cutover).
  - An optional full `cryptsetup reencrypt` after a compromise.
  - Servers with a TPM bind the unlock list to a TPM counter.
  - The unattended lease mode stays, labelled.
- **Two clarifications.**
  1. Sensitive actions need a device signature. The cloud may relay authorization state up to 24 h old, but cannot
     grant admin rights and cannot refresh stale state itself (§1.3).
  2. If a disk key may have leaked, the disk is marked "exposed" until rekeying **and** re-encryption finish (§1.8).
- **Earlier directives that still apply.**
  - 0.5 is the last security-architecture release: everything strict, no "later" items.
  - keyd seeds are TPM-sealed, behind a custody label and interface built so a TEE backend can plug in later.
  - The watch gets its own per-device PQ credential and approves start-up with the phone locked.
  - Folded in: B-12b and every OPEN inventory row (B-3 … B-19, E-1), and the trace's §9 quick fixes (an admin for a
    member's self-add; env, install and uninstall behind admin + PQ; the order-replay gaps).
  - The four classical QR channels (voi.ci sign-in, call handoff, Remote ticket, Studio pairing) and the pairing SAS
    become PQ.
  - UX must not degrade; §6 flags every place it would.

## 1. Final architecture

### 1.1 Secrets and credentials

| Thing | What it is | Where it lives | What it may do |
|---|---|---|---|
| **UMK** | 32 random bytes, made fresh at account creation; epoch `e` | Admin phones (hardware-wrapped, behind biometrics); the recovery surface, in memory for one operation; the cloud recovery escrow | Derives the account backup recipient (§1.6), the UMK proof key, server SWKs and PBKs, and the purpose sub-roots (§1.9). **Signs nothing routine.** |
| **UMK proof key** | Ed25519 + ML-DSA-65, both from `HKDF-SHA256(UMK, "", "flagship/umk-proof/{ed25519,mldsa65}/v1")` | Derived where the UMK is | Co-signs exactly two auth-state transitions, `recovery-replace` and `umk-rotate`; refused for everything else. Proves possession of the UMK, which means the passphrase on a recovery (D4). Replaces the IRK and the §25 derived half as authorities. |
| **Device credential** | Per device: an Ed25519 key and an ML-DSA-65 key (signing), `kemUnlock` (X-Wing, receives disk-unlock wraps), `kemBackup` (X-Wing, receives backup wraps when granted, D3), a `custody` label and `deviceId` | Generated on the device. Phones: ML-DSA in the Secure Enclave on iOS 26+ (`hardware`); otherwise a seed wrapped by the SE or the Android Keystore (`hardware-wrapped`). Ed25519 is random, never derived from the UMK. | Whatever its permissions in the auth state say |
| **Watch credential** | The same shape, made on the watch | watchOS: Keychain this-device-only, SE where the runtime probe finds it; Wear OS: Keystore-wrapped | `unlock:<servers>` only |
| **Browser app credential** | The same shape; one per browser profile | App origin (`webapp.<apex>`): IndexedDB, wrapped under a non-extractable WebCrypto AES-GCM key, optionally also under an app-origin passkey PRF. Label `software` (passkey-protected is still `software`, D1). | Granted `unlock:*` and `order:*` classes. **Never `admin`.** |
| **Key-surface admin credential** | The same shape; one per browser profile, on the recovery origin | `recovery.<apex>` IndexedDB, wrapped under the recovery-origin passkey PRF; user verification on every use. Label `software`. | `admin`, `restore-unlock`, `checkpoint`. This is how a browser-only account administers itself. |
| **Share credential** | The same shape, made per share by the co-managing account's device (unlinkable across shares) | The co-manager's devices | `unlock:<server>` when the owner shares start-up, plus the share's co-manage classes (replaces the share member key's X25519 boot copy, B-12b) |
| **Recovery authority** | Ed25519 + ML-DSA-65 from a **random** seed, made at each cloud-recovery setup | Only inside the recovery escrow (§1.7); the seed is erased after setup | Signs `recovery-replace` (with the UMK proof key) and restore-unlock replies (§1.5) |
| **Server STK (+ hybrid), boot key v3, box receive key** | As built (pq-suites §19, §23) | keyd, `/boot` | Unchanged; STK custody gets the custody interface (§1.10) |

- **Credential id** = the first 16 bytes of `SHA-256("flagship/credential-id/v1" || edPub || mldsaPub)`. The two
  signing keys are pinned together. Every signature check needs both halves from the **same** credential over the
  **same** bytes. A mixed pair is refused (`mixed-credential`).
- **Proof of possession.** Enrolment carries a hybrid signature by the new credential, and a KEM confirmation for both
  KEM keys (decapsulate a challenge the approver encapsulated), all bound to the approver's fresh challenge.
- **The admin root as a separate shared key is retired.** "Admin" becomes a permission held by individual credentials.
  So revoking one admin device needs no shared-root rotation, and no admin secret is copied between devices.

### 1.2 Authorization state (epoch and rollback)

`flagship/auth-state/v1`: canonical bytes, hybrid-signed, chained by hash.

```
{ accountId (16 random bytes from creation; never the username), version (u64, +1 per change), prevHash,
  umkEpoch, umkProofKey {edPub, mldsaPub}, accountBackupRecipient {xwingPub, keyId},
  recoveryAuthority {edPub, mldsaPub, id}, recoveryDelaySec (259200),
  servers [{ serverId = keyId(STK hybrid), stkEd, stkMldsa, bootKeyV3Id, boxKemId, custody, unlockMode }],
  credentials [{ id, kind (phone|watch|browser|key-surface|share|studio), edPub, mldsaPub, kemUnlockPub,
                 kemBackupPub?, custody, permissions [...], label (sealed to account devices), expiresAt? }],
  issuedAt, signerId }
```

- **Who may sign.**
  - Genesis: the founding admin credential plus the recovery authority, together.
  - Any later version: a credential holding `admin` in the previous version.
  - `recovery-replace` (§1.7): the recovery authority plus the UMK proof key, effective only after the delay.
  - `umk-rotate` (§1.8): an admin credential plus the old and the new UMK proof keys.
- **Permissions vocabulary** (P00 freezes it):
  - `admin`: enrol, revoke, change permissions, the server set, recovery-authority and recipient changes, `umk-rotate`;
  - `order:lifecycle`: update, decommission, migrate, self-delete, restore, server order;
  - `order:apps`: install, uninstall, env, copy, egress and access lists, API keys, database writes;
  - `order:members`: invites, ranks, access mode;
  - `order:debug`;
  - `unlock:<serverId|*>`, `lease:<serverId>`, `backup-open:<serverId|*>`, `restore-to:<serverId|*>`,
    `restore-unlock`, `checkpoint`.
  - **Sensitive** = `admin`, `order:lifecycle`, `order:debug`, rank changes, and any `restore-to`.
- **Who checks it.**
  - `.com` stores the chain and verifies it. It may refuse or withhold, but it cannot mint a version.
  - The box verifies every hop from the genesis its recipe pinned. It persists the highest `(version, hash)` it accepted
    (durable file plus a `.floor` copy, both inside the encrypted root). It refuses a lower version
    (`auth-state-rollback`) and a different hash at the same version (`auth-state-fork`: refused and alerted).
  - Clients verify the chain from their own pinned head; the recovery surface verifies from the anchor in the escrow.
- **The server set replaces trust on first use.** A new device learns every server's STK from the signed state. The
  first unlock of a newly installed box (still shown with the confirmation code) signs the server into the state in
  the same approval.
- **`/boot` projection.** keyd writes `flagship-unlock-authority`: the unlock-capable credentials, the version and the
  state hash, signed by the STK hybrid key. The premount refuses a projection or a reply below its floor.
  - On a box with a TPM, the version is also bound to a TPM NV counter that only goes up (accepted default).
  - Documented limit: without measured boot, someone holding the disk can replace the premount itself, so `/boot`
    integrity (counter included) protects only against parties who cannot write the disk (`.com`, the relay, a remote
    attacker). Measured boot stays out of scope (trace §1.5).

### 1.3 Freshness and offline servers (clarification 1)

- **Checkpoints.** An admin credential signs `flagship/auth-checkpoint/v1|accountId|version|stateHash|issuedAt`:
  - silently, during an unlocked app session or key-surface use, at most hourly (the unlocked biometric session
    pattern: no extra prompt);
  - and as part of every admin-signed change.
  - `.com` relays checkpoints. It cannot sign one.
- **Rule on the box.**
  - Routine operations (app traffic, `order:apps`, unlocks) run on the last accepted state.
  - A sensitive operation also needs a checkpoint, newer than 24 h on `trustedNow`, naming the box's current head or a
    newer one (a newer one makes the box fetch the state first). An admin-signed sensitive command is its own
    checkpoint.
  - So the cloud can relay state up to 24 h old, cannot refresh stale state, and cannot create authority.
- **What remains.** A revocation `.com` withholds stays invisible for at most 24 h for sensitive operations. For routine
  ones it stays invisible until the box sees a newer state. A version counter cannot reveal a withheld revocation
  (review §5); this is documented.
- **Offline box.** It keeps serving and unlocking on its last state, refuses sensitive operations once the newest
  checkpoint is older than 24 h, and says why (`auth-state-stale`).

### 1.4 Command format

```
flagship/command/v1|<op>|<accountId>|<serverId or "*">|<signer credential id>|<auth version>|<auth stateHash>|
                    <sha256(canonical payload)>|<nonce 16B>|<issuedAt>|<expiresAt>
```

- One credential signs it, hybrid. The payload is canonical JSON per op (P00 lists every op's schema).
- The box (and `.com` for its own operations) refuses, in this order:
  - an unknown op or version (`unsupported-version`);
  - a missing half (`signature-missing`), or two different credentials (`mixed-credential`);
  - a signer not in its state, or revoked (`signer-unknown`);
  - a permission not granted (`permission-denied`);
  - a server mismatch (`wrong-server`);
  - a version below its own (`signer-stale-state`);
  - a stale checkpoint for a sensitive op (`auth-state-stale`);
  - expiry on `trustedNow` (`expired`);
  - a nonce already seen (`replayed`).
- **Replay.** One persisted nonce store per op family. A nonce is burned **before** execution; if the burn fails, the
  command fails (fail closed). Nonces are kept until `expiresAt` plus the skew.
  - Routine windows are at most 10 minutes. Deposited orders (update, decommission, migrate) carry op-specific windows
    (up to 14 days).
  - Ops that are naturally idempotent also dedupe on their op id, so retries and concurrent submissions run once.

### 1.5 Unlock flows

The box holds the LUKS passphrase `P` inside keyd (in the encrypted root) from first boot on. `/boot` holds a random
**boot share** `K_boot`: TPM-sealed under PolicyPCR where there is a TPM, else a file. A credential's unlock wrap
carries `S = P XOR K_boot`. A reply or a wrap alone therefore never yields `P`; a holder also needs this box's
`/boot`. keyd rotates `K_boot` and every wrap at each revocation (no LUKS operation needed).

1. **Credential unlock** (phones and watch: review §4 case 2; enrolled browsers: case 3).
   1. The box sends the existing request: fresh nonce, fresh X-Wing reply key, hybrid signature by the boot key. `.com`
      now verifies the hybrid signature too.
   2. The client authenticates the box under the STK from the auth state's server set: the v3 boot-key binding, then
      the request.
   3. It fetches its own `flagship/disk-unlock-wrap/v1` (X-Wing to its `kemUnlock`; AAD = account, server, format,
      recipient id, auth version), which keyd deposited at `.com`, and opens `S`.
   4. It seals `S` to the reply key and signs `flagship/boot-reply/v3|accountId|serverId|bootKeyId|nonce|replyKemKeyId|credId|authVersion|sha256(header||enc)`.
      The signature binds the ciphertext (closes Q25).
   5. The premount checks the signer against the `/boot` projection (permission `unlock`, version at or above its
      floor), opens `S`, computes `P = S XOR K_boot`, then runs `luksOpen`. The reply key is erased after one open.
   - **Phone-offline browser unlock** is this flow, run by the browser app credential (accepted default). Documented:
     script on the app origin can use that unlock authority, and sees `S` (never `P` without the disk).
2. **Lease (unattended mode, labelled).** Lease v4: `S`, sealed to the box's lease KEM (TPM-sealed where present) and
   signed by a credential with `lease:<server>`. It needs no per-boot challenge; with software custody, `/boot` plus a
   lease opens the disk. The UI says so.
3. **Restore unlock** (recovery surface or phone, D1).
   - The recovery surface verifies the auth-state chain from the escrow's anchor. It checks that the target is in the
     server set (STK) and that the boot request is signed under that server's boot key.
   - It shows the verified server and asks the user to confirm.
   - It opens the account backup copy of `P` with the UMK, then seals `P` to that request's reply key. The reply kind is
     `restore`, signed by a credential with `restore-unlock`: the key-surface admin credential or, after total loss, the
     recovery authority.
   - Unlocking the server needs no 72 h wait. Holding `P` already means the disk can be read, so the wait applies to
     taking over authority, not to bringing the server up.
4. **Co-manager unlock.** The share credential runs flow 1.

### 1.6 Backup wraps

- **Account backup recipient** (review §2, exact):
  - `PRK = HKDF-Extract-SHA256(32 zero bytes, UMK)`;
  - `seed = HKDF-Expand-SHA256(PRK, "flagship/disk-backup/x-wing/v1", 32)`;
  - X-Wing `draft-connolly-cfrg-xwing-kem-11`, through its documented seed interface.
  - Envelope `flagship/hybrid-seal/v1`. The account id, the server id, the format version and the recipient key id go
    into the KDF info **and** the AAD.
  - The public key and its id sit in the auth state (`accountBackupRecipient`), so the installer and the box take it
    from a hybrid admin-signed state, not from the relay.
- **Disk key backup.** At install (install-helper) and at every keyslot change (keyd), `P` is sealed to the account
  recipient and stored on `.com`. This copy is for restore only; routine unlocks never use it.
- **Server backups** (D3).
  - Each backup gets a random 32-byte content key, wrapped to the account recipient **and** to the `kemBackup` of every
    credential holding `backup-open` for that server.
  - The box takes the recipients from its own verified state.
  - A restore needs `restore-to:<destination>` on the destination box (a command, §1.4).
  - The passcode slot (Argon2id) stays.
  - Peer backup keeps PBK; restoring from peers needs the UMK (an admin phone or the recovery surface).

### 1.7 Recovery authority (D4)

- **The escrow.** Cloud recovery record v4 holds `{UMK, recovery authority seed, accountId, genesis hash, last head (version, hash)}`.
  - It is AES-256-GCM under `HKDF(PRF output, "flagship/recovery-wrap/v4")`, with AAD
    `flagship/recovery-record/v4|accountId|recipientKeyId`. The PRF salt is chosen by the passphrase (as built in
    [recovery-passkey-gate.md](../recovery-passkey-gate.md)).
  - The passkey assertion (+ TOTP when on) gates the download on `.com`; the passkey's RP ID is `recovery.<apex>`
    everywhere.
- **Takeover = `recovery-replace`.**
  - A new auth-state version that replaces the admin set and names a new recovery authority.
  - Signed by the recovery authority **and** the UMK proof key (both prove passkey + passphrase), and carrying `.com`'s
    proof that the passkey (+ code) gate passed: `rp3`, bound to the digest of the transition.
  - Each box makes it **pending** when it first sees it. It takes effect `recoveryDelaySec` (72 h) later on
    `trustedNow`.
  - Any admin credential of the current state cancels it (`recovery-cancel` command).
  - If two compete, the first one the box saw wins; the others are refused (`recovery-pending`) until it is resolved.
  - `.com` mirrors the same rule for its own gates, and pushes every device at start, every 24 h, and at the end.
- **Documented limits.**
  - A copied UMK alone replaces nothing (it lacks the recovery authority).
  - Passkey + passphrase (+ code) with every device lost: there is no notice channel (no email), so the delay protects
    nothing against someone holding all the factors.
  - The recovery authority seed exists only inside the escrow, so changing the passphrase or the passkey makes a new
    authority (an admin-signed state change).

### 1.8 Revocation versus root compromise

- **Revoking a credential.** A new state version without it.
  - keyd deletes its wrap and rotates `K_boot` and all wraps.
  - The premount's projection drops it.
  - Boxes and `.com` refuse its commands from the next state they see.
  - No UMK rotation if it never held the UMK: browsers, members, watches and share credentials never do.
  - Revoking an **admin phone** (which held the UMK in hardware custody) offers a UMK rotation, with a recommendation
    (owner question O-1).
- **UMK compromise (`umk-rotate`).**
  1. A fresh random UMK, made on an admin phone or the recovery surface.
  2. The transition, signed by an admin credential plus the old and new UMK proof keys, advances `umkEpoch` and names
     the new recipient, proof key and recovery authority.
  3. Recovery envelopes are rewritten.
  4. Every account-recipient copy is resealed: the disk key copies, and the server-backup content-key wraps that are
     still kept.
  5. Each server gets a **migration record**, persisted on the box and on `.com` and resumable from any step after a
     restart on either side:
     `pending → state-advanced → wraps-rotated → backup-resealed → keyslot-changed → reencrypt-running → done`.
- **Disk exposure** (clarification 2).
  - When `P` may have leaked (a UMK compromise, or an owner's report), the server's status is `exposed` until the
    keyslot change **and** a full online `cryptsetup reencrypt` both finish.
  - The re-encryption is optional (accepted default): the owner can decline it. The label then stays, with a calm
    explanation (owner question O-3).
  - Rewrapping alone never clears it.

### 1.9 Browser boundary

- **The app origin** (`webapp.<apex>`, its own static Worker) holds only its browser app credential and the purpose
  sub-roots its permissions allow:
  - the visitor root `HKDF(UMK, "flagship/visitor-root/v1")`, from which per-app visitor ids derive exactly as
    `deriveAppAccountId` did;
  - the directory and household key;
  - the voi.ci thread-seed root;
  - a Vault sub-key.
  - Each is sealed by an admin to the credential's `kemBackup` at enrolment. It never holds the UMK, `P`, a PRF output
    or a recovery seed.
- **The recovery surface** (`recovery.<apex>`):
  - A separate static Worker (`flagship-recovery`) with its own deploy script and guard.
  - Deployed with a token that no other pipeline holds, only from a signed release manifest (owner question O-5:
    separate Cloudflare account or a scoped token).
  - Own RP ID; strict CSP (no inline script, `connect-src` only `.com`'s recovery and auth-state routes), no shared
    JavaScript, `frame-ancestors 'none'`, no third-party script.
  - It runs signup, the recovery fetch and unwrap, restore unlock, backup opening, keyfile export and import, UMK
    rotation, and the key-surface admin credential's actions.
- **postMessage.** The app origin opens the recovery surface as a top-level popup.
  - Results posted back are only public data: an enrolment result (state version, credential id), an operation status,
    or a sealed reply id.
  - Requests from the app (for example "enrol this browser credential with these permissions") are shown to the user on
    the recovery surface, with the key fingerprint and the permissions, and confirmed there with user verification.
- **Accepted:** a compromised app origin can use what its credential was granted. That includes unlock, which exposes
  `S` (not `P`), and the orders it holds.

### 1.10 Custody

- keyd uses a `CustodyBackend` interface (`seal`, `unseal`, `sign`, `label`, `attest?`) with these backends:
  - `tpm2`: PolicyPCR, with an NV counter for the `/boot` projection;
  - `software`;
  - a `tee` placeholder that fails closed until implemented.
- The STK, boot key, box receive key, lease KEM and `K_boot` seeds go through it. Custody labels are carried in the
  `box-stk` binding and in the auth state's server entry.
- Device custody labels come from a **runtime probe**, never from the OS version:

| Probe result | Label |
|---|---|
| iOS SE `MLDSA65` available | `hardware` |
| Otherwise SE or Keystore wrap | `hardware-wrapped` |
| Browser, or browser with passkey PRF | `software` |
| Watch | per its probe |

- The admin's approval screen shows the label, and policy can set a minimum per permission. The default sets no
  minimum, so UX does not change.

## 2. Selected flows, one line each

| Review case | Used for |
|---|---|
| §4 case 2 | Phones, the watch, share credentials |
| §4 case 3 | Enrolled browsers: per-credential wrap to the browser's own `kemUnlock`, limited to the servers granted |
| §4 case 1 | Not selected: there is no measured boot (trace §1.5) |
| Account backup recipient | Restore and catch-up only, on trusted surfaces (admin phone, recovery surface) |

## 3. Work packages

> **R2 (2026-12-05):** the delta plan after the design re-review is §3.R2 below; it changes built packages and adds
> P46. The package descriptions here are R1's and are read together with §3.R2.

Conventions for every package:

- **Start:** branch from `release/0.5`. Read §0 (paste the CLEAN CUTOVER paragraph into the agent's brief), §1, the
  package, and the pq-suites sections it cites.
- **Finish:** push to `release/0.5` (rebase first, explicit paths, imperative subject, no Co-Authored-By).
- **Gates:** `npx tsc -b`, `npm run i18n`, `npm run parity`, and the touched vitest suites. Swift and Kotlin tests are
  written in the package and run in the next Mac pass (the Mac serializes heavy builds). Vectors are generated by one TS
  tool and checked in every port.
- **Bookkeeping:** each package deletes the legacy code it replaces (§5 names the owner of each item), updates
  `crypto-graph.json`, and marks its inventory rows.
- "AT-n" refers to the acceptance tests in §4.

### Phase A: specification and shared libraries

**P00. Spec freeze and Q01 packet (4 d).**
- **Scope:**
  - pq-suites §26-§35: credentials and the credential id, `auth-state/v1` and its transitions, checkpoints,
    `command/v1` with the full op table and payload schemas, the permissions vocabulary and the sensitive list,
    `disk-unlock-wrap/v1` and the boot share, `boot-reply/v3` (unlock and restore), lease v4, the account backup
    recipient v3, server-backup wraps, recovery record v4 and `recovery-replace`, `umk-rotate` and the migration record,
    QR pipe v3, the custody interface;
  - the refusal-code table (§1.4 plus each flow's);
  - `scripts/q01-vectors.mjs`, the skeleton every later package extends.
- **Output:** the spec plus a short Q01 re-review packet (what changed since the trace) to send before P02 freezes.
- **Closes:** review §3 (format definition), §5 (offline rule), §6 (states).

**P01. Credential primitives in every port (4 d).**
- **Scope:**
  - `packages/protocol/src/credential.ts` (id, canonical record, proof of possession, KEM confirmation, custody enum);
  - Rust `flagship-crypto::credential` (verify), Go `installer/unseal-helper/internal/credential` (verify);
  - Swift `FlagshipCore/Credential.swift` (generate, probe, sign), Kotlin `core/pq/Credential.kt`;
  - webapp `lib/credential.js` (generate with non-extractable at-rest wrap);
  - the runtime custody probes.
- **Vectors:** `test-vectors/credential/` (ids, PoP accept, PoP on wrong challenge, mixed halves refused, KEM
  confirmation).
- **Closes:** AT-6 (vector level), review §3 "check the actual capability at runtime".

**P02. Authorization-state chain and checkpoints (5 d).**
- **Scope:**
  - `packages/protocol/src/authState.ts`: encode, verify a hop, apply a transition, the genesis rule, the pending /
    cancel / effect state machine for `recovery-replace`, `umk-rotate`, checkpoints and the 24 h rule as a pure
    function of `(state, checkpoints, now)`;
  - verify-only ports in Rust (keyd, boot), Go (premount projection), Swift, Kotlin and the webapp.
- **Vectors:** `test-vectors/auth-state/` with refusals: rollback, fork, a signer without `admin`, a hop signed by a
  revoked admin, an early `recovery-replace`, cancel, competing replaces, an unknown version, a stale checkpoint.
- **Closes:** AT-10 and AT-11 (vector level).

**P03. Command v1 and the replay gate (4 d).**
- **Scope:**
  - `packages/protocol/src/command.ts` (all ports: sign in Swift, Kotlin and the webapp; verify in TS and Rust);
  - `packages/server-daemon/src/commandGate.ts`: refusal order as in §1.4; per-op-family nonce stores under
    `durableFile`, burned before execution and fail-closed; op-id dedupe; `trustedNow` windows;
  - the same gate for `.com` (`packages/control-plane/src/commandGate.ts`).
- **Vectors:** `test-vectors/command-v1/` (missing half, mixed credentials, replay, wrong server, stale version,
  expired, unknown op).
- **Tests:** concurrency (two identical submissions run once; a crash between burn and execute leaves the nonce burned).
- **Closes:** AT-5, AT-6, AT-7 (orders).

### Phase B: the two holders of the state

**P04. `.com` auth-state service (5 d).**
- **Scope:**
  - D1 migration: `auth_state` (chain rows), `auth_checkpoints`, `recovery_pending`, `unlock_wraps`;
  - routes `GET/POST /api/accounts/:id/auth-state`, `…/checkpoint`, `…/auth-state/head`;
  - verification on intake with P02;
  - `authorizeSensitiveComOp` replaced by `commandGate` against the chain;
  - read tokens minted only by a credential's command;
  - account creation takes a genesis state.
- **Deletes:** `pq-key-bindings` roles admin-root/account-irk/device; `/device-grants` and its D1 0138 companions;
  `/devices/admit`; the `selfAdded` member grant (§9 quick fix); IRK-signed endpoint claims for
  `/api/secret-requests`; `adminAuthorityGate.ts`.
- **Tests:** control-plane suites, a `.com` test that a forged state, a withheld-signature state and an IRK-signed
  request are refused.
- **Closes:** AT-12 (server side: a login session alone can enrol no one).

**P05. Box auth-state consumer (5 d).**
- **Scope:**
  - `packages/server-daemon/src/authState/`: fetch, verify from the recipe's genesis, persist the highest state, alert
    on a fork, keep checkpoints; the device book and the server set derived from it;
  - the `/boot` projection writer (STK-signed); the TPM NV counter binding in `bootPqTpm.ts`;
  - the `auth-state-stale` gate wired into P03;
  - the recipe carries `accountId` plus the genesis hash and the current head (builder and recipe schema).
- **Deletes:** `fileAdminRootPinStore`, `adminRootRotationConsumer`, `account-key-pin.json`, `postRecovery/rePairWatcher`,
  the device-grant book fetch, `adminAuthorityLocal.ts`.
- **Tests:** daemon tests for rollback across a restart (corrupt file → fail closed), a fork, an offline box past 24 h
  (routine continues, sensitive refused), a projection floor.
- **Closes:** AT-10, AT-11.

### Phase C: enrolment and PQ QR channels

**P06. QR pipe v3 and the enrolment protocol (5 d).**
- **Scope:**
  - `packages/protocol/src/qrPipeV3.ts`: the QR carries relay coordinates plus `SHA-256(displayer X-Wing pub)`; the
    scanner fetches the key, checks the commitment and encapsulates; a commit-then-reveal transcript; a 6-digit SAS from
    the X-Wing shared secret and the transcript (closes Q27); leg content AEAD under that secret;
  - enrolment messages: the new device's credential record + PoP + requested permissions → the approver's state-change
    draft, plus the purpose sub-roots and, **for admin phones only**, the UMK, sealed to the new credential's
    `kemBackup`;
  - libraries for the webapp, Swift and Kotlin.
- **Vectors:** `qr-pipe-v3`, `enrolment-v3` (commitment mismatch, substituted encapsulation → SAS mismatch, PoP on the
  wrong challenge).
- **Deletes:** `devicePairingPq.ts` v2, `pairingRelay.js` v2, `LivePairingRelayClient`'s v2, `LiveDevicePairingRelay`'s
  v2, legacy `wrappedAdminRoot` receive, `crossDevicePairing.js` bundle v2. **Moved (P06, 2026-12-04):** the v2 code is
  still the only thing behind every app's Add a device / Join flow, and v3 enrolment needs the credential and the
  auth-state chain those flows do not have yet, so each client deletes its v2 when it switches the flow: iOS in P07,
  Android in P08, the webapp in P14 (`devicePairingPq.ts` and its vectors go with the last of them). P06 ships the v3
  libraries and vectors in every port.
- **Closes:** review §6 "classical second-device channel", AT-12 (no silent enrolment).

**P07. iOS: credentials, enrolment, admin approval, checkpoints (5 d).**
- **Scope:**
  - generation and probe (`PqKeyStore` → per-device credential, SE `MLDSA65` on 26+);
  - account creation (genesis with the recovery authority from the native recovery setup);
  - Add a device / Join over P06; the approval screen (name, kind, key fingerprint, custody, permissions with a
    plain-language line each);
  - Trusted devices = the credential list (revoke, edit permissions); silent checkpoints in unlocked sessions;
  - the UMK only on admin phones.
- **Deletes (iOS):** IRK-derived device key for recovered phones, admin-root Keychain items and rotation UI, §25
  `ownerPqSigner`, `QuantumSafetyScreen` leave-strict and the rollout screens (custody display stays).
- **Tests:** `FlagshipMobileTests` for the approval and PoP; mock gym `GymEnrolV3Tests`.
- **UX:** same steps as today plus one confirm screen.

**P08. Android and Wear (library): the same as P07 (5 d).** Keystore-wrapped credentials, `AndroidVersionPolicy`
stand-ins kept, everything as in P07. Deletes the matching Kotlin code. Tests: `EnrolV3Test`, the emulator mock gym.

**P09. QR channels v3: voi.ci sign-in, call handoff, Remote ticket (4 d).**
- **Scope:**
  - `lib/voiciSignIn.js`, `lib/voiciCallHandoff.js`, `lib/companionDockStart.js`, iOS `VoiciSignInScreen.swift`,
    Android `QrSession.kt`;
  - box companion ticket redemption, all on P06;
  - the Remote ticket becomes a short-lived browser session bound to a command-signed ticket, minted by a phone
    credential with the classes the owner picked.
- **Vectors:** reuse `qr-pipe-v3` plus per-channel payload vectors.
- **Deletes:** `remote-ticket/v1`, the v1 `/qr-pipe` sealing.
- **Closes:** inventory B6, part of B-3.

**P10. Studio pairing v3 (3 d).**
- **Scope:** Mac (Swift), Windows (C#) and Linux Studio pair over P06. Studio holds **no** account authority: it
  receives admin-signed recipes only.
- **Deletes:** `builderPairing.ts` X25519, `env.builder-pairing -> key.irk`.
- **Tests:** shared `vm-core` pairing vectors on all three.
- **Closes:** B7, the rest of B-3.

### Phase D: the browser boundary

**P11. Recovery origin isolation and the passkey RP ID (4 d).**
- **Scope:**
  - `apps/recovery-static` (a new static Worker `flagship-recovery`, assets from `apps/web/public/recovery`);
  - `scripts/deploy-recovery-static.sh` with its own guard: main only, clean tree, signed manifest, a dedicated token
    variable; it refuses to run from the com or webapp pipelines, and they refuse to deploy it;
  - `serveRecovery` removed from `apps/com/src/route.ts`; a gym twin (`recovery.gym.`);
  - `apple-app-site-association` (webcredentials) and `assetlinks.json` served on the recovery host;
  - iOS `PlatformWebAuthnProvider` and Android `PasskeyRecoveryManager` use RP ID `recovery.<apex>`;
  - `recoveryPasskeyPolicy` accepts only `recovery.<apex>` and its Android origin.
- **Deletes:** the apex RP ID and origin, fixed-salt `flagship/recovery/v1` (iOS `Recovery.swift`,
  `RecoveryViewModel`, Android `Recovery.kt`, the `wipeRestart.ts` legacy branch).
- **Tests:** `scripts/recovery-deploy-guard.test.ts`; a `.com` test that an apex-origin assertion is refused.
- **Closes:** D1 "phone passkeys use the recovery RP ID", G18.

**P12. Recovery surface I: signup, escrow, key-surface admin credential (5 d).**
- **Scope** (`apps/web/public/recovery/*`):
  - signup: make the UMK, the recovery authority and the key-surface admin credential; write recovery record v4;
    genesis state;
  - enrol the first browser app credential from the public key pair the app origin sent (shown and confirmed);
  - key-surface admin actions: enrol, revoke, permissions, checkpoint, recovery change, the TOTP order;
  - the postMessage protocol (public results only, a pinned origin on both sides, schema-checked);
  - `.com` record v4 intake (D1 migration) and `rp3` bound to the transition digest.
- **Deletes:** record v3, `umk`, `adminRootSeed` and `adminRootWrapKey` in popup results,
  `recovery-admin-root-wrap/v1`, the webapp's `lib/adminKeyRecovery.js`.
- **Tests:** recovery-surface unit tests, Playwright of signup end to end in the gym.
- **Closes:** G17, D1 signup.

**P13. Recovery surface II: restore unlock, backup opening, keyfile, UMK rotation entry (5 d).**
- **Scope:**
  - restore unlock (§1.5.3): chain from the escrow anchor, server-set check, boot-request check, confirmation screen,
    reply v3 `restore`;
  - opening a server backup's account wrap and handing the content key only to a destination box over a sealed channel
    (the box's receive key, from the state), never to the app origin;
  - `.flagshipkey` export and import (moved from the webapp's `keyfile*.js`);
  - starting `umk-rotate` from a browser.
- **Tests:** a Playwright gym spec restoring a disk key to the server named in the request.
- **Closes:** AT-3 (browser half), D1 restore.

**P14. Webapp app-origin credential (5 d).**
- **Scope:**
  - generation, at-rest wrap (non-extractable AES-GCM in IndexedDB, plus an optional app-origin passkey PRF);
  - enrolment request via an admin phone (P06) or via the recovery surface (P12);
  - every order signed as `command/v1` (`lib/pqSign.js` → `lib/command.js`), with permission-aware UI (actions the
    credential lacks show "Needs approval on an admin device" and open the recovery surface or a phone request);
  - unlock answers (P20 lands the crypto);
  - lock and PIN keep wrapping the credential, not the UMK.
- **Deletes:** `keystore.js` `wrappedUmk`, the UMK in `pinLock.js`, `state.js` `unlockSession` UMK,
  `openAccount.js` UMK paths, `accountIrkPq.js`, `adminRootRotation.js`, `adminRootTransfer.js`,
  `keyfileImportTakeover.js`.
- **Closes:** G11, G12 (browser), AT-2 (with P17).

**P15. Purpose sub-roots replace UMK uses on member devices and browsers (5 d).**
- **Scope:**
  - `packages/protocol/src/subRoots.ts` (visitor root → `deriveAppAccountId` unchanged downstream; directory and
    household key; thread-seed root; Vault sub-key; vectors);
  - delivery at enrolment (P06) and on change;
  - ported in the webapp (`serviceInvite.js`, `serverShare.js`, `vault.js`, voi.ci) and in iOS/Android
    `Keystore`/`ServerKeys`/`InviteOwnerBook`/`IdentityRollover`;
  - SWK, PBK and peer restore stay admin-phone or recovery-surface only.
- **Tests:** per-app ids identical to before for the same UMK (vector), a member phone that holds no UMK
  (`Keystore` assertion), the webapp with no UMK anywhere (static scan test like `release-clean-sources`).
- **Closes:** the cutover rule "only admin phones and the recovery surface hold the UMK".

**P16. Compromised-origin adversarial suite (3 d).**
- **Scope:**
  - `apps/web/e2e/gym/gym-compromised-origin.spec.ts`: inject script into the app origin with an enrolled browser
    credential;
  - assert it **can** unlock a granted server and send granted orders;
  - assert it **cannot**: get a PRF output or the escrow (the recovery RP ID is unreachable, and the recovery surface
    posts nothing secret); enrol an admin without the user's confirmation on the recovery surface or a phone; make a
    restore seal to a server outside the state or a boot request not signed by that server's boot key; or use an
    ungranted permission.
- **Closes:** AT-12, the D1 test.

### Phase E: unlock v3

**P17. keyd unlock wraps, boot share, installer wraps (5 d).**
- **Scope:**
  - TS keyd and Rust keyd keep `P` (encrypted root), make and rotate `K_boot` (custody backend), and deposit
    `disk-unlock-wrap/v1` for each unlock credential of the verified state (`POST /api/server/:id/unlock-wraps`, P04's
    table);
  - wraps are deleted and `K_boot` rotated on revocation;
  - `install-helper.ts` makes `K_boot`, the first wraps from the recipe's state, and the account backup copy (P23);
  - the appliance specializer does the same.
- **Vectors:** `disk-unlock-wrap`.
- **Tests:** keyd TS/Rust differential, a revocation drops the wrap and rotates the shares.
- **Closes:** AT-8 (a recipient substituted by the relay is not in the state), AT-10.

**P18. Premount, Go helper, Rust boot: reply v3, lease v4, restore (5 d).**
- **Scope:**
  - `unlockPremount.ts` generator; Go `unseal` (`OpenBootReplyV3`, `OpenLeaseV4`, projection and floor, NV counter
    read, XOR combine); `rust/crates/flagship-boot` mirror;
  - `.com` `handlePostRequest` verifies the hybrid request (drops the v1 gate).
- **Vectors:** `boot-unlock-v3` (wrong signer, revoked, below floor, wrong nonce, ciphertext swap, replay after
  consume, restore without `restore-unlock`).
- **Deletes:** v1 `secret-request/v1` signature and `Flagship-Boot-v1` header, `boot-reply/v2`, lease v2/v3,
  `BoxAcceptsVersion` compat, `flagship-owner-pq.pub`, `flagship-unlock-policy` compat mode, boot-key-binding v1,
  STK-only boot paths.
- **Tests:** Go and `cargo test -p flagship-boot`, the TS premount test, unseal-crosscheck.
- **Closes:** AT-1 (vector), AT-7 (unlock), AT-11 (projection).

**P19. Client unlock v3: TS library and iOS (4 d).**
- **Scope:** `packages/protocol/src/bootUnlockV3.ts`; iOS `SecretRequestCoordinator` (verify under the state's STK,
  fetch its own wrap, reply v3, lease v4, show the verified server); rewrite the listed `SecretRequestCoordinatorTests`
  on v3 material.
- **Deletes:** `DiskDeposit` in the routine path, `deriveAccountKemSeed`, the §25 owner signer, `ServerKeyPins` trust on
  first use (the pin now comes from the state).
- **Closes:** AT-1 (iOS).

**P20. Client unlock v3: Android and webapp (4 d).** The same in Kotlin (`SecretRequestCoordinator.kt`,
`core/pq/BootUnlockV3.kt`) and the webapp (`lib/bootUnlockV3.js`, `lib/leases.js` v4). Deletes `lib/bootApproval.js`
`readDiskKey`, `lib/diskDeposit.js` routine opening, `lib/bootUnlockV2.js`. Closes AT-1 (Android) and AT-2 with P14.

**P21. Watch credentials and phone-locked start-up approval (5 d).**
- **Scope:**
  - watchOS (CFlagshipPQ, SE probe) and Wear OS (BouncyCastle, Keystore) generate their own credential;
  - the phone enrols it over the watch link with PoP;
  - the watch fetches the request itself or through the phone's relay, works with the phone locked, keeps the wrist and
    unlock checks, opens its own wrap and signs reply v3.
- **Deletes:** `watch-boot-delegate/v1`, the watch X25519 key and copy, `PUT /api/boot/watch-key` (and its D1 0110
  table, dropped in P41), `WatchBootKeyFlows`, `WatchBootApprover` v1.
- **Tests:** watch vectors in Swift and Kotlin, mock gym; device run in P44.
- **Closes:** Q-B1-4, OT-4.

**P22. Co-manager share credential (4 d).**
- **Scope:**
  - share acceptance carries a per-share credential (P01) from the co-manager's admin device;
  - the owner's admin adds it to the state with `unlock:<server>` when start-up is shared, plus the co-manage classes;
  - the share push uses the credential;
  - the co-manager's unlock runs P19 or P20.
- **Deletes:** the share member key X25519 boot copy, `server-share-accept-admin/v1`'s IRK form.
- **Vectors:** `share-credential`.
- **Closes:** B-12b, inventory D11 and E1.

### Phase F: backups, recovery, rotation

**P23. Account backup recipient v3 and the disk-key backup (4 d).**
- **Scope:**
  - `packages/protocol/src/accountBackupRecipient.ts` (review §2 exact, envelope fields as in §1.6);
  - the recipient in the state (P02);
  - install-helper and keyd keyslot changes seal `P` to it;
  - `.com` stores one copy per server;
  - the cross-client vector with a public dummy UMK in TS, the recovery surface, Swift, Kotlin and Rust keyd (circl KAT
    run recorded for Go).
- **Deletes:** `account-kem/v1` and D1 0182's binding route, the classical deposit form, `migrateBy`,
  `deposit-classical-expired`, `POST …/sealed-luks-key/hybrid`, the X25519 deposit readers.
- **Tests:** a clean-second-device restore in the gym (P43).
- **Closes:** review §2, G1-G4, AT-9 (wrong server: the AAD binds the server id).

**P24. Server-backup wraps per device and restore permission (5 d).**
- **Scope:**
  - box archive code: a random content key per backup; wraps to the account recipient and the `backup-open` holders'
    `kemBackup` from the verified state; a new `.flagship` format version, with old ones refused (`unsupported-version`);
  - `restore-to` checked by command on the destination;
  - clients (webapp, iOS, Android) open with their `kemBackup`; the "Import a backup" flow asks a member for nothing new;
  - the admin's permission editor gains "Can open this server's backups" and "Can restore onto this server".
- **Deletes:** `deriveServerArchiveKey`, the archive-key pool `server-archive-keys/v1` (`archiveKeys.ts`, `BackupOrders.kt`,
  `ScheduledBackups.swift` pre-mint), account slot v2.
- **Vectors:** `server-backup-v3`.
- **Closes:** D3, OT-2.

**P25. Recovery authority, record v4, `recovery-replace` on box and `.com` (5 d).**
- **Scope:**
  - the box's pending, delay, cancel and competition logic (P02 state machine, persisted, `trustedNow`); `.com`'s
    mirror; pushes and Activity;
  - restore-unlock by the recovery authority;
  - `rp3`.
- **Deletes:** `rePair.ts` (initiate, veto, alerts), `rePairAlerts.ts`, protocol and control-plane `adminRootRecovery.ts`,
  `recoveryProof.ts` `rp2`, the recovery-record v3 legacy rows (D1 0183's unsigned rows), `wipeRestart.ts` paths that
  rebuild an account from the IRK.
- **Tests:** daemon and control-plane state-machine tests (early, cancelled, competing, after a restart mid-delay); a
  gym group with a shortened delay.
- **Closes:** G15, G16 (documented), D4, OT-3, review §5 total loss.

**P26. Native recovery flows: iOS and Android (5 d).** Record v4 setup and fetch at the recovery RP ID; the
`recovery-replace` request; the 72 h waiting screen with cancel on surviving devices; restore-unlock from a phone; the
new recovery authority on every passphrase or passkey change. Deletes the old re-pair UI, the admin-root recovery UI,
and the Keychain wrap key kept for the 3-day wait. Tests: the listed `Recovery*` suites rewritten.

**P27. UMK rotation, migration record, disk exposure, re-encryption (5 d).**
- **Scope:**
  - `umk-rotate` on admin phones and the recovery surface;
  - the per-server migration record (box `umkMigration.json` plus `.com` mirror) and a resumable driver;
  - keyslot change through keyd;
  - the `exposed` status (box, `/pods`, all three apps, Activity);
  - optional online `cryptsetup reencrypt` with progress (the broker admits exactly one constrained command);
  - a report listing which disks need rekeying and which need re-encryption.
- **Tests:** an interrupted rotation resumed after a box restart and after a client restart; `exposed` clears only after
  both steps.
- **Closes:** AT-4, review §5 root compromise, OT-8.

**P28. Revocation flows and their acceptance (3 d).**
- **Scope:**
  - revoke from every client, including a browser revoking itself; key-surface revoke;
  - admin-phone revocation offers rotation (O-1);
  - a revoked credential's commands refused at `.com` and the box after the next state; its unlock refused by the
    premount; `.com` stops serving its wrap.
- **Tests:** AT-10 end to end in the gym, OT-7.

### Phase G: every owner order on command v1

**P29. Box orders I: lifecycle (5 d).**
- **Scope:** update, server order, decommission, self-delete, migrate, restore, phone orders, debug grant, rescue
  orders, through `commandGate`.
- **Fixes:** burn the decommission nonce; age limits on self-delete and phone orders; a failed update-nonce mark fails
  closed; the server order cannot reset after file loss (the floor is kept with the state); `trustedNow` everywhere.
- **Deletes:** `orders.ts` ±5 min window, per-order canonical forms, `pqKeyIds` (the server set lives in the state).

**P30. Box orders II: apps, access, members, and removing every non-command authority (5 d).**
- **Scope:** access mode, ranks, member add (admin only: the §9 quick fix), env/install/uninstall (`order:apps` + PQ:
  the §9 quick fix), API keys, egress and access lists, app copy, database writes, SWK/CGK delivery signatures, share
  and co-manager orders, chat approvals, GPU approvals.
- **Deletes:** `servicePlatform.ts verifyHostAuthority`, `pqAuthority.ts` `TransportAuthority.browser` and `carriedBy`,
  `pqStrictGuard`'s browser pass, `browser-without-pq-authentication`, IRK authority anywhere on the box.
- **Closes:** B-4 (box), B-5, G8, G20.

**P31. iOS order builders on command v1 (4 d).** Every `*Order` builder → `Command`. Rank, env, install and debug
screens follow the permission UI. Tests: the order suites on vectors.

**P32. Android order builders on command v1 (4 d).** The same in Kotlin.

**P33. `.com` operations on command v1 (4 d).**
- **Scope:** read token, server create (replaces `auth-code-admin/v1`), RCK registration, lock clear, invites
  (`service-invite*`), invite withdraw, voi.ci names, recovery TOTP order, assurance connector scope, org seat actions
  that today accept the IRK.
- **Closes:** B-4 (`.com`), G9.

**P45. Org seats as per-device credentials (4 d; owner decision O-10).**
- **Scope:**
  - org seat keys (`orgKeyRing.ts` seat KEM seed, `orgAuthority.ts` seat member Ed25519 + ML-DSA seeds) stop being
    derived from the UMK: each device that acts for an org seat uses its own credential (P01), enrolled into the org
    by an org admin's command, with the org-scoped permissions the seat needs;
  - the org's KEM recipient wraps per seat credential (`kemBackup`), like D3's backup wraps;
  - org seat operations move onto `command/v1` (pq-suites §29.5 rows added by amendment), verified by `.com`'s gate.
- **Deletes:** the UMK-derived seat seeds and the IRK paths in `orgAuthority.ts`; the org read token's seat-key mint
  becomes a credential command.
- **Tests:** control-plane org suites on credentials; vectors in the `command-v1` set for the new ops.
- **Depends on:** P03, P33.

### Phase H: the rest of the inventory

**P34. B-13: tunnel hello, RCK, relay mesh, relay feed, DNS broker (5 d).** A hybrid tunnel hello under the `box-stk`
binding, verified by the Rust relay; RCK records signed by a credential with `admin`; relay mesh links and the feed seal
on X-Wing with hybrid relay blessings; DNS broker requests by command (box: STK hybrid). Closes D13, D14, D15.

**P35. B-14: OHTTP with an X-Wing HPKE KEM (4 d).** The gateway (`ohttpGateway.ts`), TS client, Go helper (`ohttp.go`),
Swift and Kotlin; key config versioned; an X25519 config refused. Vectors `ohttp-v2`. Closes D17. The OHTTP failure
rule is unchanged (it never blocks an unlock).

**P36. B-17 and B-19: box-to-box (3 d).** Peer-backup mail on X-Wing (`peerBackupMail.ts`); `ecdhCurve` hybrid-only for
Flagship peers (tunnel, sibling, sync, app copy, LAN direct); app-sync hello hybrid. Closes E3, E5, E7.

**P37. B-8, the rights cutover and B-9 (4 d).** `key.ca-hot` artifacts (account-key attestation → replaced by the
auth state where it served share accept; service and relay blessing; directory attestations) through
`verifyCaHybridArtifact`; delete plan attestation v1, the org plan attestation and the six v1 fallbacks listed in
RESUME §10; D1 backup to an age hybrid recipient (verify age ≥ 1.3 on the runner; the owner makes the key). Closes D4,
D5, A11.

**P38. B-6 and B-7: visitor keys and voi.ci (5 d).** Per-app visitor keys gain an ML-DSA half derived from the visitor
root (per-app derivation unchanged, unlinkable); box sign-in verification hybrid; voi.ci page index, piece uploads and
thread statements signed by a credential (command or a hybrid page signature), verified in the browser by the vendored
`pq-verify.js`. Closes C4 (member part), C5, C6.

**P39. B-15, B-16 and B-18: push, adapters, Vault control (5 d).** Push inner seal on X-Wing (fits the 4 KB APNs
payload; vectors); adapter and publisher signatures hybrid (the marketplace is on in 0.5, so it cannot be WITHHELD);
Vault owner and writer keys become a credential (owner) and a separate keyd-held hybrid key (writer), verified by `.com`.
The writer stays independent of the STK to preserve Vault unlinkability (owner, 2026-12-06). Closes D18
(inner), D23, E4.

**P40. keyd TPM seed sealing and the custody interface (4 d).** §1.10 in TS keyd and Rust keyd; custody labels in the
`box-stk` binding and in the state's server entry; resealing after an approved boot; the `tee` placeholder fails
closed. Tests: tpm2 against swtpm in CI; the software fallback labelled.

**P41. Native leftovers: B-10, B2 on iOS 26 (3 d).** Stop syncing the wrapped UMK (iCloud Keychain
`kSecAttrSynchronizable`, `BlockStoreUmkStore.kt`; O-4); on iOS 26+ wrap with SE ML-KEM after a runtime probe (EXC-2
stays for 18-25); remove the leave-strict dialogs and the `turnOff` view-model code; native strings through i18n.
Closes B3, B2 (iOS 26).

### Phase I: closing

**P42. Reprovisioning: demo, gym, review account (4 d).**
- **Scope:**
  - `scripts/sample-user.mjs` and `/api/dev/sample-user/*` create accounts on the new genesis (a provisioner credential
    and a demo recovery authority held by the Worker, demo only);
  - the gym helpers (`tools/live-e2e/lib/*`) on credentials and commands;
  - `DEMO_IRK_KEK` retired;
  - a runbook step: recreate `playstore-test-0725` on the new protocol **after** the 0.5 deploy and **before** the next
    store review. Never touch it live before then.
  - If the owner chooses O-2's claim route, the one-time re-genesis claim goes here too (2 d of the 4).

**P43. Legacy deletion sweep and graph sign-off (4 d).**
- **Scope:**
  - everything in §5 not deleted by its owning package;
  - a forward D1 migration dropping the dead tables and columns;
  - `crypto-graph.json` with no compatibility edges;
  - `crypto-graph-check --check-evidence` at 0 reachable strict targets, apart from the evidenced EXC rows;
  - assurance policy reduced to the connector scope (strict everywhere else, no rollout states).

**P44. Acceptance: vectors in every port, gym and devices (5 d plus device time).**
- **Scope:**
  - one runner (`npm run q01-acceptance`) checks every `test-vectors/*` package from P01-P39 in TS, Rust, Go, the
    browser, Swift and Kotlin;
  - gym group `q01` (AT-1, AT-2, AT-3, AT-4, AT-10, AT-11, OT-2, OT-3, OT-7, OT-8);
  - physical runs: iPhone on iOS 26 and on 18-25, Android 10 and 14, Apple Watch, a Wear OS watch, a TPM metal box,
    Studio on Mac and Windows;
  - receipts in RESUME §10.

### Dependencies

```
P00 → P01 → P02 → P03
P02 → P04, P05
P03 → P29, P30, P33
P01 → P06 → P07, P08, P09, P10
P04 + P05 → P17 → P18 → P19, P20, P21, P22
P11 → P12 → P13
P06 + P12 → P14 → P16
P06 → P15
P02 + P17 → P23 → P24
P12 + P05 → P25 → P26, P27
P05 + P17 → P28
P29 + P30 → P31, P32
P03 + P33 → P45
Independent once P03 is in: P34-P41
All → P42 → P43 → P44
```

**Critical path:** P00 → P01 → P02 → P05 → P17 → P18 → P19/P20 → P44, about 37 engineer-days serially. With three or
four agents in parallel (the Mac serializes native builds) the calendar time is about 9-11 weeks.

### Total estimate

| Phase | Packages | Days |
|---|---|---|
| A, spec and libraries | P00-P03 | 17 |
| B, state holders | P04-P05 | 10 |
| C, enrolment and QR | P06-P10 | 22 |
| D, browser boundary | P11-P16 | 27 |
| E, unlock v3 | P17-P22 | 27 |
| F, backups, recovery, rotation | P23-P28 | 27 |
| G, command v1 everywhere | P29-P33, P45 | 26 |
| H, rest of the inventory | P34-P41 | 33 |
| I, closing | P42-P44 | 13 |
| **Total** | **46 packages** | **about 202 engineer-days** (range 179-224), plus device time |

This is larger than the trace's 85 days plus the inventory's 55-75 (140-160 in all). There are three reasons:
- the separate key-surface admin credential and recovery-origin Worker (D1);
- per-device backup wraps (D3);
- the per-client split.

The cutover saves roughly 15-20 days of migration, dual-reading and backfill work the trace had counted.

### 3.R2 Delta plan after the 2026-12-05 re-review (spec R2)

The re-review ([q01-rereview-2026-12-05.md](q01-rereview-2026-12-05.md)) and the owner's decisions of the same day
produced pq-suites §26-§35 **R2** (index in pq-suites §26.0; answers in the
[packet](q01-rereview-packet.md)). R2 is open to the reviewer, so rework that touches the authorization, enrolment,
boot or recovery wire formats should land as libraries and vectors first and be wired into flows only after the
reviewer's next answer. Every package below keeps the conventions at the top of §3 (and the CLEAN CUTOVER paragraph).
Agents add user strings by hand to `i18n/<surface>/*.json`: **`node scripts/i18n-pwa.mjs extract` rewrites sources**
and must not be run as a way to add strings.

**What changed in the design, in one line each** (what the packages below implement): `.com` head receipts give the
hard 24 h freshness bound and checkpoints, the checkpoint key and `checkpoint` go; `uv` goes, custody is disclosure
only; recovery factors are per admin person (`people[]`), one admin person's factors start a recovery (72 h, a
per-person delta), any admin person's factors cancel it, a cancel deletes the initiating passkey, an admin device sets
its own person's factors at once; the effective head is the only usable authority; 32-byte credential ids; every op has
an `opId` reserved with its nonce, and an F (freshness) class; boot binds the exact projection, per-entry expiry, a
lease verifier, request claim; a box-signed disk-backup manifest; a secret-by-permission matrix with `use:*`; staged
rotation with per-person UMK seals.

#### Built packages: rework

| Package (built against R1) | Rework (new id) | Days |
|---|---|---|
| P01 credentials | **P01R:** `credId`/`signerKeyId` 32 bytes in all six ports and the vectors; delete `checkpointKey`, `popCheckpoint` and `uv`; `kemUnlockPub ≠ kemBackupPub`; KEM confirmation binds the ciphertext digests and the 32-byte id; malformed-signature codes (§26.2); duplicate-member-safe JSON parsing (§26.8) | 2.5 |
| P02 auth state | **P02R:** `people[]` and `credentials[].person`, per-person `recovery` sets (escrow KEM key, `escrowDigest`); transitions per §28.3 R2 (`change` sets only the signer's own person's factors; `recovery-replace` as a per-person delta with effect entries; `recovery-retire`); `effectiveHead`; historical validation at `issuedAt`; deterministic record delivery; caps; delete checkpoints and `freshness`; `recoveryStep` rewritten (factor cancels, receipt by deadline, no retry, box elapsed wait, history); ports Rust, Go (projection), Swift, Kotlin, webapp; vectors regenerated | 6 |
| P03 command v1 | **P03R:** `opId` on every op with intent time, `opBinding`, nonce and op reserved in one write, `op-conflict`, `op-expired`, `not-started`/`unknown`/reconcile; the F column as data (payload-conditional rows) read by `isSensitive(op, payload)`; remove `recovery.cancel`; add `server.disk-backup-verified`, `wallet.reissue`; shares may read their own wrap; `server.restore.keyEnvelopeDigest`; `app.copy` source check; delete `commandStandIn.ts`; ports and vectors | 3.5 |
| P04 `.com` service | **P04R:** receipt key secret and certificate, receipts on every head read, `GET …/head-receipt`, decisions and `recovery_history` (D1 migration); per-person records, `rp3` as a per-person single-use grant, `POST /api/recovery/cancel` with the factor proof, atomic cancel + retire + passkey deletion, the delta effect computing `S'`; compare-and-set `409 auth-state-conflict`; `±SKEW` intake on every hop; delete the checkpoint routes and table | 5 |
| P05 box holder | **P05R:** receipts and `freshness` on the effective head, receipt-only adoption, cross-check and equivocation proofs (heartbeat, gossip), the elapsed clock (TPM clock, persisted accumulator), conservative reboot rule, effect entries with the box's own wait, history file; projection with `expiresAt`, `unlockMode`, `recoveryAuthorities`, `projHash` (keyd TS + Rust) | 4 |
| P06 QR pipe v3 + enrolment v3 | **P06R:** one `flagship/enrol-secret/v1` seal per secret per §34.5, a receipt instead of the checkpoint, 32-byte sender id, SAS session rules (one attempt, both devices, 10 min, new QR after interruption, counter overflow), the >256-hop rule; ports and vectors. **Done (2026-12-05)**, with the approver's signed delivery statement (§31.5) and the SRK; P03R follow-ups (payload servers in the head, `server.op-ack`/`com.op-ack`) in the same branch | 2.5 |
| P11 recovery Worker | **P11R:** the per-object privilege boundary (§32.5): a per-Worker role for the recovery identity, `recovery.` as a Custom Domain of `flagship-recovery`, no route or DNS write for the `.com`/webapp identities, `scripts/recovery-boundary-check.mjs` run live and recorded | 1.5 |
| P12 recovery surface I | **P12R:** record v4 per person (`personId` in salt, wrap info, AAD; escrow KEM seed; no UMK in the plaintext) and the UMK seal (`flagship/escrow-umk/v1`) in TS, the surface, Swift, Kotlin; signup shape (first person, `escrowDigest`, `umkSeal`, no checkpoint, receipt back); the seven-step exchange with `txId` and the ceiling on every request; device-local key-surface rules; "set my recovery" (immediate) and "Check my recovery" on the surface. **Done (2026-12-05)**: record v4 per person + UMK seal (TS, surface, Swift, Kotlin), the §32.1 anchor fix, D1 0188 staged/active records with `.com` activation and cancel deletion, the gated per-person download, the ceiling and `txId`, check and set on the surface | 3 |
| P14 part 1 (webapp credential) | **P14 part 2 additions:** drop the stored checkpoint in `browserSession.js`/`state.js` (keep the newest receipt instead); `opId` from the shared library; `use:*` defaults for a new browser (`use:apps`, `use:directory`, `wallet`); permission-aware UI per F class | 1 |
| P17 (branch `0.5/q01-p17`, not merged) | **P17 finish:** wraps also for `lease:<sid>` holders; 32-byte `credId` in the wrap context; rebase onto P01R/P02R; keep its accepted decisions (below) | 1 |
| | **Rework of built packages** | **30** |

#### Pending packages: changes

| Package | Change | +Days |
|---|---|---|
| P13 recovery surface II | the two separate actions (§30.6), the clean-device order (§32.7), effective-head inputs, manifest verification on restore | +1 |
| P15 sub-roots | the secret-by-permission matrix, `use:*`, per-secret seals | +1 |
| P16 compromised origin | unlock-only browser test, ceiling on every message type, txId binding | +1 |
| P18 premount | exact agreement (`projection-mismatch`), `bootNow` with CA time in the initramfs, per-entry expiry, the lease verifier with durable counters (TPM per-lease NV), request claim, 6 h expiry and cleanup | +2.5 |
| P19, P20 client unlock | the newer-client-older-box rule, receipts for restore | +0.5 each |
| P22 share credential | own-wrap reads, source access on copies | +0.5 |
| P23 account backup v3 | the box-signed manifest, `keyslotGen`, `pCommit`, `--test-passphrase`, the withheld-evidence behaviour, `server.disk-backup-verified` | +2 |
| P24 server backups | restore binding (envelope context, `keyEnvelopeDigest`), credential wraps only under a fresh receipt | +1 |
| P25 recovery on box and `.com` | per-person factors end to end, factor-proved cancel, decisions and history, the delta effect, the box's elapsed wait, the 24 h reminder push, its own rp3 secret | +3 |
| P26 native recovery | per-person factor setup and immediate replace on phones, "Check my recovery", cancel with factors on a phone, the honest-consequence strings, multi-admin notices | +2 |
| P27 rotation | staged per-server journal against the real system, UMK delivery to admin phones, per-person UMK seals, archive checkpoints and exposure, visitor rebind, wallet reseal, resume after the initiator is lost | +3 |
| P28 revocation | what-was-delivered listing, `wallet.reissue` | +1 |
| P29, P30 box orders | F class and `opId` reconciliation per op | +0.5 each |
| P31, P32 native order builders | `opId` per intent, F-class UI | +0.5 each |
| P33 `.com` ops | `opId` and the F column for its rows | +0.5 |
| P42 reprovisioning | the gym's receipt key and fixture CA, per-person demo factors | +1 |
| P44 acceptance | the reviewer's evidence table (packet §6) as gym groups and device runs | +2 |
| | **Changes to pending packages** | **+24.5** |

#### New package

**P46. Head receipts and equivocation detection (4 d).** `packages/protocol/src/headReceipt.ts` (receipt, receipt-key
certificate, decision, `freshness`, `crossCheck`) with ports in Rust, Go (boot time only), Swift, Kotlin and the webapp;
vectors `head-receipt`; `scripts/head-receipt-key.mjs` (makes the key, prints the certificate statement for the cold CA
YubiKey, never run without the owner); the apps attach their newest receipt to every command and compare receipts across
their devices; the transparency inbox route on `.com`. Depends on P02R. P04R and P05R integrate it.

(The veto-passkey package proposed during the revision is dropped: the owner chose factor-proved cancels.)

**P47. Server join (added 2026-12-05; BUILT with the reserved slot, 2026-12-05, RESUME §10; pq-suites §28.12).**
The description below records the earlier stop. Left: `server.migrate` (next: sign it once the new server joined, with
the migrate flow's own create), the browser create through one recovery-window passkey step (after P34, signing the same
slot `change`), `tools/live-e2e` groups still on old order forms, and a live gym run.

**P47 history (partly built, blocked on decisions).** How a `servers` entry enters the
authorization state. P29b found that nothing builds that hop, so a box refuses every command.

*Built:* `serverJoinChange` (`packages/protocol/src/serverJoin.ts`): the next `servers` and `credentials` of the admin's
`change`. Another key for a known domain is refused unless the owner replaced the server; the replaced id leaves every
grant; the signer of an unattended server gets `lease:<serverId>`. The box now takes a serverId from the head only when
that entry names its own STK (and keyd's ML-DSA key): an entry with substituted keys runs nothing on it.

*The join alone does not make orders work.* Found in the code on `release/0.5` (none run live):

1. iOS and Android account creation is refused: `.com`'s bootstrap requires an `authState` genesis (P04) and neither
   app sends one. No package owns the native genesis.
2. An account made on the recovery surface has no IRK (`noAccountKeyMarker`), so it cannot create a server:
   `auth-code/issue`, RCK registration and the tunnel's RootEntitlement all verify the IRK (P33, P34), and the
   webapp's create view stops at "Unlock the webapp first".
3. No client writes `accountId`, `genesisHash`, `headVersion`, `headHash` into a recipe (P10/P33). A box without them
   runs no state holder.
4. The same gap makes the encrypted install fail: `seal-disk-backup` throws without the pin and the bootstrap exits
   (P23 shipped ahead of the recipe change).
5. Demo and gym accounts have no genesis (P42; the gym fleet still claims names with `/api/username/claim`).

*Open design point: when the admin signs.* The entry holds keys the box makes at install, so no hop can be signed in
the create flow itself. Signing later means: a browser-only owner opens the recovery window a second time after the
box comes up, and an auto-unlock server (no approval screen) needs a signature the owner did not ask for. Both change
UX. Options:

- **A (recommended): pre-authorised slot.** The create flow's existing admin signature adds `{domain, enrolment key}`
  to the state (a one-time hybrid key whose seed travels in the recipe, like today's enrolment secret). The box signs
  its own entry with it; every holder verifies that without another admin action, and `.com` cannot substitute keys.
  A stolen unused recipe could fill the slot, as it can register the box today; the six-digit code stays the check.
  Needs a state-format change (reviewer).
- **B: the admin signs after install** with the hop built today. The box publishes `server-join/v1` (its entry, STK
  hybrid signature, and an HMAC over the whole entry under the recipe's enrolment secret: `enrollment-proof/v1` covers
  only the Ed25519 STK). The admin device checks the HMAC (creating device) or its existing pin, else first sight with
  the code. On the code path the ML-DSA key rests on a classical anchor (the code hashes the Ed25519 key only); derive
  the code from `serverId` to close it.

Order once decided: native genesis, recipe pin and IRK-free server creation (parts of P10/P33/P34), then the join in
the box, `.com`, every client, the demo provisioner and the gym. `server.migrate` stays unbuilt until then.

**P48. Release blockers on the create path (added 2026-12-05; 1 and 3 built, 2 stopped for a decision, 4 left).**

1. *Native genesis: built* (iOS, Android). A phone founds the account with its own credential, a random sub-root key
   and a genesis with no recovery factors (pq-suites §28.3 [P48]; reviewer to see). Native factor setup stays P26.
2. *Server creation for web-signup accounts: not built, owner decision needed.* It is more than three IRK checks. The
   webapp's create view derives from the UMK, which a browser never holds (§34.5): the IRK that signs the AuthCode, the
   recipe, the pairing order, the offline-secrets commitment and the debug grant; the box SWK; the disk-key and CGK
   deposits. The box takes that IRK as its root (config, registration, RootEntitlement at the relay, orders). And a
   browser never holds `admin` (D1), so `com.server-create`, `com.rck-register` and the pin need the recovery window or
   an admin phone: a visible change to the create flow. Parts of P10, P19, P24, P29-P34. Choices: (a) a web-signup
   account creates servers from an admin phone only (add one through the recovery window), the webapp says so;
   (b) build browser creation with the recovery window signing the reservation at create (one more window and passkey
   prompt) after P34 and the join.
3. *Recipe account pin: built.* `authPin` (`flagship/recipe-auth-pin/v1`, pq-suites §31.6 [P48]), signed by the
   creating phone; engine, install blob, bootstrap config and `seal-disk-backup` check. The webapp signs none (item 2).
   The demo cloud-init has none until item 4.
4. *Demo and gym genesis: built with the server join (2026-12-05).* Was: not built. `.com`'s demo provisioner must make a genesis (a KEK-derived admin credential and
   UMK), bind it in the auth-state store, put `accountId`/`authGenesisHash` in the cloud-init `config.json` and sign an
   `authPin` into the demo install blob; the gym fleet must stop using `/api/username/claim` alone. It only pays off
   with the join (nothing else lets a gym box take an order). Never touch `playstore-test-0725` live.

For the reserved slot (owner, RESUME §7): `authPin`'s signature covers every member but `sig`, so the slot
`{ domain, enrolment key, expiry }` is one more signed member; the creating phone already signs with its admin
credential at create time. Revocation of the creating credential already refuses the pin.

#### Order and totals

```
P01R → P02R, P03R (parallel) → P46 → P04R, P05R, P06R (parallel)
P01R → P17 finish → P18 …;   P02R + P04R → P12R → P13, P25;   P04R + P46 → P14 part 2
P23 restarts on P02R + P17 (manifest and keyslotGen need the people model only for the recipient)
```

| | Days |
|---|---|
| Plan total before R2 | about 202 |
| Rework of built packages | +30 |
| Changes to pending packages | +24.5 |
| New package P46 | +4 |
| **Plan total after R2** | **about 260** (range 235-290), plus device time |
| Left to do (was about 150) | **about 209** |

#### Resume briefs for the paused jobs

Each brief is complete on its own; paste it into the job's session together with the CLEAN CUTOVER paragraph.

**P14 (local, Mac): webapp app-origin credential, part 2.** Base: `release/0.5` at or after the R2 commits
(`git log --grep "pq-suites §26-§35 after the Q01"`). Part 1 is `f8859ee7c` (journal entry "Q01 P14 part 1"). Do now,
independent of the reworked wire formats: permission-aware UI by F class (§29.5: an `F` action without a fresh receipt
shows "Waiting for the latest account state" and retries; an action outside the credential's permissions keeps "Needs
approval on an admin device"); `use:*` defaults for the first browser (`use:apps`, `use:directory`, `wallet`, §34.5);
replace the stored `checkpoint` in `browserSession.js` and `state.js` with "the newest verified receipt" behind a small
interface (stub `verifyReceipt` until P46 lands; keep the refresh-on-own-head logic); keep `com.account-rename` on
`order:lifecycle` and sensitive (orchestrator call: it falls under the hard freshness rule at `.com`); list the legacy
signed-request rename on `.com` in plan §5 for deletion once P07/P08 switch the native apps. Wait for P01R/P03R/P06R
before: switching to 32-byte ids and per-op `opId` (comes from the shared port, `lib/command.js`), the v3 join/Add a
device over P06R and deleting pairing v2. Add strings by hand to `i18n/webapp/*.json` (never run the extract tool).
Shell: take v315. Gates: tsc, parity, i18n, vitest apps/web; a Playwright signup → enrol → order run when P12R lands.

**P17 (cloud session 13afda): keyd unlock wraps, boot share, installer.** Branch `0.5/q01-p17` (`642534de6`) is not
merged. Orchestrator review of its six decisions: (1) keyd returns `K_boot` to the daemon, never `P`: accepted;
(2) `flagship/unlock-wraps-deposit/v1` and its shape: accepted, add it to pq-suites §26.4 and §30.2 when merging;
(3) a revocation during an open rotation restarts it with a fresh key under the same generation: accepted (R2 §30.2:
the projection names one `shareGen`/`shareId`, so a restarted rotation must also get a new `shareId`, which it does);
(4) whole-set deposits replacing every row: accepted (R2 §30.2 says so); (5) `POST /api/accounts/:id/unlock-wrap` as
the own-wrap route: accepted, name it in §30.2; (6) the TPM counter base in a second NV index: accepted (R2 §35.2
keeps it). Changes for R2: holders are `unlock:<sid>`, `unlock:*` **and `lease:<sid>`** (§30.2); a share reads its own
wrap for covered servers (`com.unlock-wraps-read`, P03R allows it); the wrap context uses the 32-byte `credId`; holders
come from the **effective** head; the projection writer will gain `expiresAt`, `unlockMode`, `recoveryAuthorities` and
`projHash` in P05R (do not add them here). Steps: rebase onto `release/0.5` after P01R lands (conflicts expected in
pq-suites §30/§35: keep both, with R2's markers; take the TPM-base text from this branch), switch `unlockHolders`,
regenerate `disk-unlock-wrap` vectors, rerun keyd TS/Rust differential, push, and send the report to `mac`. Do not
start P18's premount work.

**P23 (cloud session "tuesday"): account backup recipient v3 and the disk-key backup.** No branch pushed yet; if
work exists locally, keep it and rebase. R2 adds to the R1 scope (§31.1-§31.2 unchanged where not marked): the
box-signed **disk-backup manifest** (`flagship/disk-backup-manifest/v1`: accountId, serverId, recipientKeyId, umkEpoch,
`keyslotGen`, `pCommit` = `SHA-256(lp8("flagship/disk-backup-pcommit/v1") ‖ serverId ‖ u64be(keyslotGen) ‖ P)`,
`sealedDigest`, issuedAt; STK hybrid signature); keyd keeps `keyslotGen` beside `P` and checks `P` with
`cryptsetup luksOpen --test-passphrase` before sealing; `.com` keeps the current and previous `keyslotGen` copies per
server (never "newest umkEpoch"); the verifier takes the STK from the effective head and refuses an older generation
than it has evidence of (`backup-generation`); the box reports `keyslotGen` in its STK-signed heartbeat; "disk
recoverable" only after `server.disk-backup-verified` (the op is added by P03R; until then stub the status as "not yet
checked"). The account backup recipient still comes from the verified state; context values come from the opener's
own expectations (R-1). Vectors: `account-backup-v3` plus the new `disk-backup-manifest` set (TS, recovery surface,
Rust keyd, Swift, Kotlin). Install-time wraps wait for the admin-signed recipe (§31.6, P10/P33): do not invent a recipe
field. Depends on P17's keyd file (`boot-share.json` holds `P`): rebase onto P17 once merged. Report to `mac`.

## 4. Acceptance tests

From the review:

| Id | Test | Closed by |
|---|---|---|
| AT-1 | Cold-boot unlock from a second phone | P18, P19, P20, P44 |
| AT-2 | Browser unlock flow, phone offline (enrolled browser) | P14, P20, P44 |
| AT-3 | Clean-device backup restoration | P13, P23, P24, P44 |
| AT-4 | Interrupted migration recovery (UMK rotation resumed) | P27, P44 |
| AT-5 | Missing signature rejected | P03, P18 |
| AT-6 | Signatures from different devices rejected | P01, P03 |
| AT-7 | Replayed approval rejected (unlock and orders) | P03, P18 |
| AT-8 | Substituted server recipient key rejected | P17, P18 |
| AT-9 | Wrong-server backup rejected | P23, P24 |
| AT-10 | Revoked signer refused after the state update | P02, P05, P17, P28 |
| AT-11 | Stale state after reboot refused | P02, P05, P18 |
| AT-12 | A compromised browser session's real privileges (only what it was granted) | P04, P06, P16 |
| AT-13 | A holder of the old UMK: can decrypt account-recipient copies made before the rotation, cannot sign any command, enrol, unlock (no wrap, not in the state), or replace admins (no recovery authority) | P25, P27, P44 |

From the owner's decisions:

| Id | Test | Closed by |
|---|---|---|
| OT-1 | Compromised app origin: no PRF, no silent admin enrolment, no restore redirect; granted unlock works | P16 |
| OT-2 | A member restores with the admin offline; denial for an ungranted backup, an unauthorized destination, a revoked signer | P24 |
| OT-3 | Recovery waits 72 h; a surviving admin cancels; a competing request is refused while one is pending | P25 |
| OT-4 | The watch approves start-up with the phone locked | P21 |
| OT-5 | Phone recovery passkeys carry RP ID `recovery.<apex>` | P11 |
| OT-6 | Every old version is refused explicitly (`unsupported-version`) | every package |
| OT-7 | A sensitive op is refused with a checkpoint older than 24 h; `.com` cannot make one | P05, P28 |
| OT-8 | `exposed` stays until the keyslot change and re-encryption are done | P27 |

## 5. Legacy code to delete (owning package in brackets)

**Disk-key deposit**
- `luksKeys.ts` classical form and `migrateBy` (the pre-0.5 copy served until 2027-06-30) [P23]
- `deposit-classical-expired` and `POST …/sealed-luks-key/hybrid` [P23]
- X25519 `sealForRecipient` deposit readers (iOS `DiskDeposit` pre-0.5, Android, webapp `openDiskKeyCopy`) [P23]
- `account-kem/v1` and its IRK binding (D1 0182) [P23]
- `deriveAccountKemSeed` [P19]

**Account key (IRK) as an authority**
- §25 derived account-key ML-DSA half: `accountIrkPq.*` in TS, the webapp, Swift and Kotlin; vectors `account-irk-pq`.
  The narrowly scoped UMK proof key replaces it. [P14, P19, P20, P43]
- Re-pair (`rePair.ts`, `rePairAlerts.ts`, `rePairWatcher`) [P05, P25]
- IRK endpoint claims [P04]
- `selfAdded` [P04]
- `verifyHostAuthority` [P30]
- `carriedBy` [P30]
- `account-key-pin.json` [P05]
- `irk-lineage` [P43]
- IRK-minted read tokens [P04]
- The lease's outer IRK signature [P18]
- Pre-0.5 random IRK ML-DSA keys kept while bound (iOS `PqKeyStore`, Android `adoptAccountIrk`) [P07, P08]

**Shared admin root**
- Pins and rotation chains (`adminRootRotationConsumer`, `fileAdminRootPinStore`) [P05]
- `adminAuthorityLocal.ts` and `adminAuthorityGate.ts` [P04, P05]
- `wrappedAdminRoot` (39 files) [P06, P43]
- Admin-root escrow `recovery-admin-root-wrap/v1` and `adminRootWrapKey` [P12: done on the web (the surface's `recoveryWrap.js`); the native `AdminRootEscrow` goes with the native recovery flows, P26]
- `adminRootRecovery.ts` (both) [P25]
- `auth-code-admin/v1` [P33]
- `pq-key-binding` roles for the admin root, the account IRK and devices [P04]
- `/device-grants` and its companions [P04]
- `device-revocation-list` [P43]

**Recovery**
- Record v3 and the unsigned legacy rows from D1 0183 [P12: no route writes v3 (`POST /api/recovery` removed; signup writes v4); P25: the v3 download, `handleUploadWebauthnRecovery` (unrouted, kept only to seed the v3 download's tests) and the rows]
- Fixed-salt `flagship/recovery/v1` [P11]
- The apex RP ID [P11]
- Popup results carrying `umk`, `adminRootSeed` or `adminRootWrapKey` [P12: done; the surface has no enroll/recover mode. The webapp's callers of those modes in `lib/recovery.js` (`setupCloudRecovery`, `recoverFromCloud`, `enrollNewRecoveryPasskey`, the admin-key import) and `lib/recoveryRecord.js` wrap a browser-held UMK and go with it in P14]
- `lib/adminKeyRecovery.js` [P12: done, with `views/adminKeyRecoveryCard.js`]
- The iOS Keychain wrap key kept for the wait [P26]
- The webapp's re-wrap of the UMK under the browser passphrase (`keystore.js wrappedUmk`, the `pinLock.js` copy) [P14]

**Unlock**
- `secret-request/v1` and the `Flagship-Boot-v1` header [P18]
- `boot-reply/v2` [P18]
- `auto-unlock-lease/v3` and v2 [P18]
- The compatibility edges `env.unlock-response-v1` and `env.auto-unlock-lease-v2` [P43]
- `BoxAcceptsVersion` [P18]
- `flagship-owner-pq.pub` [P18]
- The compat mode of `flagship-unlock-policy` [P18]
- Boot-key binding v1 [P18]
- STK-only boot [P18]
- Watch delegate v1, the watch X25519 copy and `boot/watch-key` [P21]
- The share-member X25519 boot copy [P22]

**Policy**
- `legacyPolicyState` [P43]
- Compatibility scopes other than the connector's [P43]
- `rolloutEvidence` and the rollout states [P43]
- `browser-without-pq-authentication`, `TransportAuthority.browser` and the browser pass in `pqStrictGuard` [P30]
- The iOS and Android leave-strict screens and their `turnOff` code [P07, P08, P41]

**Pairing**
- Device pairing v2 (classical SAS; the bundle carrying the UMK to every device) [P06] **Done everywhere:** iOS (P07), the webapp (P14 part 2), Android, `devicePairingPq.ts`, `test-vectors/device-pairing-relay.json`, `packages/protocol/test-vectors/device-pairing` and the `join` half of `relay-app-links.json` (P08, 2026-12-05). Left for P43: the natives' unused `admitDevice` call and `.com`'s `/devices/admit`
- v1 `/qr-pipe` in voi.ci sign-in, call handoff and `remote-ticket/v1` [P09]
- `builderPairing.ts` [P10]

**Backups**
- Symmetric account slot v2, `deriveServerArchiveKey` and the `server-archive-keys/v1` pool [P24]
- Old `.flagship` formats, refused explicitly [P24]

**Rights**
- Plan attestation v1, the org plan attestation and the six "v1 fallbacks" in RESUME §10 [P37]

**Webapp UMK users**
- `openAccount.js`, `keyfile*.js` (moved to the recovery surface), `adminRootRotation.js`, `adminRootTransfer.js`,
  `serverRekeys.js` (admin-phone or recovery-surface only), `peerBackup.js` (same), and the UMK reads in `vault.js`,
  `serviceInvite.js`, `serverShare.js` and voi.ci [P13, P14, P15]

**Vendor-synced UMK**
- `kSecAttrSynchronizable` UMK items and `BlockStoreUmkStore.kt` [P41]

**Demo**
- `DEMO_IRK_KEK` and its derivation; sample-user signers on the old forms [P42]

**D1**
- A forward migration drops the dead tables and columns: watch boot keys (0110), `account_kem` (0182), device-grant
  companions (0138), re-pair and admin-root recovery rows, legacy recovery rows [P43]

**Not deleted:** release, artifact and CA-lease lineage lists (`legacyManifests`, `legacyLeases`). They belong to the
distribution roots, not to the account protocol.

**Added by R2 (2026-12-05):**
- The legacy signed-request account rename on `.com` (the pre-command form beside `com.account-rename`): kept only until
  P07/P08 switch the native apps to the command, then deleted [P43, or P07/P08 when the second of them lands]. **Done
  (P08, 2026-12-05):** iOS and Android sign `com.account-rename`; `.com` refuses the old `{request, signature}` body
  with `unsupported-version`, and the webapp's fallback is gone.
- Checkpoints: `auth_checkpoints` (D1 0185), `GET/POST …/checkpoint` and the `/api/recovery/accounts/<id>/checkpoint`
  alias, every `checkpointKey`/`popCheckpoint` field and verifier, the `checkpoint` permission [P01R, P02R, P04R, P05R,
  P06R, P12R].
- `uv` in credential records and the custody-based `canCancelRecovery` [P01R, P02R, P03R, P04R, P05R].
- The recovery retry rule (`RETRY_DELAY`, `RETRY_WINDOW`, `recovery-not-cancellable`) [P02R, P04R, P05R].
- `recovery.cancel` as a command and its vectors [P03R]; `commandStandIn.ts` [P03R]. **Done (P03R, 2026-12-05)**, with
  `commandOps.canCancelRecovery` and the Rust `can_cancel_recovery`; D1 0184's single `command_nonces` table is replaced
  by 0187.
- Record v4's `umk` and `umkEpoch` plaintext fields (the UMK moves to per-person seals) [P12R]. **Done (P12R,
  2026-12-05)**, with 0186's per-account `recovery_records_v4` (dropped by D1 0188) and the surface's UMK-derived
  sub-roots.

## 6. UX impact and owner questions

**No UX change:**
- unlocking from a phone, the watch (now better: it works with the phone locked) or an enrolled browser (phone offline
  still works);
- adding a phone (one extra confirmation screen showing the key and custody);
- recovery after losing everything (unlocking at once, admin after 72 h, as with today's 3-day wait);
- members' backup restores where granted.

**R2 UX changes (2026-12-05, owner decisions):** each admin sets up their own recovery factors (passkey + passphrase,
TOTP optional) and can replace them at once from an admin device; a recovery waits 72 h with notices to every admin,
and any admin can cancel it with their own factors (not from a device); a cancel removes the passkey that started it;
sensitive actions pause with "Waiting for the latest account state" when no fresh receipt is available (24 h); the
setup screens say plainly that whoever holds all of an admin's factors can take over or block a recovery. Browser-only
owners no longer get a daily checkpoint prompt.

**R2 owner questions (open):** (R2-a) keep re-deriving sub-roots at each UMK rotation (every app member re-identified at
each rotation) or decouple them onto a separately rotated random root (pq-suites §33.2); (R2-b) **answered 2026-12-05: no move** (see
O-5 below);
(R2-c) the receipt key as a hot `.com` secret certified quarterly by the cold CA YubiKey.

**Places UX would change; owner questions:**

1. **O-1, revoking an admin phone.** It held the UMK. Recommended: offer a UMK rotation and recommend it (do not force
   it) when custody was hardware. Force it for software custody or a suspected compromise.
2. **O-2, existing production (0.4) accounts.** The cutover makes every enrolment and backup incompatible. The
   no-bulk-wipe rule and §13 ("preserve accounts, prepaid balances, Vault") still hold.
   - Recommended: keep the account row, name, rights and wallet. Allow a one-time re-genesis claim signed by the old
     admin root (or a recovery under the old record) that installs a fresh-UMK genesis for the same account
     (about 2 d, in P42).
   - Server data comes back from passcode-slot backups taken before 0.5. Those are not readable after the cutover unless
     the owner wants a passcode-only reader, which is a legacy reader and needs his explicit yes.
   - Without the claim, 0.4 users must make new accounts.
3. **O-3, the "exposed" label after a declined re-encryption.** Taken literally it stays until re-encryption. Proposed
   wording: "This server's disk key was changed; re-encrypt to finish securing it."
4. **O-4, the vendor-synced UMK (B-10).** Recommended: stop syncing it. Cost: a phone restored from an iCloud or Google
   backup no longer arrives signed in; it uses device pairing or cloud recovery (one extra step).
5. **O-5, "independently controlled deployment" of the recovery origin.** Pick one:
   - (a) a separate Cloudflare account holding only `flagship-recovery` (strongest), or
   - (b) the same account, with a token scoped to that Worker alone, kept off the com and webapp CI and used only with a
     signed release manifest.
   - **Superseded 2026-12-05 (owner):** same account **and same zone** (`recovery.flagshipserver.com`), no separate
     domain or account even if the boundary check fails. The residual risk (Workers Routes write or DNS edit on the zone
     can repoint the host) is accepted and monitored: per-Worker token roles, hardware-key 2FA, and the hourly
     `npm run url-watch` monitor with security@ notices (pq-suites §32.5, `docs/runbooks/url-watch.md`).
6. **O-6, browser-only owners doing admin actions.** Enrolling, revoking, changing permissions and changing recovery
   move from in-page to a recovery-surface popup with a passkey prompt. A browser credential can never enrol another.
   This is a UX change by design (D1).
7. **O-7, the 24 h checkpoint.** A browser credential's sensitive order after 24 h without any admin activity triggers
   one recovery-surface or phone prompt to make a checkpoint. Phones refresh it silently while unlocked.
8. **O-8, the old-UMK holder.** It can still decrypt account-recipient copies made before a rotation (AT-13). Stated in
   the UI after a rotation; re-encryption is the only cure for disks.

**Answered 2026-12-04 (owner, via the coordinator):** O-2 = the one-time claim signed with the old admin key gives the
same account a fresh UMK, keeping name, rights and wallet; no legacy backup reader (old backups unreadable after).
O-5 = the recovery Worker in the same Cloudflare account, deployable only with its own narrowly scoped token, each
release signed (YubiKey) and verified before going live. O-4, O-6 and O-7 accepted as proposed; O-1, O-3 and O-8 as
recommended. Nothing blocks P11 or P42 any more. The frozen specification is pq-suites §26-§35 (P00); new owner
questions O-9 … O-14 from P00 are in [0.5-RESUME §10](../runbooks/0.5-RESUME.md).

**Answered 2026-12-04, second round (owner; written into pq-suites §26-§35 by P06's step 1):**
- **O-9:** `wallet` is a grantable permission; each granted device receives its own wrap of the wallet key
  (`flagship/enrol-wallet/v1`, like the D3 backup wraps). pq-suites §26.3, §28.4, §34.4.
- **O-10:** org seat keys become per-device credentials: new package **P45** (Phase G, 4 d).
- **O-11:** after a revocation the apps re-deposit unattended leases automatically. pq-suites §30.7, §33.1.
- **O-12:** a recovery cancel is accepted only from an admin credential with `hardware(-wrapped)` custody and
  `uv: per-use` (live biometric at each signature); software and browser credentials cannot cancel. A recovery retried
  within 30 days of a cancelled one waits 7 days and cannot be cancelled. `.com` alone decides cancels against a
  deadline every holder computes from the signed proposal (`cancelBy`), and boxes follow `.com`, so a late cancel
  cannot fork them. pq-suites §28.4, §29.5, §32.3-§32.4.
- **O-13:** each phone and key-surface credential carries a separate no-prompt checkpoint key whose only power is
  signing checkpoints. pq-suites §27.1, §27.4, §28.7.
- **O-14:** visitor ids use the same formula from the new visitor root; members are re-identified once at the
  cutover. pq-suites §26.3.1.
- **Agents' questions:** the custody label is the weaker half (iOS 26 SE ML-DSA is `hardware-wrapped`, §27.3);
  share credentials never get `server.decommission`, `server.migrate` (nor self-delete, server order, rescue,
  restore); `power` and `update` stay; a share entry names its `servers` (§28.1, owned by P22); `isSensitive` reads
  the op table (`commandOps.ts`, a leaf module); a failed nonce burn answers `nonce-store-failed`; the vector registry
  sorts keys for every set.
