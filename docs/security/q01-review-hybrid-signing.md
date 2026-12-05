# Q01 external review: hybrid signing and disk-key backup recovery (received 2026-12-04, verbatim)

Implement hybrid signing and disk-key backup recovery for Flagship. Preserve second-phone and web unlock. Keep the account master secret (UMK) out of the ordinary web app and routine command signing.

1. Trace one real unlock before changing the protocol

Follow a cold boot from the server's unlock request through the phone or browser, cloud relay, and preboot verifier to the code that releases the disk. Record the file and function where the plaintext disk key first appears, what crosses the network, and how the client authenticates the requesting server. Trace backup restoration separately. Also trace how a second phone obtains the UMK and what authorizes enrollment after every device is lost.

Use those findings to select the unlock flow in section 4. Preserve any existing ability to unlock from the browser with the phone offline. If the proposed change would remove that capability, identify the tradeoff before changing the behavior.

2. Use the UMK for the account backup recipient

For new-format backups, derive the 32-byte X-Wing private seed exactly as follows:

  PRK  = HKDF-Extract-SHA256(salt = 32 zero bytes, IKM = UMK)
  seed = HKDF-Expand-SHA256(PRK, ASCII("flagship/disk-backup/x-wing/v1"), 32)

Use a maintained X-Wing implementation with a pinned specification version and test vectors. Pass the seed to its documented private-key interface. Use an authenticated encryption envelope built for the KEM. Authenticate the account ID, server ID, backup format version, and recipient key ID as part of the envelope. The component creating a backup must obtain the owner's authentic recipient public key even if the cloud relay is malicious.

Preserve the existing Ed25519 account-key derivation and existing backups. Write a cross-client test vector using a public dummy UMK. Exercise restoration on a clean second device before retiring any legacy recovery material.

3. Generate per-device keys for unlock replies and owner orders

Give each enrolled signer its own Ed25519 and ML-DSA-65 key pair. Generate the ML-DSA private key inside the Secure Enclave or Android hardware Keystore where supported, and sign through the platform handle. Check the actual capability at runtime. Make any software-backed signer explicitly identifiable in enrollment policy. Generate or provision the device's Ed25519 key so signing does not require loading the UMK.

Pin the two public keys together as one device credential. Require both signatures from that credential over the same canonical, versioned command. Bind the operation, account, target server, signer ID, authorization epoch, payload, and freshness value. For unlock, use a fresh, unpredictable, single-use server challenge. For owner orders, persist replay state appropriate to the operation. Retries and concurrent submissions must not execute an order twice.

4. Implement the unlock flow the server actually needs

- If the server can release a locally protected disk key after approval, send a signed authorization only. An enrolled browser can unlock independently. Keep cloud backup decryption out of this path.
- If a trusted phone must recover the disk key, let the browser initiate and relay the request. The phone must verify that the pinned server identity authenticated the server ID, boot challenge, and fresh recipient public key together. Show the verified server to the user. Seal the disk key end to end to that recipient using a vetted post-quantum or hybrid KEM plus authenticated encryption. Bind the signed approval to the request and ciphertext. Consume the challenge once and erase the ephemeral recipient secret after use.
- If independent browser unlock requires decrypting a cloud backup, provision a separate browser recipient limited to the authorized server. Wrap that backup's encryption key to the browser recipient as well as to the account recovery recipient. Keep the UMK and account-wide X-Wing private key off the web origin. Document that code executing on that origin can use the browser's granted authority during an unlock.

5. Define enrollment, revocation, and recovery together

For routine enrollment, have an existing authorized admin approve the exact new public-key pair, identity, and permissions. Have the new device prove possession of both private keys. Give a browser only the permissions it needs. An unlock-only browser must not be able to enroll another signer, change recovery, or issue broader owner orders.

Each server must persist the highest authenticated authorization-state version it has accepted and reject rollback across reboot. Specify what an offline server does when it cannot establish freshness. A version counter detects rollback to a version already superseded locally. It cannot reveal a revocation the cloud has withheld.

For total device loss, identify the exact proof the server accepts to replace the admin set. If UMK possession alone authorizes replacement, explicitly document that a copied UMK can re-enroll after device revocation. If containment after UMK theft is required, specify an independently trusted recovery authority and how the server resolves competing replacement requests before implementing rotation. A delay or veto window can reduce risk only if the owner has a surviving way to receive notice and veto.

Keep device revocation separate from root compromise. Revoking a signer that never held the UMK should not require account-wide rotation. For a compromised UMK, generate a fresh random UMK, authenticate the transition, advance the pinned epoch, replace recovery envelopes, and reseal affected backups. Track migration per server and make it resumable. If a disk encryption key may already have been copied, report which disks also require actual rekeying. Rewrapping an exposed key does not protect future writes under that key.

6. Enforce the browser boundary and migrate safely

Verify whether JavaScript on the ordinary app origin can obtain the recovery credential's usable PRF output and the encrypted UMK envelope. Removing a UI button is insufficient. Keep passphrase entry and UMK unwrap in the trusted recovery surface. Verify that a forged or compromised login session alone cannot replace trusted server keys or enroll an admin. Inspect second-device provisioning for any secret-bearing channel protected only by classical key agreement.

Give each server an explicit migration state. Before switching enforcement, verify a working hybrid admin and a working recovery path. After switching, reject Ed25519-only commands, mixed-device signature pairs, stale authorization state, and legacy enrollment shortcuts. Never silently downgrade on an unsupported client or after reboot.

Acceptance tests and handoff

Demonstrate cold-boot unlock from a second phone and the supported browser flow, including phone-offline behavior where promised. Demonstrate clean-device backup restoration and interrupted migration recovery. Show rejection of a missing signature, signatures from different devices, replayed approval, substituted server recipient key, wrong-server backup, revoked signer after state update, and stale state after reboot. Test the actual privileges of a compromised browser session and of a holder of the old UMK.

Return the selected unlock flow, changed files, protocol and migration decisions, tests run, hardware paths tested on physical devices, and any recovery or offline-revocation limits that remain. Scope the estimate after tracing the existing flows.
