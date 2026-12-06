# 0.5 post-quantum inventory (§13.1, §13.2, §13.9)

The one table the 0.5 post-quantum gate asks for ([0.5-RESUME §13](runbooks/0.5-RESUME.md#13-post-quantum-release-gate)).
Rule (owner, 2026-12-03): PQ protection wherever technically possible from the first operation; a classical component
only at a precise boundary where PQ is technically unavailable, with evidence. Cost, backlog, preference or a legacy
install never qualifies.

- **Candidate:** `release/0.5` at `8b42c0e34` (rebased onto `4cdd1f15e`) plus the gate commits `619ebef10` (CA-signed time hybrid) and `ee9f58951`
  (no downgrade path). Built 2026-12-04 on the Mac by source inspection, the crypto graph and live TLS probes; no gym,
  device or browser run was made for this table. A row is "traced" only as far as its evidence column says.
- **Graph:** `docs/architecture-v2/crypto-graph.json`, reconciled the same day (103 nodes, 120 edges):
  `key.maintainer`, the v2 unlock reply and the v3 lease are now hybrid; their classical predecessors
  (`env.unlock-response-v1`, `env.auto-unlock-lease-v2`) are compatibility edges; `art.ca-time` is new.
  `node scripts/crypto-graph-check.mjs --check-evidence --top 5`: evidence valid, 70 nodes fall to a classical break
  (75 before), **16 of 18 strict targets still reachable**. The checker ignores `profile: "compatibility"` edges; under
  the 0.5 rule there is no opt-out, so every compatibility edge is a live path on any box that is not strict, which today
  is every box in production. Read the checker's counts as a floor.
- **Status words.** *hybrid* = Ed25519+ML-DSA-65 signature or X-Wing (ML-KEM-768+X25519) key establishment on the path;
  *classical*; *sym* = symmetric only (PQ-neutral at these sizes); *n/a* = no public-key step.
  **Class:** IMPL = PQ implemented and tested (unit or vector level unless said); **EXC** = technically unavoidable,
  evidenced; WITHHELD = operation not offered; **OPEN** = a classical step Flagship could replace (blocks sign-off).
- **"Strict-only"** marks a row that is hybrid only once the box's installation scope is strict. Since 2026-12-04
  (B-1, pq-suites.md §21.4) every scope but a connector's is strict from genesis (`effectivePolicy`), so a
  strict-only row is hybrid on every box; what B-1 still leaves open is provisioning before the first protected
  operation (a fresh box's first unlock, the webapp's account-key half).

## Summary (68 rows)

| Class | Rows |
|---|---|
| IMPL (PQ implemented and tested, or symmetric only) | 27: A1-A6, B1, B4, B5, B8, B12, B14, B15, D1, D2, D3, D6, D7, D8, D9, D10, D12, E2, E6, E8, E9, E10 |
| EXC (technically unavoidable, evidenced) | 12: A7, A8, A9, A10, A12, B10, B11, C1, D16, D19, D20, D21 (+ the classical part of B2, C4, D18, D22) |
| n/a (no public-key step) | 1: B13 |
| Evidence still to collect | 2: C7, C8 |
| OPEN (a classical step Flagship could replace) | 26: A11, B2 (iOS 26), B3, B6, B7, B9, C2-C6, D4, D5, D11, D13-D15, D17, D18, D22, D23, E1, E3-E5, E7 |

Grouped into 19 OPEN work items (B-1 … B-19) and one evidence item (E-1) below; about 55-75 engineer-days in all, most of
it crossing the webapp, iOS and Android. The two critical ones are B-2 (the account root crosses `/qr-pipe` under X25519)
and B-12 (`.com` holds every box's disk key sealed under X25519), both fixed on 2026-12-04 (§ OPEN items); B-1 (strict from genesis) gates most of the rest.

## Probes (reproducible, 2026-12-04, OpenSSL 4.1.0 on macOS)

```sh
for h in flagshipserver.com webapp.flagshipserver.com remote.flagshipserver.com voi.ci flagship.services inference.flagshipserver.com; do
  for g in X25519MLKEM768 X25519; do echo | openssl s_client -connect $h:443 -servername $h -groups $g -brief 2>&1 | grep -E 'group|Verification'; done; done
echo | openssl s_client -connect flagship.services:8443 -servername flagship.services -groups X25519MLKEM768 -brief
echo | openssl s_client -connect flagshipserver.com:443 -servername flagshipserver.com 2>/dev/null | openssl x509 -noout -text | grep -E 'Issuer|Signature Algorithm'
```

| Endpoint | Offer X25519MLKEM768 | Offer X25519 only | Certificate |
|---|---|---|---|
| flagshipserver.com, webapp., remote., voi.ci, inference. (Cloudflare edge) | X25519MLKEM768 negotiated | accepted (classical) | ECDSA P-256, Google Trust Services WE1 |
| flagship.services :443 (Cloudflare) and :8443 (Fly, relay hub) | X25519MLKEM768 negotiated | accepted (classical) | ECDSA P-256 |
| A box (`flagship-ingress`, rustls `prefer-post-quantum`) | hybrid (`KxPolicy::PreferHybrid`, `server.rs:28`) | accepted unless `--kx require-hybrid` | Let's Encrypt ECDSA P-256 |

WebPKI has no post-quantum certificates (no CA/B Forum profile or browser root accepts ML-DSA leaves as of 2026-12;
Let's Encrypt issues RSA/ECDSA only), so **server authentication to a browser is classical everywhere: EXC-1**.
Key establishment is hybrid wherever the client offers it.

## Inventory

### A. Roots, keys and distribution (what everything else is checked under)

| # | Surface | Producer → verifier | Trust anchor | Key est. | Authentication | At rest | PQ | Missing key / old state | Class |
|---|---|---|---|---|---|---|---|---|---|
| A1 | Release endorsement (box code) | maintainer YubiKey + release ML-DSA → box gate, first-boot update, `.com` `/api/releases` | `RELEASE_PQ_PIN` (`releasePqPin.ts:14`) | n/a | hybrid `release-endorsement/v2` | git | hybrid | before `requirePqAfter` lineage only; missing companion refused (`pq-signature-required`) | IMPL |
| A2 | Box artifact k-of-n | `pq-release-key.mjs sign-box-artifact` → `verify-box-artifact.sh` (OpenSSL 3.5), Rust updater | `BOX_ARTIFACT_PQ_PIN` (`boxArtifactPq.ts:39`) | n/a | hybrid v2 companion per signer | R2 | hybrid | `legacyManifests` (empty) | IMPL |
| A3 | CA endorsement lease | ca-track holder → box, Worker, phones, webapp | `CA_LEASE_PQ_PIN` (`caLeasePq.ts:39`) | n/a | hybrid `ca-lease/v2` | `.maintainers/` | hybrid | `legacyLeases` digests | IMPL |
| A4 | CA hybrid key statement | holder → every CA-artifact verifier | A3 | n/a | hybrid `ca-key-pq/v1` (`caKeyPq.ts:149`) | Worker secrets | hybrid | no seed or statement: `.com` answers 503 `*-issuer-unavailable` (fail closed) | IMPL; **owner ceremony not run in prod** |
| A5 | Webapp shell updates | release key → `lib/shellTrust.js` | baked release pin | n/a | hybrid `webapp-shell` (`shellTrust.js:81`) | SW cache | hybrid | unknown version refused (`compatibility.json`) | IMPL |
| A6 | Security notices | release key → 4 verifiers | release pin | n/a | hybrid (`securityNotice.ts:393`) | — | hybrid | fail open (notices are advisory) | IMPL |
| A7 | Phone / Watch / Wear app binaries | Apple / Google store signing → OS | platform roots | — | vendor classical | — | classical | — | **EXC-3** |
| A8 | Studio (Mac DMG notarized; Windows zip, Linux AppImage unsigned) | Apple notarization / none | Apple roots / TLS download | Cloudflare hybrid KEX | Apple classical / WebPKI | — | classical | — | **EXC-3** (Mac); Windows/Linux: OPEN-owner (code signing undecided, not a PQ fix) |
| A9 | OS packages, Node runtime, images | Debian apt (OpenPGP), artifact `nodeSha256`, OCI digest pins | Debian keyring; A2 | TLS | classical OpenPGP; SHA-256 digests | — | classical / sym | digests inside the hybrid A2 manifest | **EXC-4** (apt), IMPL (digests under A2) |
| A10 | Firmware, Secure Boot, TPM SRK | vendor → machine | platform | — | classical | TPM | classical | physical access | **EXC-4** (not modelled; `notInModel`) |
| A11 | D1 backups (`d1-backup.yml`) | GitHub Actions → owner | `.maintainers/backup-recipient.pub` | age X25519 | — | R2 | **classical** | a harvested backup opens with X25519 | **OPEN B-9** |
| A12 | CI, GitHub, npm registry, signing tools | GitHub → maintainers | GitHub TLS/SSH | hybrid KEX (OpenSSH ≥10 default `mlkem768x25519`) | classical SSH/HTTPS auth | — | classical auth | lockfile hashes (sym) | **EXC-4** |

### B. Account identity, devices and recovery

| # | Surface | Producer → verifier | Trust anchor | Key est. | Authentication | At rest | PQ | Missing key / old state | Class |
|---|---|---|---|---|---|---|---|---|---|
| B1 | UMK on phones | phone keystore | device | — | biometric | iOS Keychain device-only / Android Keystore AES (sym) | sym | — | IMPL (sym) |
| B2 | iOS Secure Enclave wrap of UMK/admin root | SE P-256 ECDH | device | P-256 | — | device-only Keychain | classical | needs the device-only blob | **EXC-2** on iOS 18-25 (SE offers only P-256 key agreement); iOS 26+: OPEN (SE ML-KEM available; ~1 d iOS) |
| B3 | iCloud Keychain / Google Block Store copy of wrapped UMK | Apple / Google E2EE | vendor | vendor classical | — | vendor | classical | — | **OPEN-decision B-10** (Flagship can add its own PQ/symmetric wrap or stop syncing; vendor E2EE alone is not evidence of a boundary) |
| B4 | Account creation, admin root, founding grant | phone → `.com` → box | admin-root binding (first ML-DSA key wins) | TLS (A/C) | Ed25519 + hybrid companion (`pqAuthorityRecords.ts`) | D1 | hybrid companions sent (phones and, since 2026-12-04, the webapp's founding grant); boxes strict from genesis (B-1, pq-suites §21.4): a grant without a verified companion does not count; the account key's ML-DSA half is derived from the IRK seed (pq-suites §25) and bound at create by every client | the installer binds the box's keys before the first reboot; a pre-0.5 account whose IRK holds a random ML-DSA key keeps it until its next account key | IMPL (B-1, 2026-12-04; Q01 question 28) |
| B5 | Device pairing (`/qr-pipe`, carries the UMK) | admin device → new device | 6-digit SAS over X25519, committing to the incoming's X-Wing key | X25519 leg key around an **X-Wing seal** of the bundle (`devicePairingPq.ts`, pq-suites §22; web, iOS, Android) | SAS (classical) | — | hybrid content | a v1 (X25519-only) hello is refused (`bad-hello-key`) | IMPL (B-2, vectors `device-pairing-relay.json`; native tests written, not run on the Mac yet) |
| B6 | Remote (browser companion ticket) | phone → browser | QR + SAS | X25519 seal (`remote-ticket/v1`) | phone approval | — | classical | ticket is one-use, but its session authority is classical | **OPEN B-3** |
| B7 | Studio / builder pairing | Studio ↔ phone | QR + SAS | X25519 (`builderPairing.ts`) | SAS | — | classical | carries IRK authority (`env.builder-pairing -> key.irk`) | **OPEN B-3** |
| B8 | Device grants, admin-root rotation | admin root → box device book | pinned admin root | n/a | v1 Ed25519 + hybrid companion | D1 0138 | hybrid; every box strict from genesis (B-1) | an absent companion = the device is not counted | IMPL (B-1, 2026-12-04) |
| B9 | IRK uses: re-pair recovery, `.com` device admission, DNS broker, RCK, lock clear, SWK carrier | IRK → `.com` / box | IRK | n/a | Ed25519 | — | classical | `eff.recovery`, `eff.device-enroll`, `eff.lock-clear` fall | **OPEN B-4** |
| B10 | Passkey recovery | authenticator PRF → escrow | passkey | — | WebAuthn ES256/EdDSA assertion alone gates the download (+ optional admin TOTP, `.com`-held secret, gate only; 2026-12-04) | escrow AES-256-GCM under PRF over a passphrase-chosen salt (sym); `.com` keeps no passphrase verifier (record v3, D1 0183) | sym content; classical assertion | — | **EXC-5** (WebAuthn: no PQ COSE algorithm in platform authenticators) for the assertion; escrow IMPL (sym); the code-check order is hybrid-signed when the admin key is bound |
| B11 | Passkey sync provider (iCloud / Google Password Manager) | vendor | vendor | vendor classical | — | vendor | classical | PRF secret synced by vendor | **EXC-5** |
| B12 | `.flagshipkey` keyfile, recovery passphrase, backup passcode | Argon2id + AES-256-GCM | user secret | — | — | file | sym | — | IMPL (sym) |
| B13 | Account read token, admin secret, inference HMAC | `.com` HMAC | server secret | — | HMAC | — | sym | — | n/a |
| B14 | Org authority, seats, key ring, directory, connectors | org admins → `.com`, boxes | org root | X-Wing for directory/key ring (`orgKeyRing.ts`, `orgDirectory.ts`) | hybrid | D1 | hybrid | — | IMPL |
| B15 | Assurance policy chain | admin root / admin device → `.com`, box, phones | pinned admin root binding | n/a | hybrid only | D1 0112, box file | hybrid; **no downgrade** (`ee9f58951`) | unreadable state = strict (fail closed) | IMPL (downgrade withdrawn; strict from genesis 2026-12-04: `effectivePolicy`, pq-suites §21.4) |

### C. Owner sessions, browsers and first visit

| # | Surface | Producer → verifier | Trust anchor | Key est. | Authentication | At rest | PQ | Missing key / old state | Class |
|---|---|---|---|---|---|---|---|---|---|
| C1 | First visit: webapp, Remote, voi.ci, `/status`, recovery page | Cloudflare edge → browser | WebPKI | hybrid when offered (probe) | ECDSA P-256 cert | — | hybrid KEX / classical auth | a browser without ML-KEM gets X25519 | **EXC-1** (auth). Initial JS delivery has no independent verifier: a key served by the same first page cannot authenticate it. Shell *updates* are hybrid (A5) |
| C2 | Owner actions in the webapp (orders to the box) | browser → box | admin root / paired session | box TLS hybrid KEX | classical order signatures, or the `browser` transport authority on a strict box (`pqAuthority.ts` `TransportAuthority`) | — | classical authority | strict box accepts any classical order from a live paired browser while the signed change carried `browser-without-pq-authentication` | **OPEN B-5** (the browser-wide grant §13.4 removes; the webapp can already sign hybrid with a bound admin key: `lib/pqSign.js`) |
| C3 | Phone/tablet ↔ box (relay, LAN, direct, overlay) | app → box | pinned box cert hash from STK-signed status (TOFU), PQ session | TLS: platform (iOS 26 URLSession offers hybrid; iOS 18-25 and Android unproven) + `flagship/pq-session/v1` X-Wing **strict-only** | hybrid PQ session strict-only | — | hybrid; every server strict from genesis (B-1): phones tunnel every server they replayed a policy for | the box still admits a plain paired session under the browser exception | IMPL (B-1) / **OPEN B-5** (browser exception lets a plain paired session through) |
| C4 | Visitors to apps (public box pages, members, invites, knock) | browser → box | WebPKI (LE) | hybrid when offered | ECDSA cert; per-app Ed25519 visitor key | — | hybrid KEX / classical auth | — | **EXC-1** (auth, reads). Member sign-in signatures (`app-aid`): OPEN B-6 |
| C5 | voi.ci page index and piece uploads | admin root / IRK → readers' browsers | account key | — | **Ed25519** (`voiciPage.ts` header) | R2 | classical | a forged index rewrites a public page | **OPEN B-7** |
| C6 | voi.ci messages / conversation | sender → owner | inbox key | X-Wing seal (`voiciMessages.ts`) | hybrid for sealed content; thread statement Ed25519 (`flagship-web/src/verify.js` `verifyThreadItem`) | R2 | hybrid content / classical thread statement | — | IMPL (content) / **OPEN B-7** (statements) |
| C7 | voi.ci calls | caller browser ↔ phone | phone key | DTLS (Chrome 153: X25519MLKEM768, AGENTS) + X-Wing frame layer (`voiciCalls.ts`) | hybrid frame layer | — | hybrid on Chrome | Safari, Firefox, phones' libwebrtc not probed | IMPL (frame layer); **evidence OPEN E-1** for DTLS on the other stacks |
| C8 | TURN/TURNS (`flagship-turn-lite`) | relay | — | TLS (rustls) | — | — | not probed | — | **evidence OPEN E-1** |

### D. Box, `.com` and relay control paths

| # | Surface | Producer → verifier | Trust anchor | Key est. | Authentication | At rest | PQ | Missing key / old state | Class |
|---|---|---|---|---|---|---|---|---|---|
| D1 | Feature rights document | `.com` CA hybrid → box, apps | A4 | — | hybrid only | box file | hybrid | unknown ≠ Free; running features keep `runningUntil` | IMPL |
| D2 | Sync crown + crown request | `.com` CA hybrid / box STK hybrid | A4, `box-stk` binding (0111) | — | hybrid only | D1 0174 | hybrid | box without ML-DSA asks for no crown | IMPL |
| D3 | CA-signed time (`/api/time`, `/api/auth-time`) | `.com` → box clock floor, AuthClock | A4 | — | hybrid only since `619ebef10` | `/boot` floor | hybrid | classical answer `pq-required`; clock stays on floor / unsynced | IMPL (needs A4 ceremony before the box release) |
| D4 | Plan attestation v1, org plan attestation | `.com` CA Ed25519 → box, apps | CA chain | — | Ed25519 | — | classical | consumers fall back to it while rights are unknown | **OPEN B-8** (B4 cutover list in §10) |
| D5 | Account-key attestation (share accept), service blessing, relay blessing, directory attestations | `.com` `key.ca-hot` → box, phones, webapp | CA chain | — | Ed25519 | — | classical | `eff.app-access` falls via `key.ca-hot` | **OPEN B-8** |
| D6 | Assurance policy, server order (+`pqKeyIds`), update/decommission/migrate deposits | owner → box | admin root binding | — | hybrid companion, required strict-only | D1 0113 | hybrid; required from genesis (B-1); phones always sign it | webapp signs it only with a bound admin-root half, else refuses with a sentence | IMPL (B-1, 2026-12-04) |
| D7 | SWK / CGK delivery to keyd, and their re-keys | phone → `.com` mailbox / re-key lane → box keyd | owner key pinned in `owner.json`; receive key vouched for by the STK's hybrid key | **X-Wing seal to keyd's receive key** (`boxKem.ts`, pq-suites §23; D1 0181) | Ed25519 owner / admin-root signature (hybrid admin-root half on re-keys) | D1 consume-once | hybrid content | no verified receive key: nothing is sealed, the phone retries; a box without keyd takes no delivery; the X25519 form is refused | IMPL (B-11; TS + Rust keyd differential-tested; native tests written). Owner signature still classical: B-4 |
| D8 | Install-time LUKS key deposit (`sealed-luks-key`) | box installer (`install-helper.ts seal-deposit`), box keyslot change (`diskRekey.ts`) → `.com` → phones, webapp | account receive key (X-Wing, derived from the UMK) vouched for by the IRK (`flagship/account-kem-binding/v1`, D1 0182) | **X-Wing seal** `flagship/luks-deposit/v2` (`diskDeposit.ts`, pq-suites §24) | IRK consent on a re-seal and on the one move | D1 | hybrid | `.com` refuses an X25519 copy (`deposit-not-hybrid`); a pre-0.5 copy is served (`form: classical`) only until 2027-06-30 for the one move to the hybrid form, then 410 `deposit-classical-expired` | IMPL (B-12; vectors `disk-deposit`; native tests written, not run on the Mac yet). Residual: a copy harvested before the move stays openable by a future quantum attacker until the keyslot passphrase changes |
| D9 | Phone → box unlock reply | phone → premount / Go helper / Rust boot | boot-key binding v3 under STK hybrid | X-Wing to a per-boot reply key | owner hybrid | — | hybrid; phones send only v2 (B-1); every box with v2 material refuses v1 whatever the policy file says | the installer provisions v2 material before the first reboot; every client binds the account key's derived hybrid key at create, so the installer's 2-minute wait finds it; the webapp answers v2 only (2026-12-04); a device whose derived key is not the bound one (a pre-0.5 random key on another phone) sends nothing | IMPL (B-1, 2026-12-04) |
| D10 | Auto-unlock lease | phone → `.com` → box | lease KEM key (TPM or software) | X-Wing | owner hybrid | `.com` rows | hybrid v3 only from phones (B-1); a box with v2 material refuses v2 | expiry on time floor (D3) | IMPL (B-1, 2026-12-04) |
| D11 | Share boot copy (co-manager unlock) | owner → co-manager | share member key | X25519 seal | Ed25519 share-unlock signature | D1 | **classical** | — | **OPEN B-12b** (design in pq-suites §24 "Not in this step") |
| D12 | Boot request (box → `.com` boot service) | boot key → worker, phone | boot key v1 gate; v2 hybrid request | — | Ed25519 boot-auth at `.com`; hybrid `secret-request/v2` checked by the phone | D1 0114 | hybrid to the phone | `.com` gate is classical (mailbox only) | IMPL (authority is the phone's check) |
| D13 | Tunnel hello, route claim, RCK | box STK / IRK → relay, `.com` | STK, RCK | TLS to :8443 (hybrid negotiated, classical accepted) | Ed25519 hello (`signTunnelHelloV2`), RCK Ed25519 | — | classical auth | a forged hello steals a name's routing, and with it TLS-ALPN-01 issuance for that name | **PARTLY CLOSED B-13** (P34: hello v3 hybrid, RCK and server-create by command, bundle optional; mesh log digest and the clients' switch open, pq-suites §36) |
| D14 | Relay mesh links, relay feed seal | relay ↔ relay, `.com` → relay | relay blessing (D5) | X25519 (`relayMesh.ts`, `relayFeedSeal.ts`) | Ed25519 | — | classical | only ciphertext of box TLS crosses | **OPEN B-13** |
| D15 | DNS changes (`eff.dns`) | IRK/STK-signed requests → `.com` DNS broker → Cloudflare API | IRK/STK; API token (sym) | TLS | Ed25519 | — | classical | — | **CLOSED B-13** (P34: the signed `/rpc` is retired, `RPC_RETIRED=1`; the issuance service uses `/service` with a shared secret, pq-suites §36.5) |
| D16 | ACME (Let's Encrypt / Pebble in the gym) | box ACME client → LE | WebPKI | TLS | ECDSA account key, LE RSA/ECDSA chain | box | classical | — | **EXC-1** |
| D17 | OHTTP (box setup POSTs, boot unlock behind a proxy, phones' voucher spends) | client → relay → `.com` gateway | `/.well-known/ohttp-keys` | **HPKE with the X-Wing KEM** (0x647a, HKDF-SHA256, AES-128-GCM; `packages/protocol/src/ohttp.ts`, Go `ohttp.go`, webapp `lib/ohttp.js`, Swift `Ohttp.swift`, Kotlin `Ohttp.kt`; key config carries the 1216-byte X-Wing key) | — | — | **hybrid** | classical key configs are refused; a client that cannot use the config falls back to a direct, marked call (fail-safe) | **IMPL** (B-14) |
| D18 | Push (APNs, FCM, Web Push, UnifiedPush) | `.com`/box → vendor → device | vendor; per-device X25519 key | vendor TLS; Flagship seal X25519 (`push.ts`) | ES256/RS256 JWT, VAPID | — | classical | payloads are content-free or sealed | **EXC-6** (vendor leg) / **IMPL B-15** server + webapp (X-Wing inner seal, `push-seal/v1`; natives P19/P20) |
| D19 | Store receipts (App Store, Play) and Stripe | vendor → `.com` | vendor JWS / Stripe HMAC | vendor TLS | ES256 / RSA / HMAC-SHA256 | D1 | classical (receipts) / sym (Stripe) | — | **EXC-7** |
| D20 | Payment vouchers | issuer blind RSA → wallets, `.com` | voucher key | — | blind RSA (RFC 9474) | wallets | classical | — | **EXC-8** (decided 2026-12-04; unlinkability information-theoretic; forgery is Flagship's fraud risk; every step after redemption is hybrid) |
| D21 | AI connectors, BYOK, Flagship Inference upstreams | box → provider | provider WebPKI | provider TLS (hybrid where offered) | provider classical | — | classical auth | provider must read the prompt | **EXC-9** (labelled; connector scope may be signed strict = blocked) |
| D22 | Debug SSH | owner key → box sshd | admin-signed `debug-access/v2` grant | OpenSSH hybrid KEX (`mlkem768x25519-sha256`, OpenSSH ≥10 default) | ssh-ed25519 user key | — | hybrid KEX / classical auth | grant expiry ≤ 7 d | **EXC-10** (OpenSSH has no PQ user authentication); the grant's own signature: **OPEN B-4** |
| D23 | Adapter pipeline, app publisher keys (`eff.app-install`) | pipeline / publisher → box | adapter-vetting keys | — | Ed25519 | — | hybrid | marketplace off until enabled in 0.5 | hybrid vetting keys, attestations and index; **IMPL B-16** |

### E. Data paths (§13.5)

| # | Surface | Producer → verifier | Key est. | Authentication | At rest | PQ | Missing key / old state | Class |
|---|---|---|---|---|---|---|---|---|
| E1 | Disk unlock | D8, D9, D10, D11 | see rows | see rows | LUKS2 AES (sym) | hybrid (D8, v2/v3) + classical (D11, v1) | — | **OPEN B-12b** |
| E2 | Server backups `.flagship` file | box → owner, restore | — | AEAD | passcode slot (Argon2id) + account slot (UMK, sym) | sym | — | IMPL (sym) |
| E3 | Peer backup bricks / mail | box ↔ box via relay mailbox | X-Wing (`peerBackupMail.ts`, `flagship/pb-mail/v2`) | — | bricks under PBK (sym) | bricks sym / mail hybrid | — | **IMPL** (B-17; the PIK binding of the holder's key and the checkin stay Ed25519, the PIK being the holder's classical pool identity) |
| E4 | Vault | box (writer) / owner → `.com` R2 | — | Ed25519 owner and writer keys (`vault.ts`) | archive keys (sym) | sym content / classical control | a forger can delete or list, not read | IMPL (content) / control: hybrid keys accepted, `VAULT_REQUIRE_HYBRID`; **OPEN B-18** until the phones sign hybrid |
| E5 | Live sync rows + files mirror (replication stream) | standby ↔ primary | box TLS, client offers `X25519MLKEM768` only (`PEER_ECDH_CURVE`) | STK hybrid hello (Ed25519 + ML-DSA-65, `flagship/app-sync-hello/v1`) + SCRAM | Postgres on LUKS | hybrid | — | **IMPL** (B-19) |
| E6 | Access sync, gossip | box ↔ box | PQ session strict-only (`pqStrictGuard`); CGK MAC (sym) | hybrid strict-only | — | hybrid; strict from genesis (B-1); siblings need the hybrid server order | — | IMPL (B-1, 2026-12-04) |
| E7 | App copy, LAN direct | box ↔ box | box TLS, client offers `X25519MLKEM768` only (`lanFetch.ts`, relay path as E5) | STK Ed25519 app-copy hello and `lan-hint` | — | hybrid KEX / **classical hello** | the hello and hint are short-lived and bound to the connection | KEX **IMPL**; signatures **OPEN B-19b** (hybrid app-copy hello via the head's keys, as E5; `lan-hint` hybrid) |
| E8 | Overlay (QUIC) | box ↔ peer | QUIC with STK-vouched P-256 cert (outer) | inner box TLS + PQ session | — | inner as C3 | — | IMPL via inner (outer is path only) |
| E9 | Rescue / offline control | phone ↔ box (LAN) | hybrid (`ver.rescue-hello`) | hybrid | — | hybrid | — | IMPL |
| E10 | App secrets on the box | keyd SWK | — | — | AES-256-GCM (sym) | sym | depends on D7 | IMPL (sym) / D7 |

## Exceptions (technically unavoidable, evidenced) and their user-facing text

Each needs a retest at every release or platform/provider update; reviewer: Q01 external review (not yet engaged).

| Id | Boundary | Evidence | Exposure | User-facing sentence (to be put through `i18n/`) |
|---|---|---|---|---|
| EXC-1 | WebPKI server authentication (browsers, ACME, Cloudflare edge, box certificates for visitors) | Probe above: hybrid key exchange negotiated, certificates ECDSA P-256; no PQ WebPKI certificates exist | A future forger of a CA key could impersonate a site to a browser in real time; recorded traffic stays protected by the hybrid key exchange | "In a browser, your connection uses quantum-safe key exchange, but the website's identity is still proven with a classical certificate. The Flagship app checks your server's identity quantum-safe." |
| EXC-2 | iOS 18-25 Secure Enclave wrap (P-256 only) | Before iOS 26 CryptoKit's Secure Enclave offers only `SecureEnclave.P256` key agreement; iOS 26 adds SE ML-DSA (used for device keys, pq-suites §11.2) and SE ML-KEM (confirm on a device before relying on it) | Needs the device-only Keychain blob (never synced or backed up) | "On iOS versions before 26 this device's key is wrapped by the Secure Enclave with classical cryptography." |
| EXC-3 | App and Studio distribution signing | Apple/Google code signing is classical | A forged platform signature could ship code | "Apps are installed through Apple's and Google's stores, which sign them with classical cryptography." |
| EXC-4 | OS packages, firmware, Secure Boot, CI and package registries | Vendor roots are classical | Supply chain outside Flagship | (no user text; release notes) |
| EXC-5 | Passkeys (WebAuthn assertion, sync provider) | No PQ COSE algorithm in platform authenticators | The PRF secret is protected by the vendor's classical sync | "Cloud recovery uses your passkey, which Apple or Google protect with classical cryptography." |
| EXC-6 | Push vendor leg | APNs/FCM auth is ES256/RS256 | Metadata only (payloads content-free or sealed) | "Notifications pass through Apple or Google; they carry no content." |
| EXC-7 | Store receipts | StoreKit JWS ES256, Play RSA | Fraud risk to Flagship only | (none) |
| EXC-8 | Blind-RSA vouchers | `docs/pq-vouchers-research.md`, §7 decision 2026-12-04 | Forgery = fraud against Flagship; who paid stays unlinkable | "Payments use anonymous vouchers whose issuer signature is classical; nobody can learn who paid. A quantum-safe scheme replaces it when a reviewed one exists." |
| EXC-9 | AI providers (connectors, BYOK, Flagship Inference) | Provider must read the prompt; provider TLS | Prompt content at the provider | "AI providers receive what you send them, over their own connection, which may not be quantum-safe." |
| EXC-10 | OpenSSH user authentication (debug access) | OpenSSH has PQ key exchange, no PQ signatures | Owner's debug key | "Debug access uses an SSH key, which is classical; it ends within 7 days." |

## OPEN items (block sign-off), with size

**Plan (2026-12-04).** Every OPEN row below is scheduled in [security/q01-plan-v2.md](security/q01-plan-v2.md) under the
owner's clean-cutover decision. These are the packages that close each row:

| Row | Package |
|---|---|
| B-1 (watch, recovery) | P21, P25 |
| B-3 | P09, P10 |
| B-4 | P04, P30, P33 |
| B-5 | P30 |
| B-6, B-7 | P38 |
| B-8, B-9 | P37 |
| B-10 | P41 |
| B-12b | P22 |
| B-13 | P34 |
| B-14 | P35 |
| B-15, B-16, B-18 | P39 |
| B-17, B-19 | P36 |
| B2 (iOS 26) | P41 |
| E-1 | P44 |

The plan also replaces the B-2, B-11 and B-12 constructions marked done below: pairing v2 becomes QR pipe v3 (P06),
and the `account-kem/v1` deposit becomes the review §2 account backup recipient (P23). Since there is no migration,
their compatibility paths are deleted rather than kept.

| Id | What | Fix | Size |
|---|---|---|---|
| B-1 | ~~Strict only after an owner-signed change~~ **Partly done 2026-12-04**: every scope but a connector's is strict from genesis on the box, `.com`'s clients and the phones (`effectivePolicy`, pq-suites §21.4); phones send only v2 replies and v3 leases; a box with v2 material refuses v1 whatever its policy file says. Installer provisioning, the gym's v2 approver and hybrid gym orders done the same day. The account key's ML-DSA half derived from the IRK seed (pq-suites §25, Q-B1-1 (c)), webapp v2 unlock and v3 leases, the webapp's founding-grant companion and account-key binding at create, the health timer's hybrid boot-key fallback (Q-B1-3) done the same day. **Left:** the watch's PQ start-up path (owner Q-B1-4), recovery's passkey-only rule (Q-B1-2, pending), native tests | watch (Swift/Kotlin + Go/Rust/TS), recovery | 2-3 days left |
| B-2 | ~~Device pairing carries the UMK under X25519~~ | **Done 2026-12-04** (`6950d2b13`): X-Wing seal of the bundle inside the SAS-verified leg, pq-suites §22 | — |
| B-3 | Remote ticket and Studio pairing under X25519 | same construction as B-2 | 2-3 days incl. Studio (Mac/Windows/Linux) |
| B-4 | IRK classical authority (re-pair, device admission at `.com`, lock clear, RCK, DNS broker, debug grant) | route each through `verifyCriticalSignature` with the `account-irk` binding, as the box already does under strict | 4-5 days, `.com` + box + clients |
| B-5 | Browser-wide transport authority on strict boxes | per-order hybrid signatures from the webapp (`lib/pqSign.js` exists for a bound admin key); drop `TransportAuthority.browser` | 3-4 days webapp + box; Remote needs its own answer |
| B-6 | Per-app visitor (`app-aid`) sign-in signatures | hybrid visitor keys (per-app derivation unchanged) | 3 days, all clients + box |
| B-7 | voi.ci page index, piece uploads, thread statements | hybrid signer + browser ML-DSA verify (vendor `pq-verify.js`) | 2-3 days |
| B-8 | `key.ca-hot` artifacts: plan attestations, account-key attestation, service/relay blessing, directory attestations | move each to `verifyCaHybridArtifact` (the pattern of D1-D3) | 2-3 days (plan attestations already scheduled for the B4 cutover) |
| B-9 | D1 backup encrypted to age X25519 | age ≥1.3 hybrid ML-KEM-768+X25519 recipient (verify on the runner), owner makes the key | 0.5 day + owner |
| B-10 | UMK copy in iCloud Keychain / Block Store | decide: own wrap or no sync | decision + 2 days |
| B-11 | ~~SWK/CGK delivery sealed to STK X25519~~ | **Done 2026-12-04** (`f1ee7f4df`): X-Wing to keyd's receive key, pq-suites §23; owner signature still classical (B-4) | — |
| B-12 | ~~LUKS deposit sealed X25519~~ | **Done 2026-12-04**: X-Wing to the account receive key, one move of pre-0.5 copies until 2027-06-30, pq-suites §24 | — |
| B-12b | Share boot copy (D11) sealed X25519 to the share member key | per-share member X-Wing key in the acceptance (pq-suites §24 "Not in this step") | 2-3 days, box + `.com` + all clients |
| B-13 | Tunnel hello, RCK, relay mesh, relay feed, DNS broker | hybrid hello under the `box-stk` binding, hybrid RCK; Rust relay verifies | 4-6 days, box + Rust relay + `.com` |
| B-14 | ~~OHTTP HPKE X25519~~ | **Done 2026-12-06** (`0.5/q01-p35`): HPKE with the X-Wing KEM in TS gateway/client, Go helper, webapp, Swift, Kotlin; shared vectors; owner must mint a fresh `OHTTP_GATEWAY_KEYS` seed under a new key id | — |
| B-15 | ~~Push inner seal X25519~~ | **Server + webapp done 2026-12-06** (`0.5/q01-p36`, pq-suites §38): `flagship/push-seal/v1` X-Wing seal, registration key X-Wing (legacy 32 bytes still accepted for store builds before 0.5); the iOS/Android registration and unseal wait for P19/P20 | natives |
| B-16 | ~~Adapter / publisher signatures~~ | **Done 2026-12-06** (pq-suites §38): vetting keys, attestations and the index are hybrid (the box refuses a classical pin; `.com` signs only with the 128-hex hybrid secret). No separate publisher signature exists in the tree | — |
| B-17 | ~~Peer-backup mail X25519 (box ↔ box only)~~ | **Done 2026-12-06** (`0.5/q01-p36`): X-Wing mail, `pb-mail/v2`, v1 refused, vectors regenerated, holder key 1216 bytes on the wire | — |
| B-18 | Vault owner/writer Ed25519 | **Protocol, `.com` and box done 2026-12-06** (pq-suites §38): hybrid keys accepted, `VAULT_REQUIRE_HYBRID`, new box writers hybrid. Open: phones/webapp still sign the legacy owner key (P19/P20), then flip the switch; "owner as credential" not built | natives |
| B-19 | ~~Box ↔ box TLS accepts classical key exchange; app-sync hello Ed25519~~ | **Done 2026-12-06** (`0.5/q01-p36`): client side hybrid-only to the relay tunnel, siblings, sync stream and peer calls, gossip, LAN-direct copy; app-sync hello hybrid, verified against the head. Remaining (E7): the app-copy hello and the `lan-hint` are still STK Ed25519 (named in the P36 report); listeners stay mixed because browsers and `.services` visitors share :443 | — |
| E-1 | Evidence: DTLS/TURNS on Safari, Firefox, iOS/Android libwebrtc; iOS 18-25 and Android TLS groups toward a box | probes on devices | 1 day with devices |

## Downgrade paths (§13.4)

- **Removed (`ee9f58951`):** `.com` refuses an assurance-policy change to `compatibility` for every scope except a
  connector's (`compatibility-withdrawn`); a box stops its replay at one issued on or after 2026-12-05; the webapp has no
  Turn off, no compatibility signer and none of its strings.
- **Still present:** the iOS (`QuantumSafetyScreen.swift`, `QuantumSafetyViewModel.swift`, `FlagshipCore/QuantumSafety.swift`)
  and Android (`QuantumSafetyScreen.kt`, `QuantumSafetyViewModel.kt`, `core/pq/QuantumSafety.kt`) leave-strict screens and
  their strings: `.com` refuses what they sign. Remove with the next native build (~0.5 day each, not done here: no native
  builds on this Mac).
- **Still present:** the browser-wide grant (`browser-without-pq-authentication` signed into every default strict change,
  `TransportAuthority.browser`, `pqStrictGuard`'s browser pass): B-5.
- **Removed (B-1, 2026-12-04):** the phones' v1/v2 fallbacks (`chooseReplyVersion` / `chooseLeaseVersion` choose only
  v2/v3 in TS, Swift, Kotlin); `legacyPolicyState` as what a box enforces (it is only the replay's start;
  `effectivePolicy` is enforced); a policy file saying `compat` (or none) beside v2 material.
- **Removed (B-1, 2026-12-04, second pass):** the webapp's v1 unlock answer and v2 lease (it sends v2 replies and v3 leases
  only); a webapp-made account's classical first unlock (the webapp binds the account key's derived hybrid key at create).
- **Still present:** the watch's v1 quick approve (refused by every box with v2 material; Q-B1-4) and the co-manager's
  share boot copy (B-12b).
