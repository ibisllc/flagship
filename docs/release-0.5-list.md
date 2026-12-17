# Release 0.5: the work list

Started 2026-11-17 from owner decisions taken during 0.4. Add each item as the owner decides it; the 0.5 journal takes
over once "let's start 0.5" is said.

## Decided for 0.5

0. **FIRST: the store listings** (owner, 2026-11-24). `docs/runbooks/post-0.4-store-listing.md`: API access for
   Claude (App Store Connect key, Play service account), the screenshot improvements the 0.4 set could not make, the
   listing texts, then the upload. The 0.5 release is gated on it (`scripts/check-carryover.mjs`).

1. **The overlay network** (owner, 2026-11-16): key-derived ULA addresses, trusted peers direct and strangers through
   relays, a PQ transport, and one relay mesh. Design: `docs/networking-vision.md`, overlay section.
   **Milestone 1 built (2026-11-28, `docs/overlay-network.md`):** the Flagship /48 `fd21:4e7e:dae4::/48`, addresses
   from a hash of the key and role with their checks, the path picker and its privacy rule (TS, Swift, Kotlin; vectors
   `packages/protocol/test-vectors/overlay`), the transport layer on the box (app copies; a source with direct
   access on also offers its public endpoints), Android (`LanDirectDns`) and iOS (`LiveScreensClient`) with relay,
   direct and LAN-direct as its providers and the old behaviour unchanged, and `.com` discovery
   (`GET /api/users/<u>/overlay`, read token). Needs a `.com` deploy, an endorsed box release and store builds; not
   run on a real box or phone. **Milestone 2 built (2026-11-29, §9 of the doc):** the `udp-direct` provider (QUIC v1
   after hole punching; quinn in a pinned Rust binary on the box, Network.framework on iOS), the relays' STUN echo
   (Rust and TS relays, UDP 3478/3479), candidates only over authenticated channels, the outer key bound to the STK,
   and the owner's opt-in for strangers on all three apps. Android's QUIC stack is the box's quinn through the NDK
   (owner, 2026-11-30; built 2026-11-30, doc §9.7: `rust/crates/flagship-overlay-ffi`, `QuinnQuicDialer`, kwik
   removed; about +1 MB download per phone). Needs a relay deploy, a `.com` deploy, an endorsed box release (with
   `flagship-overlay` pinned), ~~a `libwebrtc.yml` run recorded and pinned so the store build carries
   `libflagship_overlay_ffi.so`~~ (done 2026-11-30: `libwebrtc-157-46563525458`, `d0d6f47b3`), and store builds; punched only in
   user-space NAT tests and on the host JVM so far.
2. ~~Business / Enterprise plan~~: moved into 0.4 (owner, 2026-11-17: "I meant putting the enterprise features in 0.4").
3. **Cluster backup** (the owner's own servers back each other up, orchestrated by Flagship; a paid feature) and
   **Flagship Vault** (end-to-end encrypted off-site backup space, included in plans plus prepaid blocks). Both are in
   `docs/plans-and-backup-offer.md`.
   **Built 2026-11-30 (D6), not deployed** (`docs/plans-and-backup-offer.md` §10): backup policy v2 (`cluster`, vault
   flag), the box's cluster source and holder and vault uploader, `.com` vault routes behind `VAULT = "off"` (D1
   **0171**, S3-compatible bucket by presigned URLs, blocks by voucher, included space by blind tokens, the lapse
   sweep), the webapp (shell v278). D7 (2026-11-30): the webapp's Plan buys vault blocks and claims the included space
   (shell v279); Android and iOS have the whole client side (cluster and vault choice, status, vault setup, Plan's vault
   section, restore from a sibling or the vault), parity row `cluster-backup-vault`. Needs D1 0171, a `.com` deploy, an
   endorsed box release, iOS/Android store builds, a bucket and its secrets before `VAULT = "on"`; open items in §10.5.
4. **Community OHTTP relays** (owner, 2026-11-17): volunteers run relays, and a request picks one at random. Registered
   and health-checked, with Sybil limits. The rule from `docs/outbound-proxy.md` "Failure handling" still applies: if
   our infrastructure fails, the system keeps working.
   **Built on `release/0.5` (2026-11-30), off:** design, decisions and what is left in `docs/outbound-proxy.md`
   "Community relays". `.com` (D1 **0172**, `OHTTP_COMMUNITY = "off"`), the relay kit (`infra/ohttp-relay`
   COMMUNITY.md), the box lane, iOS and Android. The webapp keeps the listed relays (CSP). Owner: apply 0172, set
   `OHTTP_COMMUNITY` to `register` and then `on`.
5. **Turn the marketplace on** (owner, 2026-11-19: hidden in 0.4). It is in the code but switched off
   (`docs/runbooks/results/marketplace-findings-2026-11-19.md`). Before the switch: the listing security scanner
   (`scan_grade` ships NULL today; `MARKETPLACE_SCANNER_PUBKEY_HEX`), moderation and reporting (a report/flag on a
   listing, a takedown path, App Review guideline 1.2 for user-generated content). **0.5 opens with free apps only**
   (owner, 2026-11-30): paid apps are not a condition; their routes stay off behind `MARKETPLACE_PAID` (in-app purchase
   on iOS, guideline 3.1.1, and creator payouts come later; Payments step 7 below). Then flip `"marketplace": true` in `release/version.json`, run
   `node scripts/check-versions.mjs --write`, set `MARKETPLACE = "on"` in both wrangler files, bring back the website's
   `/marketplace/` page and links from git history (removed in the `0.4/marketplace-off` website commit), flip the
   tests that expect its absence (they read the switch or say "0.4"), and ship new store builds.
   **Rebuilt 2026-11-30/12-01 (Chromebook; owner: code kept in Flagship storage, free apps only in 0.5),
   `docs/marketplace.md`:** a listing pins its code bundle (R2), installs build that exact bundle from source, the
   scanner grades the bundle, signed delist, reports + takedowns (`npm run marketplace-abuse`), paid routes off
   (`MARKETPLACE_PAID`); webapp (shell v294), iOS and Android. **Done 2026-12-01 (Chromebook):** R2 buckets `flagship-marketplace`, `-gym` and `-scans`; `.com` secrets
   `MARKETPLACE_REPORT_SALT`, `MARKETPLACE_SCANNER_PUBKEY_HEX`, `MARKETPLACE_SCAN_QUEUE_SECRET` (prod; salt + pubkey on
   the gym); repo secrets `FLAGSHIP_SCANNER_PRIV_HEX` (only copy: lost means make a new pair and update the pubkey),
   `MARKETPLACE_SCAN_QUEUE_SECRET`, `FLAGSHIP_R2_BUCKET`. **Left:** D1 **0173** with the 0.5 `.com` deploy; an R2 API
   token for `flagship-marketplace-scans` as repo secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`,
   `R2_ENDPOINT_URL_S3` (scan reports; grades post without them); an endorsed box release; then the switch.
   Checklist: `docs/marketplace.md` "Turning it on".

6. ~~**voi.ci posts: a capped server copy, older posts from the phone**~~ pulled into 0.4 (`0.4/posts-cap`, 2026-11-21).
7. **voi.ci comments and reposts** (owner, 2026-11-20). Roots already in 0.4: every post has a stable 32-hex id and a
   permalink (`voi.ci/<user>#p-<id>`). 0.5 design to write:
   - **Comments**: a post's comment stream is keyed by (owner, post id). Followers of a post subscribe to it (a
     subscription is held per visitor key, like Messages' threads, never by account name); a new comment is
     signed by its author, sent to the post owner's phone, which accepts or holds it under the page's message rules
     and fans it out to subscribers (push or the next visit). Best effort: a subscriber who isn't online in time
     misses an update and catches up from the stream on the next visit. Comments show oldest first.
   - **Reposts**: a plain repost puts the original (owner, post id, its chunk hash) on the reposter's page and points
     to the original's comments: one shared stream. A **quote post** is a new post with its own text, so it gets its
     own comment stream; it embeds the original as a card (signed reference, rendered from the original's page) and
     the original can show "quoted by" as a count, not a merged thread. Deleting the original turns the card into
     "This post was removed".
   - Moderation: reports and blocks from Messages apply; App Review 1.2 (user-generated content) needs report, block
     and a takedown path before comments ship.
   - **Owner decision (2026-11-20): who may comment = whoever the owner lets see the page** (public page: anyone the
     page lets in; a limited page: the people it is limited to). One toggle on post creation, "Allow comments", per
     post and sticky from the last choice. No case-by-case moderation (no approval queue). Still needed for the
     stores and the law: the owner can delete a comment on their own post and block its author (Messages' block),
     visitors can report a comment, and `.com` honours takedowns (DMCA, abuse).
   **Built 2026-11-28 (D1, D2), switched on** (`release/version.json` `voiciComments: true`, `.com` `VOICI_COMMENTS =
   "on"` in both Workers). Design: `docs/voici-and-messages.md` §15. Protocol `packages/protocol/src/voiciComments.ts` +
   post fields `comments` / `repost` / `quote`; vectors `test-vectors/voici-comments/` (TS, webapp/flagship-web, Swift,
   Kotlin). `.com`: D1 **0170** (posts, comments, post takedowns, follows, comment reports), the stream, pending /
   accept / delete, the owner's own comments (`/comments/owner`, `flagship/voici-owner-comment/v1`), follows (Web Push),
   comment reports, `takedown-comment` / `takedown-post` (+ restore, `npm run voici-abuse`), `GET
   /api/voici/pages/<u>/meta` (removed posts, comments on, quoted-by per post, `refNames`). voi.ci site: comments (read,
   write, report, follow; the owner's marked Author), Repost / Quote buttons (the `/app/voici-repost` link), repost and
   quote cards that follow a renamed original, removed posts. Webapp (shell **v276**), Android and iOS: the owner's
   device accepts or deletes waiting comments on every inbox refresh, Allow comments (sticky), a post's Comments with
   Delete and Block author, the owner's own comment, "quoted by" and the original's current name in the post list,
   reposts and quotes from the link. A rename: refs resolve by pageId (§15.1 "After a rename"). Delivery: the `.com`
   lane only (§15.2). Live gym group `voici-comments` (`tools/live-e2e/groups/release05/`; offline tests pass, not run:
   no UpCloud credit). iOS mock `.com` answers the comment routes (`VoiciCommentsLoopTests`). Left: the gym run, D1
   0170 in production, store builds (deploy `.com` with comments on only with them), native review of the new strings.
   Later: limited pages (§15.10).

- **Rename an account that has servers, pages or Messages** (owner, 2026-11-23). In 0.4 a rename (paid, a friend's name
  grant, or choosing a name at sign-up) only works before the account has a server, a voi.ci page, Messages or a
  quantum-safe key, so the dibs page no longer says "your servers move to the new name with you". Build the re-home in
  docs/naming-recovery-and-name-change.md (every server to `<server>.<new>`, new certificates, the phone re-signs each
  box's entitlement, app links, voi.ci named links, fshp.app names, access lists, offline boxes on their next check-in),
  re-sign pages and Messages records, keep the quantum-safe binding, and teach every client that its account was
  renamed (today a renamed account looks deleted to its other devices). Then put the promise back on the dibs page.
  **Partly built 2026-11-28** (naming doc §5 "Re-home as built"; members decided: new invites, "App members after a
  rename"). Done: `.com` keeps the signed rename order (D1 **0168**) and tells the account's own devices
  (`GET /api/accounts/:old/renamed`) and boxes (`POST /api/server/:host/rename`) the new name, nobody else; the box
  verifies the owner's orders under its pinned authority and re-homes through transfer-a-box's marker, online and
  after being off (`accountRenameRehome.ts`); the webapp, Android and iOS follow a rename instead of showing "This
  account was removed"; vectors `test-vectors/name-change/`. `has-servers` and the page / Messages / quantum-safe
  refusals stay on until the rest lands, in this order:
  **C4 (2026-11-28):** step 1 done (D1 **0169** `server_renames`; boot alias decision in the naming doc §5); step 2
  done for `.com` (one-off voi.ci links rewritten; app links and named links already resolve live) and for the server
  order (the renaming browser signs it again); boot-key bindings re-bind by themselves after the re-home
  (`ensureBootKeyBinding` under the new name); step 4 done (webapp; phones rename only at sign-up, before any other
  device). Left: direct names (fshp.app) and serving policies/leases re-signed by the renaming device, steps 3, 5, 6,
  7. Parity is green (the admin-key-recovery local label is allowlisted: the phones keep it in the Keychain/Keystore).
  **C5 (2026-11-28):** steps 2 (serving policies, direct-access and direct-name orders re-signed by the renaming
  browser), 3 (pins and box sessions carried on iOS, Android and the webapp), 5 for voi.ci and Messages (page index
  re-signed, Messages state and call hours re-sealed; `.com` moves the rows, takes the old index off voi.ci, refuses
  only while draft posts wait: `voici-drafts-pending`) and 6 (members marked `linkChanged`, new invites in all three
  apps) are built and tested; webapp shell **v272**. Left: step 5's quantum-safe part (the phone re-binds its
  account-irk ML-DSA key under the new name, the browser its admin-root one, and the assurance-policy chain is carried
  with a genesis that names the old head), so `has-servers` and the quantum-safe refusal stay on; then step 7.
  **Built 2026-11-28 (C6).** Quantum-safe: the phone (iOS, Android) moves its account-irk (and an admin phone's
  admin-root) ML-DSA key to the new name and binds it again with the same key; the renaming browser binds the admin
  root again; device bindings name only the device and stay (`.com` refuses a different ML-DSA key across the rename).
  The policy chain moves with each server's scope and goes on through a carry (`flagship/assurance-policy-carry/v1`,
  `assurancePolicyCarry.ts`; vectors `test-vectors/assurance-policy/carry.json`, TS, webapp, Swift, Kotlin) that names
  the old head and the rename order; `.com` lists what to carry (`GET /api/accounts/:u/assurance-policy-carries`),
  takes a carry only with its order and refuses a plain change before it (`carry-required`); a strict box keeps its
  state through the re-home and follows a carry only with an order it verifies. A box that missed its direct-access
  order (not re-homed yet) takes it from `.com`'s list. `has-servers` and the quantum-safe refusal are lifted (an
  account with servers keeps its old name held); live gym group `rename` (two boxes, one off through the rename;
  not run yet); the dibs page promise is back in all 7 languages. Webapp shell **v273**. An admin phone (iOS,
  Android) carries too (C7): after the binding pass that follows the rename, and from Settings, Quantum-safe protection
  ("Move protection to the new name"), signed hybrid by the admin root's bound PQ half, else as its own admin device
  (`admin-device`, the device's PQ key; `.com` and the box check its grant under the new name). Left: the live gym
  run. (Checked 2026-11-28: the renaming
  browser already re-mints every other device's grant under the new name, admin grants under the admin root, since
  C4 step 4 (`remintOtherDeviceGrants`); phones rename only at sign-up, alone on the account. So an admin phone that
  did not rename already carries as its admin device.)
  Steps 1-7 below are done (C4-C7); only the live gym run of `rename` is left, and it gates the Settings entry.
  1. ~~`.com`: move the servers in the rename batch~~ (every `server_domain` column, `routing.subdomain`, the
     server-scoped `username` columns now listed as refused in `packages/storage/src/accountRename.ts`), with a
     schema-coverage test; a `server_renames` alias so the boot routes still find a box whose `/boot/server-domain`
     names the old host (or the box rewrites `/boot/server-domain` through privd); DNS needs nothing (root wildcard).
  2. ~~Records signed over a server name~~: boot-key bindings (the box re-signs under its STK), the server order (the
     phone re-signs), serving policies and leases, direct names (fshp.app: new derived names), service aliases and
     app links (`appHome`), voi.ci named links' targets.
  3. ~~Phones~~: carry each box's key pin and session to `<server>.<new>`, answer the box's entitlement request for the
     new canonical without a first-contact prompt when the STK matches the pinned one.
  4. ~~The renaming admin device~~: re-mint every other device's grant under the new name (today it re-mints only its
     own, `settleRenamedAccount` / `LiveNameChoiceOps.settle` / `AccountRenameFinisher`).
  5. ~~Pages and Messages~~: re-sign the voi.ci index and Messages records under the new name, then drop those refusals;
     quantum-safe: bind the account-irk / admin-root keys again under the new name and carry the policy chain.
  6. ~~Members~~: the box marks members who joined before the rename, the member list says "link changed", the apps
     offer "Send a new invite" (per member and all), copy through `i18n/`.
  7. ~~Lift `has-servers`, a gym group~~ (rename with two boxes, one off), then the dibs page promise in all 7 languages.

- **Low-order Ed25519 keys, phase 2** (owner, 2026-11-24; external report, severity Low, defence in depth). Phase 1
  (backend, non-breaking) is on `main`: `edSync` refuses any key that is not canonical or is of small order
  (`isAcceptableEd25519PublicKey`) before the memo and the native path; `.com` never attests such a share key; the box
  refuses it as a share member key; shared vectors `packages/protocol/test-vectors/ed25519-low-order/` (TS, Rust).
  Items 1-5 built 2026-11-28 on release/0.5; `npm run parity` is green (every port reads the vectors):
  1. ~~iOS~~ done: `Ed25519Keys` + `isValidCheckedSignature` (FlagshipAPI, CFlagshipPQ's strict point decode) in front of
     every CryptoKit verify; voi.ci `CanonicalJson.ed25519VerifyHex` on `PqHybrid.ed25519VerifyStrict`;
     `SecretRequestCoordinator` never takes a refused key at first sight.
  2. ~~Android~~ done: `CheckedEd25519Verify` (Bouncy Castle full validation, then Tink) at every verify;
     `SecretRequestCoordinator` refuses such a key before `FirstContact.judge`.
  3. ~~Webapp and voi.ci site~~ done: `lib/edKey.js` (`verifyEd25519`, `verifyEd25519Sync`) behind every verify
     (`voiciCore.js` both copies, `rescue.js`, `keystore.js`, `serverShare(s).js`, `bootApproval.js`, `boxKeyPins.js`,
     `maintainerTrust.js`, `accountKeyRotation.js`, `accountKeyChange.js`); the Firefox extension's `daemonStatus.js`
     has the same rule on y alone. Shell **v264**: the owner signs it. The webapp's own first-sight pin
     (`serverPins.js`) does not check the key (its tests pin placeholder keys); every verify under it fails anyway.
  4. ~~Go boot helper~~ done (`internal/unseal/edkey.go`, `lease.go`, `v2.go`). It rides the initramfs: **a real
     unlock on a box built from this tree before the box release ships**.
  5. ~~Swift, Kotlin and Go run the shared vectors~~ done (also the webapp).
  6. ~~Strict verify in `edSync`~~ done (owner's default): S < L, canonical R and A, A not of small order, the
     cofactorless equation (noble's `zip215: false` is still cofactored, so `edSync` checks it itself; WebCrypto stays
     the fast path). Vector `test-vectors/ed25519-strict/` (`tools/ed25519-strict-vectors.ts`): a mixed-order R that
     ZIP-215 accepts and the strict rule refuses; iOS (CryptoKit), Android (Tink) and the webapp's WebCrypto
     `verifyEd25519` refuse it too (tests). ~~Open: the webapp's noble sync path (`verifyEd25519Sync`) still
     accepts it~~ done (`2756cb34f`: the sync path is strict too). Proof of possession for the share-key attestation: skipped (low
     value: the request already needs the account's admin signature and the attestation names no account).
  7. ~~v2 `ClaimUsername`~~ done: `flagship/claim-username/v2|<username>|<irkPub>|<aidPub or empty>|<adminRootPub or
     empty>|<issuedAt>` (`usernameClaim.ts`, the claim in `POST /api/accounts`). `.com` takes v2 only (every 0.5
     client signs it; old store builds can no longer create an account), and a key present in the body must be well
     formed. Vectors `test-vectors/claim-username/` (`tools/claim-username-vectors.ts`; swapped AID, swapped or
     stripped admin root, v1 bytes as v2), read by TS, the webapp, Swift and Kotlin. Webapp shell v264 (unsigned).

- **Shrink the phone apps** (owner, 2026-11-24). 0.4 added about 6 MB to each app's download: our libwebrtc build
  (`libwebrtc-157-44099203173` carries every video codec; Android arm64 `libjingle_peerconnection_so.so` 12.8 MB
  installed / 6.1 MB gzipped, iOS arm64 `WebRTC.framework` 10.5 / 5.1 MB) and 1.5 MB of welcome-art PNGs. Calls only
  ever negotiate Opus + VP8 (`checkVoiciCallSdp` / `VoiciCalls.checkSdp` refuse anything else, and the frame crypto's
  clear-header rule is VP8's), so VP9 and AV1 are dead weight. Branch `claude/friendly-goldberg-f0jbky` (`e7be6196e`):
  `tools/libwebrtc/gn-args.txt` drops VP9, libaom and dav1d (H.264 hardware stays); `apply-overlay.py` gains a
  NO_AV1 path for Android's AV1 JNI/jar targets; Android welcome art as WebP (1.49 to 0.14 MB); iOS `WelcomeArt`
  lossy compression. Shipping pin: **`libwebrtc-157-46563525458`** (2026-11-30, `d0d6f47b3`): the same VP8/Opus-only
  build plus Android's overlay QUIC library; it replaced the first shrink pin `libwebrtc-157-45414303796`.
  1. Size: `tools/libwebrtc/use-artifacts.sh <green run>`, release builds of both apps, per-ABI `.so` / framework
     size installed and download (App Thinning report, `bundletool get-size`) against 0.4. Under ~1.5 MB of download
     saved per platform: ask the owner whether to keep VP9.
  2. Calls on real devices, audio and video, both directions: iOS and Android each with Chrome and Safari, and iOS
     with Android; audio-only then camera on mid-call, camera flip, an app-placed call and a ring-back; stats show
     VP8 + Opus. Android: `check-aar` passes, no crash at `PeerConnectionFactory` init or reading the codec lists.
  3. All green: `tools/libwebrtc/pin-release.sh <run>`, merge the branch with the new pin, store builds with 0.5.
  4. ~~Webapp welcome art as WebP~~ done 2026-12-01 (shell v293, unsigned): `/welcome-day.webp` and
     `/welcome-night.webp` at cwebp q95 like Android, no PNG fallback (every supported browser decodes WebP); 1.40 MB
     to 0.23 MB precached per install. `scripts/welcome-art.test.ts` checks the WebP copies (CI installs dwebp).
  5. Later (not 0.5): VP9 compresses ~30-40 % better than VP8. Using it is a protocol change (the SDP check on three
     platforms, a VP9 clear-header rule in the frame crypto, vectors, VP8 kept for old apps) plus the build flag.

- ~~**Android join registers an empty FCM token**~~ done 2026-11-28 on `release/0.5`: Android joins with the phone's
  real token (`CurrentPushToken`: the UnifiedPush endpoint, else FCM) or no registration; iOS and the webapp drop
  their placeholder tokens (the webapp's was refused outright; shell **v271**). `.com` refuses an empty token at
  register and at admit (before storing anything), admits a join with no registration (quarantine via its
  `device-added` audit row, taken up by the first registration), D1 **0167** drops the empty rows, and `push voip
  failed` names the APNs host. Ships with D1 0167 before the `.com` deploy and store builds. (found 2026-11-26 in the device call test). `JoinDeviceViewModel`'s
  `providerToken` defaults to `""` and `JoinDeviceScreen` never passes one, so every Android join's admit stores a
  `push_tokens` row with platform `fcm` and an empty token, and every push to that account then costs one FCM 400
  ("not a valid FCM registration token"). A build without Firebase (or a phone without Play services) then has only
  that row and never rings. Fix both sides: the join sends the real token of the phone's transport (FCM, or the
  UnifiedPush endpoint with platform `unifiedpush`) or no push registration at all, and `.com`'s admit refuses an
  empty provider token like `serverShares.ts` does (`providerToken required`); delete existing empty rows (one on
  2026-11-26). Same release: `push voip failed` (`pushBridge.ts`) logs which APNs host refused, so a sandbox token
  (Xcode build, 403 `BadEnvironmentKeyInToken` after the sandbox retry) is told apart from a production failure.

- ~~**Store art: three changes that need an app build**~~ app side done 2026-11-28 on `release/0.5`: a "Video
  offered" chip on both ringing screens (the store capture passes the world's `video`), the Wear chips and tile in the
  brand teal (`StatusPalette.DARK_ACCENT*`, `WearBrand`), Social as list and pane on an iPad and an expanded Android
  window (Calls until a conversation is picked; it counts as seen only from the call button), and Access control in
  two columns there. Left: the recapture (an Android tablet takes the two panes only at an expanded width, so the
  10" capture may need a lower density than its 400 dpi). (owner, 2026-11-27, from the store-art review; the 0.5 art was
  rendered without them). (1) A "video offered" mark on the ringing screen (iOS `VoiciRingingStage`, Android
  `VoiciCallActivity`; a new i18n string), so slide 01 says the caller offers video. (2) Teal chips on Wear OS (the
  servers list and the tile use the system's grey chips; the brand accent there would match the phone). (3) Wide
  layouts on tablets: a two-pane Social (the list beside the open conversation or the Calls page, iPad and Android
  tablets) and Access control in two columns on a wide screen; the 0.5 art draws both a size larger instead
  (`docs/store-assets/capture-plan.md`, slides 03 and 05). Recapture with `scripts/store-assets/capture-*.sh` after.

- ~~**iOS build chat: English on every language's screen**~~ done 2026-11-28 on `release/0.5`: every title goes
  through `String(localized:)` and the credits line is a one/other pair (`used %@ credit` / `used %@ credits`), with
  translations in `i18n/ios`; the slide 08 recapture is left. (found 2026-11-27 rendering the store art). The chat's title
  (`VibeCodeSessionScreen.title`: "Ready to deploy", "Your turn", "Building", "Live", "Failed" …; only "Deploying"
  and "Vibe code" go through `String(localized:)`, though `i18n/ios` already translates them) and the per-reply
  "used N credits" (`ModelMenuText.creditsUsed`, a plain interpolation) are hard-coded English. Wrap both (the
  credits line with a plural), then recapture slide 08 (`capture-ios.sh --only 08`): the 0.5 art shows the English
  title on iPhone and iPad in every language, and its chat has no credits line for that reason.

- **Store art: an iPhone Duo set** (asked 2026-11-27 by the store session). App Store 1.4 still carries five
  English 0.3-era `APP_IPHONE_DUO` shots. Pipeline done 2026-12-01 on `release/0.5`: class `iphone-duo` (2853 × 2007
  landscape, the open Duo's inner display, the size App Store Connect took for the 0.3 set) in `store/store.json`,
  the capture plan, `capture-ios.sh` (`--device iphone-duo`; open the Duo in Device Hub when asked) and
  `StoreCaptureTests` (wide layout), and the uploader maps it to `APP_IPHONE_DUO` (so an upload refuses a pack
  without it). `render.mjs check --release` names a missing set in one line. Left: capture and render it with the 0.5
  build, together with slide 08's title. `main`'s uploader (the store session's) has no Duo mapping yet.

- **SHIP BLOCKER: a real-device call matrix on the VP8/Opus-only libwebrtc.** release/0.5 pins
  `libwebrtc-157-46563525458` (`d0d6f47b3`: the app-shrink build plus Android's overlay QUIC library), and the full
  matrix has not run on it (row 1 passed on the earlier shrink build). Before 0.5 ships: iPhone ↔ Android, each ↔ a
  browser (voi.ci), over Wi-Fi and cellular, audio both ways, plus video offered and declined
  (`docs/runbooks/pre-0.5-call-codec-tests.md`). If any fails, the fallback `libwebrtc-157-44099203173` (0.4's) would
  also drop Android's `libflagship_overlay_ffi.so`, so Android's direct UDP path goes with it unless a new run carries
  both.
- ~~**`/remote` and `/join` carry their relay parameters in the fragment**~~ done 2026-12-01 (webapp shell v291, iOS,
  Android; the AASA claims both paths without a query; vectors `test-vectors/relay-app-links.json`, TS, webapp,
  Swift, Kotlin; the query form still parses). (external report, 2026-11-28; main makes the
  remote browser confirm the 6-digit code before it takes a ticket). `buildRemoteApprovalUrl` and the `/join` link
  (`crossDevicePairing.js`) still put `s`/`k` and `sid`/`pk` in the query, while `/share`, `/invite-accept` and
  `/access` use `appLinkFragmentUrl`. Move both to the fragment; the webapp, iOS (`DeepLink.swift`, which reads `/join`
  only from `queryItems`) and Android parsers read the fragment and still accept the query for a while. Tests or vectors
  for both forms.
- ~~**The envelope-forgery tag inventory hangs on release/0.5**~~ done 2026-11-28 (found 2026-11-27).
  `tools/adversarial/tests/envelopeForgery.test.ts` (AT-ENV-10) never finished: its driver spun on
  `signRekey`/`verifyRekey` from the account key rotation (`4bd18c514`). Now `NOT_DRIVEN` in
  `tools/adversarial/tests/support/seeds.ts` names the pairs that are not object envelopes (Rekey, AccountKeyRotation,
  AccountKeyRotationPq, DeviceKeyRotate; covered by test-vectors/account-key-rotation), `OrgReadTokenRequest` and
  `DeviceReceiveKey` have seeds and are driven, the rotation tags are classified and the duplicate org entries merged.
  The file runs green in about 40 s.

- ~~**The box's update-order read takes its own read token**~~ done on main 2026-11-28, after box release c9eb06aa went live (owner: break the boxes left behind; production had one live box). (external report, 2026-11-27). The other four consume-once
  deposit reads already need the box's token; `GET /api/server/<d>/update` does not, so anyone with a box's name can
  use up a pending update order. Main already makes the box send its token there (`boxReadToken.ts` OWN_DEPOSIT,
  the update poller's fetch). In 0.5, `.com` gates that read like its siblings (`gateServerRead`; the route test
  `apps/com/test/depositReadGates.test.ts` then expects 401 anonymous). Order: the endorsed box release first (boxes
  learn to send the token through this very lane), then the `.com` that gates it; a box that never took that release
  stops seeing update orders and needs an owner action or a reburn.

- **Org server codes bind to the real box** (external report, 2026-11-27; main keeps unredeemed codes out of the
  export and refuses server-code ceremonies, `e5197fd91`). Before any client issues org server codes: the admin
  client makes an enrolment key carried only in the recipe, `canonicalOrgServerCode` commits to its public key, and
  `handleOrgServerRegister` also needs its signature beside the box's STK (not `delegatedPubKeyHex`). Shared vectors
  TS, Swift, Kotlin. **Built on `release/0.5` (2026-11-28).** `flagship/org-server-code/v2` names `enrolmentPubKeyHex`
  (never the delegated key); the recipe carries `enrolmentSeedHex`; `install-helper sign-server-register` adds
  `enrolmentSignature` (the same register bytes, by the enrolment key); `.com` answers 403 `org-enrolment-signature`
  without it and leaves the code unused. Key makers and checks in TS, Swift, Kotlin; vectors `test-vectors/org-servers`
  `enrolment` (good; none; another key; the STK in its place; a code from another org). Ceremonies refuse every
  server-code version. Order: the endorsed box release (its install-helper signs) before org recipes are made; old
  v1 codes are void. Open: no client issues org server codes yet (no screen builds an org recipe); the seed stays in
  the box's `install-blob.json` after registration (harmless: a code registers once).
- **Org reads need the org read token** (external report, 2026-11-27). **Built on `release/0.5` (2026-11-28).** `.com`
  refuses every tokenless org GET (401 `org-read-token-required`, no compatibility window, owner) except the public
  `plan` and the invite offer (invite-key proof alone; its answer now carries the org's `authority`, so a joiner
  verifies the chain before accepting). Scopes (`orgReadScope`, docs/account-read-token.md "Org routes"): `/log`,
  `/export` admin (org admin or servers-add); `/keys` admin or one of the org's boxes; `authority`, `seats`,
  `ceremonies` also a seat waiting for an admin (it mints with the member key it accepted with); the rest any live
  seat or box. An org admin's seat reads as admin with its member key too (reads only). The box sends it since main
  `73df9f8cd`; the webapp (`lib/orgReadToken.js`, shell v263), iOS and Android (`OrgReadTokens`) mint without a prompt
  (admin seat key while unlocked on the phones, else the seat member key from the session's UMK), keep it until 10
  minutes before expiry and mint again after a 401. Vectors `test-vectors/org-read-token` (TS, Swift, Kotlin,
  webapp). Order: the endorsed box release that sends it, then the enforcing `.com`, with the store builds. Open: a
  phone member seat whose session holds no UMK reads nothing until unlocked; the webapp keeps tokens in memory only
  (a reload mints again).
- **Org invite: link-key proof for read + accept, and withdraw** (found 2026-11-27). **Built on `release/0.5`.** The
  link key `k` derives `offerKey = HKDF(k, "flagship/org-invite-offer/v1")` and a hybrid invite key from
  `HKDF(k, "flagship/org-invite-key/v1")`; `inviteKeyPub` is in `OrgSeatInvite`'s canonical bytes. `GET invites/<seat>`
  needs a fresh invite-key signature (`flagship/org-invite-read/v1`, ±5 min; else 404 as for no invite); the accept
  carries an invite-key signature over `canonicalOrgSeatAccept`, stored and served in `/seats`, checked by `.com`
  (accept and grant), admin clients and the connector box. SAS kept; a mismatch says someone else accepted. New
  admin-signed withdraw (`flagship/org-invite-withdraw/v1`, deletes the invite and any unadmitted accept, logged).
  Vectors `test-vectors/org-invite-key` (TS, Swift, Kotlin, webapp). Pending invites from before 0.5 stop working:
  re-send after 0.5 (release notes).
- **Org founder-removal and recovery notices are observed by `.com`** (external report, 2026-11-27; main refuses
  those entries until then, `6dd5a89b0`). The notice is a ceremony keyed by its body hash, opened at least `wait`
  before the append by `.com`'s `openedAt`; the veto window is `[openedAt, openedAt + wait)`; a new `OrgChainOptions`
  input carries the observed open time in every verifier (TS protocol, daemon pin, Swift, Kotlin, webapp bundle).
  Pending approvals and vetoes refuse `notAfter < now` and test the freeze at the signed time or now (as
  `authorizeOrgOrder` does); records get a two-sided `issuedAt` bound. Vectors: a backdated notice, a late veto that
  must count, an evaded freeze. One at a time (owner, 2026-11-27): while one delayed-change notice is open (observed,
  not yet executed, vetoed or withdrawn), `.com` refuses to open another for that org, and the protocol rule holds it
  in every verifier: a delayed change's observed open time must be at or after the previous one's execution. Vector:
  two notices opened in parallel, the second is refused. **Built on `release/0.5` (2026-11-28).** `.com` stamps a
  notice ceremony (payload `{ record }`) and keeps it as a `notice` object; `GET …/authority` serves `noticeOpenedAt`;
  every verifier takes it (TS, the box's org pin keeping the first time it saw, Swift, Kotlin, webapp bundle).
  Codes `notice-unobserved`, `notice-backdated` (dated more than 5 minutes from `openedAt`), `notice-early` (before
  `openedAt + wait`), `notice-overlap`; `.com` `409 org-notice-open`, `org-veto-late`. Pending approvals and vetoes
  (`verifyOrgApprovers`, ported as `verifyApprovers`) test the freeze at the signed time or now; freezes within 5
  minutes of arrival, records within 7 days. Vectors (`test-vectors/org-authority` chains and `approvers`, all four
  ports): backdated, late veto that now counts, evaded freeze, parallel notices. The approvals inbox (webapp, iOS,
  Android) shows when Flagship saw a notice. Main's temporary refusal is gone on this branch. Order: `.com` with the
  box release and store builds (older clients cannot verify a chain holding a delayed change; none exist in
  production). Open: no client builds or withdraws a notice yet (a notice closes when executed, vetoed, superseded or
  lapsed).
- **Per-app visitor identity scoped to the hosting account** (external report, 2026-11-27). App AID v2 =
  HKDF(UMK, `flagship/app-aid/v2|<accountZone>|<appRef>`) in all four twins, their consumers and vectors; a flag day
  (owner: breaking is fine). **Built on `release/0.5` (2026-11-28).** `accountZone` = `<account>.<data apex>` of the
  box name the client signs for and posts to (`appAccountZone`; TLS proves it, never a link parameter): knock and
  invite links always name the box's `flagship.services` name, so fshp.app, voi.ci and custom domains land on one zone
  and an org app scopes to the org; a name off the data apex gets no id. A stable key isn't possible (the AID rotates
  in 0.5); a rename with servers (built in 0.5, step 6 of the rename item) marks members and re-invites them. Decision and rationale: `docs/service-access-gating.md`
  "Per-app identity"; vectors `test-vectors/app-account-id` (TS, webapp, Swift, Kotlin). Box unchanged. Members
  re-join through a fresh invite (release notes). Ships with the store builds and the webapp.

- **Release requirement updated 2026-12-03.** Implement [the mandatory PQ gate](runbooks/0.5-RESUME.md#13-post-quantum-release-gate). The following describes the previous implementation.
- **Quantum-safe strict on for every server** (owner, 2026-11-27: "everything PQ-safe in 0.5"; "PQ" is a marketing
  term until the external audit). **Built on `release/0.5` (2026-11-28)**, `docs/architecture-v2/pq-suites.md` §21.
  Strict with two labelled classical exceptions the owner can avoid: browsers (webapp, Remote) and AI providers
  (Flagship Inference, own keys). No owner step: after each unlock an admin phone backfills grant companions
  (`.com` `POST /api/accounts/:u/device-grants/:grantId/pq-signature`), then signs the default strict change for every
  server at generation 0 (never one an owner changed), and re-signs the server order hybrid. A new server goes strict
  at the admin phone's next pass once it is up. Readiness (else the app explains): every device bound and with its
  grant companion, the server's STK and boot-key bindings, and a signed recovery record **with the passkey path**
  (strict releases recovery only through it). Honest paths strict broke, fixed: every box order without its own
  hybrid half (now carried by how it arrived: a device's PQ channel, a vouched-for sibling, or the browser
  exception on a live paired session; `pqAuthority.ts` `TransportAuthority`), `.com`-deposited decommission,
  migration and account self-delete (now carry `pqSignature`), app copies over the LAN (strict copies use the relay),
  devices admitted before grant companions. Left for the gym: a live run of all of it; webapp-only owners (no phone)
  are not moved to strict; a webapp-signed deposit to a strict box is refused; iOS waits for the admin root when the
  account has several servers. Store builds, a `.com` deploy (no migration) and an endorsed box release ship it.
- **Account key rotation, Phase 4 gaps closed** (owner, 2026-11-27: the whole rotation ships in 0.5).
  **Built on `release/0.5` (2026-11-28)**, `docs/account-key-rotation.md`. Admins promoted by grant act as admins on
  `.com` (the gate takes their device key unless `bareRootOnly`), on the box (the device book's admin grants feed
  `authorizeSensitiveOrder`) and in all three apps (`isAdminDevice`, `adminSigningKey`); the bare-root-only list is in
  the doc. On accounts with an admin root, recovery writes carry `adminSignature`, re-pair initiates count only an
  admin's signature as the registered-key credential, and device admits must be vouched for by an admin
  (`admitSignerPubHex` in the pairing bundle; device-pairing vectors). Devices joined before bundles named the root
  pin it from `flagship/admin-root-attestation/v1` (account key + root, D1 **0165**, published by a root-holding
  device). Old backups open with retired account keys on every client (the box needs nothing). Webapp shell **v265**
  (unsigned). The `.com`-deposited orders of a grant admin now carry its device key's hybrid half (Android, iOS; the
  webapp signs no hybrid half for a grant). Left: the iOS/Android mock gyms and a device run were not run; the box
  changes need an endorsed release; store builds; D1 0165 before the `.com` deploy.
- **Account key rotation, Phase 5: the servers' keys** (owner, 2026-11-27). **Built on `release/0.5` (2026-11-28)**,
  `docs/account-key-rotation.md` "Servers". After a change the admin device sends each server its gossip key (CGK) and
  workload key (SWK) re-keys (`flagship/cgk-rekey/v1`, `flagship/swk-rekey/v1`, admin-root-signed, hybrid half while
  strict; the SWK one names the key it replaces by `flagship/swk-commit/v1`) through the new `.com` lane
  `/api/server/:host/rekey-deposit` (no migration; kept 90 days), seals each disk key's copy on `.com` again to the new
  account key (`POST /api/server/:host/sealed-luks-key/rekey`, `luks-rekey-confirm/v1` by the new key), and every kept
  device pairs itself again. The box keeps verified re-keys on disk before applying and clears a family only once its
  key moved (resume after a crash, off-then-back); keyd follows the lane under its own admin-root pin and replaces the
  keys itself (`owner.rotate`, `rekey.cgk`, `rekey.swk`, TS and Rust); a replaced SWK still opens what it sealed and
  app member ids keep the first SWK. Vectors `test-vectors/server-rekey` (TS, webapp, Swift, Kotlin). Webapp shell
  **v266** (unsigned). B9 (2026-11-28) closed the loose ends: the disk's keyslot moves to a fresh passphrase (re-key
  family `disk`, `flagship/disk-rekey/v1` signed by the admin root and confirmed by the new IRK; privd/broker
  `host diskkey` add, then `.com`'s copy, then kill every other keyslot and prove one is left; journaled, rollback
  only before the copy changed; TS and Rust broker and keyd in step), the clients rebuild and resend what a server
  still reports due (Retry and at unlock, all three), Restore from other servers tries the retired account keys (all
  three), and the webapp stops with a sentence where a strict server would refuse a browser admin-by-grant's
  deposited order (browsers hold no device PQ key); webapp shell **v267** (unsigned). Left: the keyslot change ran
  only against a stub `cryptsetup` and a fake volume (no loop-device or metal drill yet; an auto-unlock server asks
  the phone once at its next start until a new lease is made); no gym, device or real-box run; ships with an endorsed
  box release, a `.com` deploy and store builds.

- **Account key rotation, Phase 6: other owners' servers** (owner, 2026-11-27). **Built on `release/0.5` (2026-11-28)**,
  `docs/account-key-rotation.md` "Other owners' servers". After a change each device moves every share in "Shared with
  me" (`flagship/server-share-member-rollover/v1`, `POST /api/shares/rollover`) and every app it joined
  (`flagship/app-aid-rollover/v1`, `POST /api/service-access/aid-rollover`) to the keys the new UMK gives, each signed
  by the old key, the new key and a per-relationship rollover key that `.com` attests only for a device active after the
  change (`POST /api/accounts/:u/devices/:id/rollover-key-attestation`, keyKind `rollover`; no migration). The box keeps
  the first move from a key, ends the old key's sessions and refuses it after; the moves ride the app journals (`share`
  entries' `rollovers`, `aid-rollover` entries), and the Rust access authority makes the same changes (shared write
  vectors). "Shared with me" moves to the new key's list. Vectors `test-vectors/identity-rollover` (TS, Rust, webapp,
  Swift, Kotlin). Webapp shell **v268** (unsigned; progress card line). B11 (2026-11-28) closed the loose ends: the phones'
  progress cards show the moves too (same wording as the webapp), the owner's app seals a co-manager's start-up copy on
  `.com` again to the moved member key when it opens the server's sharing section (the box lists each share's
  `rollovers`, `.com` the copy's `unlockMemberPubHex`; the moves sent with it re-point the co-manager's start-up
  notices, `movePushKey`, and let a leave signed with the moved key through), and a test covers a moved co-manager
  withdrawing an earlier invite; webapp shell **v269**. Left: apps joined on a phone before this build are not known
  to that phone, so it can't move them (the webapp, or a re-invite, can); Rust checks only the signatures (the daemon
  checks the CA attestation, Rust has no CA chain); no gym, device or real-box run. Ships with a `.com` deploy, an endorsed box release and store builds.

- **Account key rotation, Phase 7: the device holding the admin key is lost** (owner, 2026-11-27). **Built on
  `release/0.5` (2026-11-28)**, `docs/account-key-rotation.md` "Lost the device that held the admin key". On an account
  that pins an admin root the recovery fetch holds the escrowed root back (`adminRootHeldBack`); a device asks for it
  with a fresh request key and the passkey-checked recovery proof (`flagship/admin-root-recovery/v1`,
  `POST /api/users/:u/admin-root-recovery`, D1 **0166**), every device is pushed, the admin root or an admin-grant device
  may veto during the 3-day wait (`/veto`, the vetoed key blocked a day), and only afterwards does the same request key
  get the ciphertext (`/release`, while the account still pins that root). The device then changes the account key with
  the lost device removed and the admin root rotating in the same request (Phases 5-6 follow); boxes follow the
  rotation chain and refuse the old root after (`adminKeyRecoveryBox.test.ts`). All three apps: a cloud recovery asks
  at once, Trusted devices shows the wait (Stop, then Finish and the lost-device choice), an admin's Reject, and on a
  device without the admin key the way in, or, with no escrow, the plain answer (no device can make a new admin key;
  remove the lost device, find it, or move the servers to a new account). Vectors `test-vectors/admin-root-recovery`
  (TS, webapp, Swift, Kotlin). Webapp shell **v270** (unsigned). 2026-11-28: a device back through cloud recovery
  (the phones' instant path, the webapp's takeover) was no registered device, so it could neither read Trusted devices
  nor stay in this key change (`self-missing`); it now registers itself with its account-key-derived key under a member
  grant the account key signs (`POST /api/users/:u/device-grants`; iOS and Android at unlock and before the change,
  the webapp before Trusted devices and the change), and the change's existing step moves it off the derived key.
  Left: a thief who can unlock the lost device can still
  act first during the wait (documented); the recovery page is a separate static origin and ships with the webapp
  deploy; existing store builds see `adminRootHeldBack` as a record mismatch on admin-root accounts and refuse the
  recovery until updated; not run on a device, the gym or a real box. Ships with D1 0166 before the `.com` deploy, an
  endorsed box release (nothing new on the box beyond tests) and store builds.

- **A recovered phone comes back as its own device; the admin key's recovery is never silent** (production incident,
  owner, 2026-12-01: no 0.4.x, these go into 0.5). A single-device owner signed out and recovered on the same iPhone
  and came back with the account key but no admin key (the record escrowed one; its import after the passkey sheet
  failed silently) and as no device of the account (sign-out had dropped the saved id; onboarding made a new, unsaved
  one), so Trusted devices refused him, pushes stopped and the app thought he wasn't an admin. **Built on
  `release/0.5` (2026-12-01)**, `docs/multi-device.md` "A recovered device" and `docs/account-key-rotation.md` "Admin
  key in cloud recovery". iOS and Android: at an unlock (before the account-key steps sign as the device) and right
  after a recovery the phone reads `GET /api/users/:u/device-grants` with a read token the account key mints, then
  keeps its entry, adopts one whose key it holds (or derives, only for an id it has evidence for), re-keys its own
  former entry under the admin root, or registers once; the settled id is saved and confirmed, so a cold start never
  registers another device. **Sign-out decision:** sign-out erases the stored device key (an admin-scoped key left on
  a signed-out phone could still sign as a registered device) and keeps only the opaque device id; the admin root
  then takes the entry back with `flagship/device-key-rotate/v1`. The admin key's import at recovery and its backup
  at setup retry once, then say so: Home and Account security offer "Restore admin key from cloud recovery" or "Back
  up admin key", both on the existing passkey (never a new one). Account security: the button dims on a non-admin
  device, the single-device badge names the recovery passphrase and passkey, code protection sits under Advanced
  unless the phone or browser holds an organisation seat (webapp shell **v285**). No `.com`, D1 or box change; needs
  store builds. The webapp does the same since 2026-12-01 (`lib/recoveredDevice.js`: keep, adopt, or register once, no
  admin-root re-key yet; a failed admin-key import retries once, then says so with Try again). Left: a recovery whose admin key could not be restored registers a new member device
  and leaves the old entry in Trusted devices until removed (it is not taken back later); the owner's own phone,
  whose old key slot an older build left behind, adopts its entry by that key on the next unlock. Not run on a
  device. **Follow-up (needs new protocol):** let an org admin require code protection for members. Code protection
  is per account and orgs are separate records, so it needs an org policy field in the authority record (bylaws),
  `.com` checking a member account's TOTP state at seat admit, and a way to show and enforce it on existing seats.

- **`.com` dibs only at sign-up** (owner, 2026-12-01: "naming only happens when creating an account"). **Built on
  `release/0.5` (2026-12-01)**, naming doc §7 "Where it happens". On "Choose your own account name" a name held by its
  own `.com` offers Prove you own `<name>.com`: the account opens under the suggested name, the code to publish and
  Check now show on the same screen, and the name is then the $20 dibs claim (two ten-voucher packs, vouchers held, a
  dibs code, or the owner's name grant). Settings' "Claim your .com name" and Home's dibs notice are gone on all three
  apps; a service's custom voi.ci name keeps its own proof. `.com`'s dibs refusals now carry a `code`. The dibs page
  sends people to create an account (7 languages). Webapp shell **v280**. Needs a `.com` deploy (the codes; older
  apps keep showing `.com`'s English) and store builds. Left: a proof left unfinished can't be used later from the
  account; the dibs page no longer promises "your servers move with you" (there are none at sign-up); a "pre-filled
  name" link from the dibs page into sign-up is not built. (The paid rename from Settings is the next item.)

- **Change your account name from Settings** (owner, 2026-12-01: "If the gym proves it works then we should keep it.
  We just really need to alert the users that it is destructive."). **Release gate: it ships only if the live gym
  group `rename` passes in the release round; otherwise set `"accountRename": false` in `release/version.json` and
  run `node scripts/check-versions.mjs --write`** (the switch reaches the webapp `ACCOUNT_RENAME_ENABLED`, iOS
  `ProductFeatures.accountRename` and Android `BuildConfig.ACCOUNT_RENAME`; while false no app shows the entry).
  Settings → Account → "Change your account name", on a device holding the admin root only (the rename order is
  admin-signed). First a warning ("This can't be undone": members and visitors lose access until re-invited, links
  under the old name stop, the voi.ci page moves, drafts must be sent first, self-unlocking servers ask the phone
  once, the old name is held 30 days), then the sign-up name screen (same precheck, price, voucher code, card pack,
  or a name-grant link held in the browser), then the new name typed exactly before Pay / Use voucher / Change name
  turns on; a retry after a fixable refusal is typed again. The rename and re-home are the sign-up choice's
  (`claimChosenName` / `settleRenamedAccount`). Webapp: `lib/accountRename.js`, `views/choose-name.js`
  `enterChangeAccountName`, shell **v281**. iOS (`ChangeAccountName.swift`, `Services/LiveAccountRename.swift`, the
  choose-name view model's settings mode) and Android (`core/ChangeAccountName.kt`, `ChooseNameFlow(settings = true)`):
  the same screens; the phone signs its own and every other device's grant and both profiles again (from the directory
  it read under the old name), then moves its copy as a following device does (`AccountRenamed.adopt`: key pins, box
  sessions, quantum-safe keys bound again, the policy-chain carry). The display-name editor is now "Edit display name"
  on both. A failed $20 voucher payment now says $20 (was always $10). Since S3 (2026-12-01) the phones also sign
  again what the webapp carries (`AccountRenameCarrier`, iOS and Android): the server order, each serving policy and
  its first lease, direct-access and derived direct-name orders, the voi.ci page index and the sealed Messages state
  and call hours, from a carry read before paying and kept in the pending record; no account is sent to the webapp
  any more. A crash between the rename and the re-sign resumes with the same Settings settle (not the sign-up
  finisher). Tested with the mock worlds on both phones (a rename with a page, Messages, a serving policy and direct
  access, and the crash resume). **Left:** no device or gym run of the Settings entry yet; the gym `rename` group
  drives the webapp's library.
- Live gym groups for the release round (2026-12-01, `tools/live-e2e/groups/release05/`; built and green offline, not
  run): `strict-pq`, `key-rotation`, `overlay`, `vault-cluster`, `ohttp-community`, `org-trust`. The gym relays answer
  the STUN echo on UDP 3478/3479 (`fly.gym*.toml`; redeploy the gym relays before the run). 2026-12-01 (S2b): the
  harness now plays the phone's PQ channel and hybrid deposits (strict-pq, which also takes `home3` and retires it with
  a hybrid decommission), the per-server re-keys and the share/app-id rollovers (key-rotation); the gym-only seams
  (vault on, community relay checked on demand and listed after one pass, a one-minute admin-key wait) are on
  `gym-0.5`. Owner steps before the round (vault bucket and secrets, the standing community relay on Fly):
  `docs/runbooks/gym-test-env.md` "0.5 gym groups: one-time setup".

9. **Live app sync and failover** (owner, 2026-12-01; `docs/app-sync-and-failover.md`). An app's Postgres (physical
   streaming replication through a box-to-box tunnel) and files folder (manifest rounds every minute) kept live on the
   account's other servers; the server holding the app's main name is the primary, a standby takes the name after a
   minute of silence and promotes at a higher term, a returning primary steps down and re-clones. The owner signs
   `flagship/app-sync/v1`; an AI-built app may ask with `data.sync: "standby"` (never synced on the manifest's word).
   Pro one app, Pro Max and Business every app. **Built on `chromebook/sync-0.5`** (2026-12-01): protocol and vectors,
   the box service, real-Postgres tests (schema changes, extensions, bulk loads, renames, drops, truncates, take-over,
   restart), the files mirror on real volumes, gym group `sync-failover` (hard-stops the primary). Clients: webapp and
   Android on `chromebook/webapp-0.5` / `chromebook/android-0.5`, iOS on the Mac (`mac/ios-sync-0.5`). Limits: an app
   on the shared database (older Docker boxes) must move to its own first (refused with `sync-needs-own-database`);
   a promoted standby issues its own certificate for custom domains (no hand-off yet).
10. **Custom domains follow the app** (owner, 2026-12-01). `www.<domain>` CNAME → the app's main name, bare domain →
    308 to www; the relay routes a domain to whoever holds the main name (**relay deploy before `.com`**); the box
    certifies both names. DNS: plain plan/diff code with vectors and a Cloudflare adapter that never deletes; the token
    stays on the device. "Buy a domain" links out; selling domains is on `feat/domain-resale`, not 0.5.
11. **Boot unlock over the private relay** (owner, 2026-12-01). A box with an outbound proxy unlocks through OHTTP
    (`/boot/flagship-ohttp`, kept by the box); any relay failure goes direct with the reason, the phone's approval card
    says so, and Activity records "Started without the private relay". The production relay was checked end to end.
12. **Business bills at least three seats** (owner, 2026-12-01): `BUSINESS_MIN_SEATS_FLOOR`, every platform.
13. **Infrastructure**: `docs/runbooks/0.5-infrastructure.md`, checked by `node scripts/infra-05-check.mjs`. Left for the
    owner: three R2 access keys (marketplace scans, vault, vault-gym).

## voi.ci helpdesk (owner, 2026-12-16: in 0.5)

A phone-only call desk for organizations, `docs/voici-helpdesk.md`, work items H1-H13 (its §13), all in 0.5. Built on
`feat/voici-helpdesk*` branches; merged into `resume-0.5` on 2026-12-17 (not deployed; what is left is in the work register).

## Carried over from 0.4

- **Turn on bank transfer for Business batches** (owner, 2026-11-22: launch 0.4 with it off). Built in 0.4; steps in
  `docs/runbooks/payments-setup.md` "Bank transfer for business batches": Stripe bank transfers on (confirm the fee),
  restricted key gains Customers: Write + PaymentIntents: Read, gym sandbox test (partial then full transfer), then
  `STRIPE_BANK_TRANSFER = "1"` on production.

- F14, the parked after-launch work: a second relay by DNS round-robin, Rust production qualification (G10), removing
  old implementations once proven (G8), the gym on IPv6 only, `VOICI_CANONICAL`.
- Payments step 6 (the Monero view wallet, after the accountant's advice) and step 7 (paid marketplace apps, 10% cut).
- WireGuard full tunnel for the outbound proxy.
- OHTTP for every box's setup, and the OHTTP client in the initramfs.
- ~~**Answering while locked from a killed app (owner, 2026-11-21).**~~ Done (2026-11-28). Android: a call push
  builds the call path itself (`AppRuntime.prepareCalls`, shared with MainActivity; FCM and UnifiedPush both go
  through `PushMessageHandler`); `ColdCallPushTest` (Robolectric, no Activity) and an emulator run with the app
  killed (`am kill`, push from the debug-only `GymPushReceiver`): Telecom rings with the full-screen notification,
  the call key joins, no key gives "Unlock to answer". iOS: `receiveCallPush` reports every VoIP push to CallKit
  first (none where CallKit is off), the locked call key answers, and a cold launch mints the route's read token
  for the ringing call's account; `VoiciColdCallPushTests`. Still needs real phones: a call from a killed app on a
  locked iPhone (PushKit can't be simulated) and on an Android phone with FCM, audio end to end.
  Android follow-ups (2026-11-28): with "Require passphrase at launch" on, no session is restored for a cold call,
  so the phone route now claims the bare name during a call with the device key kept after the first unlock (never
  one derived from the account key; `PhoneRouteIdentity`), and with nothing kept the call says "Unlock to answer"
  instead of connecting without audio (`AppRuntime.canRouteLockedCall`); a call key with a malformed field ends the
  call as failed instead of throwing out of the join (`VoiciCallSession.connect`). `ColdCallPushTest`,
  `PhoneRouteIdentityTest`.

## Reassess at the start of 0.5

- ~~**Voucher-file import on iPhone**~~ (owner, 2026-11-18). **Done on `release/0.5` (2026-12-01, after Apple
  approved the in-app purchases):** the org Plan's "Import a voucher file" (`.fileImporter`, the Android twin of
  `OrgPaymentsCenter.importFile`: every voucher verified under `.com`'s served keys, vouchers already held add nothing),
  and a `.json` file opened in Flagship from Files or Mail goes to the org Plan (document type `public.json`, rank
  Alternate; the inbox copy is deleted). Review notes cite 3.1.3(b) (`docs/runbooks/store-review-notes.md`, Payments).
  Shared `VoucherFiles.parse` replays the org-plan vectors. Not yet run on a device. If Apple ever objects to the link
  or the file, check whether either can be switched off without a new build (not verified).
- **Community adapters, turned on together** (2026-11-19). Three pieces must arrive together, or none does anything:
  - the review model: built in 0.4 on Flagship Inference (`apps/com/src/serviceInference.ts`), needs only the
    `FLAGSHIP_INFERENCE_*` settings free AI already uses;
  - `ADAPTER_ATTESTATION_SIGNING_KEY` (`openssl rand -hex 64`: Ed25519 seed then ML-DSA-65 seed; offline copy on the FlagshipKeys volume), with its
    public half added to `release/adapter-vetting-keys.json` in an endorsed box release;
  - `ADAPTER_COMPLAINT_SALT` (`openssl rand -hex 32`).
  Until then `release/adapter-vetting-keys.json` is empty, so boxes keep community adapter lookup off. 0.4 shipped
  them unset on purpose.
- ~~Fit release.sh~~ and ~~remove the VOICI_CALLS switch~~: done in 0.4 (`0.4/release-fit`, 2026-11-21; 32 steps).
- ~~**Make the Google-free push choice visible on Android**~~ done: Android since `2bb369b65` (Settings,
  Notifications, "Push service" names UnifiedPush and its app, Google, or none; while it is Google, "Keep Google out of
  your notifications" opens UnifiedPush's list of apps), and the webapp (C7, shell **v274**): the same line from the
  subscription's endpoint (Google, Mozilla, Apple, Microsoft), and while it is Google the same why, Firefox or the
  Android app with ntfy as the way out, and the link (`pushServiceOf`, `webappPushService.test.ts`). (owner, 2026-11-20). FCM is the default where Google Play
  services exist (0.4 sets up Firebase); a phone with a UnifiedPush distributor (ntfy, NextPush, Sunup) already uses
  it instead, even with Play services. Add a Settings line under notifications that says which service delivers
  pushes and, while it is Google, offers "Keep Google out of your notifications: install a UnifiedPush app such as
  ntfy" with a link and a short why (Google sees that a push arrived and when, never what it says or which account).
  Every string through i18n; same idea on the webapp's notification settings if it applies.
- **Marketplace scan secrets before turning the marketplace on:** (set 2026-12-01 except the R2 report keys; see item 5)
  `FLAGSHIP_SCANNER_PRIV_HEX` and the R2 secrets in the repo (the nightly scan skips while `marketplace` is false).
- ~~Android device reach guard~~ done in 0.4 (`2bb369b65`: `DeviceReachTest`, `check-release-clean.sh` reach and symbols checks, the x86 notice). Android device reach guard: a test that fails when the merged release manifest has a permission whose implied hardware feature (camera.autofocus, microphone, bluetooth, location.gps, …) is not declared `required="false"` (0.4's phone 12 lost ~1,577 devices this way; fixed in 13). Also build libwebrtc and the TURN FFI for 32-bit x86, or say "calls aren't available on this device" there, and upload native debug symbols to Play.
- Onboarding design pass (owner, 2026-11-21): the overall design looks AI-generated, starting with the logo on the cover (first) screen: plan a real design pass on onboarding, the logo and Home (needs owner direction). The flow itself moved into 0.4 (branch `0.4/onboarding`): no "Lock it to your device." or backup page after creating an account (the voi.ci intro is the one step), Home reminders for cloud recovery, then a backup file, and the voi.ci page, and Cloud recovery says it is a copy locked by a passkey.
- ~~Push registration race~~ done in 0.4 (`473e674e7`, D1 **0157**: one row per account, device, platform and token; `put` lands on the existing row). Push registration race: two rows for the same device and token, 13 ms apart (FCM onNewToken and the Settings switch registering together). Dedupe on (device, platform, token) in `.com` (`handlePushRegister`) or serialise in the app.
- From the Play session (2026-11-21): restrict the Gemini API keys Google Cloud flagged; decide whether to exclude Android TV again; look at Play's bundle size warning. (New screenshots and the store name: `docs/runbooks/post-0.4-store-listing.md`.)
- Release testing gap: no test answered a call on a RELEASE build (R8 stripped org.jni_zero: every answer crashed). Add a release-build call smoke to the native gym, and a check that the dex keeps every class the AAR's native code looks up. **Dex check done (2026-11-30, Chromebook):** `check-release-clean.sh` `check_jni` fails when a class a release `.so` names (FindClass or class-loader names, and every `Java_…` native binding) is missing from the release dex; it catches the 0.4 `org.jni_zero` strip. **Release-build call smoke done (2026-12-01):** the emulator job in `android.yml` runs, after the debug gym,
  `./gradlew -Pflagship.releaseSmoke=true :app:connectedReleaseAndroidTest`: the R8 release APK (shipped rules, debug
  key, pinned libwebrtc) with only `WebRtcLibraryTest` (peer connection + frame crypto) and `ReleaseNativeSmokeTest`
  (CallSupport Ready, TURN responder open and answer, overlay QUIC library refusals); AGP minifies the test APK with
  the app's mapping, and `proguard-release-smoke.pro` keeps only the entry points the test calls by name and the
  libraries the test runner shares with the app (Kotlin, androidx.tracing: R8 drops what the app never calls).
