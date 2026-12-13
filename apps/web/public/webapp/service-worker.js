// Flagship webapp service worker.
// Strategy: cache-first for the PWA shell so the home screen icon "feels native"
// (instant launch even on lossy networks); network-first for /api/* so dynamic
// state never staleness-bites the user.

// SHELL_VERSION bumped each time the SHELL list changes so existing
// installs invalidate their cache.
//   v6: web.flagshipserver.com migration (origin change made the bump
//       documentation-only since old SWs were on a different origin).
//   v7: added lib/leases.js for the auto-unlock lease flow.
//   v8: added lib/recovery.js for WebAuthn-PRF cloud-shard recovery.
//   v9: added lib/push.js + Web Push event handler for unlock-approval
//       notifications.
//  v10: push event handler reads RFC 8291 encrypted payload and
//       personalises the notification with the requesting server FQDN.
//  v11: added e2e simulate-push message shim (gated on flagship-e2e:
//       prefix; harmless in prod since real clients never send it).
//  v12: rollback-safety overhaul.
//       - Dropped skipWaiting() + clients.claim() so a bad deploy can
//         no longer evict a live session mid-flight; the new SW waits
//         until every controlled tab closes (or the page explicitly
//         posts SKIP_WAITING after a user opt-in).
//       - Replaced cache.addAll(SHELL) with a per-URL allSettled
//         walk: optional SHELL entries are allowed to 404 (logged,
//         not fatal) and only the ESSENTIAL_PATHS subset (index.html,
//         app.js, style.css, manifest + icon, router/state/api libs)
//         rejects install. A single missing view module no longer
//         bricks every webapp install on the planet.
//  v14: removed views/unlock-approvals.js — the legacy plaintext
//       unlock-approval boot flow is gone (relay + box-sealed lease
//       replace it). Push handler's unlock-request branch dropped.
//  v16: first-run wizard gained a skippable "Secure your account" step
//       (cloud passkey pre-selected when available, else `.flagshipkey`
//       file); added views/wizard.js to the precache.
//  v17: webapp ↔ mobile parity — added the live account audit log
//       (lib/auditLog.js + views/account-audit.js), real IRK-signed TOTP
//       enroll/disable (lib/totp.js), the boot-approval relay
//       (lib/edToMont.js + lib/bootApproval.js + views/boot-approval.js),
//       and device-capability chip/scope-gating (consumed in home.js).
//  v18: refresh views/home.js so passwordless demo sign-in materialises the
//       server supplied by account resolution without requiring a paired
//       session id.
//  v19: refresh Home + usersCheck so opening a demo server mints the browser's
//       paired session instead of falling through to the unpaired detail error.
//  v20: demo profiles auto-unlock on reload and repair the old discarded local
//       wrap passphrase instead of showing an impossible Unlock prompt.
//  v21: refresh the quieter Home identity, recovery warning, and empty state.
//  v22: desktop-initiated /dock ceremony and browser-only polling secret.
//  v23: keyless companion banner + honest disabled-state policy.
//  v24: quieter cross-platform Settings, recovery, and account-backup copy.
//  v25: direct recipe download replaces the retired homepage QR handoff.
//  v26: web. split into webapp. + remote.; docking renamed to "remote".
//  v29: recovery re-pair is credential-gated — the takeover + replace-device
//       ceremonies now carry a credential on initiate and SIGN the
//       completion, so a stale shell would post bodies .com refuses.
//  v30: security links point at the one-page /security sections.
//  v31: demo accounts hide key-backed rows + remove-from-browser; every
//       Worker audit kind is labelled; recovery copy matches the gate.
//  v32: apex.js drops the retired `web.` sub-origin prefix.
//  v33: the update card shows the box's last update verdict.
//  v34: "Install complete" without the USB-only instruction.
//  v35: the update dialog lists the box's releases ("Update to latest").
//  v36: the server page shows the box's health report.
//  v37: the update sheet no longer asks again before going back.
//  v38: open build sessions can be resumed; Back from a build goes to the chooser.
//  v39: unique build names checked as you type, "Invite only", Discard in Build
//       sessions, named past builds, and the AI Key page split into add and
//       choose; precaches lib/vibeSessions.js + lib/vibeNames.js.
//  v40: "Edit this service" (AI chat or IDE); precaches views/edit-service.js
//       + lib/editService.js.
//  v41: name a git import, follow the AI adapt in the background, Discard
//       open git and IDE builds; precaches lib/gitImport.js.
//  v42: "Get flagship.app.json" on an adapted or installed git import.
//  v43: "Share the adaptation" on a git import, a crashed shared adaptation
//       hands over to the AI, "Report a problem with this adaptation";
//       precaches lib/adapterReport.js.
//  v44: Delete server for every server (typed-name gate, erase order + name
//       release), reversible Revoke + Un-revoke, revoked servers stay listed,
//       and the server page keeps its Danger zone when the box is offline.
//  v47: AI adapt is one step ("Use AI to adapt and deploy") with its staging
//       phases, the chat's Deploy runs staged in the background, an app asks
//       for internet access on its page (signed Allow / Stop access), and
//       each AI key has a Flagship relay switch; precaches lib/appEgress.js,
//       lib/chatDeploy.js + lib/aiRelay.js.
//  v48: app access lists replace the all-or-nothing internet approval: the
//       "Internet access" section, the access-list editor, the "<App> wants
//       to reach <host>" sheet, and the generic app-access push; precaches
//       lib/appAccess.js, lib/accessAlerts.js + views/app-access.js.
//  v49: one "Push notifications" switch: off drops this browser's push
//       registration and tells every box to send no alerts, and no access
//       sheet shows; a generic push's click checks access requests too;
//       precaches lib/pushSetting.js.
//  v50: a sent server update stays on the update card (and the update
//       sheet) until the box reports its outcome, with Send again / Forget
//       it once it's 30 minutes old.
//  v52: an app's page lists its API keys and creates (signed, shown once)
//       and revokes them; precaches lib/appApiKeys.js.
//  v53: suggested access lists (a card with Review / Dismiss, a badge, and
//       the "<App> suggests an access list" alert), and the owner's
//       Database section (tables, rows, CSV export, Run SQL with signed
//       writes); precaches lib/appDb.js + views/app-db.js.
//  v54: knocking on a box you were invited to signs with your contact id
//       for its owner (remembered from the invite link), and Process URL
//       reads "Open <app> on <server>" for any private app; a box that is
//       neither yours nor invited is refused; precaches lib/knockIdentity.js.
//  v56: where an app runs (docs/app-placement.md): making a server leader
//       makes it current, every new app picks its server ("Runs on",
//       defaulting to the leader), a server's page lists its apps and
//       "Create app here", and the app page's Runs on ticks copy the app to a
//       server (signed) and unticks remove it; precaches lib/appPlacement.js.
//  v57: a server's page is titled with its name, not "Server".
//  v58: an app's status pill (docs/app-placement.md §6): the services list
//       shows each app once with one pill for every server it's on
//       (Deploying / Editing / On N servers / Stopped / Can't reach), and
//       the app page and its Runs on rows show each server's state.
//  v60: a server's page ignores a late answer from the server shown before
//       it, so it never shows another server's detail under its name.
//  v62: an app's page no longer offers a custom domain (a Pro feature that
//       lives on feat/custom-domains until it launches).
//  v63: free AI credits: Settings shows what's left (or the way to your own
//       key), the AI-key step offers them first and is skipped for an
//       owner with no saved key, and builds mint a fresh pass per send;
//       the phone-number claim form is gone; precaches lib/freeAi.js.
//  v64: a server's page groups Health, CPU, Memory, Disk, Network and
//       Certificate in one Monitoring pane of rows that expand in place, and
//       its Danger zone is just the buttons; precaches lib/serverMonitoring.js.
//  v65: Access control replaces Collaborators and "Who can open this": an
//       Open to all | Members only toggle and the members list with each
//       person's and group's role (signed role orders); drops the invite
//       issue/manage views + lib/labelBook.js, precaches lib/memberRoles.js.
//  v66: free AI credits show this week's top-up and the starter reserve,
//       and say why they can't be used (busy today, no running server);
//       they disappear once the promotion has ended.
//  v67: a visitor's id is per app: invites, knocks and acceptances sign with
//       deriveAppAccountId(UMK, serviceRef), invite links carry `s=`, and a
//       link without it asks for a new one.
//  v68: free AI is the built-in "Flagship Inference" provider: always first
//       in Settings and the AI-key step, never removable, selectable as the
//       default, shown disabled (with why) instead of hidden once it ended.
//  v69: Flagship Inference everywhere (no more "free AI credits"), and its
//       allowance in credits: "1,840 free credits left · 500 added each
//       week", the same line in Settings and the AI-key step.
//  v70: Share this server: a server's page shows who it's shared with,
//       their level and opt-ins, and an Activity card; /share links open
//       the accept view; home lists "Shared with me" with a page limited to
//       the share's level; precaches lib/serverShare.js, lib/serverShares.js
//       and the server-sharing / share-accept / shared-server views.
//  v72: the remote page shows its QR at once (no account name, no server
//       list): the phone picks the server and seals it a one-use ticket.
//  v73: account read tokens (docs/account-read-token.md): every /pods,
//       /stream, /audit and app-links read carries one; precaches lib/accountRead.js.
//  v74: the owner's server order (docs/server-order.md): Home lists servers
//       in order with a Leader badge and drag/up/down to reorder; server
//       pages say "Make leader"; precaches lib/serverOrder.js.
//  v75: app links are https (/remote, /access, /invite-accept on the control
//       apex); the webapp opens an /access link handed over by the site.
//  v76: Home's server rows lose their numbers: the drag handle leads each
//       row, only the leader wears a badge (gray until it confirms the
//       order), "Add/connect a server" sits above the list; a saved order is
//       also handed straight to each online box.
//  v77: "Patent Pending" in About and a footer under every view.
//  v78: sharing for a family (docs/share-a-server.md §10): a co-manager can
//       ask to be told when a shared server needs to start (a content-free
//       `share-start-up` push), update it at "Can manage", and sees which
//       apps are members-only; the owner's unlock opt-in says what it hands over.
//  v79: notifications that name an app screen (https://<apex>/app/<route>)
//       open the matching webapp view; the old desktop-pairing view
//       (views/pair.js, flagship://desktop QR) is gone; invite replies and
//       app sign-in links carry their params in the fragment.
//  v80: a boot/unlock approval push reads "A server is waiting for your
//       approval." and opens the approvals view.
//  v81: an app invite handed over by the owner's server
//       (/invite#server=<box>&k=…) is accepted against that box.
//  v82: Settings and the AI-key step read Flagship Inference's status
//      without asking for a username first.
//  v83: a retried account creation presents the same device and grant ids
//       (never a second device); an app's page ends in "Remove app" (the signed
//       uninstall to the server the page reads, the only copy included) and shows
//       the box's "Recent logs" when it sends some.
//  v84: Backup/clone server on a server's page and "Add/Import a server" on
//       Home (a backup file imports onto any server); Replace and the install
//       Timeline are gone; Activity shows the box's own events.
//  v86: a server's relay-trust alert and a newly registered server get their
//       own notice text instead of "Flagship has an update for you."
//  v87: the transfer dialog shows its offer as a QR (/qrEncoder.js reaches
//      version 40); Home lists an account's servers from /pods, or says the
//      list is locked with "Show my servers"; a server's page says why its
//      box didn't answer (offline, coming up, never online, not paired +
//      Pair this server); recovery goes straight to the takeover (no choice
//      screen), the raw Members list and the URL-controller view are gone;
//      auto-unlock deposits the box-sealed v2 lease; account alerts open
//      account security or the device list; every start-up module is
//      precached.
//  v88: A server order refused because another device saved a newer one
//      says so instead of blaming the connection; a server paired by
//      address keeps its port when a screen reaches it by name.
//  v89: An app's "Back up now" fetches the archive with the session and
//      saves it (lib/appBackup.js) instead of a link the box refused.
//  v91: The build chat answers an env var the AI asks for, ahead of the
//      live link when the app is already live (an edit session).
//  v92: Backup/clone server downloads through the box's own link (straight
//       to disk, resumable), approved with this device's key; a backup is
//       sized first and carries no images.
//  v93: a build chat that is ready to deploy or failed takes a new message,
//      and its model menu lists Flagship Inference and every saved key with
//      their models (switching provider sends that key); precaches
//      lib/modelGroups.js.
//  v94: an AI-needs-you notification opens the build chat on the server
//      holding the session (the bare vibecode-chat view is gone); its
//      env-var ack carries the key and the model choice.
//  v95: Any device may invite at Member (admins pick higher ranks); the
//      members list says which device invited each person; admins get an
//      invite-created push that opens the account activity.
//  v96: a call flagshipserver.com rate-limits says who is limited and when
//      to try again (lib/rateLimited.js, precached) instead of a generic
//      error.
//  v101: Access control lists Account members (this account's devices,
//       named on this device, and co-managing accounts) with their rank;
//       admin devices change ranks, refuse, switch the mode, remove people
//       and uninstall with admin-root orders that name the app
//       (flagship/app-rank/v1, service-access-mode/v2, allow-remove/v2);
//       other devices invite at Member and withdraw their own invites with
//       their account device key while manager-class, else see why not. App
//       sign-in signs with the device key on own servers and the share key
//       on shared ones. (v97-v100 belong to feature branches.)
//  v106: Home's Add/Import a server offers Create a new server, Co-manage a
//       running server (moved off the create-server page) and Import a
//       backup, without the clone explainer. (v102-v105 belong to feature
//       branches.)
//  v107: Backups are two files (a passcode-protected backup file and the
//       data file); Import a backup restores onto a new server made from
//       the backup's settings, which waits for the app to send it
//       (lib/serverBackupFormat.js, vendor/noble-hashes/sha2.js).
//  v108: Home's empty state carries the same Add/Import a server button as
//       the list (no separate co-manage button), and only an admin device
//       of the account sees it.
//  v109: the services list shows "On N servers" as N and the server icon;
//       Settings moves Lock the app (was Lock with PIN code) and Sign out
//       (was Lock with passkey) onto the tab in one box, and the Danger zone
//       is a box of two red buttons, as on iOS, without explainer text;
//       Browser sessions lists only browsers opened through Remote.
//  v110: A server's page merges Backup and Migrate into one "Backup /
//       Migrate" card of buttons ("Migrate to new machine / VM"), placed
//       before Update; Diagnostics loses its explainer.
//  v111: Import a backup and Backup/clone server word their steps like iOS:
//       the passcode note, the passcode prompt and the waiting text.
//  v112: style.css takes the website's tokens and look and follows the
//       device's light or dark setting; index.html adds per-scheme
//       theme-color metas; manifest colours move to the site's dark canvas.
//  v113: Create, co-manage, take over and import a backup refuse a device
//       that isn't an admin device of the account wherever they are opened
//       (lib/addServerGate.js), and minting a recipe no longer mints an
//       admin root.
//  v114: the webapp refuses to run in a frame (lib/frameGuard.js) and the
//       service-worker registration moves out of index.html into
//       lib/swRegister.js, so the shell runs under a CSP with no inline
//       script.
//  v115: migration wording says "a new machine / VM" (not "new
//       hardware"); Activity names a damaged settings file the server
//       locked down (server.state.corrupt), and failed or warning rows get
//       the warning card and a ⚠️ when their kind is unknown.
//  v116: `.com` enforces adding a server as admin-only: the create flow
//       sends the admin root's approval of the AuthCode, the RCK and a
//       restore order sign under the admin root, and `.com`'s refusal
//       (code add-server-admin-only) reads as the apps' sentence.
//  v117: admin-only app orders (Remove app, Runs on, access lists, API
//       keys, database writes) only where they can be signed; backup and
//       restore errors in the box's words; long build chats capped with
//       Jump to latest (lib/vibeTranscript.js); a shared app's Database;
//       Settings → Scan a pairing code; access alerts from every server;
//       Flagship Inference refusals in .com's words.
//  v118: a tapped generic push also drains the AI-chat alerts and opens the
//       waiting build chat (?wake=1 when no tab is open); the firewall-
//       down sandbox notice in the box's words; Build sessions reopens a
//       git or IDE build a restart cut off; the server order only on
//       devices that can sign it.
//  v119: co-managers invite people to a shared server's apps at Member and
//       withdraw their own invites; the owner sees who invited.
//  v120: debug access on the server page (an SSH key for 1 h / 24 h / 7
//       days, signed by the admin root; renew, turn off, a banner while it's
//       on; lib/debugAccess.js + views/debug-access.js), the create flow's
//       debug-friendly server asks for an SSH key and signs a v2 grant, and
//       Activity labels the four debug-access entries.
//  v121: turning debug access on or renewing it (and a debug-friendly
//       recipe) asks for this device's passphrase again (lib/freshUnlock.js),
//       one fresh unlock per grant.
//  v122: the cover offers "Create your account" and "Connect to an
//       existing account", one page with both ways back in: the account
//       name (sign in) and a pairing code or link (join); a pairing link
//       typed as the name joins (lib/connectAccount.js).
//  v123: a non-admin device sees the server page and its sharing read-only;
//       Settings screens go Back to Settings, the install tracker and
//       report to Activity; Activity reads the signed-in account; hidden
//       settings rows stay hidden; rate-limit sentences for account
//       deletion and 2FA; one link per invite; a finished backup reopens;
//       .com's migration and directory refusals in its words; a new
//       account reopens with its passphrase as the same admin device;
//       auto-pair reads serverDomain; open git builds reopen where they
//       stand.
//  v124: no developer surfaces in the shipped webapp: the sticky debug URL
//       flag, Settings' Developer section and its Send order panel are gone.
//  v125: Welcome and the lock screens share one footer (primary, secondary
//       right below, a gap, Patent Pending); the lock screens gain Sign out.
//  v126: Connect your IDE shows each IDE's own config (Claude Code, Cursor,
//       VS Code, Cline) and Claude Code's one-line command.
//  v127: joining and taking over an account ask for this browser's
//       passphrase and unlock with it after a reload; a backup file's
//       takeover finishes.
//  v128: a pending server opens its setup view; Create a server speaks to a
//       browser; the model menu keeps focus; admin invites, rank orders and
//       share grants take one fresh unlock.
//  v136: teal splits into three roles: lighter --accent-graphic for icons,
//       rings and focus, --accent for small text, --teal for fills.
//  v139: light --accent-graphic is #0E9488 (3:1 on every surface); status
//       text (--ok, --warn, --err) is deepened to 4.5:1 on paper.
//  v140: the light teal #14B8A6 is the look again: --accent-graphic is the
//       brand teal, --accent is for inline links only, other teal text is ink;
//       Create a server picks its backup policy with nothing preselected.
//  v141: every focus indicator is the bright teal ring plus a 2px ink (light)
//       or cream (dark) inner ring, 3:1 on any surface.
//  v142: the server page says "Software update" and "Migrate to a new server",
//       as the phone apps do.
//  v143: Home's button is Add/Restore server (Create a server, Co-manage a
//       running server, Restore from backup: From a file / From other servers);
//       locking closes every menu, dialog and sheet.
//  v144: security notices: a signed "we will update" banner, and the full-screen
//       "Update required" lock for a security reason (lib/securityNotice.js,
//       lib/noticeUi.js, lib/updateLock.js, lib/buildInfo.js).
//  v145: "This account was removed": a signed-in browser whose account no
//       longer exists (404 account-not-found) shows a full-screen state with
//       Create a new account / Remove it from this browser, and stops polling
//       (lib/accountGone.js, lib/accountGoneUi.js).
//  v146: the admin key is the way out: removing the account, Sign out and Remove
//       this device warn first on a device that holds an admin key
//       (lib/adminKeyWarning.js).
//  v147: "This account was removed" no longer leads with a rescue button: it
//       says a saved backup can be restored into a new account. Removing the
//       account, Sign out and Remove this device warn on an admin device with
//       "Save my account key first" (lib/adminKeyWarning.js).
//  v148: a retry of a pending order keeps its routing key (lib/pendingRck.js);
//       a failed Cancel order says why in plain words; a stopped install shows
//       "Setup stopped" with Cancel order and start again / Contact us
//       (lib/provisionProgress.js); Home keeps the account > device names across
//       a reload (lib/homeIdentity.js) and Add/Restore server takes no tap right
//       after the layout above it moved (lib/settleGuard.js).
//  v149: an offline server's page says "This server has gone offline." with a
//       Check again button and hides its Monitoring section until a re-check
//       finds it online (views/server-detail.js).
//  v151: Activity's "Server approvals" section holds the approvals list itself
//       (count badge, Nothing waiting for you, Try again, a bounded scroll
//       area); the separate Approve page is gone and ?view=boot-approval opens
//       Activity at the section. An approval another device already answered
//       (409) counts as done (views/boot-approval.js).
//  v152: About shows the one product version, "Flagship 0.2 Beta (web build
//       152)" (lib/buildInfo.js; release/version.json).
//  v153: when .com keeps failing, the live-sync loop backs off (5 s, 10 s ... up
//       to 2 minutes) instead of retrying every 5 s, and asks /pods again only
//       every fourth round once it has failed too (lib/liveSync.js).
//  v154: a server's Home row no longer lists "leads <app>"; only the leader is marked.
//  v155: finishing the first-run wizard enters Home (it showed the pre-sign-in panel until a reload).
//  v172: feat/marketplace only: feat/UX's shell (v171) plus the marketplace, tier status, allowance, install, developer views and the Pro "Separate list on each server" switch (lib/listScope.js); a version above its parent's, bump past the parent's on rebase.
//  v171: app chat requests from other owners' apps wait under Activity and ask in a sheet (Allow,
//       Always allow, Deny, each owner-signed; Ask me each time ends an Always allow: lib/chatAlerts.js),
//       and an AI adapt that spends a key or credits shows its estimate first and runs only on a signed
//       Continue (lib/aiConsentUi.js). First contact (docs/first-contact.md): each device pins a
//       server's own key at its first blessing (lib/serverPins.js); the recipe carries a one-time
//       enrollment secret whose proof the first blessing checks, the code shows above Approve, a
//       changed key is refused, and the app-name certificate grant is signed with it
//       (lib/firstContact.js, lib/enrollment.js, lib/serverWildcardGrant.js, lib/serverKeyCard.js,
//       lib/studioConfirm.js).
//  v170: feat/UX: the webapp in six languages (lib/i18n.js tr/trn, lib/i18nLocales.js; each catalog
//       i18n/<lang>.json?v=<hash> is fetched per language; Traditional-Chinese and English-first browsers
//       stay English; swRegister.js loads as a module so the worker registers), named links (the .com
//       domain proof and custom voi.ci names), and the owner UI round (Home, Activity's no-server card,
//       compact AI API keys, Cloud recovery help, "Scan a code or enter a link" replaces Process URL).
//  v169: Remove app offers Back up first; Lock and restart says restarting; the restored-permissions sentence is split.
//  v168: a restored app says what it still needs; the Home recovery card finalizes only this device's own replacement.
//  v167: let one browser session build or deploy one app, on an admin device's signature.
//  v166: how an app takes updates (ask each time, wait a week, automatic).
//  v165: restored permissions wait for an admin (approve the exact list or discard it).
//  v170: Quantum-safe protection lists each strict server's apps with their own browser answer (view only).
//  v171: CA leases need their PQ companion once the pin names a key; a quantum-safe unlock request says to use the phone.
//  v169: Settings, Quantum-safe protection shows each server's policy (view only: the browser holds no PQ key); security notices need the release key's PQ half once its pin is set (lib/releasePqPin.js).
//  v168: the browser checks the owner-signed assurance policy and the critical-signature gate (lib/assurancePolicy.js, lib/pqBinding.js); a strict server needs the boot key's hybrid signature.
//  v167: the box's STK binds an ML-DSA-65 key; the browser pins it under the pinned STK and then needs the boot-key binding's hybrid signature (lib/pqBinding.js, vendor/noble-post-quantum).
//  v166: disk-key replies and leases go to the box's boot key, vouched for by the pinned STK (lib/bootKey.js).
//  v165: the browser pins each server's box key before sealing to it (boxKeyPins), and reads the sealed disk key with the read token.
//  v164: Access & permissions for one app (end a key, session or grant and stop its work).
//  v163: the security sliver and the answer to a waiting publisher key.
//  v162: the lock says plainly what it cannot take back.
//  v161: stream sockets open with single-use tickets, not the session token.
//  v160: the cloud-recovery record is signed whole and chained (recoveryRecord).
//  v159: an offline recipe signs a commitment to its workload key (offline-secrets).
//  v158: an admin sees a pending recovery and can reject it (re-pair veto).
//  v157: Backups on other servers are no longer offered at create time or in Backups; the notice lock lets the two boot-unlock writes through.
//  v176: release 0.3 (one shell for the security release, UX and architecture v2): first contact is the
//       only way a server's key is pinned (one pin store, never on first sight); the PQ and strict checks
//       read the same pins; everything earlier in this list from v157 on ships together here.
//  v177: SEC-REPAIR-001: cloud recovery sends the passkey's attestation, signs .com's challenge in the
//       one passkey sheet and asks once to update a record from before (lib/recoveryUpdate.js); wipe &
//       restart sends the new passkey's attestation; browser access requests beyond an app's manifest are
//       answered under Activity and on the app's page (lib/browserGrantAlerts.js); an imported app checks
//       its repo for updates and shows the proposal before the build (lib/upstreamSync.js); the recovery
//       window is opened in the webapp's language (#<mode>&lang=, lib/recovery.js).
//  v178: the update card says when a failed update was kept in recovery (rollbackRefused) instead of
//       "went back on its own", each refusal is one whole sentence, and the server page has the
//       "Share update results" switch (lib/updateReports.js, the box's /api/update-reports).
//       Browser access: Allow once / for this session / always (never longer than asked), and the app's
//       page lists the grants the owner gave with Withdraw (lib/browserGrantAlerts.js); an up-to-date
//       sync check opens no build (lib/upstreamSync.js).
//       Accepting a co-manage share signs with a per-share admin key .com attests on an admin-root
//       request (AT-LNK-10, lib/serverShares.js); the free-AI and publisher-trust encoders refuse '|'
//       and control characters (AT-ENV-09).
//  v179: Local AI on the server page (views/local-ai.js, lib/localAi.js, lib/localAiOrders.js): models with
//       size, memory and speed, the job queue and its GPU holders, fine-tuning on an app's staged sample
//       data (signed flagship/local-ai-train/v1) with its checkpoints, app access with daily quotas
//       (signed flagship/local-ai-app-grant/v1); the build menu and the AI-key step offer "On this server".
//  v180: GPUs on the server page (views/accelerators.js, lib/accelerators.js): each GPU, the app that holds
//       it with Stop (asks first, POST /api/screens/accelerators/stop), and the apps waiting for one; apps
//       asking to use a GPU with Approve (a signed GPU approval, lib/gpuApproval.js; v2 since v196) and Decline,
//       and the approvals in force with Withdraw (signed flagship/gpu-approval-withdraw/v1). Container stack
//       (views/stack-switch.js, lib/stackSwitch.js, admin devices): a signed flagship/arch-v2-switch/v1
//       dry run shows the box's plan, Move now sends it, the card follows the move. Journal reads and
//       these orders sign with the admin root (lib/adminRoot.js SENSITIVE_TAGS).
//  v181: Activity labels for the boot chain refresh (server.bootchain.refreshed / .rolled-back).
//  v182: lib/keyfile.js opens a v2 account key file a phone exported (admin root and server records),
//       not only v1 (packages/protocol/test-vectors/keyfile).
//  v183: lib/savedBackups.js converts the backup schedule with one UTC offset both ways (it drifted an hour
//       in the week a clock change fell in). (Feature branches that used v183-v185 renumber on rebase.)
//  v184: the release PQ key is pinned (lib/releasePqPin.js), and lib/securityNotice.js takes the PQ pin as an option.
//  v185: the serving time limit (docs/architecture-v2/serving-wiring.md §4): lib/servingAuthority.js keeps a
//       non-extractable P-256 renewal key, delegates it once under the admin root and signs a lease for each
//       finite policy on every open; the server page's one line and its editor (lib/servingUi.js) replace the
//       dead-man card (set-deadman-policy / deadman-affirm are gone).
//  v186: the server page's Runtime section (release plan G2; lib/runtimeVerification.js + views/runtime-verification.js):
//       the locked Node, its official source, Flagship's signed checksum, the one computed on the server, both
//       signatures, and a "Check it yourself" sheet.
//  v187: the boot-approval RootEntitlement refuses a separator or control character in its username or server
//       name before signing (shared vectors `entitlements`).
//  v188: a start-up approval from a server this browser already pinned reads as routine ("It's waiting
//       for its disk key", Unlock); first contact keeps "Is this the machine in front of you?". Apps are
//       titled by their name, else their slug in words (precaches lib/appDisplayName.js).
//  v189: Activity names the relay mesh's box events (server.relay.moved, server.relay.move-refused), with the
//       box's own sentence under them.
//  v190: voi.ci pages + Messages (docs/voici-and-messages.md §11, release 0.3 H11 chunk F): a Messages tab
//       (views/messages.js, thread.js), the page editor (views/page-editor.js, lib/voiciImage.js), Settings →
//       Messages and the voi.ci sign-in approval (views/voici-sign-in.js, lib/voiciSignIn.js); precaches the
//       voi.ci protocol (lib/voiciProtocol.js and its four modules) and lib/voiciOwner.js, voiciWorld.js,
//       voiciCopy.js; content-free `messages` and `page-drafts` pushes open the tab or the editor.
//       Reply alerts on pages this account wrote to (lib/voiciReplies.js).
//  v191: internet-access alerts (wants to reach, suggests an access list, the answered toast) name the app by
//       its display name, else its slug in words, never the bare slug (lib/appDisplayName.js
//       accessRequestAppName).
//  v192: the page editor's link-site caption for an email link reads "Email" in the browser's language (i18n
//       catalog), not the English label from the shared voi.ci link table.
//  v193: one namespace on voi.ci (docs/voici-namespace-spec.md): usernames and link names share one format, 3 to 63
//       characters (lib/nameRules.js, precached), refusals read "Taken or too similar to an existing name" or name
//       the format problem.
//  v194: names are 3 to 30 characters (docs/voici-namespace-spec.md, owner clarification 4): usernames and link names
//       (lib/nameRules.js), app names (lib/vibeNames.js, refused before the box is asked) and app address stems.
//  v195: a server from before 0.3 (`/pods` `updateRequired`) reads "Needs an update" on Home, and its page opens with
//       "This server needs an update to keep working with Flagship 0.3" above the Software update card
//       (lib/updateRequired.js, precached).
//  v196: GPU approvals sign flagship/gpu-approval/v2, which binds the container, userspace image, run-time limit and
//       share the box's claim carries (lib/gpuApproval.js); journal reads sign flagship/journal-read/v2 with a
//       single-use nonce the box keeps (lib/journal.js; review 2026-10-25 #4, #15).
//  v197: an install the USB installer stopped because it couldn't tell which disk to erase (several disks, none, or
//       the named one missing) reads as that, in the app's language, with the advice to make the installer again
//       naming the disk (lib/provisionProgress.js parseDiskStop; test-vectors/install-disk-stop.json).
//  v198: "Sign out" of a voi.ci website sends the page with the revoke and reads any answer but 2xx as a failure, in
//       the app's language (lib/voiciSignIn.js revokeSignedInSite; .com stores a P-signed revoke for any browser key).
//  v199: a renewal-key delegation lasts at most 30 days (was 90), still signed again once 14 days or fewer remain
//       (lib/servingAuthority.js RENEWAL_DELEGATION_MAX_MS).
//  v200: abuse notices and suspension (docs/abuse-handling.md): an operator's notice shows on Home to admin devices
//       with its deadline, "I've done this" (signed flagship/abuse-notice-done/v1) and Appeal; a suspended account
//       shows "This account was suspended" on every device; content-free `abuse-notice` push
//       (lib/abuseNotices.js, lib/abuseNoticeUi.js).
//  v201: Home welcomes an account with no voi.ci page with "Welcome! Make your own page" (Set up your page opens the
//       editor; dismissed per account), and the Messages tab's page row says "Set up your page" / "Edit your page".
//  v202: the voi.ci page is managed at the top of the Messages tab (photo, name, voi.ci/<u> with copy, a Public
//       switch that publishes after a one-time warning and removes the page when turned off; folds into a slim bar
//       on scroll). Home and Settings point there; the editor keeps every edit as a draft behind one Publish bar;
//       the Messages tab's glyph sits in a teal disc.
//  v203: a sample account's Messages tab shows its example page (published by the operator) read-only: photo, name,
//       voi.ci/<u> with copy, a disabled Public switch, "This is a sample account..." and View page; Home shows its
//       "Your page" row.
//  v204: a key-file import finds the key the account holds (an Android- or iOS-made account doesn't hold the web
//       v1) and installs nothing until .com accepts; refusals are a sentence in a dialog. The remote page says so when
//       a code a phone is showing runs out instead of quietly showing a new QR.
//  v205: the marketplace, Pro (allowance card, tier status, vouchers), the developer sales view and separate access
//       lists per server, folded from feat/marketplace into release/0.4.
//  v206: the paid name change (account rename, name-change and dibs-claim vouchers), folded from feat/custom-names.
//  v207: custom domains as a Pro feature (attach, confirm and the short-link swap on the service page), folded from feat/custom-domains.
//  v208: the outbound proxy (create flow and server page, part of Pro), folded from feat/outbound-proxy.
//  v209: a joining browser passes the bundle's grantPqSignature on to /devices/admit.
//  v210: Add / Restore offers "Set up a box from a store", which points to the phone app.
//  v211: an organization's seat invitation (/org-join) opens a page that shows it and hands the link to the
//       phone (views/org-join.js, lib/orgJoin.js; docs/enterprise-accounts.md §7).
//  v212: voi.ci missed calls in a thread and "Allow calls from them" (lib/voiciCalls.js).
//  v213: a retail box's server page offers "Release this box" to admin devices: the admin root signs
//       flagship/box-release/v1 and the box wipes itself back to unclaimed (lib/releaseThisBox.js,
//       views/release-this-box.js).
//  v214: the server page's Backups section restores apps from a backup into the running server (a saved backup's
//       "Restore into this server…" or a .flagship file): signed stage, per-app choices with the box's preview, a
//       signed plan, progress, and the earlier copies a restore kept with Undo and Delete now (admin devices only).
//  v215: a restore into a quantum-safe server says the webapp can't sign it and points to the phone app.
//  v216: a publish keeps the page's calls setting (a v2 index stays v2 while calls are on).
//  v218: the admin key is sealed under a passkey and opened for one signature (lib/keyCustody.js); admin orders
//       carry a hybrid companion from ML-DSA-65 in pinned WebAssembly (lib/mldsaWasm.js, lib/pqSign.js,
//       lib/adminSigning.js); the shell installs only files that match its manifest, and the page checks the
//       manifest's release signature before it offers an update (lib/shellTrust.js; docs/webapp-key-custody.md).
//  v220: browser org seats (join, approvals, admits, rotations, the directory console and members' "Shared with"),
//       hybrid server order, direct access and update orders, and the strict opt-in from Settings, Quantum-safe
//       protection (lib/orgSeat.js, lib/orgDirectoryConsole.js, vendor/flagship-org, lib/policySigning.js).
//  v221: calls from the webapp to pages this account knows, in a voi.ci tab (lib/voiciCallOut.js, voiciCallHandoff.js,
//       views/calls.js: the call history).
//  v222: deleting a conversation forgets it on every device: the Messages state's v2 deletion markers
//       (lib/voiciMessages.js forgetConversation, lib/voiciWorld.js, lib/voiciCallOut.js forgetPlacedCalls).
//  v223: deleting a conversation asks the person first: a passkey assertion with user verification, else this
//       device's passphrase (lib/freshUnlock.js confirmUserForDelete, lib/voiciWorld.js deleteConversationGated).
//  v224: Secure your account: cloud and backup file are two independent ticks (both off), a shorter explainer, and
//       the skip warning pops up at the Skip link (views/wizard.js confirmAtButton).
//  v225: a page's first publish turns on messages and calls from people signed in with Flagship, and the public
//       warning says so (lib/voiciOwner.js VOICI_FIRST_PUBLISH, lib/voiciPageControl.js confirmGoPublic).
//  v226: the webapp loads again (voiciOwner imported a name twice), Home's first tap works, confirms open inside
//       an open dialog.
//  v227: Social has Profile / Inbox / Requests with red counts, a round call button opening Calls with Who to call,
//       the posts in their own box under the profile box, and a new page's first post (docs/social-tabs.md;
//       lib/socialCounts.js, views/messages.js, views/calls.js, lib/voiciOwner.js firstPostOp).
//  v228: Activity has an All / Servers / Social filter and a Calls and messages section built in this browser
//       (calls, conversations, the page), a scheduled backup has its own title, and a server log entry opens its
//       server (docs/activity-social.md; lib/socialActivity.js, views/activity.js).
//  v229: the first publish's warning names only what really starts on (calls alone when Accept messages was turned
//       off), and Accept messages turned off and on again is no unpublished change (lib/voiciPageControl.js).
//  v230: Settings has Plan: the plan and time left, the prepaid voucher balance synced sealed between the account's
//       devices, auto-pay as a trickle of one-voucher spends, the overage cap and a shop not on sale yet
//       (docs/payments-privacy-and-rails.md; lib/vouchers.js, lib/plan.js, views/plan.js).
//  v231: Plan's shop sells vouchers by card through Stripe Checkout: the browser blinds the pack, pays on Stripe's
//       page, and on its return asks for the signatures and adds them to the balance (lib/plan.js buyWithStripe,
//       finishShopOrders; docs/payments-privacy-and-rails.md §11).
//  v232: voucher spends go through the private relay (OHTTP, lib/ohttp.js) and wait rather than lapse a plan when it
//       is down; the outbound proxy says loudly why it fails, Home shows it from /pods, and Turn off reaches a box the
//       proxy keeps offline through .com's lane (docs/outbound-proxy.md "Failure handling").
//  v233: the product version reads 0.4 Beta (lib/buildInfo.js).
//  v234: Business for orgs: the org's Plan in Settings → Organizations (seats, price, trial, the org wallet sealed
//       under the org key ring's `wallet` key, the org trickle, an invoiced batch, voucher files in and out) and voucher
//       files into the personal Plan (lib/orgPlan.js, views/orgPlan.js; docs/plans-and-backup-offer.md "As built").
//  v235: the UI pass (empty Inbox, direct names, Calls rows, Activity icons, disabled buttons, toast, title spacing).
//  v236: the voucher shop with no account (?shop=buy) and "Load into Flagship" voucher links (/app/vouchers#v=…):
//        lib/voucherLink.js, views/voucher-shop.js, views/voucher-link.js.
//  v237: Page options → "Show in search engines" (the page index's showInSearch; voi.ci pages are noindex without it),
//        and every publish lists the page's share card (lib/voiciShareCard.js), the picture link previews show.
//  v238: the owner's call-back ring goes to /api/voici/rings/<ringId> (no account name in the address; lib/voiciOwner.js).
//  v239: the Business batch says card payments aren't available while `.com` has no card rail (views/orgPlan.js).
//  v240: the marketplace is hidden while release/version.json says "marketplace": false (0.4).
//  v241: the one-time voi.ci intro after creating an account (lib/voiciIntro.js, GET /api/voici/promo), Page options
//       renamed Social options (no "Anyone signed in with Flagship"; first publish takes calls from callback callers),
//       "Turn off social features", "Set business hours", and the welcome picture with the internet between phone and server.
//  v245: a Business batch may be paid by bank transfer while `.com` offers it ("Pay by bank transfer"; lib/orgPlan.js,
//       views/orgPlan.js), and a batch that can no longer be paid says so.
//  v246: a non-JSON /shell-manifest.json answer (an SPA fallback's index.html) counts as no manifest, so the worker
//       still installs. Creating an account goes straight to Home (the voi.ci intro is the one step); Home reminds
//       about cloud recovery, then a backup file (a week's snooze each); Recovery says what cloud recovery is.
//  v248: the page photo opens a photo editor first (views/photo-editor.js, lib/voiciImageEdit.js): square crop with
//       drag/pinch/wheel/keys, Rotate, Flip, Use; "Take photo" on touch screens; a smaller square before refusing;
//       one sentence per failure.
//  v249: voi.ci's capped server copy (docs/voici-and-messages.md §2.7a): publishes sign phoneChunks and carry the
//       phone-only chunks this browser doesn't hold; the "too many posts on voi.ci" sentence.
//  v250: the old "Tier & usage" screen (views/tier-status.js) is gone; Settings → Plan shows the account's data usage
//       this month from `.com` (no server needed) and the warning before Pro ends while apps keep separate lists.
//  v251: code protection (security report F2): one name on every surface, signed with the admin key (read-only on
//       other devices), and a sentence per failure (offline, blocked, server, browser, refusal codes) instead of
//       "Network error" for all of them; humanError no longer reads every TypeError as offline.
//  v252: the pending re-pair read carries the account read token (security report F3: `.com` answers it only to the
//       account's devices and servers), and the re-pair refusals with a code (a used request or code, a veto in the
//       last day, a wrong clock) are worded; precaches lib/rePairRefusal.js.
//  v253: invites (security report F4): no approve-first option or "Finalize an acceptance" card (no box finalizes one
//       any more), and an Activity row when someone joins an app through an invite.
//  v254: the privacy policy notice (docs/security-notices.md, kind policy-update): a dismissible banner, in the
//       person's language, saying the policy changes (or changed) on a date, with a link to read it.
//  v255: the owner's welcome art (a day and a night painting, picked by prefers-color-scheme) replaces the drawn
//       phone-and-server card on the first screen; precaches /welcome-day.png and /welcome-night.png.
//  v256: "Choose your own account name" at sign-up (lib/chooseName.js, views/choose-name.js): the account opens
//       under the suggested name and is renamed at once, paid by a code or ten $1 vouchers; a name the owner set
//       aside opens the same screen (/app/choose-name). (v255 is the welcome-art branch's.)
//  v257: sign-up shows the account name as its public address: a muted, unselectable voi.ci/ before the suggested
//       name with "Your page address, if you turn it on." under it, and a fixed voi.ci/ inside the choose field (a
//       pasted voi.ci/ or https://voi.ci/ address keeps only the name).
//  v258: the bundled org protocol (vendor/flagship-org/org.js) refuses small-order and non-canonical Ed25519 keys
//       before verifying (edSync, test-vectors/ed25519-low-order).
//  v259: device removal (docs/revocation-ui.md): Trusted devices offers only rename and "Remove from account";
//       Wipe & restart moved to Account security as "Reset account keys" (precaches lib/resetAccountKeysUi.js) and
//       Replace device is gone from the list; a `403 device-removed` from `.com` erases the account's keys and shows
//       "This browser was removed from your account"; a device-removed push asks open tabs to check with `.com`.
//       Also (docs/account-key-rotation.md): "Could someone else unlock this device?" in Remove from account and
//       "Change your account key"; a kept browser takes the new key (an `account-key-rotated` push asks open tabs
//       to check, its notice in the page's language); new accounts get a random device key; an X-Wing receive key.
//  v260: the companion-link boot entry is gone (a remote connects only through the QR relay); a redeem answer naming a
//       server off the data apex is refused; expired remote profiles are retired at start-up.
//  v262: the remote page asks "Does your phone show this code?" and opens a ticket the phone sent only after Yes; No or
//       no answer in time drops it unopened and shows a fresh QR.
//  v263: org invitations (docs/enterprise-accounts.md §7): the link key derives an offer key and an invite key; the
//       offer read and the accept carry the invite key's signature; admins see only accepts it signed, can say
//       the codes don't match, and withdraw an invitation (bundled org protocol rebuilt). Org reads carry the org read
//       token (precaches lib/orgReadToken.js; docs/account-read-token.md "Org routes"), minted with the seat member
//       key and minted again after a 401; the join verifies the chain the invite answer carries. The chain is
//       verified with .com's observed open time of each delayed-change notice (noticeOpenedAt).
//  v264: every Ed25519 verify goes through lib/edKey.js (precached), which refuses small-order and non-canonical
//       public keys first (test-vectors/ed25519-low-order; WebCrypto and noble's default verify accept them).
//       A visitor's id for an app is scoped to the hosting account (flagship/app-aid/v2|<accountZone>|<appRef>,
//       the zone from the box name we post to), so two accounts hosting one app id can't link a visitor.
//       The username claim signs flagship/claim-username/v2, which binds the AID and admin-root keys it carries.
//       Ed25519 sync verify is strict (S < L, canonical R and A, cofactorless); quantum-safe by default is labelled.
//  v265: an admin promoted by grant signs admin orders, profiles, vetoes, recovery writes and device admits with
//       its own device key (precaches lib/adminByGrant.js); a browser without an admin-root pin pins the one the
//       account key vouches for (flagship/admin-root-attestation/v1, lib/accountKeyChange.js and
//       lib/accountKeyRotation.js precached); a backup's account slot also opens with a retired account key.
//  v266: after an account-key change the admin browser sends each server its gossip and workload key re-keys
//       through .com, seals each server's disk key again to the new account key, and every kept browser pairs
//       itself again with its servers (precaches lib/serverRekeys.js; docs/account-key-rotation.md "Servers").
//  v267: after an account-key change the admin browser also sends each encrypted server its disk keyslot change
//       (flagship/disk-rekey/v1), rebuilds re-keys a server still reports due (Retry, and at the next unlock),
//       and a restore from other servers also tries the retired account keys.
//  v268: after an account-key change each browser moves its shares and the apps it joined on other people's servers
//       to the new account key's keys, and "Shared with me" to the new key's list (precaches
//       lib/identityRollover.js; docs/account-key-rotation.md "Other owners' servers").
//  v269: the owner's browser seals a co-manager's start-up copy again to the key their share moved to after they
//       changed their account key, and hands .com the moves so their start-up notices follow.
//  v270: a browser of the account can recover the admin key after the device that held it is lost: it asks .com
//       for the escrowed copy after a cloud-recovery passkey step, waits out the wait any admin device can stop
//       (Trusted devices), then removes the lost device and changes the account key and the admin key (precaches
//       lib/adminKeyRecovery.js and views/adminKeyRecoveryCard.js; docs/account-key-rotation.md).
//  v273: a joining browser sends no push registration (it had sent a placeholder subscription .com refuses); it
//       registers from Settings once it has a real one. A browser back through cloud recovery, never registered as a
//       device, registers itself (a member grant the account key signs) before Trusted devices and a key change.
//       A browser whose account another device renamed asks `.com` with its device key and moves to the new name
//       instead of showing "This account was removed" (precaches lib/accountRenamed.js).
//  v274: Settings, Notifications says which push service carries this browser's notifications and, while it is
//       Google, the Google-free choices (Firefox, or the Android app with a UnifiedPush app such as ntfy).
//  v275: voi.ci comments and reposts (docs/voici-and-messages.md §15; behind VOICI_COMMENTS_ENABLED): the owner's
//       browser accepts or deletes waiting comments, Allow comments in the composer, a post's Comments with Delete and
//       Block author, and reposts / quotes from /app/voici-repost (precaches lib/voiciComments.js and
//       lib/voiciCommentsOwner.js).
//  v276: voi.ci comments and reposts finished (docs/voici-and-messages.md §15): "quoted by" and the original's
//       current name (it follows a rename) in the post list, and the owner's own comments under their posts; the
//       switch (VOICI_COMMENTS_ENABLED) is on.
//  v277: the overlay's opt-in for strangers (docs/overlay-network.md §10): the server page's "Direct paths for
//       strangers", an admin-signed setting with the address warning (precaches lib/overlayStranger.js and
//       views/overlay-stranger.js).
//  v278: Cluster backup and Flagship Vault (docs/plans-and-backup-offer.md §10): the backup policy's cluster choice
//       and vault flag, their status, and restore from another server's copy or the vault (precaches lib/vault.js).
//  v279: Plan → Flagship Vault: the vault's space, buying blocks from the balance and claiming the plan's included space.
//  v280: a name held for a .com holder is proved at sign-up, on the choose-name screen (Prove you own …, the code to
//        publish, Check now, then the $20 claim); Settings' "Claim your .com name" row and Home's dibs notice are gone.
//  v281: Settings → "Change your account name" on an admin device (behind ACCOUNT_RENAME_ENABLED): the warning first,
//        the name, the typed confirmation, then the paid rename and re-home (precaches lib/accountRename.js).
//  v282: Welcome keeps its footer (Patent Pending) inside a 720 px window: the art gives up 20 px more there.
//  v285: Account security: the single-device badge names the recovery passphrase and passkey, and code protection sits
//        under Advanced unless this browser holds an organisation seat (v284 is taken by another branch).
//  v287: Code protection keeps the rate limiter's sentence instead of saying Flagship couldn't be reached
//        (v286 is taken by another branch).
//  v289: Connect to an existing account takes an account name or a pairing link in one field (v288 is taken by
//        another branch).
//  v291: The /join and /remote links carry their relay session in the fragment (v290 is taken by another branch).
//        A recovered browser settles which device of the account it is (precaches lib/recoveredDevice.js).
//  v293: the welcome art is WebP (/welcome-day.webp, /welcome-night.webp at q95, as on Android): 1.4 MB less to
//        precache (v292 is taken by another branch).
//  v296: Marketplace: install by the owner's signed order for the listing's code bundle, a failed scan is refused, and a
//        listing can be reported (docs/marketplace.md).
//  v295: with no signed-in account only the onboarding screens show and the tab bar and sidebar are never drawn (an
//       app view falls back to the welcome or lock screen); the key-file sign-in is its own page with a drop zone,
//       and its Back returns to "Connect to an existing account".
//  v297: a key file that holds the account's key signs in at once (no takeover) and keeps a matching admin root; a
//        key-file takeover's countdown can be closed and cancelled; Pro links go to the site (v296 is taken by
//        another branch).
//  v298: Keep running if a server goes down: the app page's live-sync switch, its servers and each one's role, sent as
//        the owner's signed flagship/app-sync/v1 order (precaches lib/appSync.js); the custom-domain wizard shows the
//        exact DNS records from the protocol's dnsPlan and links to registrars (precaches lib/customDomainDns.js and
//        vendor/flagship-dns/dns.js).
//  v299: a device that signs in with the account key alone (a key file or recovery) is told to the other devices: a
//        content-free device-signed-in push and its Activity entry.
//  v300: localize the Activity explanation when a server unlocks without its private relay.
//  v301: live sync's crown (the server that writes an app's data) and the direct-access refusal for sync and copies.
//  v302: a spend refused at the voucher key's supply ceiling (voucher-key-exhausted) keeps the vouchers and says why.
//  v303: live sync's plan refusals no longer name tiers (the rights policy decides), and "can't check the plan" is its own sentence.
//  v304: direct access no longer refuses live sync or copies (the direct name follows the crown): its two refusal sentences are gone.
//  v305: the signed feature rights (lib/featureRights.js, lib/rightsText.js): Plan and the feature screens show the
//        verified limits, the paid and kept dates, a pending reduction, "can't check your plan"; every spend names an
//        op (retried after a lost reply), the agreed quote and its cap, and a raised price waits for the owner.
//  v306: no downgrade path (0.5 post-quantum gate): Quantum-safe protection has no "Turn off" (.com and the box refuse a
//        change back to compatibility), and the browser's admin note says it can turn strict on.
//  v307: device pairing v2 (0.5 PQ gate B-2): the account root crosses /qr-pipe hybrid-sealed (X-Wing) to the new device's pairing key.
//  v308: the box's receive key (0.5 PQ gate B-11): the SWK, the CGK and their re-keys are hybrid-sealed (X-Wing) to a key the box's STK vouches for (lib/boxKem.js).
//  v309: v309: the disk key's copy on .com is hybrid-sealed to the account receive key; a pre-0.5 copy is moved once (pq-suites §24)
//  v310: strict from genesis (0.5 PQ gate B-1): every server reads strict before any change; no "Turn on" is offered.
//  v312: B-1: the browser answers start-up unlocks v2 and deposits v3 leases with the account key's derived ML-DSA half; binds the account key at create; the founding grant carries its hybrid companion.
//  v314: cloud recovery keeps nothing passphrase-derived: the recovery passkey alone gates the download (record v3, no fetch token); the admin's optional code check on it (lib/recoveryTotp.js).
//  v315: Q01 P14 part 2: Join and Add a device over QR pipe v3 + enrolment v3 (device pairing v2 deleted), the session keeps
//        the newest head receipt, F actions wait for a fresh one, a new browser asks use:apps + use:directory.
//  v316: Q01 P23: the disk key's copy on .com is the account's disk-key backup (pq-suites §31.1-§31.2, lib/accountBackupRecipient.js), for recovery only: no browser reads it for a start-up reply, a lease, a share copy or a transfer, publishes an account receive key, or seals it again at an account-key change (drops lib/diskDeposit.js).
//  v317: Q01 P15: visitor ids, household, voi.ci and Vault keys from the delivered sub-roots (no UMK); the display name,
//        this browser's device name and its push token as credential commands; Trusted devices lists the credentials.
//  v319: Q01 P28: Trusted devices removes, narrows and names credentials through the recovery window (a `change` it
//        signs); the legacy device DELETE and managed-profile calls are gone; the recovery window asks the display name.
//  v320: Q01 P29: owner orders to a box are credential commands (lib/boxCommand.js): the server order is a
//        `server.order` deposited in `.com`'s box command lane and handed to the online boxes.
//  v323: Q01 P18: start-up approval runs on unlock v3 with this browser's own unlock wrap (lib/bootUnlockV3Flow.js).
//  v322: Q01 P48: a genesis with no recovery factors (a phone-founded account) verifies.
//  v321: Q01 P29: the backup policy and Back up now are box commands; Remove this device says when the account could
//        not be told.
//  v325: Q01 P24: backups are v3 (lib/serverBackupV3.js, lib/accountBackupRecipient.js); no archive-key pool or account-slot key.
//  v324: Q01 server join (pq-suites §28.12): the chain verifier reads reserved slots and server-join hops.
//  v326: Q01 P32: the migration freeze sends the owner's `server.decommission` command (after-migrate), as the phones do.
//  v328: Q01 P29c: Migrate names a server of the account and signs `server.migrate` / `com.migration-control` commands;
//        the chain verifier refuses a change that adds a server or alters its keys (a server's unlockMode may be switched);
//        the restore and rescue orders are commands (lib/unlockMode.js, lib/rescue.js, lib/migrateArchive.js).
//  v328: Q01 P35: the private setup relay (OHTTP) uses HPKE with the X-Wing KEM (lib/ohttp.js).
//  v329: Q01 P30: app install, uninstall, env, access mode, rank, removal, journal and front-page orders are commands (lib/appCommands.js).
//  v330: Q01 server creation by command: a browser-only owner creates a server through the recovery window (lib/browserCreate.js).
//  v331: Q01 P30b: chat approvals, API keys, database writes, access lists, egress and app copies are commands (lib/appCommands.js; no signed route is left for them).
//  v332: Q01 P33: custom link changes use com.voici-name and credential sessions mint account read tokens.
//  v333: Q01 P39: push registration supplies an X-Wing key.
//  v334: Bound encrypted share acceptances before decoding.
//  v335: Sign both custom link domain-proof steps with the account credential.
//  v336: Retain and use the browser's push receive key.
//  v337: Open the inner seal delivered through browser push providers.
//  v338: Upgrade existing browser subscriptions after loading the new worker.
//  v339: Cache the per-Vault hybrid owner derivation helper.
//  v340: Cache Vault genesis and paired writer proof verification.
//  v341: Warn (never block) on easy-to-guess browser passphrases, on this device only; seal the passphrase wrap with Argon2id.
const SHELL_VERSION = "v341";
if (typeof importScripts === "function") importScripts("/vendor/noble-post-quantum/push-worker.js");
const SHELL_CACHE = `flagship-webapp-shell-${SHELL_VERSION}`;

// ESSENTIAL_PATHS: the absolute minimum to render the unlock view and
// route to one of the home/bootstrap views. If any of these 404 we
// abort the install — the browser keeps the previous SW active, which
// is the desired safe-rollback behaviour.
const ESSENTIAL_PATHS = [
  "/",
  "/index.html",
  "/app.js",
  "/style.css",
  "/manifest.json",
  "/icon.svg",
  "/keystore.js",
  "/lib/router.js",
  "/lib/layout.js",
  "/lib/state.js",
  "/lib/api.js",
  "/lib/toast.js",
  "/lib/frameGuard.js",
  "/lib/swRegister.js",
];

// OPTIONAL_SHELL: everything else worth precaching. A 404 here is
// logged but doesn't fail the install — the offending URL just isn't
// in the precache; the runtime fetch handler will fall back to the
// network (and then cache whatever it gets). Keeps the webapp's
// offline launch path resilient while a deploy rolls forward.
const OPTIONAL_SHELL = [
  "/lib/accountBackupRecipient.js",
  "/lib/serverBackupV3.js",
  "/welcome-day.webp",
  "/welcome-night.webp",
  "/lib/nameChange.js",
  "/lib/i18n.js",
  "/lib/i18nLocales.js",
  "/providers.js",
  "/qrScanner.js",
  "/lib/util.js",
  "/lib/podPair.js",
  "/lib/installService.js",
  "/lib/leases.js",
  "/lib/bootUnlockV3.js",
  "/lib/bootUnlockV3Flow.js",
  "/lib/recovery.js",
  "/lib/recoverySurface.js",
  "/lib/browserSession.js",
  "/lib/command.js",
  "/lib/authState.js",
  "/lib/credential.js",
  "/lib/enrolJoin.js",
  "/lib/enrolmentV3.js",
  "/lib/revocation.js",
  "/lib/subRoots.js",
  "/lib/sessionRoots.js",
  "/lib/credentialDirectory.js",
  "/lib/headReceipt.js",
  "/lib/keyfile.js",
  "/lib/keyfileBackup.js",
  "/vendor/noble-hashes/argon2.js",
  "/vendor/noble-hashes/blake2.js",
  "/vendor/noble-hashes/_blake.js",
  "/vendor/noble-hashes/_md.js",
  "/vendor/noble-hashes/sha2.js",
  "/vendor/noble-hashes/_u64.js",
  "/vendor/noble-hashes/utils.js",
  "/vendor/noble-hashes/crypto.js",
  "/lib/push.js",
  "/lib/pushSeal.js",
  "/lib/icons.js",
  "/lib/flagshipLinkInput.js",
  "/lib/noServerCard.js",
  "/lib/auditLog.js",
  "/lib/accountRead.js",
  "/lib/serverOrder.js",
  "/lib/boxCommand.js",
  "/lib/debugAccess.js",
  "/lib/releaseThisBox.js",
  "/lib/directAccess.js",
  "/lib/directName.js",
  "/lib/directNames.js",
  "/lib/overlayStranger.js",
  "/lib/runtimeVerification.js",
  "/lib/freshUnlock.js",
  "/lib/boxProxy.js",
  "/lib/totp.js",
  "/lib/rePairRefusal.js",
  "/lib/edKey.js",
  "/lib/edToMont.js",
  "/lib/bootApproval.js",
  "/lib/boxKeyPins.js",
  "/lib/boxKem.js",
  "/lib/bootKey.js",
  "/lib/bootUnlockV2.js",
  "/lib/pqBinding.js",
  "/lib/keyCustody.js",
  "/lib/adminSigning.js",
  "/lib/policySigning.js",
  "/lib/orgSeat.js",
  "/lib/orgReadToken.js",
  "/lib/orgDirectoryConsole.js",
  "/views/orgs.js",
  "/lib/orgPlan.js",
  "/views/orgPlan.js",
  "/vendor/flagship-org/org.js",
  "/vendor/flagship-dns/dns.js",
  "/lib/customDomainDns.js",
  "/lib/appSync.js",
  "/lib/pqSign.js",
  "/lib/mldsaWasm.js",
  "/vendor/mldsa-wasm/mldsa65.wasm",
  "/lib/shellTrust.js",
  "/shell-manifest.json",
  "/shell-signature.json",
  "/lib/releasePqPin.js",
  "/lib/assurancePolicy.js",
  "/vendor/noble-post-quantum/pq-verify.js",
  "/vendor/noble-post-quantum/pq-seal.js",
  "/vendor/noble-post-quantum/push-worker.js",
  "/lib/x25519.js",
  "/lib/companionReceiver.js",
  "/lib/companionGuard.js",
  "/lib/companionDockStart.js",
  "/lib/vibeSessions.js",
  "/lib/vibeNames.js",
  "/lib/editService.js",
  "/lib/gitImport.js",
  "/lib/adapterReport.js",
  "/lib/appEgress.js",
  "/lib/chatDeploy.js",
  "/lib/aiRelay.js",
  "/lib/appAccess.js",
  "/lib/accessAlerts.js",
  "/lib/chatAlerts.js",
  "/lib/browserGrant.js",
  "/lib/browserGrantAlerts.js",
  "/lib/upstreamSync.js",
  "/lib/recoveryTotp.js",
  "/lib/recoveryRecordCache.js",
  "/lib/updateReports.js",
  "/lib/aiConsentUi.js",
  "/lib/aiRepairConsent.js",
  "/lib/pushSetting.js",
  "/lib/appApiKeys.js",
  "/lib/freeAi.js",
  "/lib/modelMenu.js",
  "/lib/modelGroups.js",
  "/lib/accelerators.js",
  "/lib/gpuApproval.js",
  "/lib/stackSwitch.js",
  "/lib/localAi.js",
  "/lib/localAiOrders.js",
  "/lib/vibeTranscript.js",
  "/lib/appDb.js",
  "/lib/permissionGate.js",
  "/lib/permissions.js",
  "/lib/restoredAccess.js",
  "/lib/restoreMerge.js",
  "/lib/updateMode.js",
  "/lib/companionDelegation.js",
  "/lib/knockIdentity.js",
  "/lib/appPlacement.js",
  "/lib/appDisplayName.js",
  "/lib/serverMonitoring.js",
  "/lib/memberRoles.js",
  "/lib/listScope.js",
  "/lib/serverShare.js",
  "/lib/serverShares.js",
  "/lib/serviceEnvChange.js",
  "/lib/serverArchive.js",
  "/lib/savedBackups.js",
  "/lib/migrateArchive.js",
  "/lib/appStorage.js",
  "/lib/backupPolicy.js",
  "/lib/vault.js",
  "/lib/vaultOwnerV3.js",
  "/lib/vaultAuthorityV3.js",
  "/lib/peerBackup.js",
  "/lib/serverBackupFormat.js",
  "/lib/appBackup.js",
  "/lib/activityFeed.js",
  "/lib/accountAccess.js",
  "/lib/connectAccount.js",
  "/lib/accountDeletion.js",
  "/lib/accountDirectory.js",
  "/lib/accountMetadata.js",
  "/lib/accountResolve.js",
  "/lib/activeOperations.js",
  "/lib/adminRoot.js",
  "/lib/adminByGrant.js",
  "/lib/serverRekeys.js",
  "/lib/identityRollover.js",
  "/lib/accountKeyChange.js",
  "/lib/recoveredDevice.js",
  "/lib/accountKeyRotation.js",
  "/lib/addServerGate.js",
  "/lib/aiChatAlerts.js",
  "/lib/apex.js",
  "/lib/autoPair.js",
  "/lib/boxInbox.js",
  "/lib/buildDraft.js",
  "/lib/cgkDeposit.js",
  "/lib/comFetch.js",
  "/lib/companionClient.js",
  "/lib/companionRequestsClient.js",
  "/lib/companionWriteRelay.js",
  "/lib/irkLineage.js",
  "/lib/dateFormat.js",
  "/lib/deepLink.js",
  "/lib/deleteServer.js",
  "/lib/demoAccount.js",
  "/lib/directLeads.js",
  "/lib/frontPage.js",
  "/lib/humanError.js",
  "/lib/appCommands.js",
  "/lib/browserCreate.js",
  "/lib/journal.js",
  "/lib/liveSync.js",
  "/lib/secondStepWatch.js",
  "/lib/localPassphrase.js",
  "/lib/passphraseStrength.js",
  "/lib/lockAndPower.js",
  "/lib/bootSuspension.js",
  "/lib/servingAuthority.js",
  "/lib/servingUi.js",
  "/lib/boxRelease.js",
  "/lib/loginTakeover.js",
  "/lib/maintainerTrust.js",
  "/lib/modal.js",
  "/lib/nameDibs.js",
  "/lib/voiciName.js",
  "/lib/voiciProtocol.js",
  "/lib/voiciCore.js",
  "/lib/voiciText.js",
  "/lib/voiciPage.js",
  "/lib/voiciMessages.js",
  "/lib/voiciCalls.js",
  "/lib/voiciOwner.js",
  "/lib/voiciWorld.js",
  "/lib/voiciCopy.js",
  "/lib/voiciIntro.js",
  "/lib/voiciPagePublic.js",
  "/lib/voiciPageControl.js",
  "/lib/voiciImage.js",
  "/lib/voiciImageEdit.js",
  "/lib/voiciShareCard.js",
  "/lib/voiciSignIn.js",
  "/lib/voiciReplies.js",
  "/lib/voiciCallHandoff.js",
  "/lib/voiciCallOut.js",
  "/lib/socialCounts.js",
  "/lib/socialActivity.js",
  "/lib/voiciReveal.js",
  "/lib/voiciComments.js",
  "/lib/voiciCommentsOwner.js",
  "/lib/voiciCallSettings.js",
  "/lib/vouchers.js",
  "/lib/plan.js",
  "/lib/featureRights.js",
  "/lib/rightsText.js",
  "/lib/voucherLink.js",
  "/lib/chooseName.js",
  "/lib/accountRename.js",
  "/lib/renameQuantumSafe.js",
  "/views/choose-name.js",
  "/lib/ohttp.js",
  "/views/messages.js",
  "/views/thread.js",
  "/views/calls.js",
  "/views/page-editor.js",
  "/views/photo-editor.js",
  "/views/page-header.js",
  "/views/voici-sign-in.js",
  "/views/org-join.js",
  "/lib/orgJoin.js",
  "/lib/linkField.js",
  "/lib/nameRules.js",
  "/views/name-dibs.js",
  "/lib/lockSweep.js",
  "/lib/accountGone.js",
  "/lib/accountGoneUi.js",
  "/lib/accountRenamed.js",
  "/lib/adminKeyWarning.js",
  "/lib/securityNotice.js",
  "/lib/noticeUi.js",
  "/lib/abuseNotices.js",
  "/lib/abuseNoticeUi.js",
  "/lib/updateLock.js",
  "/lib/buildInfo.js",
  "/lib/operationsBar.js",
  "/lib/pairingDeposit.js",
  "/lib/pairingRelay.js",
  "/lib/qrPipeV3.js",
  "/lib/qrRelayV3.js",
  "/lib/receiptStore.js",
  "/lib/pendingRePairBanner.js",
  "/lib/recoveryVeto.js",
  "/lib/offlineSecrets.js",
  "/lib/securitySliver.js",
  "/lib/sliverUi.js",
  "/lib/pinLock.js",
  "/lib/podSwitcher.js",
  "/lib/profiles.js",
  "/lib/profilesStore.js",
  "/lib/provisionProgress.js",
  "/lib/rateLimited.js",
  "/lib/relayTrust.js",
  "/lib/releaseServer.js",
  "/lib/pendingRck.js",
  "/lib/homeIdentity.js",
  "/lib/settleGuard.js",
  "/lib/replaceDeviceCeremony.js",
  "/lib/revokeServer.js",
  "/lib/securedSessions.js",
  "/lib/serverHealth.js",
  "/lib/serverMigration.js",
  "/lib/serverReplacement.js",
  "/lib/serverTransfer.js",
  "/lib/serverTrust.js",
  "/lib/serverUpdate.js",
  "/lib/updateRequired.js",
  "/lib/serverPins.js",
  "/lib/serverKeyCard.js",
  "/lib/serverWildcardGrant.js",
  "/lib/firstContact.js",
  "/lib/enrollment.js",
  "/lib/studioConfirm.js",
  "/lib/serviceInvite.js",
  "/lib/sessionTiers.js",
  "/lib/swkDeposit.js",
  "/lib/trustException.js",
  "/lib/trustOverride.js",
  "/lib/trustSliver.js",
  "/lib/uikit.js",
  "/lib/usersCheck.js",
  "/lib/wipeRestartCeremony.js",
  "/lib/resetAccountKeysUi.js",
  "/lib/allowance.js",
  "/lib/marketplaceLlmKey.js",
  "/lib/proBanner.js",
  "/lib/nameDibs.js",
  "/views/bootstrap.js",
  "/views/wizard.js",
  "/views/unlock.js",
  "/views/home.js",
  "/views/import-backup.js",
  "/views/settings.js",
  "/views/pod-pair.js",
  "/views/server-detail.js",
  "/views/server-sharing.js",
  "/views/server-backups.js",
  "/views/restore-merge.js",
  "/views/debug-access.js",
  "/views/release-this-box.js",
  "/views/direct-access.js",
  "/views/overlay-stranger.js",
  "/views/runtime-verification.js",
  "/views/accelerators.js",
  "/views/stack-switch.js",
  "/views/local-ai.js",
  "/views/shared-server.js",
  "/views/share-accept.js",
  "/views/services-list.js",
  "/views/service-detail.js",
  "/views/app-access.js",
  "/views/app-db.js",
  "/views/paired-sessions.js",
  "/views/plan.js",
  "/views/voucher-link.js",
  "/views/voucher-shop.js",
  "/views/marketplace.js",
  "/views/developer.js",
  "/views/name-dibs.js",
  "/views/vibe-code.js",
  "/views/edit-service.js",
  "/views/service-env.js",
  "/views/recovery.js",
  "/views/install-progress.js",
  "/views/browser-viewer.js",
  "/views/account-audit.js",
  "/views/boot-approval.js",
  "/views/companion-dock-start.js",
  "/views/access-authorize.js",
  "/views/account-delete.js",
  "/views/account-security.js",
  "/views/quantum-safety.js",
  "/views/activity.js",
  "/views/add-device.js",
  "/views/build-git.js",
  "/views/build-journal.js",
  "/views/build-key.js",
  "/views/build-mcp.js",
  "/views/build-source.js",
  "/views/companion-dock.js",
  "/views/companion-requests.js",
  "/views/create-server.js",
  "/views/invite-redeem.js",
  "/views/join.js",
  "/views/peer-backup.js",
  "/views/pending-server.js",
  "/views/pinLock.js",
  "/views/profiles.js",
  "/views/secured-sessions.js",
  "/views/service-access.js",
  "/views/trusted-devices.js",
];

// Combined list kept for the existing webappStatic test, which scans
// the SW source for individual view paths. Order doesn't matter at
// runtime — the install handler walks ESSENTIAL_PATHS + OPTIONAL_SHELL
// separately so it can apply different failure semantics to each.
const SHELL = [...ESSENTIAL_PATHS, ...OPTIONAL_SHELL];

async function precacheEssential(cache) {
  // Promise.all so any rejection trips install rejection.
  await Promise.all(
    ESSENTIAL_PATHS.map(async (path) => {
      const res = await fetch(path, { cache: "reload" });
      if (!res || !res.ok) {
        throw new Error(
          `essential precache failed: ${path} -> ${res ? res.status : "no response"}`,
        );
      }
      await cache.put(path, res);
    }),
  );
}

async function precacheOptional(cache) {
  // allSettled so a single missing view doesn't poison the install.
  const settled = await Promise.allSettled(
    OPTIONAL_SHELL.map(async (path) => {
      const res = await fetch(path, { cache: "reload" });
      if (!res || !res.ok) {
        throw new Error(
          `optional precache 404: ${path} -> ${res ? res.status : "no response"}`,
        );
      }
      await cache.put(path, res);
      return path;
    }),
  );
  for (const r of settled) {
    if (r.status === "rejected") {
      // Visible in DevTools → Application → Service Workers logs.
      console.warn("[flagship-sw] optional shell entry skipped:", String(r.reason));
    }
  }
}

self.addEventListener("install", (event) => {
  // NOTE: no skipWaiting(). The new SW sits in `waiting` until every
  // controlled tab closes or the page explicitly posts SKIP_WAITING.
  // That way a deploy with a corrupted asset can't yank the rug out
  // from under a live unlock / pairing / vibe-code session.
  event.waitUntil(
    (async () => {
      const cache = await caches.open(SHELL_CACHE);
      await precacheEssential(cache);
      await precacheOptional(cache);
      await checkAgainstManifest(cache);
    })(),
  );
});

// The deploy's manifest (lib/shellTrust.js) names every shell file's SHA-256. A shell whose files
// don't match it, or whose manifest is for another version, is not installed: the browser keeps
// the previous worker. A deploy without a manifest (dev, the gym) installs as before; the page
// still reports it unsigned.
async function checkAgainstManifest(cache) {
  if (typeof cache.match !== "function") return;
  const res = await cache.match("/shell-manifest.json");
  if (!res) return;
  // A host with an SPA fallback (wrangler dev, the gym Worker) answers a deploy with no manifest
  // with index.html: that is a missing manifest, not a broken one.
  const type = String((res.headers && typeof res.headers.get === "function" && res.headers.get("content-type")) || "").toLowerCase();
  const text = await res.clone().text();
  if ((type && !type.includes("json")) || /^\s*</.test(text)) {
    if (typeof cache.delete === "function") await cache.delete("/shell-manifest.json");
    return;
  }
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch {
    throw new Error("shell manifest unreadable");
  }
  if (!manifest || manifest.v !== 1 || manifest.shellVersion !== SHELL_VERSION || typeof manifest.files !== "object") {
    await caches.delete(SHELL_CACHE);
    throw new Error(`shell manifest is for ${manifest && manifest.shellVersion}, not ${SHELL_VERSION}`);
  }
  for (const path of SHELL) {
    if (path === "/shell-manifest.json" || path === "/shell-signature.json") continue;
    const hit = await cache.match(path);
    if (!hit) continue;
    const want = manifest.files[path];
    const got = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await hit.clone().arrayBuffer())), (b) => b.toString(16).padStart(2, "0")).join("");
    if (want !== got) {
      await caches.delete(SHELL_CACHE);
      throw new Error(`shell file ${path} does not match the manifest`);
    }
  }
}

// Notification sentences in the person's language: the page keeps each one here (lib/accountKeyUpkeep.js), since
// a worker can't read the webapp's catalog by itself. A missing or unreadable entry falls back to English.
const PUSH_TEXT_CACHE = "flagship-push-text-v1";
async function pushText(kind, english) {
  try {
    const hit = await (await caches.open(PUSH_TEXT_CACHE)).match(`/__flagship/push-text/${kind}`);
    const text = hit ? (await hit.text()).trim() : "";
    return text && text.length <= 300 ? text : english;
  } catch {
    return english;
  }
}

self.addEventListener("activate", (event) => {
  // NOTE: no clients.claim(). The new SW only takes over once existing
  // controlled clients have all gone away (close + reopen, or user
  // taps the "Update available" toast which posts SKIP_WAITING).
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k.startsWith("flagship-webapp-shell-") && k !== SHELL_CACHE)
          .map((k) => caches.delete(k)),
      ),
    ),
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  // P2.13 — offline-replay queue.
  // Idempotent POSTs (paired-session orders, claim, backup-start) are
  // safe to retry: the daemon dedupes by signed canonical bytes +
  // issuedAt, and a stale issuedAt window-gate rejects replays. Wrap
  // those in a fetch-or-queue so a transient offline window doesn't
  // bubble a confusing error to the user.
  if (event.request.method === "POST" && shouldQueue(url.pathname)) {
    event.respondWith(fetchOrQueue(event.request));
    return;
  }
  if (event.request.method !== "GET") return;
  // Same-origin gate: scope is "/" on webapp./remote.<apex>, so any
  // in-scope GET is a webapp asset. Cross-origin calls (the user's pod
  // at <server>.<user>.flagship.services for /api/screens/*) bypass
  // the SW entirely.
  if (url.origin !== self.location.origin) return;

  // Never cache API calls — they're dynamic. The webapp's only
  // same-origin /api/* paths today are the ones the offline-replay
  // queue handles above; this is a defensive skip in case future
  // additions slip through.
  if (url.pathname.startsWith("/api/")) {
    event.respondWith(fetch(event.request));
    return;
  }

  // The deploy's shell manifest and signature: the page checks the NEW deploy's before it offers
  // an update (lib/shellTrust.js), so these always come from the network. The running shell's own
  // copies are read straight from this worker's cache.
  if (url.pathname === "/shell-manifest.json" || url.pathname === "/shell-signature.json") {
    event.respondWith(fetch(event.request, { cache: "no-store" }));
    return;
  }

  event.respondWith(
    caches.match(event.request).then((hit) => {
      if (hit) return hit;
      return fetch(event.request).then((res) => {
        // Don't cache non-200 responses or opaque responses.
        if (!res.ok || res.type === "opaque") return res;
        const clone = res.clone();
        caches.open(SHELL_CACHE).then((c) => c.put(event.request, clone));
        return res;
      });
    }),
  );
});

// ---------- Offline replay queue (P2.13) -----------------------------

const REPLAY_QUEUE = [];
const REPLAY_PATH_PATTERNS = [
  /^\/api\/screens\/orders\/send$/,
  /^\/api\/screens\/app-backup\/start$/,
];

function shouldQueue(pathname) {
  return REPLAY_PATH_PATTERNS.some((re) => re.test(pathname));
}

async function fetchOrQueue(request) {
  try {
    const res = await fetch(request.clone());
    return res;
  } catch (_e) {
    // Network failure — queue the request and respond 202 Accepted so
    // the calling view doesn't error out. The replay loop will fire on
    // the next `online` event.
    const body = await request.clone().arrayBuffer();
    REPLAY_QUEUE.push({
      url: request.url,
      method: request.method,
      headers: Array.from(request.headers.entries()),
      body,
      enqueuedAt: Date.now(),
    });
    return new Response(
      JSON.stringify({ queued: true, queueLength: REPLAY_QUEUE.length }),
      { status: 202, headers: { "content-type": "application/json" } },
    );
  }
}

self.addEventListener("online", () => {
  void replayQueue();
});

// ---------- Web Push notifications -----------------------------------
//
// .com / the daemon send RFC 8291-encrypted payloads. The browser
// decrypts before the push event fires; we get the plaintext via
// event.data.json(). Empty-payload pushes (no event.data) still work
// — they fall back to a generic notification body.
//
// `notificationclick` focuses an existing webapp tab if one is open,
// otherwise opens the root (or a deep-link the payload provides).
const ACCOUNT_NOTICES = {
  "cert-alert": "One of your servers needs your attention.",
  "server-registered": "A new server was added to your account.",
};

// voi.ci Messages (docs/voici-and-messages.md §8.3): content-free pushes, fixed words, open the right screen.
const VOICI_NOTICES = {
  messages: { body: "New message", deepLink: "/?view=messages" },
  "page-drafts": { body: "A device on your account has changes waiting to be published on your page.", deepLink: "/?view=page-editor" },
  // A page owner ringing this account back (docs/voici-calls.md): the webapp can't take the call itself; the page it
  // was written to is one tap away in Messages (Call opens a voi.ci tab). Names no one.
  "voici-ring": { body: "Someone is calling you. Open Flagship to answer.", deepLink: "/?view=messages" },
};

self.addEventListener("push", (event) => {
  let data = null;
  try {
    data = event.data?.json?.() ?? null;
  } catch (_e) {
    // Malformed payload — fall back to the generic body below.
  }

  if (data && typeof data === "object" && Object.hasOwn(data, "sealedPush")) {
    event.waitUntil((async () => {
      const opened = await globalThis.FlagshipPushSeal?.openRegisteredPush(data);
      if (!opened) return;
      const work = [];
      showPush(opened, { waitUntil: (promise) => work.push(promise) });
      await Promise.all(work);
    })());
    return;
  }
  showPush(data, event);
});

function showPush(data, event) {
  // W10 — vibecode-needs-you push. The daemon fires this when the AI
  // hits a tool_use (requestEnvVar / talkToUser) and pauses the
  // session. Route to the vibe-code chat surface for the session id.
  if (data && data.kind === "vibecode-needs-you" && typeof data.sessionId === "string") {
    const which = typeof data.request === "string" ? data.request : "input";
    const body = which === "requestEnvVar"
      ? "The AI needs an environment variable to continue."
      : "The AI is asking you a question.";
    const server = typeof data.server === "string" && data.server ? `&server=${encodeURIComponent(data.server)}` : "";
    const deepLink = typeof data.deepLink === "string"
      ? data.deepLink
      : `/?view=vibecode-chat&sessionId=${encodeURIComponent(data.sessionId)}${server}`;
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body,
        tag: `flagship-vibecode-${data.sessionId}`,
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: {
          kind: "vibecode-needs-you",
          sessionId: data.sessionId,
          deepLink,
        },
      }),
    );
    return;
  }

  // Provisioning-status push — the SINGLE canonical provisioning payload
  // (design §2.3). Recognised by `category === "provision-status"` (or
  // `meta.kind`); `meta.phase` is a canonical ProvisionStatusPhase. iOS +
  // Android parse this identical shape. We render ONE notification and
  // deep-link to the install-progress view.
  const isProvisionStatus =
    data &&
    (data.category === "provision-status" ||
      (data.meta && data.meta.kind === "provision-status"));
  if (isProvisionStatus) {
    const title = typeof data.title === "string" ? data.title : "Flagship";
    const psBody =
      typeof data.body === "string" ? data.body : "Your server is setting itself up.";
    const phase =
      data.meta && typeof data.meta.phase === "string" ? data.meta.phase : "";
    const deepLink =
      typeof data.deepLink === "string" ? data.deepLink : "/?view=install-progress";
    event.waitUntil(
      self.registration.showNotification(title, {
        body: psBody,
        tag: "flagship-provision-status",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "provision-status", phase, deepLink },
      }),
    );
    return;
  }

  // App access request (docs/ai-privacy-and-staging.md §3a). The text is
  // generic on purpose: which app and which host come from the box over the
  // paired session once the webapp is open, never through the push.
  const isAppAccess =
    data &&
    (data.category === "app-access" ||
      data.kind === "app-access" ||
      (data.meta && data.meta.kind === "app-access"));
  if (isAppAccess) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "One of your apps wants to reach the internet",
        tag: "flagship-app-access",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "app-access" },
      }),
    );
    return;
  }

  // The owner's outbound proxy fails (docs/outbound-proxy.md "Failure handling"). Names no server
  // or proxy; Home shows which server and why, from /pods.
  if (data && (data.category === "outbound-proxy" || data.kind === "outbound-proxy")) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "One of your servers can't use its outbound proxy. Open Flagship to see why.",
        tag: "flagship-outbound-proxy",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "outbound-proxy", deepLink: "/" },
      }),
    );
    return;
  }

  // A server shared with this account waits to start (docs/share-a-server.md
  // §5.4). The push names no server; Home shows which one and the Approve button.
  if (data && data.kind === "share-start-up") {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "A server shared with you is asking you to unlock it.",
        tag: "flagship-share-start-up",
        renotify: true,
        requireInteraction: true,
        icon: "/icon.svg",
        data: { kind: "share-start-up", deepLink: "/" },
      }),
    );
    return;
  }

  // One of the owner's boxes waits for an approval (unlock or entitlement).
  // The text names no server, like the phone apps'; the approvals view
  // fetches and re-verifies what's pending.
  if (data && (data.kind === "secret-request" || data.category === "secret-request")) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "A server is waiting for your approval.",
        tag: "flagship-secret-request",
        renotify: true,
        requireInteraction: true,
        icon: "/icon.svg",
        data: { kind: "secret-request", deepLink: "/?view=boot-approval" },
      }),
    );
    return;
  }

  // A non-admin device of the account invited someone (owner rule: admins are
  // told). The push names no app, person or device; the activity view does.
  if (data && (data.category === "invite-created" || data.kind === "invite-created")) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "A device on your account invited someone to one of your apps.",
        tag: "flagship-invite-created",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "invite-created", deepLink: "/?view=account-audit" },
      }),
    );
    return;
  }

  // Another device removed this browser from the account (docs/revocation-ui.md). The push proves nothing and
  // erases nothing: open tabs ask `.com` (their own signed request), and only its `403 device-removed` answer
  // erases the account's keys. With no tab in view a content-free notification opens the webapp, which asks too.
  if (data && (data.category === "device-removed" || data.kind === "device-removed")) {
    event.waitUntil(
      self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((cs) => {
        cs.forEach((c) => c.postMessage({ type: "DEVICE_REMOVED_CHECK" }));
        if (cs.some((c) => c.visibilityState === "visible")) return undefined;
        return self.registration.showNotification("Flagship", {
          body: "This device was removed from your Flagship account.",
          tag: "flagship-device-removed",
          renotify: true,
          requireInteraction: false,
          icon: "/icon.svg",
          data: { kind: "device-removed", deepLink: "/" },
        });
      }),
    );
    return;
  }

  // An admin device changed the account key (docs/account-key-rotation.md). Content-free, and it proves nothing:
  // open tabs fetch this browser's delivery from `.com` and check it themselves. With no tab in view a notice
  // opens the webapp; its sentence is the one the page left in its own language (PUSH_TEXT_CACHE), else English.
  if (data && (data.category === "account-key-rotated" || data.kind === "account-key-rotated")) {
    event.waitUntil(
      self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(async (cs) => {
        cs.forEach((c) => c.postMessage({ type: "ACCOUNT_KEY_CHECK" }));
        if (cs.some((c) => c.visibilityState === "visible")) return undefined;
        return self.registration.showNotification("Flagship", {
          body: await pushText("account-key-rotated", "Your account key was changed. Open Flagship to keep using this device."),
          tag: "flagship-account-key-rotated",
          renotify: true,
          requireInteraction: false,
          icon: "/icon.svg",
          data: { kind: "account-key-rotated", deepLink: "/" },
        });
      }),
    );
    return;
  }

  // A device signed in to the account with the account key alone (a key file or cloud recovery's instant path).
  // Content-free: it names no device; Trusted devices and the activity show which. Its sentence is the one the page
  // left in its own language (PUSH_TEXT_CACHE), else English.
  if (data && (data.category === "device-signed-in" || data.kind === "device-signed-in")) {
    event.waitUntil(
      (async () => self.registration.showNotification("Flagship", {
        body: await pushText("device-signed-in", "A new device was added to your account with your key file or recovery."),
        tag: "flagship-device-signed-in",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "device-signed-in", deepLink: "/?view=trusted-devices" },
      }))(),
    );
    return;
  }

  // An operator's notice to the account, or its suspension (docs/abuse-handling.md). Content-free: Home and the
  // suspended screen read the details with the account's read token.
  if (data && (data.category === "abuse-notice" || data.kind === "abuse-notice")) {
    event.waitUntil(
      Promise.all([
        self.registration.showNotification("Flagship", {
          body: "There is a notice about your Flagship account. Open Flagship to read it.",
          tag: "flagship-abuse-notice",
          renotify: true,
          requireInteraction: true,
          icon: "/icon.svg",
          data: { kind: "abuse-notice", deepLink: "/" },
        }),
        self.clients.matchAll({ type: "window" }).then((cs) => cs.forEach((c) => c.postMessage({ kind: "abuse-notice" }))),
      ]),
    );
    return;
  }

  const voici = data && typeof data.category === "string" ? VOICI_NOTICES[data.category] : undefined;
  if (voici) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: voici.body,
        tag: `flagship-${data.category}`,
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: data.category, deepLink: voici.deepLink },
      }),
    );
    return;
  }

  // Pro ended, so apps with a separate access list on each server went back to
  // one list (feat/marketplace). The push names no app or person; the
  // activity view shows the box's row.
  if (data && (data.category === "access-lists" || data.kind === "access-lists")) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: "Pro ended, so your apps use one access list on all your servers again.",
        tag: "flagship-access-lists",
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: "access-lists", deepLink: "/?view=account-audit" },
      }),
    );
    return;
  }

  // Account notices that carry only their category (as APNs and FCM see it):
  // a box's relay-trust SOS and a newly registered server. Home shows which.
  const noticeText = data && typeof data.category === "string" ? ACCOUNT_NOTICES[data.category] : undefined;
  if (noticeText) {
    event.waitUntil(
      self.registration.showNotification("Flagship", {
        body: noticeText,
        tag: `flagship-${data.category}`,
        renotify: true,
        requireInteraction: false,
        icon: "/icon.svg",
        data: { kind: data.category, deepLink: "/" },
      }),
    );
    return;
  }

  // Generic fallback for any other (or empty) payload.
  const body = (data && typeof data.body === "string")
    ? data.body
    : "Flagship has an update for you.";
  const deepLink = data && typeof data.deepLink === "string" ? data.deepLink : null;
  event.waitUntil(
    self.registration.showNotification("Flagship", {
      body,
      tag: "flagship-notification",
      renotify: true,
      requireInteraction: false,
      icon: "/icon.svg",
      data: { kind: (data && data.kind) || "generic", deepLink },
    }),
  );
}

// #29 — deep-link push notifications. The push handler attaches a
// `deepLink` field to notification.data when the payload knows where
// the click should land. On notificationclick we:
//   - Focus an existing webapp tab if one is open AND navigate it to
//     the deep-link via a postMessage the page listens for.
//   - Otherwise open `/?view=<view>&...` directly so the SPA router
//     picks up the slot.
//
// If no deepLink is set, the existing behavior holds: focus or open
// the root.
// Push payloads name app screens as https://<apex>/app/<route> (older
// servers sent flagship://<route>). The phone apps route those; here the
// install-progress and approvals views have their own webapp routes and the
// rest open home.
const WEBAPP_ROUTES = {
  "install-progress": "/?view=install-progress",
  "secret-requests": "/?view=boot-approval",
  "secret-request": "/?view=boot-approval",
  // As the phones route them: certificate watch and two-factor open account
  // security; a quarantined device and a re-pair open the device list.
  "account/security": "/?view=account-security",
  "settings/two-factor": "/?view=account-security",
  "account/devices": "/?view=trusted-devices",
  "account/re-pair": "/?view=trusted-devices",
  "account/activity": "/?view=account-audit",
  "messages": "/?view=messages",
  "page": "/?view=page-editor",
  "page-editor": "/?view=page-editor",
};
function webappDeepLink(link) {
  if (typeof link !== "string") return null;
  const m = link.match(/^(?:https:\/\/[^/]+\/app\/|flagship:\/\/)([^?#]*)/i);
  if (!m) return link;
  return WEBAPP_ROUTES[m[1]] ?? "/";
}

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data;
  const deepLink = webappDeepLink(data && data.deepLink);
  event.waitUntil(
    (async () => {
      const all = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      const same = all.find((c) => new URL(c.url).origin === self.location.origin);
      if (same) {
        await same.focus();
        // Boxes send access alerts as `generic` pushes (older ones as
        // app-access), so any of them checks the box's access requests. A
        // build that needs the owner sends the same content-free `generic`
        // push, so that one also drains the AI-chat alerts and opens the chat.
        if (data && (data.kind === "app-access" || (data.kind === "generic" && !deepLink))) {
          // The open webapp fetches the requests and shows the sheet.
          try {
            same.postMessage({ type: "ACCESS_REQUESTS" });
            if (data.kind === "generic") same.postMessage({ type: "AI_CHAT_ALERTS" });
          } catch (_e) {
            /* the page also checks on focus */
          }
          return;
        }
        if (deepLink) {
          try {
            same.postMessage({ type: "DEEP_LINK", target: deepLink });
          } catch (_e) {
            /* postMessage may fail across origins; swallow */
          }
        }
        return;
      }
      // No tab open: a content-free push opens the webapp asking it to check
      // for a waiting build chat once unlocked (`?wake=1`, app.js).
      const wake = data && data.kind === "generic" && !deepLink;
      const target = deepLink ? new URL(deepLink, self.location.origin).toString() : wake ? "/?wake=1" : "/";
      await self.clients.openWindow(target);
    })(),
  );
});

// ---------- E2E test shim ---------------------------------------------
//
// Playwright can't synthesise a real Web Push event from outside the
// SW, so the e2e harness sends a `simulate-push` postMessage and we
// dispatch it as a local push. Gated on the page being loaded with
// `?e2e=1` in the query string — the SW checks self.location.search,
// which carries the SW's *registration* URL, not the page's. Use a
// stricter guard: only run the shim when an e2e marker is set in the
// SW's own scope storage at install time.
self.addEventListener("message", (event) => {
  const data = event?.data;
  if (!data) return;
  if (data.type === "PUSH_SEAL_CAPABILITY" && event.ports?.[0]) {
    event.ports[0].postMessage({ pushSeal: typeof globalThis.FlagshipPushSeal?.openRegisteredPush === "function" ? 1 : 0 });
    return;
  }
  // Update-acknowledgement: the page detected a waiting SW, asked the
  // user, and the user opted in. Activate now. The page is responsible
  // for re-loading itself after `controllerchange` fires.
  if (data.type === "SKIP_WAITING" || data === "SKIP_WAITING") {
    self.skipWaiting();
    return;
  }
  // The page asks a waiting worker which shell it is before it checks that shell's signature.
  if (data.type === "SHELL_VERSION" && event.ports && event.ports[0]) {
    event.ports[0].postMessage({ shellVersion: SHELL_VERSION });
    return;
  }
  if (data.type !== "flagship-e2e:simulate-push") return;
  // Mirror the real push handler. The harness passes a JSON payload
  // matching what .com would send via RFC 8291.
  let serverFqdn = null;
  try {
    if (data.payload && typeof data.payload.serverFqdn === "string") {
      serverFqdn = data.payload.serverFqdn;
    }
  } catch (_e) {
    /* fall back to generic */
  }
  const body = serverFqdn
    ? `${serverFqdn} is asking to boot — tap to review.`
    : "A server is asking to boot — tap to review.";
  event.waitUntil(
    self.registration.showNotification("Flagship", {
      body,
      tag: "flagship-unlock-request",
      renotify: true,
      icon: "/icon.svg",
      data: { kind: "unlock-request", serverFqdn, e2e: true },
    }),
  );
});

async function replayQueue() {
  // Drain in FIFO order. On any failure, re-queue and stop — we'll
  // pick up again on the next `online` event.
  while (REPLAY_QUEUE.length > 0) {
    const job = REPLAY_QUEUE[0];
    try {
      const r = await fetch(job.url, {
        method: job.method,
        headers: new Headers(job.headers),
        body: job.body,
      });
      if (!r.ok) {
        // Don't re-queue on 4xx (the request is bad) — only on 5xx /
        // network. 4xx jobs are silently dropped after the first
        // attempt; the user can retry from the UI if it matters.
        REPLAY_QUEUE.shift();
        if (r.status >= 500) {
          REPLAY_QUEUE.unshift(job);
          break;
        }
      } else {
        REPLAY_QUEUE.shift();
      }
    } catch (_e) {
      // Still offline. Stop the loop; the next `online` retries.
      break;
    }
  }
}
