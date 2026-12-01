// GYM smoke-mode seam (§10 Phase-5) — Kotlin mirror of iOS
// FlagshipApp.applySmokeModeIfRequested. The instrumentation harness launches
// MainActivity with a set of intent extras that seed DemoFixtures (no backend),
// land the shell on a tab, and optionally seed a server-event / operations /
// trust state so a Compose-UI-Test can assert each screen deterministically.
//
// Android idiom: the launch SELECTORS are intent extras (the iOS twins are
// process launch arguments `-smoke-mode` / `-smoke-tab` / …). Mapping:
//   iOS -smoke-mode             ↔ --ez flagship.smokeMode true
//   iOS -smoke-tab <home|…>     ↔ --es flagship.smokeTab home|apps|activity|settings
//   iOS -smoke-ops              ↔ --ez flagship.smokeOps true
//   iOS -smoke-trust-untrusted  ↔ --ez flagship.smokeTrustUntrusted true
//   iOS -smoke-awaiting-unlock  ↔ --es flagship.smokePods awaiting-unlock
//   iOS -smoke-dead             ↔ --es flagship.smokePods dead
//   iOS -smoke-awaiting-backup  ↔ --es flagship.smokePods awaiting-backup
//   iOS -smoke-username <name>  ↔ --es flagship.smokeUsername <name>
//   (Android only)              ↔ --es flagship.smokePods none   (no servers)
//   (Android only)              ↔ --ez flagship.smokeLive true   (keep the LIVE
//                                  clients; pair with flagship.apexHost set to
//                                  an unreachable host so nothing leaves the device)
//   iOS -smoke-onboarding       ↔ --ez flagship.smokeOnboarding true
//
// PRODUCTION SAFETY: MainActivity only calls into here when the app is
// debuggable (ApplicationInfo.FLAG_DEBUGGABLE) AND the smokeMode extra is set —
// a release build NEVER seeds fixtures from an intent (mirrors iOS, where
// ProcessInfo.arguments only carry these when a test launcher sets them). The
// extras are namespaced `flagship.*` so nothing collides with a real deep link.

package com.flagshipserver.app.core

import android.content.Intent

/** The selectors the gym harness sets on the launch Intent. Parsed once in
 *  MainActivity. A null/blank [smokeTab] lands on Home (the default). */
data class SmokeModeConfig(
    val tab: RootDestination,
    val seedOps: Boolean,
    val seedTrustUntrusted: Boolean,
    /** "awaiting-unlock" | "dead" | "awaiting-backup" | "none" | null — picks the variant fixture pod set. */
    val podsVariant: String?,
    /** Treat this device as holding the admin master root (GymSeams twin of
     *  iOS `-smoke-admin-root`) so the Slice-D admin-gated surfaces render. */
    val seedAdminRoot: Boolean,
    /** The demo handle (default `smoketest`). `bright-maple` matches the mock
     *  box's FQDNs, which the server page's per-server cards look pods up by. */
    val username: String = SMOKE_USERNAME,
    /** Raise the app-wide "<App> wants to reach <host>" dialogs from the mock
     *  box (iOS `-smoke-access-alert`); off by default so they never cover a
     *  screen another scenario drives. */
    val seedAccessAlert: Boolean = false,
    /** Provide the in-memory share runtime (iOS `-smoke-shares`): Home's
     *  "Shared with" card and the servers shared with this phone. */
    val seedShares: Boolean = false,
    /** This device's rank in the mock box's apps when not an admin (GymSeams.deviceRank). */
    val deviceRank: String? = null,
    /** Keep the LIVE clients instead of forcing the mock: a real account's
     *  shell with no backend reachable (the "new account, no server" check). */
    val live: Boolean = false,
    /** A fake passkey app with no PRF output on create (GymSeams). */
    val fakePasskeys: Boolean = false,
    /** Real biometric prompts and the lock-on-background setting, for the
     *  app-lock scenarios (the other scenarios pass every prompt). */
    val realBiometrics: Boolean = false,
    /** Every biometric prompt is dismissed (GymSeams.refuseBiometricGates). */
    val refuseBiometrics: Boolean = false,
    /** Persist a signed-in device (keystore profile + account key, lock on)
     *  so a later plain launch is a cold start of a real account. */
    val persistSession: Boolean = false,
    /** The mock box's saved backups and policy (iOS `-smoke-backups`):
     *  "empty" | "failed" | "unset" | "over" | "restore-partial" | null (the default box). */
    val backups: String? = null,
    /** Start unpaired on Welcome against the mock clients (iOS `-smoke-onboarding`). */
    val onboarding: Boolean = false,
    /** Endpoints the mock `.com` refuses with a 429 (GymSeams.rateLimited),
     *  comma-separated: "totp-verify", "recovery-lookup", "pairing". */
    val rateLimited: List<String>? = null,
    /** The build chat the mock box serves (MockScreensClient.chatVariant):
     *  "ready" | "failed" (continuable) | "env" (asks for an env var, the default). */
    val chatVariant: String? = null,
    /** Offline control's in-process box (GymRescue): "found" | "not-found" | "wrong-key" |
     *  "expired-cert" | "interrupt" | "stranger". */
    val rescue: String? = null,
    /** store/demo-world.json's JSON: the made-up world the store screenshots show (StoreWorld). */
    val storeWorld: String? = null,
    /** With [storeWorld]: cabin is waiting for its start-up approval. */
    val storeWaiting: Boolean = false,
    /** The account's plan as the mock box sees it (GymSeams.listsPlan). */
    val listsPlan: String? = null,
    /** Plants keeps a separate access list on each server (GymSeams.separateLists). */
    val separateLists: Boolean = false,
    /** "Set up a box from a store" runs on a scripted box (MockBoxClaimRadio.Scenario wire name), or
     *  "keyMismatch" (the gym's `.com` lists another key) or "certSlow" (no certificate ever). */
    val retail: String? = null,
    /** The Home box's outbound proxy scenario (GymSeams.proxy). */
    val proxy: String? = null,
    /** An org's Business plan against the mock `.com` (GymSeams.orgPlan): trial | paid | lapsed, "-member" for a non-admin seat. */
    val orgPlan: String? = null,
) {
    companion object {
        const val EXTRA_SMOKE_MODE = "flagship.smokeMode"
        const val EXTRA_SMOKE_TAB = "flagship.smokeTab"
        const val EXTRA_SMOKE_OPS = "flagship.smokeOps"
        const val EXTRA_SMOKE_TRUST_UNTRUSTED = "flagship.smokeTrustUntrusted"
        const val EXTRA_SMOKE_PODS = "flagship.smokePods"
        const val EXTRA_SMOKE_ADMIN_ROOT = "flagship.smokeAdminRoot"
        const val EXTRA_SMOKE_USERNAME = "flagship.smokeUsername"
        const val EXTRA_SMOKE_ACCESS_ALERT = "flagship.smokeAccessAlert"
        const val EXTRA_SMOKE_SHARES = "flagship.smokeShares"
        const val EXTRA_SMOKE_DEVICE_RANK = "flagship.smokeDeviceRank"
        const val EXTRA_SMOKE_LIVE = "flagship.smokeLive"
        const val EXTRA_SMOKE_FAKE_PASSKEYS = "flagship.smokeFakePasskeys"
        const val EXTRA_SMOKE_REAL_BIOMETRICS = "flagship.smokeRealBiometrics"
        const val EXTRA_SMOKE_REFUSE_BIOMETRICS = "flagship.smokeRefuseBiometrics"
        const val EXTRA_SMOKE_PERSIST_SESSION = "flagship.smokePersistSession"
        const val EXTRA_SMOKE_BACKUPS = "flagship.smokeBackups"
        const val EXTRA_SMOKE_ONBOARDING = "flagship.smokeOnboarding"
        const val EXTRA_SMOKE_RATE_LIMITED = "flagship.smokeRateLimited"
        const val EXTRA_SMOKE_CHAT = "flagship.smokeChat"
        const val EXTRA_SMOKE_RESCUE = "flagship.smokeRescue"
        const val EXTRA_SMOKE_STORE_WORLD = "flagship.smokeStoreWorld"
        const val EXTRA_SMOKE_STORE_WAITING = "flagship.smokeStoreWaiting"
        const val EXTRA_SMOKE_PLAN = "flagship.smokePlan"
        const val EXTRA_SMOKE_SEPARATE_LISTS = "flagship.smokeSeparateLists"
        const val EXTRA_SMOKE_RETAIL = "flagship.smokeRetail"
        const val EXTRA_SMOKE_PROXY = "flagship.smokeProxy"
        const val EXTRA_SMOKE_ORG_PLAN = "flagship.smokeOrgPlan"

        const val SMOKE_USERNAME = "smoketest"

        /** Resolve the config from a launch [intent], or null when the
         *  smoke-mode extra is absent (the normal production path). */
        fun from(intent: Intent?): SmokeModeConfig? {
            if (intent?.getBooleanExtra(EXTRA_SMOKE_MODE, false) != true) return null
            val tab = RootDestination.from(
                intent.getStringExtra(EXTRA_SMOKE_TAB)?.trim()?.lowercase() ?: "",
            ) ?: RootDestination.HOME
            return SmokeModeConfig(
                tab = tab,
                seedOps = intent.getBooleanExtra(EXTRA_SMOKE_OPS, false),
                seedTrustUntrusted = intent.getBooleanExtra(EXTRA_SMOKE_TRUST_UNTRUSTED, false),
                podsVariant = intent.getStringExtra(EXTRA_SMOKE_PODS)?.trim()?.lowercase(),
                seedAdminRoot = intent.getBooleanExtra(EXTRA_SMOKE_ADMIN_ROOT, false),
                username = intent.getStringExtra(EXTRA_SMOKE_USERNAME)?.trim()?.lowercase()
                    ?.takeIf { it.matches(Regex("^[a-z0-9-]{1,40}$")) } ?: SMOKE_USERNAME,
                seedAccessAlert = intent.getBooleanExtra(EXTRA_SMOKE_ACCESS_ALERT, false),
                seedShares = intent.getBooleanExtra(EXTRA_SMOKE_SHARES, false),
                deviceRank = intent.getStringExtra(EXTRA_SMOKE_DEVICE_RANK)?.trim()?.lowercase()
                    ?.takeIf { it in setOf("member", "manager", "master", "refused") },
                live = intent.getBooleanExtra(EXTRA_SMOKE_LIVE, false),
                fakePasskeys = intent.getBooleanExtra(EXTRA_SMOKE_FAKE_PASSKEYS, false),
                realBiometrics = intent.getBooleanExtra(EXTRA_SMOKE_REAL_BIOMETRICS, false),
                refuseBiometrics = intent.getBooleanExtra(EXTRA_SMOKE_REFUSE_BIOMETRICS, false),
                persistSession = intent.getBooleanExtra(EXTRA_SMOKE_PERSIST_SESSION, false),
                backups = intent.getStringExtra(EXTRA_SMOKE_BACKUPS)?.trim()?.lowercase()
                    ?.takeIf { it in setOf("empty", "failed", "unset", "over", "restore-partial") },
                onboarding = intent.getBooleanExtra(EXTRA_SMOKE_ONBOARDING, false),
                rateLimited = intent.getStringExtra(EXTRA_SMOKE_RATE_LIMITED)
                    ?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.takeIf { it.isNotEmpty() },
                chatVariant = intent.getStringExtra(EXTRA_SMOKE_CHAT)?.trim()?.lowercase()
                    ?.takeIf { it in setOf("ready", "failed", "env") },
                rescue = intent.getStringExtra(EXTRA_SMOKE_RESCUE)?.trim()?.lowercase()
                    ?.takeIf { it in setOf("found", "not-found", "wrong-key", "expired-cert", "interrupt", "stranger") },
                storeWorld = intent.getStringExtra(EXTRA_SMOKE_STORE_WORLD),
                storeWaiting = intent.getBooleanExtra(EXTRA_SMOKE_STORE_WAITING, false),
                listsPlan = intent.getStringExtra(EXTRA_SMOKE_PLAN)?.trim()?.lowercase()
                    ?.takeIf { it == "pro" || it == "free" },
                separateLists = intent.getBooleanExtra(EXTRA_SMOKE_SEPARATE_LISTS, false),
                retail = intent.getStringExtra(EXTRA_SMOKE_RETAIL)?.trim()?.takeIf { it.isNotEmpty() },
                proxy = intent.getStringExtra(EXTRA_SMOKE_PROXY)?.trim()?.lowercase()
                    ?.takeIf { Regex("^(failing|fallback)-(unreachable|auth|refused|protocol|down)$").matches(it) },
                orgPlan = intent.getStringExtra(EXTRA_SMOKE_ORG_PLAN)?.trim()?.lowercase()
                    ?.takeIf { Regex("^(trial|paid|lapsed)(-member)?$").matches(it) },
            )
        }
    }
}

object SmokeMode {
    /** Apply [config] to the app-scope state: seed DemoFixtures (skipping
     *  onboarding) + optionally a server-event / operations / trust state. The
     *  shell's initial tab is returned to the caller (it threads it into
     *  RootShell, mirroring iOS's `-smoke-tab`). Idempotent on isPaired: if the
     *  app is somehow already paired we leave the pods alone. */
    fun apply(
        config: SmokeModeConfig,
        appState: AppState,
        operations: ActiveOperationsCenter,
        trust: TrustCenter,
    ): RootDestination {
        if (config.onboarding) {
            if (appState.isPaired.value) appState.signOut()
            GymSeams.bypassBiometricGates = true
            return config.tab
        }
        val store = StoreWorld.parse(config.storeWorld)
        if (store != null) {
            appState.completeOnboarding(username = store.account, pods = store.pods(config.storeWaiting, System.currentTimeMillis()))
        } else if (!appState.isPaired.value) {
            val user = config.username
            val pods = when (config.podsVariant) {
                "awaiting-unlock" -> DemoFixtures.samplePodsWithAwaitingUnlock(user)
                "dead" -> DemoFixtures.samplePodsWithDeadServer(user)
                "none" -> emptyList()
                "pending-ghost" -> DemoFixtures.samplePodsWithPendingGhost(user)
                else -> DemoFixtures.samplePods(user)
            }.mapIndexed { i, pod ->
                // Real boxes carry their STK; the server order names servers by
                // it, so without one the order, its handles and Make leader
                // never render. A fixed, obviously-fake key per box.
                pod.copy(identityPubKeyHex = "%02x".format(0x51 + i).repeat(32))
            }
            // "demo": a demo account (the operator runs it; this device holds no account keys).
            val demo = pods.firstOrNull()?.takeIf { config.podsVariant == "demo" }
                ?.let { com.flagshipserver.app.api.DemoServerBlock(fqdn = it.fqdn, status = "up") }
            appState.completeOnboarding(username = user, pods = pods, demoServer = demo)
        }
        // The first online server was made to restore a backup and still waits
        // for it: Home's "Waiting for its backup" and Send the backup.
        if (config.podsVariant == "awaiting-backup") {
            appState.pods.value.firstOrNull { it.status == PodInfo.Status.ONLINE }?.let { pod ->
                appState.setPodsAwaitingBackup(
                    mapOf(pod.fqdn to com.flagshipserver.app.api.AwaitingBackupWire("ab".repeat(16), "waiting")),
                )
            }
        }

        // The gym drives an UNLOCKED shell (mirror of iOS's deterministic-unlock
        // smoke seam). Without this, the biometric-at-launch default leaves
        // isUnlocked=false, which correctly HIDES the operations sliver (it gates
        // on isUnlocked) — so a backendless gym run would never see it.
        appState.markUnlocked()

        // Seed ONE in-flight build so the global operations sliver renders
        // (mirror of iOS -smoke-ops). The default DemoFixtures pods are all
        // online/offline (no pending), so the sliver correctly stays hidden
        // without this.
        if (config.seedOps) {
            operations.upsertBuild(
                id = "build:gym-smoke",
                subject = "blog",
                onServer = "Home",
                target = DeepLink.VibeCodeChat(sessionId = "gym-smoke"),
            )
        }

        // Seed a positively-untrusted maintainer-trust verdict so the red
        // GlobalTrustBar renders (mirror of iOS -smoke-trust-untrusted). The
        // live path derives this from a real `.com` blessing check; the gym
        // injects a fixed, obviously-fake failure so the degraded-trust
        // experience is exercisable offline.
        // Treat this device as an admin (Slice D) — set BOTH ways so a prior
        // same-process launch's seed can never leak into an unflagged run.
        GymSeams.forceAdminRoot = config.seedAdminRoot
        GymSeams.deviceRank = config.deviceRank
        GymSeams.rescueScenario = config.rescue
        GymSeams.retail = config.retail
        GymSeams.orgPlan = config.orgPlan
        GymSeams.bypassBiometricGates = !config.realBiometrics
        GymSeams.refuseBiometricGates = config.refuseBiometrics
        if (config.realBiometrics) appState.setRequireBiometricAtLaunch(true)
        GymSeams.fakePasskeysNoPrfOnCreate = config.fakePasskeys
        // The account is admin-pinned, as every real one is: an admin device
        // holds the gym's admin root in its Keystore (so admin orders are
        // signed with it, never the IRK), any other device doesn't, and the
        // mocks verify every admin order under it. The smoke profile's own
        // Keystore slot, so a real account's keys on this device are untouched.
        if (!config.persistSession) com.flagshipserver.app.keystore.Keystore.setActiveProfileInMemory(config.username)
        if (config.seedAdminRoot) {
            com.flagshipserver.app.keystore.Keystore.importAdminRoot(GymSeams.GYM_ADMIN_ROOT_SEED)
        } else {
            com.flagshipserver.app.keystore.Keystore.forgetAdminRoot()
        }
        // This phone blessed its own servers earlier (docs/first-contact.md), so it holds the key
        // each one has: shares, migration and the watch read that pin, never the listing.
        if (!config.live) {
            for (pod in appState.pods.value) {
                if (pod.fqdn.isEmpty() || pod.identityPubKeyHex.isEmpty()) continue
                ServerKeyPins.shared.forget(pod.fqdn)
                ServerKeyPins.shared.recordFirstSeen(pod.fqdn, pod.identityPubKeyHex)
            }
        }
        GymSeams.verifySignatures = true
        com.flagshipserver.app.api.MockSignatures.clear()
        // One process runs every scenario: start each with every app open.
        com.flagshipserver.app.api.MockServiceAccessClient.shared.reset()
        GymSeams.rateLimited.clear()
        config.rateLimited?.let { GymSeams.rateLimited += it }
        GymSeams.listsPlan = config.listsPlan
        GymSeams.separateLists = config.separateLists
        GymSeams.proxy = config.proxy
        // `/pods` relays the box's proxy alert, so Home shows it even while the box can't be reached.
        appState.setPodsProxyAlert(
            config.proxy?.let { sc ->
                val home = appState.pods.value.firstOrNull { it.name == "Home" } ?: return@let emptyMap()
                val parts = sc.split('-')
                val code = parts[1].takeIf { it != "down" } ?: "unreachable"
                mapOf(home.fqdn to com.flagshipserver.app.api.ProxyAlertWire(parts[0], code, System.currentTimeMillis() - 600_000))
            } ?: emptyMap(),
        )
        GymSeams.bypassBiometricGates = true

        if (config.seedTrustUntrusted) {
            trust.markUntrusted(
                listOf(
                    TrustFailure(
                        certClass = TrustCertClass.CONTROL,
                        certHash = "ab".repeat(32),
                        caPubkey = "cd".repeat(32),
                    ),
                ),
            )
        }

        return config.tab
    }
}
