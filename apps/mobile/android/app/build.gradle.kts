import java.net.URI
import java.security.MessageDigest
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
    id("com.google.gms.google-services") apply false
}

if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
}

// One product version for every Flagship surface lives in release/version.json
// (scripts/check-versions.mjs fails on drift). The store's versionCode only
// ever climbs; versionName is the product version, About adds the label.
// Read through providers.fileContents so the configuration cache tracks the file: a plain parse() is not an input,
// and a cached configuration once built Android 15 with versionCode 14 (2026-11-23).
val releaseVersion = (groovy.json.JsonSlurper().parseText(
    providers.fileContents(rootProject.layout.projectDirectory.file("../../../release/version.json")).asText.get()
) as Map<*, *>)

// Read the signing keystore credentials from a gitignored file so we
// can produce signed APKs locally without leaking secrets into the
// repo. The release variant falls back to debug signing if the file
// isn't present (so a fresh checkout still builds).
// The languages the app ships come from i18n/locales.json: English plus every language marked "ga".
// A "draft" language has its strings.xml generated but is not packaged until it is switched to "ga".
// (res/xml/locales_config.xml, which the system language picker reads, is generated from the same list.)
val shippedLocales: List<String> = run {
    val all = groovy.json.JsonSlurper().parseText(providers.fileContents(rootProject.layout.projectDirectory.file("../../../i18n/locales.json")).asText.get()) as Map<*, *>
    (all["locales"] as List<*>).map { it as Map<*, *> }
        .filter { it["code"] == all["source"] || it["status"] == "ga" }
        .map { (it["androidId"] ?: it["code"]) as String }
}

// voi.ci call media (docs/voici-calls.md §4): our libwebrtc AAR and the TURN responder's .so files, built by
// .github/workflows/libwebrtc.yml. By default they come from the pinned GitHub pre-release
// (tools/libwebrtc/release.env), downloaded once into build/webrtc/<tag> and checked against
// tools/libwebrtc/artifacts.sha256: a mismatch fails the build. For development, tools/libwebrtc/use-artifacts.sh
// unpacks a CI run into vendor/webrtc (git-ignored; or -Pflagship.webrtcDir), which wins; a release build checks
// those files against the same pin. -Pflagship.webrtc=stub builds without them (calls ring but never connect).
val webrtcPinDir: File = rootProject.file("../../../tools/libwebrtc")
val webrtcPins: Map<String, String> = webrtcPinDir.resolve("artifacts.sha256").takeIf { it.isFile }?.readLines()
    ?.mapNotNull { l -> l.trim().split(Regex("\\s+"), limit = 2).takeIf { it.size == 2 }?.let { it[1] to it[0].lowercase() } }
    ?.toMap() ?: emptyMap()
val webrtcRelease = Properties().apply {
    webrtcPinDir.resolve("release.env").takeIf { it.isFile }?.inputStream()?.use { load(it) }
}

fun sha256(f: File): String = MessageDigest.getInstance("SHA-256").let { md ->
    f.inputStream().use { input ->
        val buf = ByteArray(1 shl 16)
        while (true) { val n = input.read(buf); if (n < 0) break; md.update(buf, 0, n) }
    }
    md.digest().joinToString("") { "%02x".format(it) }
}

fun checkPinned(f: File, name: String) {
    val want = webrtcPins[name] ?: throw GradleException("tools/libwebrtc/artifacts.sha256 has no checksum for $name")
    val got = sha256(f)
    if (got != want) throw GradleException("$name does not match its pin (want $want, got $got): refusing to build with it")
}

/** The pinned release's files in build/webrtc/<tag>, downloaded and checked on first use. */
fun pinnedWebrtc(): File? {
    val tag = webrtcRelease.getProperty("RELEASE_TAG") ?: return null
    val base = webrtcRelease.getProperty("RELEASE_BASE_URL") ?: return null
    val dir = rootProject.layout.buildDirectory.dir("webrtc/$tag").get().asFile
    for (name in listOf("libwebrtc.aar", "flagship-turn-android.zip")) {
        val f = dir.resolve(name)
        if (f.isFile && runCatching { checkPinned(f, name) }.isSuccess) continue
        dir.mkdirs()
        val part = dir.resolve("$name.part")
        logger.lifecycle("libwebrtc: downloading $name from $tag")
        URI("$base/$name").toURL().openStream().use { input -> part.outputStream().use { input.copyTo(it) } }
        checkPinned(part, name)
        part.renameTo(f)
        if (name.endsWith(".zip")) {
            val jni = dir.resolve("jniLibs")
            jni.deleteRecursively()
            copy { from(zipTree(f)); into(jni) }
        }
    }
    return dir
}

val webrtcStub: Boolean = project.findProperty("flagship.webrtc") == "stub"
val webrtcOverride: File = (project.findProperty("flagship.webrtcDir") as String?)?.let { file(it) } ?: rootProject.file("vendor/webrtc")
val webrtcDir: File? = when {
    webrtcStub -> null
    webrtcOverride.resolve("libwebrtc.aar").isFile && webrtcOverride.resolve("jniLibs").isDirectory -> webrtcOverride.also {
        if (gradle.startParameter.taskNames.any { it.contains("Release", ignoreCase = true) || it.contains("bundle", ignoreCase = true) }) {
            checkPinned(it.resolve("libwebrtc.aar"), "libwebrtc.aar")
            checkPinned(it.resolve("flagship-turn-android.zip"), "flagship-turn-android.zip")
        }
    }
    else -> pinnedWebrtc()
}
val webrtcBundled: Boolean = webrtcDir != null

// -Pflagship.releaseSmoke=true (CI, .github/workflows/android.yml): instrumented tests run against the RELEASE build
// (R8, the shipped rules) and only the native call-path smoke tests compile (src/androidTestRelease and
// src/androidTestWebrtc): 0.4's first release build lost org.jni_zero to R8 and every answered call crashed, which the
// debug-only gym could not see. Signed with the debug key so the test APK matches.
val releaseSmoke: Boolean = project.findProperty("flagship.releaseSmoke") == "true"
if (releaseSmoke && !webrtcBundled) throw GradleException("flagship.releaseSmoke needs the bundled libwebrtc (not -Pflagship.webrtc=stub)")

val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore/keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.flagshipserver.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.flagshipserver.app"
        // Android 10 (owner, 2026-11-02): below 33 the app uses the stand-ins in
        // core/AndroidVersionPolicy.kt and says the phone no longer gets security updates.
        minSdk = 29
        targetSdk = 36
        versionCode = (releaseVersion["androidVersionCode"] as Number).toInt()
        versionName = releaseVersion["product"] as String
        buildConfigField("String", "PRODUCT_LABEL", "\"${releaseVersion["label"]}\"")
        // Off in 0.4 (owner, 2026-11-19): every marketplace entry point hides while false.
        buildConfigField("boolean", "MARKETPLACE", releaseVersion["marketplace"].toString())
        buildConfigField("boolean", "VOICI_COMMENTS", releaseVersion["voiciComments"].toString())
        buildConfigField("boolean", "ACCOUNT_RENAME", releaseVersion["accountRename"].toString())
        // Play Integrity (docs/voici-and-messages.md §9.5): the Google Cloud project linked in Play Console. 0 until
        // the owner sets it up; the app then asks for Messages on the unattested (slower) tier.
        buildConfigField("long", "PLAY_INTEGRITY_PROJECT", (project.findProperty("flagship.playIntegrityProject") ?: "0").toString() + "L")
        vectorDrawables { useSupportLibrary = true }
        // GYM (§10 Phase-5) — the on-device instrumentation runner the UI gym
        // drives via `connectedDebugAndroidTest`. AndroidJUnitRunner hosts the
        // Compose UI Test + Espresso `androidTest` suite (app/src/androidTest).
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        if (keystoreProps.containsKey("storeFile")) {
            create("release") {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    if (releaseSmoke) testBuildType = "release"

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
            if (releaseSmoke) {
                // Only the entry points the smoke test calls by name; everything else is the shipped release.
                proguardFile("proguard-release-smoke.pro")
                signingConfig = signingConfigs.getByName("debug")
            }
            // Native debug symbols for Play's crash reports (BUNDLE-METADATA in the AAB; nothing extra reaches the
            // phones). Our libwebrtc and TURN .so files ship stripped, so the symbol table is all there is to keep.
            ndk { debugSymbolLevel = "SYMBOL_TABLE" }
        }
    }

    androidResources {
        localeFilters += shippedLocales
    }

    buildFeatures {
        compose = true
        // BuildConfig.DEBUG gates the hidden developer unlock out of release builds.
        buildConfig = true
    }

    packaging {
        resources {
            // bcprov-jdk18on and jspecify (the latter pulled in transitively
            // by the CameraX 1.5.3 bump) both carry an identical OSGi bundle
            // manifest at this path; it's metadata, not code, so either copy
            // is fine to keep.
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
        }
        // Compose ui-test-manifest only ships in the debug variant, so
        // the release unit-test pass can't launch the Robolectric host
        // Activity. Debug coverage is sufficient for the JVM matrix —
        // anything release-specific runs in the AGP-generated release
        // smoke task.
        unitTests.all { test ->
            // Plain-JVM tests resolve English text from the source strings.xml (see core/FSStrings.kt).
            test.systemProperty("fs.test.strings", file("src/main/res/values/strings.xml").absolutePath)
            // QuinnPunchTest hands the overlay library a host DatagramSocket's descriptor, which the JDK keeps private.
            test.jvmArgs("--add-opens=java.base/java.net=ALL-UNNAMED", "--add-opens=java.base/sun.nio.ch=ALL-UNNAMED")
            if (test.name == "testReleaseUnitTest") {
                // ui-test-manifest only ships in the debug variant, so
                // every Compose UI test that calls createComposeRule
                // needs to skip the release pass.
                test.exclude("**/HomeScreenComposeTest*")
                test.exclude("**/AddServerChooserComposeTest*")
                test.exclude("**/ProvidersComposeTest*")
            }
        }
    }

    sourceSets {
        getByName("main") {
            java.srcDir(if (webrtcBundled) "src/webrtc/java" else "src/nowebrtc/java")
            if (webrtcDir != null) jniLibs.srcDir(webrtcDir.resolve("jniLibs"))
        }
        // Calls into libwebrtc itself (WebRtcLibraryTest), only where it is bundled.
        if (webrtcBundled) getByName("androidTest") { java.srcDir("src/androidTestWebrtc/java") }
        // The release smoke compiles only the native call-path tests: the gym's tests need src/debug's mocks.
        if (releaseSmoke) getByName("androidTest") {
            java.setSrcDirs(listOf("src/androidTestWebrtc/java", "src/androidTestRelease/java"))
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    if (webrtcDir != null) implementation(files(webrtcDir.resolve("libwebrtc.aar")))
    val composeBom = platform("androidx.compose:compose-bom:2024.10.00")
    implementation(composeBom)
    androidTestImplementation(composeBom)

    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.window:window:1.3.0")
    implementation("androidx.window:window-core:1.3.0")
    implementation("androidx.compose.material3:material3-window-size-class:1.3.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    // Background fetch of saved backups ("Keep a copy on this phone").
    implementation("androidx.work:work-runtime-ktx:2.9.1")
    implementation("androidx.navigation:navigation-compose:2.8.4")

    // Compose
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.runtime:runtime-livedata")
    implementation("androidx.compose.ui:ui-text-google-fonts")

    // Biometric + StrongBox
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // Cryptography
    implementation("com.google.crypto.tink:tink-android:1.13.0")
    // argon2id KDF for the `.flagshipkey` account backup (Argon2BytesGenerator).
    // Byte-compatible with the TS @noble/hashes argon2id + iOS Argon2Kit.
    // Also the architecture-v2 hybrid suites (core/pq/): ML-DSA-65, ML-KEM-768,
    // SHA3/SHAKE, X25519 and strict Ed25519 point checks. Pinned exactly: 1.79+
    // carries the final FIPS 203/204 (context strings, seed-format keys).
    implementation("org.bouncycastle:bcprov-jdk18on:1.86")

    // Networking
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:logging-interceptor:4.12.0")
    implementation("com.squareup.retrofit2:retrofit:2.11.0")
    implementation("com.squareup.retrofit2:converter-kotlinx-serialization:2.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")

    // Camera + QR
    // 1.5.3 (was 1.3.4): camera-core's native libimage_processing_util_jni.so
    // shipped 4 KB-page-aligned ELF segments through 1.3.x; fixed upstream in
    // the 1.4 line. Play Console's pre-launch report flags any 4 KB-aligned
    // native lib as unsupported on 16 KB-page-size Android 15+ devices.
    implementation("androidx.camera:camera-core:1.5.3")
    implementation("androidx.camera:camera-camera2:1.5.3")
    implementation("androidx.camera:camera-lifecycle:1.5.3")
    implementation("androidx.camera:camera-view:1.5.3")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    // Pure-JVM QR ENCODER for the cross-device pairing QR (Phase 3b).
    // mlkit only DECODES; zxing core has no Android deps so it runs in
    // unit tests too.
    implementation("com.google.zxing:core:3.5.3")

    // Mozilla Rhino — runs the SINGLE canonical preseed/user-data generator
    // (packages/flagship-builder/engine/preseed-engine.js, shipped as an Android
    // asset) on-device, byte-identical to Node + the macOS/iOS JSC builder. Driven
    // in interpreted mode on ART (optimizationLevel = -1) — see PreseedEngine.kt.
    //
    // Version notes (the Android-clean artifact is `rhino-runtime` — no AWT/tools;
    // from 1.8.0 the tools split into a separate `rhino-tools` artifact so the core
    // `org.mozilla:rhino` jar is ALSO runtime-only: verified zero `tools/` classes,
    // no Swing/AWT):
    //   * `rhino-runtime` stops at 1.7.15.1, whose parser predates ES2015 default
    //     function parameters (`function f(a, b = "")`) → "missing ) after formal
    //     parameters" on the current bundle.
    //   * `rhino:1.8.0..1.9.1` PARSE the bundle but mis-execute it: Rhino reads a
    //     `for`-loop variable as its INITIAL value inside any loop body that has a
    //     block-scoped (`let`/`const`) declaration (reproduced standalone; affects
    //     interpreted AND compiled mode), corrupting e.g. the base64 encoder.
    //
    // RESOLVED: the canonical bundle is now lowered to es5 (Babel — esbuild refuses
    //   const→es5; see packages/flagship-builder engine.babel.json + bundle:engine),
    //   which removes both the default params AND the block scoping that tripped
    //   Rhino. The es5 bundle is PROVEN byte-identical to Node + JSC on Rhino across
    //   all 6 golden vectors (PreseedEngineTest, green). We stay on `rhino:1.9.1`
    //   (newer, proven green here); the leaner `rhino-runtime:1.7.15` also runs the
    //   es5 bundle if a smaller artifact is ever wanted.
    implementation("org.mozilla:rhino:1.9.1")

    // Server status shared with the home-screen widget and the watch.
    implementation(project(":companion"))
    // Home-screen widget (Jetpack Glance; 1.1.x pairs with the Compose 1.7 BOM).
    implementation("androidx.glance:glance-appwidget:1.1.1")
    // Wear OS companion: the Wearable Data Layer (status out, Approve in).
    implementation("com.google.android.gms:play-services-wearable:19.0.0")

    // Image loading (avatars, app screenshots)
    implementation("io.coil-kt:coil-compose:2.7.0")

    // Charts for ServerDetail metrics — CPU/mem/disk/net time series.
    implementation("com.patrykandpatrick.vico:compose:1.16.1")
    implementation("com.patrykandpatrick.vico:compose-m3:1.16.1")

    // Push notifications. firebase-bom 34.x folded the -ktx artifacts
    // into the main artifact; firebase-messaging now ships Kotlin
    // extensions inline (release notes: 2024-12-09 BoM 33.7+).
    implementation(platform("com.google.firebase:firebase-bom:34.13.0"))
    implementation("com.google.firebase:firebase-messaging")
    // UnifiedPush for phones without Google Play Services (push/UnifiedPushTransport.kt).
    // 3.0.10 is the newest connector built for Kotlin 2.0 (3.1+ needs a 2.2 stdlib). It
    // asks for the JVM `tink`, which clashes with tink-android's identical classes; it only
    // needs tink's subtle primitives, which tink-android carries (it bundles its own
    // fixed_webpush decrypter).
    implementation("org.unifiedpush.android:connector:3.0.10") {
        exclude(group = "com.google.crypto.tink", module = "tink")
    }

    // Block Store (for cloud-recovery wrapped UMK)
    implementation("com.google.android.gms:play-services-auth-blockstore:16.4.0")

    // CredentialManager (passkey-PRF cloud recovery)
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.3.0")

    // Play Integrity standard requests: the per-device cap on new Messages accounts (voi.ci §9.5)
    implementation("com.google.android.play:integrity:1.6.0")

    // Google Play Billing: the voucher packs (docs/payments-privacy-and-rails.md §11). The plain Java artifact, not
    // billing-ktx: from 8.1 the ktx one needs a Kotlin 2.2 stdlib this toolchain (Kotlin 2.0) can't read; the shop
    // wraps the callbacks itself (core/payments/PlayBilling.kt). Play requires v8 or later from August 2026.
    implementation("com.android.billingclient:billing:9.1.0")

    // kotlinx.coroutines-play-services for Task.await()
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.9.0")

    // Tests
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
    testImplementation("org.robolectric:robolectric:4.13")
    testImplementation("androidx.test:core:1.6.1")
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("androidx.compose.ui:ui-test-manifest")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    // GYM (§10 Phase-5) on-device harness deps: AndroidJUnitRunner +
    // ActivityScenario (androidx.test:core) + Espresso for the instrumentation
    // suite that launches MainActivity on an AVD.
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("androidx.test:core-ktx:1.6.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.6.1")
    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
