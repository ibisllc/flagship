# Only in the CI release-build smoke (-Pflagship.releaseSmoke, app/build.gradle.kts): ReleaseNativeSmokeTest calls
# these by name. libwebrtc (org.webrtc, org.jni_zero) is kept by proguard-rules.pro as it ships.
-keep class com.flagshipserver.app.calls.TurnResponder { *; }
-keep class com.flagshipserver.app.calls.TurnResponder$Companion { *; }
-keep class com.flagshipserver.app.calls.CallSupport { *; }
-keep class com.flagshipserver.app.calls.CallSupport$State { *; }
-keep class com.flagshipserver.app.phoneroute.CallTurnGate$Credential { *; }
-keep class com.flagshipserver.app.core.overlay.QuinnQuic { *; }
# The test runner (androidx.test) uses libraries the app also carries; R8 drops what the app itself never calls, and the
# test APK leaves them out because the app has them. Keep those for the runner (none is reached from native code).
-keep class androidx.tracing.** { *; }
-keep class androidx.concurrent.futures.** { *; }
-keep class com.google.common.util.concurrent.ListenableFuture { *; }
-keep class kotlin.** { *; }
-keep class kotlinx.coroutines.** { *; }
