# Only in the CI release-build smoke (-Pflagship.releaseSmoke, app/build.gradle.kts): ReleaseNativeSmokeTest calls
# these by name. libwebrtc (org.webrtc, org.jni_zero) is kept by proguard-rules.pro as it ships.
-keep class com.flagshipserver.app.calls.TurnResponder { *; }
-keep class com.flagshipserver.app.calls.TurnResponder$Companion { *; }
-keep class com.flagshipserver.app.calls.CallSupport { *; }
-keep class com.flagshipserver.app.calls.CallSupport$State { *; }
-keep class com.flagshipserver.app.phoneroute.CallTurnGate$Credential { *; }
-keep class com.flagshipserver.app.core.overlay.QuinnQuic { *; }
