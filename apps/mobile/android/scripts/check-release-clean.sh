#!/usr/bin/env bash
# Fails when a release build carries mock data, gym seams or developer mode.
# Run after `./gradlew :app:assembleRelease :wear:assembleRelease` from
# apps/mobile/android. Two checks per module:
#   1. compiled classes (before R8): no mock / fixture / gym / developer class
#      was compiled into the release variant at all;
#   2. the release APK's dex: none of their tell-tale strings survived.
# Plus device reach (phone app): no hardware feature Play would require. aapt2
# applies Play's rules: a permission such as CAMERA implies its feature unless
# the manifest declares it required="false", and Play then hides the app from
# every device without it (build 12 lost ~1,577 devices). The unit test
# DeviceReachTest checks the merged manifest the same way.
# And native debug symbols in the phone AAB (Play's crash reports): AGP
# extracts them only when an Android NDK is installed (it needs objcopy);
# without one it builds the AAB anyway, with no symbols and only a warning.
# And JNI reach: every Java class the APK's native libraries name (libwebrtc,
# the TURN responder, the overlay dialer) must still be in the release dex.
# R8 cannot see a name a .so looks up (FindClass "org/webrtc/...", or the
# class loader's "org.jni_zero.JniZero"); 0.4's first release build stripped
# org.jni_zero and every answered call crashed.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
CLASS_RE='/(Mock[A-Z][A-Za-z0-9]*|DemoFixtures|SmokeMode|SmokeModeConfig|GymSeams|FixedPodClients|FakePasskeyApp|DeveloperSettings|DeveloperScreen[A-Za-z]*)(\$[^/]*)?\.class$'
STRING_RE='flagship\.smoke|flagship\.apexHost|unlock developer|Developer unlocked|MockScreensClient|bright-maple|Personal notes \+ recipes|useLiveClient|mockLatency|fake-passkey'

check_module() {
  local module=$1 classes=$2 apk=$3
  if [ ! -d "$classes" ]; then echo "missing $classes (build $module release first)"; fail=1; return; fi
  if [ ! -f "$apk" ]; then echo "missing $apk (build $module release first)"; fail=1; return; fi
  local hits
  hits=$(find "$classes" -name '*.class' | grep -E "$CLASS_RE" || true)
  if [ -n "$hits" ]; then
    echo "FAIL $module: release compiled debug-only classes:"; echo "$hits" | sed 's/^/  /'; fail=1
  fi
  local tmp; tmp=$(mktemp -d)
  unzip -q -o "$apk" 'classes*.dex' -d "$tmp"
  hits=$(cat "$tmp"/classes*.dex | LC_ALL=C grep -aoE "$STRING_RE" | sort -u || true)
  rm -rf "$tmp"
  if [ -n "$hits" ]; then
    echo "FAIL $module: release dex carries debug-only strings:"; echo "$hits" | sed 's/^/  /'; fail=1
  fi
  [ $fail -eq 0 ] && echo "ok $module: no mock data, gym seams or developer mode in release"
}

check_reach() {
  local apk=$1 sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}" aapt2 hits
  [ -f "$apk" ] || return 0
  aapt2=$(ls -d "$sdk"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -1 || true)
  if [ -z "$aapt2" ]; then echo "missing aapt2 (Android build-tools under $sdk)"; fail=1; return; fi
  # Required ("uses-feature:") and implied ("uses-implied-feature:") hardware; faketouch is every device.
  hits=$("$aapt2" dump badging "$apk" | grep -E "^[[:space:]]*uses-(implied-)?feature: name='android\.hardware\." | grep -v "'android.hardware.faketouch'" || true)
  if [ -n "$hits" ]; then
    echo "FAIL app: Play would hide the app from devices without these (declare them required=\"false\" in app/src/main/AndroidManifest.xml):"
    echo "$hits" | sed 's/^/  /'; fail=1
  else
    echo "ok app: every hardware feature is optional (device reach)"
  fi
}

# A class a .so names, in either form: org/webrtc/PeerConnection or org.jni_zero.JniZero. Framework classes are not in
# the app's dex.
JNI_NAME_RE='\b(org|com|net|io|androidx)([./][a-z_][a-z0-9_]*)+[./][A-Z][A-Za-z0-9_$]*'
JNI_FRAMEWORK_RE='^(java|javax|android|dalvik|sun|kotlin)/'

check_jni() {
  local module=$1 apk=$2 tmp names n missing=""
  [ -f "$apk" ] || return 0
  tmp=$(mktemp -d)
  unzip -q -o "$apk" 'lib/*' 'classes*.dex' -d "$tmp" 2>/dev/null || true
  if ! ls "$tmp"/lib/*/*.so >/dev/null 2>&1; then
    rm -rf "$tmp"; echo "ok $module: no native libraries"; return 0
  fi
  # Plus the class of every statically bound native method: Java_com_x_Foo_bar (JNI name mangling: _1 is "_",
  # _0xxxx a code point, an overload's signature after "__").
  # A protobuf type URL (type.googleapis.com/util.ErrorSpacePayload) names no class.
  names=$({ cat "$tmp"/lib/*/*.so | LC_ALL=C grep -aoE "(type\.googleapis\.)?$JNI_NAME_RE" | grep -v '^type\.googleapis\.' | tr . /
            cat "$tmp"/lib/*/*.so | LC_ALL=C grep -aoE 'Java_[A-Za-z0-9_]+' | python3 -c '
import re, sys
for s in sys.stdin:
    parts = re.split(r"_(?![0-3])", re.sub(r"__.*$", "", s.strip())[5:])
    dec = lambda t: re.sub(r"_0([0-9a-f]{4})", lambda m: chr(int(m.group(1), 16)), t).replace("_1", "_")
    if len(parts) > 1: print("/".join(dec(p) for p in parts[:-1]))'
          } | grep -vE "$JNI_FRAMEWORK_RE" | sort -u || true)
  for n in $names; do
    LC_ALL=C grep -aqF "L$n;" "$tmp"/classes*.dex || missing+="$n"$'\n'
  done
  rm -rf "$tmp"
  if [ -n "$missing" ]; then
    echo "FAIL $module: native code looks up classes R8 removed or renamed (add -keep rules in $module/proguard-rules.pro):"
    printf '%s' "$missing" | sed 's/^/  /'; fail=1
  else
    echo "ok $module: every class the native libraries name is in the release dex ($(printf '%s\n' $names | grep -c .) names)"
  fi
}

check_symbols() {
  local aab=$1
  [ -f "$aab" ] || return 0
  if unzip -l "$aab" | grep 'BUNDLE-METADATA/com.android.tools.build.debugsymbols/' >/dev/null; then
    echo "ok app: native debug symbols in the AAB"
  else
    echo "FAIL app: no native debug symbols in $aab. Install the NDK AGP 8.9 defaults to (sdkmanager \"ndk;27.0.12077973\", about 1.5 GB) and rebuild :app:bundleRelease"
    fail=1
  fi
}

check_module app app/build/tmp/kotlin-classes/release app/build/outputs/apk/release/app-release.apk
check_reach app/build/outputs/apk/release/app-release.apk
check_jni app app/build/outputs/apk/release/app-release.apk
check_symbols app/build/outputs/bundle/release/app-release.aab
check_module wear wear/build/tmp/kotlin-classes/release wear/build/outputs/apk/release/wear-release.apk
exit $fail
