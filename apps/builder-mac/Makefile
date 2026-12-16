# Mac release pipeline for Flagship Studio.
#
# Two flows:
#   make build       — debug build to test locally (no cert needed)
#   make release     — signed + notarized .app + zip + dmg (needs your
#                      Developer ID Application cert + an API key)
#
# Set these in your shell before `make release` (API-key path — no email):
#   FLAGSHIP_SIGNING_ID    — "Developer ID Application: Your Org (TEAMID)"
#   FLAGSHIP_NOTARY_KEY    — path to App-Store-Connect API key (.p8)
#   FLAGSHIP_NOTARY_KEY_ID — the key id (the XXXX in AuthKey_XXXX.p8)
#   FLAGSHIP_NOTARY_ISSUER — issuer UUID (top of the App Store Connect Keys page)
#
# None of these reach the signed app — they only authenticate the notarization
# submission to Apple. Your Apple ID / email is NOT used or needed on this path.
#
# ALTERNATE (app-specific password from appleid.apple.com): use
# `notarize-with-keychain` with a notarytool Keychain profile (preferred), or set
# FLAGSHIP_APPLE_ID, FLAGSHIP_TEAM_ID, and FLAGSHIP_NOTARY_PASSWORD for the
# `notarize-with-password` target.

# BIN_SRC = the binary swift-build emits (matches the SwiftPM target).
# BIN     = the binary name inside the .app (renamed on copy).
# APP_NAME = the user-facing .app bundle name (Finder + Dock).
BIN_SRC = FlagshipBuilder
BIN = FlagshipStudio
APP_NAME = Flagship Studio
BUILD_DIR = .build/release
APP_BUNDLE = $(BUILD_DIR)/$(APP_NAME).app
# SwiftPM's resource bundle for FlagshipBuilderCore. Xcode 27's Swift Build makes it
# a real macOS bundle (Contents/Resources/...); older toolchains left the file flat.
# Recursive `=` so the wildcard runs after build-release, not when make parses this.
CORE_BUNDLE = $(BUILD_DIR)/FlagshipBuilder_FlagshipBuilderCore.bundle
PRESEED_ENGINE = $(firstword $(wildcard $(CORE_BUNDLE)/Contents/Resources/preseed-engine.js $(CORE_BUNDLE)/preseed-engine.js))
RECIPE_VERIFY = $(firstword $(wildcard $(CORE_BUNDLE)/Contents/Resources/recipe-verify.js $(CORE_BUNDLE)/recipe-verify.js))
# The Studio release number comes from release/version.json (the one product
# version; scripts/check-versions.mjs fails on drift). The committed Info.plist
# carries it too, and package-app re-stamps it so a release can never ship stale.
STUDIO_VERSION := $(shell node -p "require('../../release/version.json').studio")
ZIP_FILE = $(BUILD_DIR)/$(BIN).zip
DMG_FILE = $(BUILD_DIR)/$(BIN).dmg

.PHONY: build build-release release package-app sign zip notarize notarize-with-keychain notarize-with-password staple dmg clean check-env

build:
	swift build -c debug

build-release:
	swift build -c release

# Single command — does the whole release: build, package as .app,
# sign, notarize, staple, dmg. Reads env vars at the top of this
# Makefile.
release: check-env build-release sign notarize staple dmg notarize-dmg staple-dmg
	@echo "✓ Signed + notarized + DMG: $(DMG_FILE)"

# Verify all required env vars are present before doing anything
# expensive.
check-env:
	@test -n "$$FLAGSHIP_SIGNING_ID"    || (echo "✗ FLAGSHIP_SIGNING_ID not set"; exit 1)
	@test -n "$$FLAGSHIP_NOTARY_KEY"    || (echo "✗ FLAGSHIP_NOTARY_KEY not set"; exit 1)
	@test -n "$$FLAGSHIP_NOTARY_KEY_ID" || (echo "✗ FLAGSHIP_NOTARY_KEY_ID not set"; exit 1)
	@test -n "$$FLAGSHIP_NOTARY_ISSUER" || (echo "✗ FLAGSHIP_NOTARY_ISSUER not set"; exit 1)
	@echo "✓ env complete"
	# NOTE: the API-key notarization path (`make release`) authenticates with the
	# .p8 key + key-id + issuer ONLY. FLAGSHIP_APPLE_ID / FLAGSHIP_TEAM_ID are NOT
	# required here and never leave your machine — they're only for the alternate
	# `notarize-with-password` target. Neither ever reaches the signed app.

# Re-package the swift-build binary as a proper .app bundle: the main app +
# the privileged helper (Contents/MacOS), the LaunchDaemon plist
# (Contents/Library/LaunchDaemons), and a self-contained xorriso
# (Contents/Helpers). Fully native — no node/npm runtime.
package-app: build-release
	rm -rf "$(APP_BUNDLE)"
	mkdir -p "$(APP_BUNDLE)/Contents/MacOS"
	mkdir -p "$(APP_BUNDLE)/Contents/Resources"
	mkdir -p "$(APP_BUNDLE)/Contents/Helpers"
	mkdir -p "$(APP_BUNDLE)/Contents/Library/LaunchDaemons"
	cp "$(BUILD_DIR)/$(BIN_SRC)" "$(APP_BUNDLE)/Contents/MacOS/$(BIN)"
	cp "$(BUILD_DIR)/FlagshipBuilderHelper" "$(APP_BUNDLE)/Contents/MacOS/FlagshipBuilderHelper"
	@test -n "$(PRESEED_ENGINE)" || (echo "✗ preseed-engine.js not found in $(CORE_BUNDLE)"; exit 1)
	cp "$(PRESEED_ENGINE)" "$(APP_BUNDLE)/Contents/Resources/preseed-engine.js"
	cmp -s "$(APP_BUNDLE)/Contents/Resources/preseed-engine.js" Sources/FlagshipBuilderCore/Resources/preseed-engine.js \
	    || (echo "✗ packaged preseed-engine.js differs from Sources/FlagshipBuilderCore/Resources/preseed-engine.js"; exit 1)
	@test -n "$(RECIPE_VERIFY)" || (echo "✗ recipe-verify.js not found in $(CORE_BUNDLE)"; exit 1)
	cp "$(RECIPE_VERIFY)" "$(APP_BUNDLE)/Contents/Resources/recipe-verify.js"
	cmp -s "$(APP_BUNDLE)/Contents/Resources/recipe-verify.js" Sources/FlagshipBuilderCore/Resources/recipe-verify.js \
	    || (echo "✗ packaged recipe-verify.js differs from Sources/FlagshipBuilderCore/Resources/recipe-verify.js"; exit 1)
	cp Info.plist "$(APP_BUNDLE)/Contents/Info.plist"
	/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $(STUDIO_VERSION)" "$(APP_BUNDLE)/Contents/Info.plist"
	cp HelperDaemon.plist "$(APP_BUNDLE)/Contents/Library/LaunchDaemons/com.flagshipserver.Builder.helper.plist"
	cp AppIcon.icns "$(APP_BUNDLE)/Contents/Resources/AppIcon.icns"
	# Translations: Resources/<lang>.lproj/Localizable.strings are generated by scripts/i18n-ios.mjs build from
	# i18n/studio-mac (only languages marked ga in i18n/locales.json); the app lists the ones it carries.
	@langs=""; for d in Resources/*.lproj; do [ -d "$$d" ] || continue; \
	    cp -R "$$d" "$(APP_BUNDLE)/Contents/Resources/"; langs="$$langs $$(basename "$$d" .lproj)"; done; \
	  /usr/libexec/PlistBuddy -c "Delete :CFBundleLocalizations" "$(APP_BUNDLE)/Contents/Info.plist" 2>/dev/null || true; \
	  /usr/libexec/PlistBuddy -c "Add :CFBundleLocalizations array" -c "Add :CFBundleLocalizations: string en" "$(APP_BUNDLE)/Contents/Info.plist"; \
	  i=1; for l in $$langs; do /usr/libexec/PlistBuddy -c "Add :CFBundleLocalizations: string $$l" "$(APP_BUNDLE)/Contents/Info.plist"; done
	cp menubar.png "$(APP_BUNDLE)/Contents/Resources/menubar.png"
	cp licenses/xorriso-COPYING.txt "$(APP_BUNDLE)/Contents/Resources/LICENSE-xorriso.txt"
	@if command -v xorriso >/dev/null; then \
	    cp -L "$$(command -v xorriso)" "$(APP_BUNDLE)/Contents/Helpers/xorriso"; \
	    echo "✓ Bundled xorriso (self-contained: depends only on macOS system libs)"; \
	else \
	    echo "⚠ xorriso not found — install it (brew install xorriso) for a self-contained app"; \
	fi
	@echo "✓ Packaged: $(APP_BUNDLE)"

# Sign with hardened runtime + entitlements. Sign inside-out: the embedded
# privileged helper first (its own identifier + entitlements), then the app
# bundle. The helper's signing identifier must match the LaunchDaemon Label
# so SMAppService accepts it.
sign: package-app
	@if [ -f "$(APP_BUNDLE)/Contents/Helpers/xorriso" ]; then \
	    codesign --force --options runtime --timestamp \
	        --sign "$$FLAGSHIP_SIGNING_ID" \
	        "$(APP_BUNDLE)/Contents/Helpers/xorriso"; \
	    echo "✓ Signed xorriso"; \
	fi
	codesign --force --options runtime --timestamp \
	    -i com.flagshipserver.Builder.helper \
	    --entitlements helper-entitlements.plist \
	    --sign "$$FLAGSHIP_SIGNING_ID" \
	    "$(APP_BUNDLE)/Contents/MacOS/FlagshipBuilderHelper"
	codesign --force --options runtime --timestamp \
	    --entitlements entitlements.plist \
	    --sign "$$FLAGSHIP_SIGNING_ID" \
	    "$(APP_BUNDLE)"
	@echo "✓ Signed: $(APP_BUNDLE)"
	codesign -dvv "$(APP_BUNDLE)" 2>&1 | head -10

# Zip the bundle (notarytool needs a zip / dmg / pkg). PHONY — APP_NAME has a
# space ("Flagship Studio"), which make cannot carry as a file prerequisite
# (it splits the path at the space). These targets instead run in command-line
# order after `sign`, so the .app already exists; the space is only ever handled
# at the shell level, where it's quoted.
zip:
	cd $(BUILD_DIR) && /usr/bin/ditto -c -k --keepParent "$(APP_NAME).app" "$(BIN).zip"

# Submit to Apple's notary service + wait for the verdict.
notarize: zip
	xcrun notarytool submit "$(ZIP_FILE)" \
	    --key "$$FLAGSHIP_NOTARY_KEY" \
	    --key-id "$$FLAGSHIP_NOTARY_KEY_ID" \
	    --issuer "$$FLAGSHIP_NOTARY_ISSUER" \
	    --wait
	@echo "✓ Notarized"

# Alternative for users who prefer an app-specific password to the
# API key. The Keychain target keeps that password out of shell startup files
# and process environments. Create the profile once with
# `scripts/release-studio.sh --setup-keychain`.
notarize-with-keychain: zip
	xcrun notarytool submit "$(ZIP_FILE)" \
	    --keychain-profile "$${FLAGSHIP_NOTARY_PROFILE:-flagship-studio}" \
	    --wait
	@echo "✓ Notarized"

# Environment-variable fallback for CI or one-off use. Set
# FLAGSHIP_NOTARY_PASSWORD (an app-specific password from appleid.apple.com)
# and run this target instead of `notarize`.
notarize-with-password: zip
	xcrun notarytool submit "$(ZIP_FILE)" \
	    --apple-id "$$FLAGSHIP_APPLE_ID" \
	    --team-id "$$FLAGSHIP_TEAM_ID" \
	    --password "$$FLAGSHIP_NOTARY_PASSWORD" \
	    --wait

# Staple the notarization ticket onto the bundle so Gatekeeper accepts
# it offline. Must run AFTER notarize succeeds.
staple:
	xcrun stapler staple "$(APP_BUNDLE)"
	xcrun stapler validate "$(APP_BUNDLE)"
	@echo "✓ Stapled"

# Wrap the signed+notarized+stapled .app in a DMG that users can drag
# into /Applications. The DMG is what you upload to your website /
# GitHub release.
dmg:
	rm -f "$(DMG_FILE)"
	hdiutil create -volname "$(APP_NAME)" \
	    -srcfolder "$(APP_BUNDLE)" \
	    -ov -format UDZO "$(DMG_FILE)"
	@# Gatekeeper's install check (spctl -t install) wants the disk image itself signed.
	codesign --force --timestamp --sign "$$FLAGSHIP_SIGNING_ID" "$(DMG_FILE)"
	@echo "✓ DMG: $(DMG_FILE)"

# The disk image gets its own notarization ticket, so the download passes Gatekeeper offline.
# Run after `dmg`, with the same credentials as the app's notarization.
notarize-dmg:
	xcrun notarytool submit "$(DMG_FILE)" \
	    --key "$$FLAGSHIP_NOTARY_KEY" \
	    --key-id "$$FLAGSHIP_NOTARY_KEY_ID" \
	    --issuer "$$FLAGSHIP_NOTARY_ISSUER" \
	    --wait
notarize-dmg-with-keychain:
	xcrun notarytool submit "$(DMG_FILE)" \
	    --keychain-profile "$${FLAGSHIP_NOTARY_PROFILE:-flagship-studio}" \
	    --wait
notarize-dmg-with-password:
	xcrun notarytool submit "$(DMG_FILE)" \
	    --apple-id "$$FLAGSHIP_APPLE_ID" \
	    --team-id "$$FLAGSHIP_TEAM_ID" \
	    --password "$$FLAGSHIP_NOTARY_PASSWORD" \
	    --wait
staple-dmg:
	xcrun stapler staple "$(DMG_FILE)"
	xcrun stapler validate "$(DMG_FILE)"
	@echo "✓ DMG notarized and stapled"

clean:
	rm -rf .build
	swift package clean
