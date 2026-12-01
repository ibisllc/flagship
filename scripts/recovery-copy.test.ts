/**
 * Recovery copy on the three apps (production lockout, 2026-12-01): signing back in takes the recovery passkey AND
 * the recovery passphrase, so no sign-out confirmation names only the passkey, and no explainer says there is no
 * password. The sign-in screens say which passphrase they want (the one chosen at cloud recovery setup).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = new URL("..", import.meta.url).pathname;
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const PASSKEY_ONLY = /recovery passkey (?:to |and the same key|to sign in)/;

describe("recovery copy names the passphrase", () => {
  it("iOS", () => {
    for (const f of [
      "apps/mobile/ios/Sources/FlagshipUI/Shell/BiometricLockScreen.swift",
      "apps/mobile/ios/Sources/FlagshipUI/Notices/NoticeViews.swift",
      "apps/mobile/ios/Sources/FlagshipUI/Screens/SettingsScreen.swift",
      "apps/mobile/ios/Sources/FlagshipUI/Screens/HomeScreen.swift",
    ]) {
      const src = read(f);
      expect(src, f).not.toMatch(PASSKEY_ONLY);
      expect(src, f).toContain("recovery passkey and your recovery passphrase");
    }
    expect(read("apps/mobile/ios/Sources/FlagshipUI/Screens/RecoveryScreen.swift")).not.toContain("no password to make up");
    const login = read("apps/mobile/ios/Sources/FlagshipUI/Screens/RealAccountLoginScreen.swift");
    expect(login).toContain("the one you chose when you set up cloud recovery");
    expect(login).toContain("ScrollView");
  });

  it("Android", () => {
    const xml = read("apps/mobile/android/app/src/main/res/values/strings.xml");
    const text = (key: string) => new RegExp(`<string name="${key}">([^<]*)</string>`).exec(xml)?.[1] ?? "";
    for (const key of [
      "another_device_on_this_account_ran",
      "well_revoke_this_devices_notification_access",
      "this_erases_this_devices_account_key",
      "this_erases_this_devices_account_key_2",
      "this_erases_this_devices_account_key_3",
      "account_key_lost_hint",
    ]) {
      expect(text(key), key).toContain("recovery passkey and your recovery passphrase");
    }
    expect(text("cloud_recovery_explainer")).not.toContain("no password to make up");
    expect(text("recovery_passphrase_is_the_one_from_setup")).toContain("when you set up cloud recovery");
    expect(read("apps/mobile/android/app/src/main/java/com/flagshipserver/app/ui/onboarding/RealAccountLoginContainer.kt"))
      .toContain("R.string.recovery_passphrase_is_the_one_from_setup");
  });

  it("webapp", () => {
    for (const f of ["apps/web/public/webapp/lib/sessionTiers.js", "apps/web/public/webapp/views/home.js"]) {
      const src = read(f);
      expect(src, f).not.toMatch(PASSKEY_ONLY);
      expect(src, f).toContain("recovery passkey and your recovery passphrase");
    }
    expect(read("apps/web/public/webapp/views/unlock.js")).toContain("cloud recovery passkey and your recovery passphrase");
    expect(read("apps/web/public/webapp/index.html")).not.toContain("no password to make up");
    expect(read("apps/web/public/recovery/index.html")).toContain("the recovery passphrase you chose when you set this up");
  });
});
