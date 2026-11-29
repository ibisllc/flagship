// Settings, Notifications on the webapp: which push service carries this browser's notifications (the browser picks
// it from its own vendor) and, while it is Google, the Google-free choices (docs/release-0.5-list.md).

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const WEBAPP = resolve(import.meta.dirname, "../public/webapp");

describe("the webapp's push service line", async () => {
  const { pushServiceOf, pushServiceLabel } = await import("../public/webapp/lib/push.js");

  it("names the service from the subscription's endpoint host", () => {
    expect(pushServiceOf("https://fcm.googleapis.com/fcm/send/abc")).toBe("google");
    expect(pushServiceOf("https://android.googleapis.com/gcm/send/abc")).toBe("google");
    expect(pushServiceOf("https://updates.push.services.mozilla.com/wpush/v2/abc")).toBe("mozilla");
    expect(pushServiceOf("https://web.push.apple.com/QF1")).toBe("apple");
    expect(pushServiceOf("https://wns2-par02p.notify.windows.com/w/?token=x")).toBe("microsoft");
    expect(pushServiceOf("https://googleapis.com.evil.example/x")).toBe("other");
    expect(pushServiceOf("https://ntfy.sh/up123")).toBe("other");
    expect(pushServiceOf("not a url")).toBe("other");
    expect(pushServiceLabel("google")).toBe("Google (Firebase Cloud Messaging)");
    expect(pushServiceLabel("other")).toBe("This browser's push service");
  });

  it("Settings shows the line, and the Google-free choices only while Google carries them", () => {
    const html = readFileSync(resolve(WEBAPP, "index.html"), "utf8");
    expect(html).toContain('id="push-service-row"');
    expect(html).toMatch(/id="push-google-out"[^>]*>[\s\S]*Keep Google out of your notifications[\s\S]*https:\/\/unifiedpush\.org\/users\/distributors\//);
    const settings = readFileSync(resolve(WEBAPP, "views/settings.js"), "utf8");
    expect(settings).toContain('$("push-google-out")?.classList.toggle("hidden", service !== "google")');
  });
});
