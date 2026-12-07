import { afterEach, describe, expect, it, vi } from "vitest";
import { upgradeExistingWebPush } from "../public/webapp/lib/push.js";

const fixture = vi.hoisted(() => ({
  credId: "ab".repeat(32),
  tokenId: "cd".repeat(16),
  endpoint: "https://push.example.test/subscription",
  profile: new Map<string, string>(),
  register: vi.fn(),
  remember: vi.fn(),
}));

vi.mock("../public/webapp/lib/state.js", () => ({ getSession: () => ({ credential: {}, credId: fixture.credId }) }));
vi.mock("../public/webapp/lib/profiles.js", () => ({ getActiveProfile: () => ({ cloudName: "fixture" }) }));
vi.mock("../public/webapp/lib/profilesStore.js", () => ({
  get: (key: string) => fixture.profile.get(key),
  set: (key: string, value: string) => fixture.profile.set(key, value),
  remove: (key: string) => fixture.profile.delete(key),
}));
vi.mock("../public/webapp/lib/pushSetting.js", () => ({ pushNotificationsEnabled: () => true }));
vi.mock("../public/webapp/lib/credentialDirectory.js", () => ({ setPushToken: fixture.register }));
vi.mock("../public/webapp/lib/pushSeal.js", () => ({
  pushKeyForDevice: async () => new Uint8Array(1216),
  rememberPushToken: fixture.remember,
  forgetPushToken: vi.fn(),
}));

function prepare(capability: number) {
  const subscription = { endpoint: fixture.endpoint, getKey: () => new Uint8Array([1, 2, 3]).buffer };
  const registration = {
    active: { postMessage: (_: unknown, [port]: MessagePort[]) => { port!.postMessage({ pushSeal: capability }); port!.close(); } },
    pushManager: { getSubscription: async () => subscription },
  };
  vi.stubGlobal("navigator", { serviceWorker: { getRegistration: async () => registration } });
  vi.stubGlobal("window", { PushManager: {}, Notification: {} });
  vi.stubGlobal("Notification", { permission: "granted" });
  fixture.profile.set("pushTokenId", fixture.tokenId);
  fixture.profile.set("pushProviderToken", JSON.stringify({ endpoint: fixture.endpoint }));
  fixture.register.mockResolvedValue({ tokenId: fixture.tokenId });
}

afterEach(() => {
  vi.unstubAllGlobals();
  fixture.profile.clear();
  vi.clearAllMocks();
});

describe("existing browser push subscriptions", () => {
  it("upgrades once after the active worker confirms it opens seals", async () => {
    prepare(1);
    await upgradeExistingWebPush();
    await upgradeExistingWebPush();
    expect(fixture.register).toHaveBeenCalledTimes(1);
    expect(fixture.remember).toHaveBeenCalledWith(fixture.tokenId, fixture.credId);
    expect(fixture.profile.get("pushTokenId")).toBe(fixture.tokenId);
    expect(JSON.parse(fixture.profile.get("pushProviderToken")!)).toMatchObject({
      endpoint: fixture.endpoint, flagshipPushSeal: 1,
    });
  });

  it("keeps the registration unchanged while an older worker controls it", async () => {
    prepare(0);
    await upgradeExistingWebPush();
    expect(fixture.register).not.toHaveBeenCalled();
    expect(fixture.remember).not.toHaveBeenCalled();
  });
});
