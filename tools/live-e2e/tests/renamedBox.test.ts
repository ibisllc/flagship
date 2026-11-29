import { describe, expect, it } from "vitest";
import { renamedBox, renamedFqdn } from "../lib/renamedBox.js";
import type { Box } from "../lib/fleet.js";

describe("a gym box under its account's new name", () => {
  it("moves only the account label of the account's own servers", () => {
    expect(renamedFqdn("home2.brave-otter.gym.flagship.services", "brave-otter", "gymrn01", "gym.flagship.services")).toBe("home2.gymrn01.gym.flagship.services");
    expect(renamedFqdn("home.bob.gym.flagship.services", "brave-otter", "gymrn01", "gym.flagship.services")).toBeNull();
    expect(renamedFqdn("app.home.brave-otter.gym.flagship.services", "brave-otter", "gymrn01", "gym.flagship.services")).toBeNull();
    expect(renamedFqdn("home.brave-otter.gym.flagship.services", "brave-otter", "brave-otter", "gym.flagship.services")).toBeNull();
  });

  it("keeps the machine and drops the session", () => {
    const b: Box = { account: "brave-otter", serverName: "home", fqdn: "home.brave-otter.gym.flagship.services", serverId: "u-1", via: "gym-provision", online: true, session: "s" };
    const r = renamedBox(b, "brave-otter", "gymrn01", "gym.flagship.services");
    expect(r).toMatchObject({ account: "gymrn01", serverName: "home", serverId: "u-1", fqdn: "home.gymrn01.gym.flagship.services", online: false });
    expect(r.session).toBeUndefined();
    expect(() => renamedBox({ ...b, fqdn: "home.bob.gym.flagship.services" }, "brave-otter", "x", "gym.flagship.services")).toThrow();
  });
});
