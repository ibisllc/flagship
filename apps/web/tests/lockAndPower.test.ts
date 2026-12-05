// Lock & power-off from the webapp (Q01 P29): a `server.power` command v1 for the box's serverId, straight to the box.
import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const load = () => import(pathToFileURL(resolve(__dirname, "../public/webapp/lib/lockAndPower.js")).href);
const SESSION = { authState: { body: { servers: [{ serverId: "5e".repeat(32), domain: "home.alice.flagship.services" }] } } };

describe("sendPowerOff — the server.power command", () => {
  it("signs power-off or restart for the box's serverId and posts it to that box", async () => {
    const { sendPowerOff } = await load();
    for (const [mode, action] of [["off", "power-off"], ["restart", "restart"]] as const) {
      const sign = vi.fn(async (payload: unknown) => ({ op: "server.power", payload }));
      const post = vi.fn(async () => ({ ok: true, state: "done" }));
      const r = await sendPowerOff({ baseUrl: "https://home.alice.flagship.services", mode }, { session: SESSION, sign, post });
      expect(sign).toHaveBeenCalledWith({ action });
      expect(post).toHaveBeenCalledWith({ op: "server.power", payload: { action } });
      expect(r).toMatchObject({ ok: true, mode });
    }
  });

  it("rejects an unknown mode and a server outside the account's state before signing", async () => {
    const { sendPowerOff } = await load();
    const sign = vi.fn();
    await expect(sendPowerOff({ baseUrl: "https://home.alice.flagship.services", mode: "reboot" }, { session: SESSION, sign })).rejects.toMatchObject({ code: "400" });
    await expect(sendPowerOff({ baseUrl: "https://other.alice.flagship.services", mode: "off" }, { session: SESSION, sign })).rejects.toMatchObject({ code: "400" });
    expect(sign).not.toHaveBeenCalled();
  });
});
