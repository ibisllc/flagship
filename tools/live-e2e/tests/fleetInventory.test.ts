import { afterEach, expect, it, vi } from "vitest";
import { pods } from "../lib/fleet.js";

afterEach(() => vi.unstubAllGlobals());

it("reports a failed inventory request instead of treating it as an empty fleet", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({ error: "unauthorized" }, { status: 401 })));
  await expect(pods("inventory-refused")).rejects.toThrow("server inventory refused: HTTP 401");
});

it("rejects malformed inventory responses and accepts an empty fleet", async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({}))
    .mockResolvedValueOnce(Response.json({ pods: [] }));
  vi.stubGlobal("fetch", fetchMock);
  await expect(pods("inventory-malformed")).rejects.toThrow("server inventory returned an invalid response");
  await expect(pods("inventory-empty")).resolves.toEqual([]);
});
