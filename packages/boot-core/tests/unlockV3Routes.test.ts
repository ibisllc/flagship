// The boot unlock v3 routes (`/api/boot/unlock/*`): the request, reply and lease deposit carry their own authority and
// reach the port without an Authorization header; the box's reads and the owner's revokes stop at the gate.
import { describe, expect, it } from "vitest";
import { routeBoot, type BootRouteDeps, type UnlockV3Port } from "../src/routes.js";

function setup() {
  const calls: string[] = [];
  const ok = async () => ({ status: 200, body: { ok: true } });
  const port: UnlockV3Port = {
    postRequest: async (b) => (calls.push(`request:${JSON.stringify(b)}`), { status: 200, body: { ok: true } }),
    postReply: async () => (calls.push("reply"), { status: 200, body: { ok: true } }),
    getReply: async (d, n) => (calls.push(`getReply:${d}:${n}`), { status: 200, body: {} }),
    putLease: async (d) => (calls.push(`putLease:${d}`), { status: 200, body: {} }),
    getLeases: ok,
    deleteLeases: ok,
  };
  const deps = { unlockV3: port, gate: { directory: {}, nonces: {} } } as unknown as BootRouteDeps;
  return { deps, calls };
}

describe("boot unlock v3 routes", () => {
  it("pass the self-authenticating posts through with no Authorization header", async () => {
    const { deps, calls } = setup();
    expect((await routeBoot(deps, "POST", "/api/boot/unlock/request", null, { a: 1 }))?.status).toBe(200);
    expect((await routeBoot(deps, "POST", "/api/boot/unlock/reply", null, {}))?.status).toBe(200);
    expect((await routeBoot(deps, "PUT", "/api/boot/unlock/lease/home.alice.flagship.services", null, {}))?.status).toBe(200);
    expect(calls).toEqual(['request:{"a":1}', "reply", "putLease:home.alice.flagship.services"]);
  });

  it("refuse the box's reads and the owner's revokes without credentials", async () => {
    const { deps, calls } = setup();
    for (const [m, p] of [
      ["GET", "/api/boot/unlock/reply/home.alice.flagship.services/" + "a".repeat(64)],
      ["GET", "/api/boot/unlock/lease/home.alice.flagship.services"],
      ["DELETE", "/api/boot/unlock/lease/home.alice.flagship.services"],
      ["DELETE", "/api/boot/unlock/lease/home.alice.flagship.services/" + "b".repeat(32)],
    ] as const) {
      const r = await routeBoot(deps, m, p, null, null);
      expect([400, 401, 403], `${m} ${p}`).toContain(r?.status);
    }
    expect(calls).toEqual([]);
  });

  it("answer 404 when the mailbox is not wired and null for an unknown path", async () => {
    const { deps } = setup();
    expect((await routeBoot({ ...deps, unlockV3: undefined }, "POST", "/api/boot/unlock/request", null, {}))?.status).toBe(404);
    expect(await routeBoot(deps, "POST", "/api/boot/unlock/nothing", null, {})).toBeNull();
  });
});
