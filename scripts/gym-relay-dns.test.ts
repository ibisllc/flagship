import { describe, expect, it } from "vitest";
// @ts-expect-error plain .mjs script without types
import { managedNames, planGymRelayA, syncGymRelayA } from "./gym-relay-dns.mjs";

type Rec = { id: string; type: string; name: string; content: string; proxied?: boolean };
const ZONE = "flagship.services";
const APEX = "gym.flagship.services";
const NAMES = ["gym.flagship.services", "*.gym.flagship.services", "gym-a.tunnel.gym.flagship.services"];

/** A zone in memory behind the same three calls the tool makes. */
function fakeZone(records: Rec[]) {
  let n = 100;
  return {
    records,
    async aRecords(_zone: string, names: string[]) {
      return records.filter((r) => r.type === "A" && names.includes(r.name));
    },
    async apply(_zone: string, plan: { create: Rec[]; delete: Rec[] }) {
      for (const d of plan.delete) records.splice(records.findIndex((r) => r.id === d.id), 1);
      for (const c of plan.create) records.push({ ...c, id: String(n++), proxied: false });
    },
  };
}

describe("gym-relay-dns.mjs", () => {
  it("manages only the gym apex, its wildcard and gym-a's tunnel name, never the production zone", () => {
    expect(managedNames(APEX, ZONE)).toEqual(NAMES);
    expect(() => managedNames("flagship.services", ZONE)).toThrow(/not a gym apex/);
    expect(() => managedNames("home.alice.flagship.services", ZONE)).toThrow(/not a gym apex/);
  });

  it("publish replaces an old address at every name and leaves AAAA records alone", async () => {
    const z = fakeZone([
      { id: "1", type: "A", name: "*.gym.flagship.services", content: "198.51.100.1" },
      { id: "2", type: "A", name: "gym.flagship.services", content: "203.0.113.5" },
      { id: "3", type: "AAAA", name: "*.gym.flagship.services", content: "2a09:8280:1::1" },
      { id: "4", type: "A", name: "home.x.flagship.services", content: "198.51.100.1" },
    ]);
    const plan = await syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: "203.0.113.5", cf: z, log: () => {} });
    expect(plan.delete.map((r: Rec) => r.id)).toEqual(["1"]);
    expect(plan.keep.map((r: Rec) => r.id)).toEqual(["2"]);
    expect(z.records.filter((r) => r.type === "A" && NAMES.includes(r.name)).map((r) => [r.name, r.content]).sort()).toEqual(
      NAMES.map((n) => [n, "203.0.113.5"]).sort(),
    );
    expect(z.records.find((r) => r.id === "3")).toBeTruthy();
    expect(z.records.find((r) => r.id === "4")).toBeTruthy();
  });

  it("drops a proxied or duplicate A record even at the right address", () => {
    const p = planGymRelayA(
      [
        { id: "1", type: "A", name: APEX, content: "203.0.113.5", proxied: true },
        { id: "2", type: "A", name: `*.${APEX}`, content: "203.0.113.5" },
        { id: "3", type: "A", name: `*.${APEX}`, content: "203.0.113.5" },
      ],
      NAMES,
      "203.0.113.5",
    );
    expect(p.delete.map((r: Rec) => r.id).sort()).toEqual(["1", "3"]);
    expect(p.create.map((r: Rec) => r.name).sort()).toEqual([APEX, `gym-a.tunnel.${APEX}`].sort());
  });

  it("unpublish removes every managed A record; twice is a no-op", async () => {
    const z = fakeZone(NAMES.map((name, i) => ({ id: String(i), type: "A", name, content: "203.0.113.5" })));
    await syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: null, cf: z, log: () => {} });
    expect(z.records).toEqual([]);
    const again = await syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: null, cf: z, log: () => {} });
    expect(again.delete).toEqual([]);
  });

  it("fails when the zone does not hold what was written, and on a bad address", async () => {
    const z = fakeZone([]);
    z.apply = async () => {};
    await expect(syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: "203.0.113.5", cf: z, log: () => {} })).rejects.toThrow(/does not hold/);
    await expect(syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: "2a09::1", cf: z, log: () => {} })).rejects.toThrow(/not an IPv4/);
  });

  it("dry run writes nothing", async () => {
    const z = fakeZone([]);
    const plan = await syncGymRelayA({ zone: ZONE, apex: APEX, ipv4: "203.0.113.5", dryRun: true, cf: z, log: () => {} });
    expect(plan.create).toHaveLength(3);
    expect(z.records).toEqual([]);
  });
});
