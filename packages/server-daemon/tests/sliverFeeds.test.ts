import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SecuritySliver } from "../src/securitySliver.js";
import { OFFLINE_REPLICA_AFTER_MS, applySliverPlan, offlineReplicaSliverPlan } from "../src/sliverFeeds.js";

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
function sliver(now: { t: number }) {
  return new SecuritySliver(join(mkdtempSync(join(tmpdir(), "sliver-feeds-")), "sliver.json"), () => now.t);
}

describe("the sliver's offline-replica lines", () => {
  const p = (peer: string, ref: string, since: number) => ({ peer, serviceRef: ref, entries: 1, since });

  it("waits out a blip, then shows one line per app naming every server still missing the change", () => {
    expect(offlineReplicaSliverPlan([p("home2.alice.flagship.services", "chess--alice", NOW - 60_000)], [], NOW).raise).toEqual([]);
    const plan = offlineReplicaSliverPlan(
      [p("home2.alice.flagship.services", "chess--alice", NOW - OFFLINE_REPLICA_AFTER_MS), p("cabin.alice.flagship.services", "chess--alice", NOW - HOUR), p("home2.alice.flagship.services", "notes--alice", NOW - HOUR)],
      [],
      NOW,
    );
    expect(plan.raise.map((r) => r.issueKey).sort()).toEqual(["offline-replicas:chess--alice", "offline-replicas:notes--alice"]);
    const chess = plan.raise.find((r) => r.target === "chess--alice")!;
    expect(chess.summary).toContain("2 other servers");
    expect(chess.summary).toContain("cabin.alice.flagship.services, home2.alice.flagship.services");
    expect(chess.severity).toBe("moderate");
  });

  it("resolves an app's line once every server has the change", () => {
    const plan = offlineReplicaSliverPlan([], ["chess--alice"], NOW);
    expect(plan).toEqual({ raise: [], resolve: ["offline-replicas:chess--alice"] });
  });
});
