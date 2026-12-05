/**
 * The in-place server update as the effect of a `server.update` / `share.update` command (Q01 P29): the box command
 * gate has verified the command; the executor checks the release this box runs, binds the signed manifest the order
 * names, stages the swap under the pending-verify marker and restarts only after the outcome is recorded. Every side
 * effect is injected: tests never touch a real box.
 */
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import {
  buildCurrentCommitProvider,
  executeUpdateCommand,
  type PendingVerifyMarker,
  type PendingVerifyStore,
  type UpdateCommandDeps,
} from "../src/updateConsumer.js";
import { CommandEffectError } from "../src/commandRoute.js";
import { ArtifactRefusedError, type ReleaseSwapper } from "../src/artifactUpdate.js";
import type { UpdateOutcomeRecord, UpdateOutcomeStore } from "../src/updateOutcome.js";

const CURRENT = "1111111111111111111111111111111111111111";
const TARGET = "2222222222222222222222222222222222222222";
const DIGEST = "ab".repeat(32);

const command = (over: Record<string, unknown> = {}) =>
  ({ op: "server.update", issuedAt: 1, payload: { release: TARGET, from: CURRENT, endorsementDigest: DIGEST, opId: "00".repeat(16), ...over } }) as unknown as Command;

interface SwapSpy {
  calls: string[];
  expect?: unknown;
  install?: "refused" | "error";
  restoreFails?: boolean;
}
function makeSwapper(spy: SwapSpy): ReleaseSwapper {
  return {
    async install(commit, expect) {
      spy.calls.push(`install ${commit}`);
      spy.expect = expect;
      if (spy.install === "refused") throw new ArtifactRefusedError("not signed by enough release keys");
      if (spy.install === "error") throw new Error("injected install failure");
    },
    async restore(commit) {
      spy.calls.push(`restore ${commit}`);
      if (spy.restoreFails) throw new Error("injected restore failure");
    },
  };
}

function inMemPending(initial: PendingVerifyMarker | null = null): PendingVerifyStore & { current: PendingVerifyMarker | null; writes: PendingVerifyMarker[] } {
  const store = {
    current: initial,
    writes: [] as PendingVerifyMarker[],
    async read() {
      return store.current;
    },
    async write(m: PendingVerifyMarker) {
      store.current = m;
      store.writes.push(m);
    },
    async clear() {
      store.current = null;
    },
  };
  return store;
}

function setup(over: Partial<UpdateCommandDeps> = {}) {
  const swap: SwapSpy = { calls: [] };
  const pending = inMemPending();
  const exits = { count: 0 };
  const outcomes: UpdateOutcomeRecord[] = [];
  const outcomeStore: UpdateOutcomeStore = { read: async () => null, write: async (r) => void outcomes.push(r) } as unknown as UpdateOutcomeStore;
  const deps: UpdateCommandDeps = {
    swapper: makeSwapper(swap),
    pendingStore: pending,
    currentCommit: () => CURRENT,
    requestExit: () => void exits.count++,
    outcomeStore,
    now: () => 1000,
    ...over,
  };
  return { deps, swap, pending, exits, outcomes };
}

const refusal = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(CommandEffectError);
    return (e as CommandEffectError).code;
  }
  throw new Error("expected a refusal");
};

describe("the update executor", () => {
  it("stages the signed release the order names, and restarts only after the outcome is recorded", async () => {
    const { deps, swap, pending, exits } = setup();
    const r = await executeUpdateCommand(deps, command(), "owner");
    expect(r.outcome).toEqual({ applied: true, previousCommit: CURRENT, targetCommit: TARGET });
    expect(swap.calls).toEqual([`install ${TARGET}`]);
    expect(swap.expect).toEqual({ manifestSha256: DIGEST });
    expect(pending.writes.map((w) => w.stage)).toEqual(["applying", "staged"]);
    expect(exits.count).toBe(0);
    r.afterRecorded?.();
    expect(exits.count).toBe(1);
  });

  it("refuses an order made for another release, and a box not installed from a signed release", async () => {
    const a = setup();
    expect(await refusal(executeUpdateCommand(a.deps, command({ from: "3".repeat(40) }), "owner"))).toBe("from-commit-mismatch");
    expect(a.outcomes.map((o) => o.reason)).toEqual(["from-commit-mismatch"]);
    const b = setup({ currentCommit: () => null });
    expect(await refusal(executeUpdateCommand(b.deps, command(), "owner"))).toBe("error");
    expect(a.swap.calls).toEqual([]);
  });

  it("does nothing while an update is staged and waits for its health check", async () => {
    const { deps, swap } = setup({ pendingStore: inMemPending({ previousCommit: CURRENT, targetCommit: TARGET, bootAttempts: 0 }) });
    expect(await refusal(executeUpdateCommand(deps, command(), "owner"))).toBe("pending-verify");
    expect(swap.calls).toEqual([]);
  });

  it("clears the marker and changes nothing when the verifier refuses the release (or the manifest is another)", async () => {
    const { deps, swap, pending, outcomes } = setup();
    swap.install = "refused";
    expect(await refusal(executeUpdateCommand(deps, command(), "owner"))).toBe("unendorsed");
    expect(pending.current).toBeNull();
    expect(outcomes.map((o) => o.reason)).toEqual(["unendorsed"]);
  });

  it("switches back to the running release when the install fails, and leaves the marker when that fails too", async () => {
    const a = setup();
    a.swap.install = "error";
    expect(await refusal(executeUpdateCommand(a.deps, command(), "owner"))).toBe("apply-failed");
    expect(a.swap.calls).toEqual([`install ${TARGET}`, `restore ${CURRENT}`]);
    expect(a.pending.current).toBeNull();
    const b = setup();
    b.swap.install = "error";
    b.swap.restoreFails = true;
    expect(await refusal(executeUpdateCommand(b.deps, command(), "owner"))).toBe("apply-failed");
    expect(b.pending.current?.stage).toBe("applying");
  });

  it("refuses a release the signed catalog does not allow", async () => {
    const { deps, swap } = setup({ releaseAllowed: async () => ({ ok: false, reason: "rollout" }) });
    expect(await refusal(executeUpdateCommand(deps, command(), "owner"))).toBe("catalog-refused");
    expect(swap.calls).toEqual([]);
  });
});

describe("buildCurrentCommitProvider — the BFF's applied-commit truth", () => {
  const HEAD = "9f2c1ab3de4567890abcdef1234567890abcdef1";

  it("reads the installed release once and caches it (one read per process)", () => {
    let reads = 0;
    const provider = buildCurrentCommitProvider("/state", (dir) => {
      reads++;
      expect(dir).toBe("/state");
      return { commit: HEAD };
    });
    expect(provider()).toBe(HEAD);
    expect(provider()).toBe(HEAD);
    expect(reads).toBe(1);
  });

  it("returns null (and caches it) when there is no release record", () => {
    let reads = 0;
    const provider = buildCurrentCommitProvider("/state", () => {
      reads++;
      return null;
    });
    expect(provider()).toBeNull();
    expect(provider()).toBeNull();
    expect(reads).toBe(1);
  });

  it("returns null when the read throws", () => {
    const provider = buildCurrentCommitProvider("/state", () => {
      throw new Error("unreadable");
    });
    expect(provider()).toBeNull();
  });
});
