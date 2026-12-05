/**
 * The graceful decommission as the effect of a `server.decommission` command (Q01 P29): the box command gate has
 * verified the command and its target; the executor records "accepted" and then runs the closeout (flush, release,
 * the disposition, the marker, power off). An after-migrate closeout that timed out finishes at the next start.
 */
import { describe, expect, it } from "vitest";
import type { Command, ServerDecommission } from "@flagship/protocol";
import {
  decommissionOrderOf,
  executeDecommissionCommand,
  resumeDecommissionAtStart,
  runDecommissionCloseout,
  successorRestored,
  type DecommissionMarkerStore,
  type DecommissionOptions,
} from "../src/decommissionConsumer.js";

const DOMAIN = "home.alice.flagship.services";
const MY_STK_HEX = "ab".repeat(32);

const command = (mode: "wipe-now" | "after-migrate") =>
  ({ op: "server.decommission", issuedAt: 5_000, payload: { mode, opId: "0a".repeat(16) } }) as unknown as Command;

function stagedMarker() {
  const m = {
    marked: false,
    order: null as ServerDecommission | null,
    async has() {
      return m.marked;
    },
    async mark() {
      m.marked = true;
    },
    async markAwaitingConfirm(order: ServerDecommission) {
      m.order = order;
    },
    async awaitingConfirmNonce() {
      return m.order?.nonce ?? null;
    },
    async awaitingOrder() {
      return m.order;
    },
    async clearAwaitingConfirm() {
      m.order = null;
    },
  };
  return m as DecommissionMarkerStore & typeof m;
}

function setup(over: Partial<DecommissionOptions> = {}) {
  const spy = { flushes: 0, released: 0, wipes: 0, powers: 0, posts: [] as string[] };
  const marker = stagedMarker();
  const opts: DecommissionOptions = {
    serverDomain: DOMAIN,
    myStkHex: MY_STK_HEX,
    controlPlaneBaseUrl: "https://flagshipserver.com",
    backupFlush: async () => void spy.flushes++,
    releaseRouting: async () => void spy.released++,
    wipeContent: async () => void spy.wipes++,
    lockAndPower: async () => void spy.powers++,
    markerStore: marker,
    fetchImpl: (async (url: string) => {
      spy.posts.push(String(url));
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch,
    ...over,
  };
  return { opts, spy, marker };
}

describe("the decommission executor", () => {
  it("maps the command's mode to this box's closeout order", () => {
    expect(decommissionOrderOf(command("wipe-now"), DOMAIN, MY_STK_HEX)).toMatchObject({ diskDisposition: "wipe-now", finalBackup: false, retiredStkPubHex: MY_STK_HEX, nonce: "0a".repeat(16) });
    expect(decommissionOrderOf(command("after-migrate"), DOMAIN, MY_STK_HEX)).toMatchObject({ diskDisposition: "wipe-after-handoff", finalBackup: true });
  });

  it("records the outcome first and closes out after it; a box already closed out does nothing", async () => {
    const { opts, spy, marker } = setup();
    const r = await executeDecommissionCommand(opts, command("wipe-now"));
    expect(r.outcome).toEqual({ accepted: true, disposition: "wipe-now" });
    expect(spy.released).toBe(0);
    r.afterRecorded?.();
    await new Promise((res) => setTimeout(res, 5));
    expect(spy).toMatchObject({ released: 1, wipes: 1, powers: 1, flushes: 0 });
    expect(marker.marked).toBe(true);
    expect((await executeDecommissionCommand(opts, command("wipe-now"))).outcome).toEqual({ accepted: false, already: true });
  });

  it("after-migrate: flushes, releases, and wipes once the hand-off is confirmed", async () => {
    const { opts, spy } = setup({ awaitHandoffConfirm: async () => true });
    const out = await runDecommissionCloseout(opts, decommissionOrderOf(command("after-migrate"), DOMAIN, MY_STK_HEX));
    expect(out).toEqual({ decommissioned: true, disposition: "wipe-after-handoff", wiped: true });
    expect(spy).toMatchObject({ flushes: 1, released: 1, wipes: 1, powers: 1 });
    expect(spy.posts.some((u) => u.endsWith("/decommission/epoch-complete"))).toBe(true);
  });

  it("after-migrate TIMEOUT powers off WITHOUT wiping and the next start finishes it without re-flushing", async () => {
    let confirmed = false;
    const { opts, spy, marker } = setup({ awaitHandoffConfirm: async () => confirmed });
    const first = await runDecommissionCloseout(opts, decommissionOrderOf(command("after-migrate"), DOMAIN, MY_STK_HEX));
    expect(first).toEqual({ decommissioned: true, disposition: "wipe-after-handoff", wiped: false });
    expect(spy).toMatchObject({ flushes: 1, released: 1, wipes: 0, powers: 1 });
    expect(marker.marked).toBe(false);
    expect(marker.order?.nonce).toBe("0a".repeat(16));
    confirmed = true;
    expect(await resumeDecommissionAtStart(opts)).toEqual({ decommissioned: true, disposition: "wipe-after-handoff", wiped: true });
    expect(spy).toMatchObject({ flushes: 1, released: 1, wipes: 1, powers: 2 });
    expect(marker.marked).toBe(true);
    expect(await resumeDecommissionAtStart(opts)).toBeNull();
  });

  it("still marks and powers off (no loop) when the wipe itself fails", async () => {
    const { opts, spy, marker } = setup({ wipeContent: async () => { throw new Error("disk"); } });
    const out = await runDecommissionCloseout(opts, decommissionOrderOf(command("wipe-now"), DOMAIN, MY_STK_HEX));
    expect(out).toEqual({ decommissioned: true, disposition: "wipe-now", wiped: false });
    expect(marker.marked).toBe(true);
    expect(spy.powers).toBe(1);
  });
});

describe("successorRestored (the replacement-path hand-off evidence)", () => {
  const row = (stk: string, issuedAt: number, epochCompleteAt: number | null) => ({
    orderJson: JSON.stringify({ retiredStkPubHex: stk, issuedAt }),
    epochCompleteAt,
  });
  const ME = "aa".repeat(32);
  it("a later order that retired a flushed successor counts", () => {
    expect(successorRestored([row(ME, 100, 150), row("bb".repeat(32), 200, 250)], ME)).toBe(true);
  });
  it("an EARLIER tenant's flushed row never counts (old rows outlive the GC)", () => {
    expect(successorRestored([row("cc".repeat(32), 50, 60), row(ME, 100, 150)], ME)).toBe(false);
  });
  it("without this box's own row there is no evidence", () => {
    expect(successorRestored([row("bb".repeat(32), 200, 250)], ME)).toBe(false);
  });
  it("a later row that never flushed doesn't count", () => {
    expect(successorRestored([row(ME, 100, 150), row("bb".repeat(32), 200, null)], ME)).toBe(false);
  });
});
