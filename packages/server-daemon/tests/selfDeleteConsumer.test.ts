/**
 * The account-death content wipe as the effect of a `server.self-delete` command (Q01 P29): the box command gate has
 * verified it on the box's own head; the executor refuses an order signed before this server existed, wipes once,
 * marks it, and powers off only after the outcome is recorded. `removeFilesVolumes` is the wipe's volume step.
 */
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import { CommandEffectError } from "../src/commandRoute.js";
import { executeSelfDeleteCommand, removeFilesVolumes, type SelfDeleteMarkerStore } from "../src/selfDeleteConsumer.js";

function inMemMarker(): SelfDeleteMarkerStore & { marked: boolean } {
  const m = {
    marked: false,
    async has() {
      return m.marked;
    },
    async mark() {
      m.marked = true;
    },
  };
  return m;
}

const order = (issuedAt = 2_000) => ({ op: "server.self-delete", issuedAt, payload: { reason: "account-delete", opId: "00".repeat(16) } }) as unknown as Command;

describe("the self-delete executor", () => {
  it("wipes once, marks it, and powers off after the outcome is recorded", async () => {
    const marker = inMemMarker();
    let wiped = 0;
    let off = 0;
    const opts = { markerStore: marker, wipeContent: async () => void wiped++, powerOff: async () => void off++, notBefore: 1_000 };
    const r = await executeSelfDeleteCommand(opts, order());
    expect(r.outcome).toEqual({ wiped: true });
    expect(wiped).toBe(1);
    expect(marker.marked).toBe(true);
    expect(off).toBe(0);
    r.afterRecorded?.();
    await new Promise((res) => setTimeout(res, 0));
    expect(off).toBe(1);
    expect((await executeSelfDeleteCommand(opts, order())).outcome).toEqual({ wiped: false, already: true });
    expect(wiped).toBe(1);
  });

  it("refuses an order signed before this server was created", async () => {
    const marker = inMemMarker();
    let wiped = 0;
    await expect(executeSelfDeleteCommand({ markerStore: marker, wipeContent: async () => void wiped++, notBefore: 5_000 }, order(4_000))).rejects.toBeInstanceOf(CommandEffectError);
    expect(wiped).toBe(0);
    expect(marker.marked).toBe(false);
  });

  it("still marks (no loop) when the wipe itself fails", async () => {
    const marker = inMemMarker();
    const r = await executeSelfDeleteCommand({ markerStore: marker, wipeContent: async () => { throw new Error("disk"); } }, order());
    expect(r.outcome).toEqual({ wiped: true });
    expect(marker.marked).toBe(true);
  });
});

describe("removeFilesVolumes", () => {
  it("removes every files volume, and the containers using it first; leaves other volumes", async () => {
    const calls: string[] = [];
    const left = await removeFilesVolumes(
      {
        run: async (_cmd, args) => {
          calls.push(args.join(" "));
        },
        capture: async (_cmd, args) => {
          if (args[0] === "volume") {
            return "flagship-files-alice--notes\nflagship-devfiles-alice--notes\nsome-other-volume\nflagship-files-bob--photos\n";
          }
          return args[3] === "volume=flagship-files-alice--notes" ? "abc123\n" : "";
        },
      },
      () => {},
    );
    expect(left).toEqual([]);
    expect(calls).toEqual([
      "rm -f abc123",
      "volume rm -f flagship-files-alice--notes",
      "volume rm -f flagship-devfiles-alice--notes",
      "volume rm -f flagship-files-bob--photos",
    ]);
  });

  it("keeps going past a volume it can't remove and reports it", async () => {
    const left = await removeFilesVolumes(
      {
        run: async (_cmd, args) => {
          if (args.includes("flagship-files-alice--notes")) throw new Error("in use");
        },
        capture: async (_cmd, args) =>
          args[0] === "volume" ? "flagship-files-alice--notes\nflagship-files-bob--photos\n" : "",
      },
      () => {},
    );
    expect(left).toEqual(["flagship-files-alice--notes"]);
  });
});
