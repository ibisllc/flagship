// The recovery record's metadata is read once per session; locking the session forgets it (lib/state.js).
import { describe, expect, it } from "vitest";
import { recordStates } from "../public/webapp/lib/recoveryRecordCache.js";
import { lockSession } from "../public/webapp/lib/state.js";

describe("recovery record cache", () => {
  it("lockSession forgets every read", () => {
    recordStates.set("alice", Promise.resolve(null));
    lockSession();
    expect(recordStates.size).toBe(0);
  });
});
