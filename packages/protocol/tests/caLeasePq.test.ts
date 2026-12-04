import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { CaEndorsement } from "@ibisllc/maintainers";
import { describe, expect, it } from "vitest";
import { CA_LEASE_PQ_PIN, caLeasePqPinConfigured, gateCaLeasesPq, type CaLeasePqPin } from "../src/caLeasePq.js";

const V = JSON.parse(readFileSync(join(__dirname, "../test-vectors/ca-lease-pq/vectors.json"), "utf8")) as {
  now: number;
  leases: CaEndorsement[];
  cases: { name: string; pin: CaLeasePqPin; bindings: unknown[]; endorsements: unknown[]; accepted: string[] }[];
};

describe("the CA lease's PQ companion", () => {
  it.each(V.cases)("$name", (c) => {
    const r = gateCaLeasesPq(V.leases, { bindings: c.bindings, endorsements: c.endorsements }, { pin: c.pin, now: V.now });
    expect(r.accepted.map((e) => e.endorsementId)).toEqual(c.accepted);
    expect(r.accepted.length + r.refused.length).toBe(V.leases.length);
  });

  // GYM BRANCH: the gym pins its own ca-track holder (scripts/gym-ca-pq.mjs) and lists no lease as signed before the
  // cut-over, so the gym's live lease counts only with its companion.
  it("ships with the gym's ca-track holder pinned; no lease counts without its companion", () => {
    expect(caLeasePqPinConfigured(CA_LEASE_PQ_PIN)).toBe(true);
    expect([...CA_LEASE_PQ_PIN.keyIds]).toEqual(["841e76ab93d0bc6032bafbad607e3b886db57921aa8701904ac543ac1fd72a45"]);
    expect(CA_LEASE_PQ_PIN.legacyLeases.length).toBe(0);
  });
});
