import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { dnsDiff, dnsPlan, isOwnZone, isPublicSuffix, normalizeCustomDomain, type DnsPlan } from "../src/index.js";

const V = JSON.parse(readFileSync(join(__dirname, "../test-vectors/dns-plan/vectors.json"), "utf8")) as {
  plans: Array<{ name: string; input: Parameters<typeof dnsPlan>[0]; result: unknown }>;
  diffs: Array<{ name: string; plan: DnsPlan; existing: Parameters<typeof dnsDiff>[1]; result: unknown }>;
};

describe("dns-plan vectors", () => {
  it("has the cases the spec names", () => {
    const names = [...V.plans, ...V.diffs].map((c) => c.name).join("\n");
    for (const want of ["relay", "forward", "IDN", "refused: bare public suffix", "refused: our own zone", "conflict: A at www"]) {
      expect(names).toContain(want);
    }
  });

  for (const c of V.plans) {
    it(`plan: ${c.name}`, () => {
      expect(dnsPlan(c.input)).toEqual(c.result);
    });
  }

  for (const c of V.diffs) {
    it(`diff: ${c.name}`, () => {
      expect(dnsDiff(c.plan, c.existing)).toEqual(c.result);
    });
  }
});

describe("dnsPlan inputs", () => {
  it("is deterministic", () => {
    const input = { domain: "Example.com", appTarget: "notes.a-b.flagship.services", relayAddresses: { ipv4: ["192.0.2.1"], ipv6: [] }, apexMode: "relay" as const };
    expect(dnsPlan(input)).toEqual(dnsPlan({ ...input }));
  });

  it("never deletes: a diff has no delete lines", () => {
    const plan = dnsPlan({ domain: "example.com", appTarget: "notes.a-b.flagship.services", relayAddresses: { ipv4: [], ipv6: [] }, apexMode: "forward" });
    if (!plan.ok) throw new Error(plan.problem);
    expect(Object.keys(dnsDiff(plan.plan, [{ type: "TXT", name: "example.com", content: "x" }])).sort()).toEqual(["conflict", "create", "update"]);
  });

  it("shares the own-zone list with .com", () => {
    expect(isOwnZone("notes.fshp.tech")).toBe(true);
    expect(isOwnZone("flagship.services.example.com")).toBe(false);
    expect(normalizeCustomDomain("voi.ci")).toEqual({ ok: false, problem: "domain-own-zone" });
  });

  it("refuses public suffixes, not names below them", () => {
    expect(isPublicSuffix("co.uk")).toBe(true);
    expect(isPublicSuffix("example.co.uk")).toBe(false);
    expect(isPublicSuffix("uk")).toBe(true);
  });
});
