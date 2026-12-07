import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkRouteRegistry } from "./check-route-registry.mjs";

describe("Worker route registry", () => {
  it("accepts the complete shipping registry", () => {
    expect(checkRouteRegistry(readFileSync(new URL("../apps/com/src/controlPlaneRoutes.ts", import.meta.url), "utf8"))).toEqual([]);
  });
  it("rejects a silent overwrite even when the two regexes differ", () => {
    expect(checkRouteRegistry(`const ROUTE_RE = { UMK_ROTATION: /^stage$/, UMK_ROTATION: /^delivery$/ };`)).toEqual([
      "controlPlaneRoutes.ts:1: duplicate route key UMK_ROTATION",
    ]);
    expect(checkRouteRegistry(`const ROUTE_RE = { STAGE: /^stage$/, DELIVERY: /^delivery$/ };`)).toEqual([]);
  });
  it("rejects a missing or dynamically assembled registry instead of claiming coverage", () => {
    expect(checkRouteRegistry("const OTHER = {};")).not.toEqual([]);
    expect(checkRouteRegistry("const ROUTE_RE = { ...OTHER };")).not.toEqual([]);
    expect(checkRouteRegistry("const ROUTE_RE = { [label]: /^route$/ };")).not.toEqual([]);
  });
});
