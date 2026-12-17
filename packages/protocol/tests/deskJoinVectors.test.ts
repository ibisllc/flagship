import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canonicalDeskJoin, canonicalDeskPush, canonicalDeskStatus, deskJoinCode } from "../src/deskJoin.js";

const V = JSON.parse(readFileSync(new URL("../test-vectors/desk-join/vectors.json", import.meta.url), "utf8"));
const text = (b: Uint8Array) => new TextDecoder().decode(b);

describe("desk join vectors", () => {
  it("match what phones sign and show", () => {
    expect(text(canonicalDeskJoin(V.join.fields))).toBe(V.join.canonical);
    expect(text(canonicalDeskStatus(V.status.fields))).toBe(V.status.canonical);
    expect(text(canonicalDeskPush(V.push.fields))).toBe(V.push.canonical);
    expect(deskJoinCode(V.join.fields.deskPub, V.join.fields.kemPub)).toBe(V.joinCode);
  });
});
