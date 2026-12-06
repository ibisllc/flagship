import { describe, expect, it } from "vitest";
import { checkSign } from "../src/policy.js";

const KEY = "ab".repeat(32);
const NONCE = "cd".repeat(32);
const msg = (s: string) => new TextEncoder().encode(s);
const ok = `flagship/tunnel-hello/v3|home.alice.flagship.services|${KEY}|${NONCE}|1764806400000`;

describe("keyd policy: flagship/tunnel-hello/v3", () => {
  it("signs one hello for its own key, with both keys", () => {
    expect(checkSign(msg(ok), KEY, undefined, { mldsaPubHex: "11".repeat(8) })).toBe("flagship/tunnel-hello/v3");
  });
  it("refuses a classical-only request", () => {
    expect(() => checkSign(msg(ok), KEY)).toThrow(/both of its keys/);
  });
  it("refuses another key's hello, a bad nonce, a padded time and extra fields", () => {
    const o = { mldsaPubHex: "11".repeat(8) };
    expect(() => checkSign(msg(ok.replace(KEY, "ee".repeat(32))), KEY, undefined, o)).toThrow(/own key/);
    expect(() => checkSign(msg(ok.replace(NONCE, "cd".repeat(31))), KEY, undefined, o)).toThrow(/own key/);
    expect(() => checkSign(msg(ok.replace("1764806400000", "01764806400000")), KEY, undefined, o)).toThrow(/own key/);
    expect(() => checkSign(msg(`${ok}|x`), KEY, undefined, o)).toThrow(/own key/);
    expect(() => checkSign(msg(ok.replace("home.alice", "Home.alice")), KEY, undefined, o)).toThrow(/own key/);
  });
});
