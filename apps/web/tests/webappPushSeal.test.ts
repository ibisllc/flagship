import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { openPushPayload } from "../public/webapp/lib/pushSeal.js";

const vector = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/push-seal/vectors.json", import.meta.url), "utf8"));
const seed = Uint8Array.from(Buffer.from(vector.seedHex, "hex"));
const sealed = Uint8Array.from(Buffer.from(vector.sealedHex, "hex"));

describe("browser push inner seal", () => {
  it("opens the shared provider vector only for the named registration", () => {
    const plaintext = openPushPayload(seed, vector.tokenId, sealed);
    expect(Buffer.from(plaintext).toString("hex")).toBe(vector.payloadHex);
    expect(() => openPushPayload(seed, "ab".repeat(16), sealed)).toThrow();
  });

  it("refuses a damaged seal", () => {
    const damaged = Uint8Array.from(sealed);
    damaged[damaged.length - 1] = damaged[damaged.length - 1]! ^ 1;
    expect(() => openPushPayload(seed, vector.tokenId, damaged)).toThrow();
  });
});
