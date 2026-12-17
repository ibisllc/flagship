import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import { canonicalDeskCallAnswer, canonicalDeskCallOffer, canonicalDeskInboxKey, deriveVoiciCallFrameKeys } from "../src/index.js";

const V = JSON.parse(readFileSync(new URL("../test-vectors/desk-call/vectors.json", import.meta.url), "utf8"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

describe("desk-call vectors", () => {
  it("builds the offer, answer, inbox key and frame keys", () => {
    const offer = canonicalDeskCallOffer(V.offer);
    const answer = canonicalDeskCallAnswer(V.answer, offer);
    expect(hex(offer)).toBe(V.offerBytesHex);
    expect(hex(answer)).toBe(V.answerBytesHex);
    expect(hex(ed25519.sign(answer, bytes(V.deskSeedHex)))).toBe(V.signatureHex);
    expect(hex(canonicalDeskInboxKey(V.inbox))).toBe(V.inboxBytesHex);
    const k = deriveVoiciCallFrameKeys(bytes(V.sharedSecretHex), offer, answer);
    expect([hex(k.c2p), hex(k.p2c)]).toEqual([V.c2pHex, V.p2cHex]);
  });
});
