import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import * as protocol from "../../../packages/flagship-web/src/callProtocol.js";
import { ed25519VerifyHex } from "../../../packages/flagship-web/src/proto/lib/voiciCore.js";
import { canonicalDeskCallAnswer, canonicalDeskCallOffer, createDeskCall, deskAnswerOk } from "../src/deskCall.js";

const V = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/desk-call/vectors.json", import.meta.url), "utf8"));
const lib = { ...protocol, ed25519VerifyHex };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const desk = { host: `${V.answer.desk}.desk.acme.flagship.services`, deskPub: V.deskPubHex };

describe("the caller's side of a helpdesk call", () => {
  it("builds the protocol's bytes", () => {
    const o = canonicalDeskCallOffer(lib, V.offer);
    expect(hex(o)).toBe(V.offerBytesHex);
    expect(hex(canonicalDeskCallAnswer(lib, V.answer, o))).toBe(V.answerBytesHex);
  });

  it("takes only the ringing phone's signature over its own offer", () => {
    // The SDP profile is checked first, so the vector's placeholder SDP is refused.
    const offerBytes = canonicalDeskCallOffer(lib, V.offer);
    expect(deskAnswerOk(lib, { answer: { ...V.answer, signature: V.signatureHex }, desk, account: "acme", offerBytes, callId: V.offer.callId })).toBe(false);
  });

  it("stops the microphone when the page gives up before it is granted", async () => {
    const stop = vi.fn();
    let grant: (s: unknown) => void = () => {};
    const deps = { navigator: { mediaDevices: { getUserMedia: () => new Promise((r) => (grant = r)) } } };
    const call = createDeskCall({ lib, account: "acme", worker: { postMessage: vi.fn() } as never, deps: deps as never });
    const offer = call.prepare();
    call.stop();
    grant({ getTracks: () => [{ stop }], getAudioTracks: () => [] });
    expect(await offer).toBeNull();
    expect(stop).toHaveBeenCalled();
  });
});
