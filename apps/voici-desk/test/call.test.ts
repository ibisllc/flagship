import { describe, expect, it } from "vitest";
import {
  canonicalDeskCallAnswer,
  canonicalDeskCallOffer,
  canonicalDeskInboxKey,
  DESK_INBOX_KEY_PURPOSE,
  hybridSeal,
  hybridSealKeygen,
  hybridOpen,
} from "@flagship/protocol";
import { handleOrgDeskInboxKey } from "@flagship/control-plane";
import { COMPANY, ORG, makeWorld } from "./harness.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fp = "a=fingerprint:sha-256 " + Array(32).fill("AB").join(":");
const SDP = [
  "v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0",
  "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0", "a=mid:0", "a=sendrecv", "a=rtcp-mux",
  "a=ice-ufrag:abcd", "a=ice-pwd:abcdefghijklmnopqrstuvwx", fp, "a=setup:actpass",
  "a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=20;cbr=1;usedtx=0;maxaveragebitrate=24000;stereo=0;useinbandfec=0", "",
].join("\r\n");

describe("a helpdesk call's set-up", () => {
  it("carries the offer to the ringing phone and only that phone's signed answer back", async () => {
    let now = 1_800_000_000_000;
    const w = await makeWorld({ clock: () => now });
    const [a, b] = w.phones;
    await w.shift(a!, "in");
    const page = (await w.post("page")).body;
    const { solveVoiciCallPow } = await import("../../../packages/flagship-web/src/callModes.js");
    const joined = (await w.post("join", { challenge: page.challenge, nonce: await solveVoiciCallPow(page.challenge) })).body;
    const offer = { callerXwingPub: "a".repeat(2432), offerSdp: SDP, issuedAt: now };
    expect((await w.post("offer", { ticket: joined.ticket, ...offer })).body).toEqual({ offered: true });

    const ringing = (await w.act(a!)).body.call;
    expect(ringing.offer).toEqual(offer);
    const offerBytes = canonicalDeskCallOffer({ account: COMPANY, callId: ringing.callId, ...offer });
    const answer = { xwingCiphertext: "b".repeat(2240), answerSdp: SDP.replace("actpass", "active"), turnUser: "c".repeat(32), turnSecret: "d".repeat(64), issuedAt: now };
    const signed = (seed: Uint8Array) => ({ ...answer, signature: w.sign(seed, canonicalDeskCallAnswer({ account: COMPANY, desk: a!.desk, callId: ringing.callId, ...answer }, offerBytes)) });

    expect((await w.act(a!, "answer", ringing.callId)).status).toBe(403);
    expect((await w.act(a!, "answer", ringing.callId, { answer: signed(b!.seed) })).status).toBe(403);
    expect((await w.act(a!, "answer", ringing.callId, { answer: signed(a!.seed) })).status).toBe(200);
    const status = (await w.post("status", { ticket: joined.ticket })).body;
    expect(status.state).toBe("answered");
    expect(status.answer).toEqual(signed(a!.seed));
    expect(status.desk.host).toBe(`${a!.desk}.desk.${COMPANY}.flagship.services`);
  });

  it("refuses an offer that is not the call's audio profile", async () => {
    const w = await makeWorld({ clock: () => 1_800_000_000_000 });
    expect((await w.post("offer", { ticket: "x", offerSdp: "v=0", callerXwingPub: "a", issuedAt: 1 })).body.error).toBe("bad-offer");
  });

  it("hands a desk the inbox key an admin sealed to it", async () => {
    let now = 1_800_000_000_000;
    const w = await makeWorld({ clock: () => now });
    const phone = w.phones[0]!;
    const kem = hybridSealKeygen(new Uint8Array(32).fill(5));
    const seed = new Uint8Array(32).fill(9);
    const sealed = Buffer.from(
      hybridSeal(kem.publicKey, { purpose: DESK_INBOX_KEY_PURPOSE, senderKeyId: new Uint8Array(32), issuedAt: now }, [Buffer.from(ORG), Buffer.from(phone.desk)], seed),
    ).toString("base64url");
    const delivery = { orgId: ORG, desk: phone.desk, sealed, oarVersion: 1, issuedAt: now };
    const put = (d = delivery) => handleOrgDeskInboxKey(w.orgDeps, ORG, phone.desk, { delivery: d, approvals: [w.approve(canonicalDeskInboxKey(d))] });
    const altered = { ...delivery, issuedAt: now + 1 };
    const forged = await handleOrgDeskInboxKey(w.orgDeps, ORG, phone.desk, { delivery: altered, approvals: [w.approve(canonicalDeskInboxKey(delivery))] });
    expect(forged.status).toBeGreaterThanOrEqual(400);
    expect((await put()).status).toBe(200);
    expect((await put()).status).toBe(409);
    await w.shift(phone, "in");
    const got = (await w.act(phone)).body.inboxKey as string;
    const opened = hybridOpen(kem.secretKey, DESK_INBOX_KEY_PURPOSE, [Buffer.from(ORG), Buffer.from(phone.desk)], Buffer.from(got, "base64url"));
    expect(hex(opened.plaintext)).toBe(hex(seed));
  });
});
