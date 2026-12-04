import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ed } from "../src/edSync.js";
import { canonicalSignedTime, signSignedTime, verifySignedTime } from "../src/signedTime.js";

const K = JSON.parse(readFileSync(new URL("../test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const CA = unhex(K.caEd25519SeedHex);
const CA_PUB = Buffer.from(ed.getPublicKey(CA)).toString("hex");
const HYBRID = { edSeed: CA, mldsaSeed: unhex(K.caMldsaSeedHex), caPq: K.caPq };
const NONCE = "ab".repeat(32);
const T = 1_800_000_000_000;
const PIN = "5016749377de07fd3296e8207539bbe52b40fb58f971d946f4cc8990c7e801ae";
const trust = { holderBindings: [K.holderBinding], caLeasePqPin: K.pin, pinnedMandateHash: PIN };
const chain = (keys: string[], until = Infinity) => ({ authorizedCaKeys: (now: number) => (now < until ? keys : []) });

describe("CA-signed time", () => {
  it("accepts the answer to this nonce signed hybrid by a CA key authorized at that time", () => {
    expect(new TextDecoder().decode(canonicalSignedTime(NONCE, T))).toBe(`flagship/signed-time/v1|${NONCE}|${T}`);
    expect(verifySignedTime(signSignedTime(NONCE, T, CA, HYBRID), NONCE, chain([CA_PUB]), trust)).toEqual({ ok: true, timeMs: T });
    expect(verifySignedTime(JSON.parse(JSON.stringify(signSignedTime(NONCE, T, CA, HYBRID))), NONCE, chain([CA_PUB]), trust)).toEqual({ ok: true, timeMs: T });
  });

  it("refuses a classical-only answer, a hybrid half over another time, and an unknown ca-track holder", () => {
    expect(verifySignedTime(signSignedTime(NONCE, T, CA), NONCE, chain([CA_PUB]), trust)).toEqual({ ok: false, code: "pq-required" });
    const w = signSignedTime(NONCE, T, CA, HYBRID);
    const other = signSignedTime(NONCE, T + 1, CA, HYBRID);
    expect(verifySignedTime({ ...w, pq: other.pq }, NONCE, chain([CA_PUB]), trust)).toEqual({ ok: false, code: "ca-pq-signature" });
    expect(verifySignedTime({ ...w, pq: { ...w.pq, signature: "zz" } }, NONCE, chain([CA_PUB]), trust)).toEqual({ ok: false, code: "pq-required" });
    expect(verifySignedTime(w, NONCE, chain([CA_PUB]), { ...trust, holderBindings: [] })).toEqual({ ok: false, code: "ca-pq-holder-unknown" });
  });

  it("refuses a replayed nonce, an unauthorized key, a lease that ended, a forged signature and no pin", () => {
    const w = signSignedTime(NONCE, T, CA, HYBRID);
    expect(verifySignedTime(w, "cd".repeat(32), chain([CA_PUB]), trust)).toEqual({ ok: false, code: "nonce" });
    expect(verifySignedTime(w, NONCE, chain(["00".repeat(32)]), trust)).toEqual({ ok: false, code: "key-not-authorized" });
    expect(verifySignedTime(w, NONCE, chain([CA_PUB], T), trust)).toEqual({ ok: false, code: "key-not-authorized" });
    expect(verifySignedTime({ ...w, timeMs: T + 1 }, NONCE, chain([CA_PUB]), trust)).toEqual({ ok: false, code: "signature" });
    expect(verifySignedTime(w, NONCE, chain([CA_PUB]), { ...trust, pinnedMandateHash: "" })).toEqual({ ok: false, code: "key-not-authorized" });
    expect(verifySignedTime({ ...w, timeMs: "1" }, NONCE, chain([CA_PUB]), trust)).toEqual({ ok: false, code: "malformed" });
    expect(verifySignedTime(null, NONCE, null, trust)).toEqual({ ok: false, code: "malformed" });
  });
});
