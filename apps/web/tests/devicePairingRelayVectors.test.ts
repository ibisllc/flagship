import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
// @ts-expect-error plain ESM module
import { aeadOpen, deriveMaterialV2, openPairingBundle, splitPairingHelloKey } from "../public/webapp/lib/pairingRelay.js";

// test-vectors/device-pairing-relay.json (device pairing v2, pq-suites.md §22): the file iOS and
// Android read. The web is run for real against it.
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "test-vectors/device-pairing-relay.json"), "utf8")) as Record<string, any>;

const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const privateKey = (hex: string) =>
  crypto.subtle.importKey("pkcs8", Buffer.concat([PKCS8_X25519, Buffer.from(hex, "hex")]), { name: "X25519" }, false, ["deriveBits"]);
const b = (s: string, enc: BufferEncoding) => Uint8Array.from(Buffer.from(s, enc));

describe("device-pairing-relay vectors (v2)", () => {
  it("both ends derive the file's code, open the leg-1 frame and the hybrid-sealed bundle", async () => {
    const hello = splitPairingHelloKey(b(V.helloKeyB64u, "base64url"));
    const admin = await deriveMaterialV2(await privateKey(V.adminPrivHex), hello.x25519, hello.kem);
    const incoming = await deriveMaterialV2(await privateKey(V.incomingPrivHex), b(V.adminPubB64u, "base64url"), b(V.incomingKemPubHex, "hex"));
    expect(admin.sas).toBe(V.sas);
    expect(incoming.sas).toBe(V.sas);
    const leg1 = await aeadOpen(incoming.kEncDecrypt, V.leg1Payload.ciphertextB64u, V.leg1Payload.nonceB64u);
    expect(new TextDecoder().decode(leg1)).toBe(V.leg1Payload.plaintext);
    const inner = await aeadOpen(incoming.kEncDecrypt, V.bundle.ciphertextB64u, V.bundle.nonceB64u);
    expect(Buffer.from(inner).toString("hex")).toBe(V.bundle.innerSealedHex);
    const plain = openPairingBundle({
      kemSeed: b(V.incomingKemSeedHex, "hex"),
      adminX25519Pub: b(V.adminPubB64u, "base64url"),
      incomingX25519Pub: b(V.incomingPubB64u, "base64url"),
      deviceIdHex: V.deviceIdHex,
      sealed: inner,
    });
    expect(new TextDecoder().decode(plain)).toBe(V.bundle.plaintext);
  });

  it("refuses a v1 hello and a bad X-Wing key", () => {
    for (const r of V.refusals.filter((x: any) => x.helloKeyB64u)) {
      expect(() => splitPairingHelloKey(b(r.helloKeyB64u, "base64url"))).toThrow(r.code);
    }
  });
});
