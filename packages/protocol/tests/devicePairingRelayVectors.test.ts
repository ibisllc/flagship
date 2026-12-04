import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DevicePairingError,
  hybridSealKeygen,
  joinPairingHelloKey,
  openPairingBundle,
  pairingMaterialV2,
  sealPairingBundle,
  splitPairingHelloKey,
} from "../src/index.js";

// test-vectors/device-pairing-relay.json is what Android and iOS read. The generator runs the
// protocol package, the web and node:crypto and writes only values all three agree on.
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const FILE = join(ROOT, "test-vectors/device-pairing-relay.json");
const V = JSON.parse(readFileSync(FILE, "utf8"));
const b = (s: string, enc: BufferEncoding) => Uint8Array.from(Buffer.from(s, enc));

describe("device pairing v2 (devicePairingPq.ts)", () => {
  it("the file is what the generator writes", () => {
    execFileSync("node", [join(ROOT, "tools/device-pairing-relay-vectors.mjs"), "--check"], { cwd: ROOT });
  });

  it("reproduces the hello key and the inner seal byte for byte", () => {
    const kemPub = hybridSealKeygen(b(V.incomingKemSeedHex, "hex")).publicKey;
    expect(Buffer.from(joinPairingHelloKey(b(V.incomingPubB64u, "base64url"), kemPub)).toString("base64url")).toBe(V.helloKeyB64u);
    const sealed = sealPairingBundle({
      kemPub,
      adminX25519Pub: b(V.adminPubB64u, "base64url"),
      incomingX25519Pub: b(V.incomingPubB64u, "base64url"),
      deviceIdHex: V.deviceIdHex,
      bundle: new TextEncoder().encode(V.bundle.plaintext),
      issuedAt: V.bundle.issuedAt,
      eseed: b(V.bundle.eseedHex, "hex"),
    });
    expect(Buffer.from(sealed).toString("hex")).toBe(V.bundle.innerSealedHex);
  });

  it("refuses every refusal case with its code", () => {
    const base = {
      kemSeed: b(V.incomingKemSeedHex, "hex"),
      adminX25519Pub: b(V.adminPubB64u, "base64url"),
      incomingX25519Pub: b(V.incomingPubB64u, "base64url"),
      deviceIdHex: V.deviceIdHex,
      sealed: b(V.bundle.innerSealedHex, "hex"),
    };
    for (const r of V.refusals) {
      const run = r.helloKeyB64u
        ? () => splitPairingHelloKey(b(r.helloKeyB64u, "base64url"))
        : () =>
            openPairingBundle({
              ...base,
              ...(r.deviceIdHex ? { deviceIdHex: r.deviceIdHex } : {}),
              ...(r.adminX25519PubHex ? { adminX25519Pub: b(r.adminX25519PubHex, "hex") } : {}),
              ...(r.innerSealedHex ? { sealed: b(r.innerSealedHex, "hex") } : {}),
            });
      expect(run, r.name).toThrow(r.code);
    }
  });

  it("refuses an all-zero shared secret", () => {
    expect(() => pairingMaterialV2(new Uint8Array(32), hybridSealKeygen(new Uint8Array(32).fill(1)).publicKey)).toThrow(DevicePairingError);
  });
});
