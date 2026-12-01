// A software passkey for the gym (WebAuthn shapes only, no browser): an Ed25519 key registered for the gym's rpId with
// a `none` attestation (platform passkeys send `none`; `.com` keeps the COSE key and checks the rpId hash), and
// assertions over `.com`'s recovery challenge. It stands in for the phone's platform passkey wherever a gym group needs
// a passkey-checked recovery record (strict readiness, admin-root recovery). Never used outside the gym.
import { createHash, randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";

type Cbor = number | string | Uint8Array | Map<number | string, Cbor> | Cbor[];

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(n, 1);
  return b;
}

/** Just the CBOR a WebAuthn registration needs: unsigned/negative ints, byte and text strings, arrays, maps. */
export function cborEncode(v: Cbor): Buffer {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = Buffer.from(v, "utf8");
    return Buffer.concat([head(3, b.length), b]);
  }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
  return Buffer.concat([head(5, v.size), ...[...v.entries()].flatMap(([k, x]) => [cborEncode(k), cborEncode(x)])]);
}

const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest();

export interface SoftPasskey {
  rpId: string;
  credentialId: Uint8Array;
  credentialIdHex: string;
  /** The registration's attestation object, base64url (what the apps send as `passkeyAttestationObject`). */
  attestationObject: string;
  /** An assertion over `challenge` (base64url), as `{ credentialId, authenticatorData, clientDataJSON, signature }`. */
  assert(challenge: string, origin: string): { credentialId: string; authenticatorData: string; clientDataJSON: string; signature: string };
}

export function softPasskey(rpId: string, seed: Uint8Array = new Uint8Array(randomBytes(32))): SoftPasskey {
  const pub = ed25519.getPublicKey(seed);
  const credentialId = new Uint8Array(randomBytes(16));
  const cose = cborEncode(new Map<number, Cbor>([[1, 1], [3, -8], [-1, 6], [-2, pub]]));
  const rpIdHash = sha256(rpId);
  const idLen = Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]);
  // flags: UP | UV | AT; sign count 0; a zero AAGUID.
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLen, Buffer.from(credentialId), cose]);
  const attestationObject = b64url(cborEncode(new Map<string, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]])));
  let count = 0;
  return {
    rpId,
    credentialId,
    credentialIdHex: Buffer.from(credentialId).toString("hex"),
    attestationObject,
    assert(challenge, origin) {
      const ad = Buffer.alloc(37);
      rpIdHash.copy(ad, 0);
      ad[32] = 0x05;
      ad.writeUInt32BE(++count, 33);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }));
      const signature = ed25519.sign(Buffer.concat([ad, sha256(clientDataJSON)]), seed);
      return { credentialId: b64url(credentialId), authenticatorData: b64url(ad), clientDataJSON: b64url(clientDataJSON), signature: b64url(signature) };
    },
  };
}
