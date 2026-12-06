/**
 * The tunnel hello, version 3 (pq-suites.md §36, Q01 P34, closes D13's hello).
 *
 * A box proves at the relay that it is the server `.com` registered under a name. v2 did that with an Ed25519
 * signature by the STK and two IRK-signed certificates (RootEntitlement, ServiceEntitlement). v3 drops the
 * certificates: the relay learns the account, the name and the keys from `.com`'s registration of the server (made
 * by a command from a credential holding `admin`, `com.server-create`), and the box signs only the one fresh
 * statement below with BOTH halves of its STK binding (Ed25519 and ML-DSA-65, keyd `sign.hybrid`, a hybrid-only
 * purpose). A forged or replayed hello cannot take a name's routing, and with it the TLS-ALPN-01 issuance for it.
 *
 * Downgrade rule: once `.com` holds a verified `box-stk` binding for a server, the relay refuses that server's v2
 * hello (`hybrid-required`). A server with no binding on file (an older box) keeps v2 until it publishes one.
 */
import { sha256 } from "@noble/hashes/sha256";
import { hex } from "./canonicalBase.js";
import type { PolicyState } from "./assurancePolicy.js";
import {
  PqTrustError,
  verifyCriticalSignature,
  verifyPqKeyBinding,
  type SignatureEnvelope,
  type VerifiedPqKeyBinding,
} from "./pqTrust.js";
import type { Bytes } from "./types.js";

export const TAG_TUNNEL_HELLO_V3 = "flagship/tunnel-hello/v3";

/** How far a hello's clock may be from the relay's (the nonce is not kept, so this bounds a replay). */
export const TUNNEL_HELLO_V3_SKEW_MS = 120_000;

export type TunnelHelloV3ErrorCode =
  | "hello-malformed"
  | "hello-stale"
  | "hello-server-mismatch"
  | "hello-suite"
  | "hello-binding"
  | "hello-signature";

export class TunnelHelloV3Error extends Error {
  readonly code: TunnelHelloV3ErrorCode;
  constructor(code: TunnelHelloV3ErrorCode) {
    super(code);
    this.name = "TunnelHelloV3Error";
    this.code = code;
  }
}

export interface TunnelHelloV3 {
  /** The box's own name, `<server>.<user>.<apex>`, lowercase. */
  serverId: string;
  /** 32 random bytes. */
  nonce: Bytes;
  issuedAt: number;
}

const SERVER_ID = /^[a-z0-9][a-z0-9.-]{0,252}$/;
const HEX32 = /^[0-9a-f]{64}$/;

/** `flagship/tunnel-hello/v3|<serverId>|<stkPub hex>|<nonce hex>|<issuedAt>`: the key is in the bytes, so a signature names its signer. */
export function canonicalTunnelHelloV3(h: TunnelHelloV3, stkEd25519PubHex: string): Bytes {
  if (!SERVER_ID.test(h.serverId) || !HEX32.test(stkEd25519PubHex) || h.nonce.length !== 32 || !Number.isSafeInteger(h.issuedAt) || h.issuedAt < 0) {
    throw new TunnelHelloV3Error("hello-malformed");
  }
  return new TextEncoder().encode([TAG_TUNNEL_HELLO_V3, h.serverId, stkEd25519PubHex, hex(h.nonce), h.issuedAt].join("|"));
}

/** The envelope a box sends: `signHybrid` is keyd's `sign.hybrid` for the box's own STK (Ed25519 ‖ ML-DSA). */
export function signTunnelHelloV3(h: TunnelHelloV3, stkEd25519PubHex: string, signHybrid: (msg: Bytes) => Bytes): SignatureEnvelope {
  return { suite: "hybrid-ed25519-mldsa65/v1", signature: hex(signHybrid(canonicalTunnelHelloV3(h, stkEd25519PubHex))) };
}

export interface VerifyTunnelHelloV3Args {
  hello: TunnelHelloV3;
  envelope: SignatureEnvelope;
  /** The STK `.com` registered for `hello.serverId`. */
  stkEd25519PubHex: string;
  /** The server's verified `box-stk` binding; a hello without one cannot be v3. */
  binding: VerifiedPqKeyBinding | null;
  policy: PolicyState;
  now: number;
}

/** Throws `TunnelHelloV3Error`; returns nothing on success. Hybrid only, whatever the scope's policy says. */
export function verifyTunnelHelloV3(a: VerifyTunnelHelloV3Args): void {
  if (!a.binding) throw new TunnelHelloV3Error("hello-binding");
  if (a.binding.role !== "box-stk" || a.binding.subjectId !== a.hello.serverId) throw new TunnelHelloV3Error("hello-server-mismatch");
  if (a.envelope?.suite !== "hybrid-ed25519-mldsa65/v1") throw new TunnelHelloV3Error("hello-suite");
  if (Math.abs(a.now - a.hello.issuedAt) > TUNNEL_HELLO_V3_SKEW_MS) throw new TunnelHelloV3Error("hello-stale");
  const message = canonicalTunnelHelloV3(a.hello, a.stkEd25519PubHex.toLowerCase());
  try {
    verifyCriticalSignature({
      message,
      expectedPurpose: TAG_TUNNEL_HELLO_V3,
      envelope: a.envelope,
      signerEd25519PubHex: a.stkEd25519PubHex,
      binding: a.binding,
      policy: a.policy,
    });
  } catch (e) {
    throw new TunnelHelloV3Error(e instanceof PqTrustError && (e.code === "no-binding" || e.code === "binding-key-mismatch") ? "hello-binding" : "hello-signature");
  }
}

/**
 * What `.com` (and the relay log) commit to for a server: the SHA-256 of its STK's ML-DSA public key. The hello carries
 * the binding itself (it verifies under the registered STK); the relay accepts it only when its ML-DSA key is the one
 * committed, so a box cannot swap in a key `.com` never saw, and the log needs 32 bytes per server, not a key.
 */
export function tunnelBindingDigestHex(mldsaPubHex: string): string {
  if (!/^(?:[0-9a-f]{2})+$/.test(mldsaPubHex)) throw new TunnelHelloV3Error("hello-binding");
  return hex(sha256(Uint8Array.from(mldsaPubHex.match(/../g)!, (b) => parseInt(b, 16))));
}

/** The binding a hello carries, verified under the registered STK and checked against the committed digest. */
export function verifyHelloBinding(
  wire: unknown,
  a: { serverId: string; stkEd25519PubHex: string; digestHex: string; now: number },
): VerifiedPqKeyBinding {
  try {
    const b = verifyPqKeyBinding(wire, { role: "box-stk", subjectId: a.serverId, ed25519PubHex: a.stkEd25519PubHex.toLowerCase(), now: a.now });
    if (tunnelBindingDigestHex(b.mldsaPubHex) !== a.digestHex.toLowerCase()) throw new TunnelHelloV3Error("hello-binding");
    return b;
  } catch (e) {
    throw e instanceof TunnelHelloV3Error ? e : new TunnelHelloV3Error("hello-binding");
  }
}
