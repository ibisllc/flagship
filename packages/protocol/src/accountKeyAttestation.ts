/**
 * AccountKeyAttestation: `.com`'s CA signature saying a key was vouched for by
 * the current sensitive key of SOME Flagship account (its admin root or an
 * admin-granted device, or its IRK when the account pins no admin root: the
 * `authorizeSensitiveComOp` rule).
 *
 * The attested key is never a stable account key (AT-LNK-10): it is the
 * joining account's per-share admin key (`deriveShareAdminKey(UMK, shareId)`,
 * keyKind `share`), which appears nowhere else. An admin device of the
 * account asks for it with a request signed by its sensitive key
 * (`POST /api/users/<u>/share-key-attestation`, the request below); `.com`
 * learns only that the account vouched for some fresh key, never the share,
 * and the attestation names no account. The device hands it to another
 * account's server inside a sealed share acceptance (docs/share-a-server.md
 * §5.1), so that server can check "an admin of the joining account signed
 * this" without learning the joining account's name or any key `.com` serves
 * by name, and two servers B joins see two unrelated keys.
 *
 *   flagship/account-key-attestation/v1|<keyKind>|<keyPubHex>|<issuedAt>|<expiresAt>
 *   flagship/share-key-attestation-request/v1|<username>|<keyPubHex>|<issuedAt>
 *
 * A consumer accepts it through the same chain as every CA artifact: the
 * baked maintainer pin, the forward ca-track chain, the live CaEndorsement
 * lease, then the artifact's own signature and TTL. When the lease lapses
 * every attestation fails closed.
 */
import { ed } from "./edSync.js";
import { signAsCaHybrid, verifyCaHybridArtifact, type CaHybridSigner, type CaKeyPqWire } from "./caKeyPq.js";
import { type CaLeasePqPin } from "./caLeasePq.js";
import { HYBRID_SIG_LEN } from "./pqHybrid.js";
import { legacyFieldGuard } from "./canonicalBase.js";
import {
  authorizedCaKeysOrFailClosed,
  MAINTAINER_PINNED_MANDATE_HASH,
  type CaArtifactReject,
  type CaTrustChain,
} from "./maintainerCa.js";
import type { Bytes, Keypair } from "./types.js";

export const TAG_ACCOUNT_KEY_ATTESTATION = "flagship/account-key-attestation/v1";
export const TAG_ACCOUNT_KEY_ATTESTATION_V2 = "flagship/account-key-attestation/v2";
const HYBRID_SUITE = "hybrid-ed25519-mldsa65/v1";

/** Long enough for the owner to confirm a share a week after it was accepted. */
export const ACCOUNT_KEY_ATTESTATION_TTL_MS = 14 * 24 * 3600_000;

/**
 * Only a fresh key is ever attested, never a stable account key (it would let sharers link the account): a per-share
 * admin key (`share`, an admin vouched for it) or a rollover key (`rollover`, a device current after an account-key
 * change vouched for it; identityRollover.ts).
 */
export type AccountKeyKind = "share" | "rollover";
export const ACCOUNT_KEY_KINDS: readonly AccountKeyKind[] = ["share", "rollover"];

export interface AccountKeyAttestationBody {
  keyKind: AccountKeyKind;
  keyPubHex: string;
  issuedAt: number;
  expiresAt: number;
}

export interface AccountKeyAttestation extends AccountKeyAttestationBody {
  kind: "AccountKeyAttestation";
  version: 1;
  /** lower-hex CA pubkey that signed. */
  signedBy: string;
  /** lower-hex Ed25519 signature over the canonical bytes. */
  signature: string;
}

export interface HybridAccountKeyAttestation extends AccountKeyAttestationBody {
  kind: "AccountKeyAttestation";
  version: 2;
  suite: typeof HYBRID_SUITE;
  signedBy: string;
  signature: string;
  caPq: CaKeyPqWire;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

export function canonicalAccountKeyAttestation(b: AccountKeyAttestationBody): Bytes {
  return accountKeyAttestationBytes(b, TAG_ACCOUNT_KEY_ATTESTATION);
}

function accountKeyAttestationBytes(b: AccountKeyAttestationBody, tag: string): Bytes {
  if (!ACCOUNT_KEY_KINDS.includes(b.keyKind)) throw new Error(`${TAG_ACCOUNT_KEY_ATTESTATION}: bad keyKind`);
  if (typeof b.keyPubHex !== "string" || !HEX64.test(b.keyPubHex)) {
    throw new Error(`${TAG_ACCOUNT_KEY_ATTESTATION}: keyPubHex must be 64 lowercase hex`);
  }
  if (!isTime(b.issuedAt) || !isTime(b.expiresAt)) throw new Error(`${TAG_ACCOUNT_KEY_ATTESTATION}: bad time`);
  if (b.expiresAt <= b.issuedAt) throw new Error(`${TAG_ACCOUNT_KEY_ATTESTATION}: expires before it is issued`);
  return new TextEncoder().encode(
    [tag, b.keyKind, b.keyPubHex, String(b.issuedAt), String(b.expiresAt)].join("|"),
  );
}

export function signAccountKeyAttestation(body: AccountKeyAttestationBody, ca: Keypair): AccountKeyAttestation {
  const sig = ed.sign(canonicalAccountKeyAttestation(body), ca.privateKey);
  return {
    kind: "AccountKeyAttestation",
    version: 1,
    keyKind: body.keyKind,
    keyPubHex: body.keyPubHex,
    issuedAt: body.issuedAt,
    expiresAt: body.expiresAt,
    signedBy: toHex(ca.publicKey),
    signature: toHex(sig),
  };
}

/** Shape-check an untrusted attestation (no signature check). */
export function parseAccountKeyAttestation(v: unknown): AccountKeyAttestation | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (r.kind !== "AccountKeyAttestation" || r.version !== 1) return null;
  if (r.keyKind !== "share" && r.keyKind !== "rollover") return null;
  if (typeof r.keyPubHex !== "string" || typeof r.signedBy !== "string" || typeof r.signature !== "string") return null;
  if (!HEX64.test(r.signedBy) || !HEX128.test(r.signature)) return null;
  if (!isTime(r.issuedAt) || !isTime(r.expiresAt)) return null;
  const a: AccountKeyAttestation = {
    kind: "AccountKeyAttestation",
    version: 1,
    keyKind: r.keyKind,
    keyPubHex: r.keyPubHex,
    issuedAt: r.issuedAt,
    expiresAt: r.expiresAt,
    signedBy: r.signedBy,
    signature: r.signature,
  };
  try {
    canonicalAccountKeyAttestation(a);
  } catch {
    return null;
  }
  return a;
}

/**
 * Links 1-4 for an AccountKeyAttestation at the consumer's clock `now`: the
 * signing key must be an operational CA key the chain authorizes now, and
 * `now` inside the attestation's TTL.
 */
export function verifyCaSignedAccountKeyAttestation(
  a: AccountKeyAttestation,
  chain: CaTrustChain | null,
  now: number,
  pinnedMandateHash: string = MAINTAINER_PINNED_MANDATE_HASH,
): { ok: true } | { ok: false; reason: CaArtifactReject } {
  const gate = authorizedCaKeysOrFailClosed(chain, now, pinnedMandateHash);
  if (!gate.ok) return gate;
  if (!(now >= a.issuedAt && now < a.expiresAt)) return { ok: false, reason: "artifact-expired" };
  let bytes: Bytes;
  try {
    bytes = canonicalAccountKeyAttestation(a);
  } catch {
    return { ok: false, reason: "signature-unverified" };
  }
  const sig = fromHex(a.signature);
  for (const k of gate.keys) {
    if (!HEX64.test(k)) continue;
    try {
      if (ed.verify(sig, bytes, fromHex(k))) return { ok: true };
    } catch {
      /* try the next key */
    }
  }
  return { ok: false, reason: "signature-unverified" };
}

export function signHybridAccountKeyAttestation(
  body: AccountKeyAttestationBody,
  ca: CaHybridSigner,
): HybridAccountKeyAttestation {
  const message = accountKeyAttestationBytes(body, TAG_ACCOUNT_KEY_ATTESTATION_V2);
  return {
    keyKind: body.keyKind,
    keyPubHex: body.keyPubHex,
    issuedAt: body.issuedAt,
    expiresAt: body.expiresAt,
    kind: "AccountKeyAttestation",
    version: 2,
    suite: HYBRID_SUITE,
    signedBy: ca.caPq.caEd25519PubHex,
    signature: signAsCaHybrid(ca.edSeed, ca.mldsaSeed, TAG_ACCOUNT_KEY_ATTESTATION_V2, message),
    caPq: ca.caPq,
  };
}

export function parseHybridAccountKeyAttestation(input: unknown): HybridAccountKeyAttestation | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const a = input as HybridAccountKeyAttestation;
  if (a.kind !== "AccountKeyAttestation" || a.version !== 2 || a.suite !== HYBRID_SUITE
    || typeof a.signedBy !== "string" || !HEX64.test(a.signedBy)
    || typeof a.signature !== "string" || a.signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(a.signature)
    || !a.caPq || typeof a.caPq !== "object" || a.caPq.caEd25519PubHex !== a.signedBy) return null;
  try {
    accountKeyAttestationBytes(a, TAG_ACCOUNT_KEY_ATTESTATION_V2);
    return a;
  } catch {
    return null;
  }
}

export function verifyHybridAccountKeyAttestation(
  input: unknown,
  chain: CaTrustChain | null,
  now: number,
  opts: { holderBindings: readonly unknown[]; pinnedMandateHash?: string; pin?: CaLeasePqPin },
): { ok: true } | { ok: false; reason: CaArtifactReject } {
  const gate = authorizedCaKeysOrFailClosed(chain, now, opts.pinnedMandateHash ?? MAINTAINER_PINNED_MANDATE_HASH);
  if (!gate.ok) return gate;
  const a = parseHybridAccountKeyAttestation(input);
  if (!a) return { ok: false, reason: "signature-unverified" };
  if (!(now >= a.issuedAt && now < a.expiresAt)) return { ok: false, reason: "artifact-expired" };
  const v = verifyCaHybridArtifact({
    message: accountKeyAttestationBytes(a, TAG_ACCOUNT_KEY_ATTESTATION_V2),
    purpose: TAG_ACCOUNT_KEY_ATTESTATION_V2,
    signatureHex: a.signature,
    caPq: a.caPq,
    authorizedCaKeys: gate.keys,
    holderBindings: opts.holderBindings,
    now,
    ...(opts.pin ? { pin: opts.pin } : {}),
  });
  return v.ok ? { ok: true } : { ok: false, reason: "signature-unverified" };
}

export const TAG_SHARE_KEY_ATTESTATION_REQUEST = "flagship/share-key-attestation-request/v1";
/** How far a request's clock may be from `.com`'s. */
export const SHARE_KEY_ATTESTATION_REQUEST_SKEW_MS = 5 * 60_000;

/** What an admin device signs (with the account's sensitive key) to have `.com` attest a per-share key. */
export interface ShareKeyAttestationRequest {
  username: string;
  keyPubHex: string;
  issuedAt: number;
}

export function canonicalShareKeyAttestationRequest(r: ShareKeyAttestationRequest): Bytes {
  if (typeof r.username !== "string" || r.username.length === 0) throw new Error(`${TAG_SHARE_KEY_ATTESTATION_REQUEST}: bad username`);
  legacyFieldGuard("username", r.username);
  if (typeof r.keyPubHex !== "string" || !HEX64.test(r.keyPubHex)) {
    throw new Error(`${TAG_SHARE_KEY_ATTESTATION_REQUEST}: keyPubHex must be 64 lowercase hex`);
  }
  if (!isTime(r.issuedAt)) throw new Error(`${TAG_SHARE_KEY_ATTESTATION_REQUEST}: bad issuedAt`);
  return new TextEncoder().encode([TAG_SHARE_KEY_ATTESTATION_REQUEST, r.username, r.keyPubHex, String(r.issuedAt)].join("|"));
}

export function signShareKeyAttestationRequest(r: ShareKeyAttestationRequest, key: Keypair): Bytes {
  return ed.sign(canonicalShareKeyAttestationRequest(r), key.privateKey);
}

export function verifyShareKeyAttestationRequest(r: ShareKeyAttestationRequest, sig: Bytes, pub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalShareKeyAttestationRequest(r), pub);
  } catch {
    return false;
  }
}

function toHex(b: Bytes): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fromHex(h: string): Bytes {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
