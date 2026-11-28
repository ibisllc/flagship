/**
 * The admin root a device pins for account-key changes, vouched for by the account key
 * (docs/account-key-rotation.md "Pinning the admin root later").
 *
 * A device that joined before devices pinned the admin root at join has no pin, so it could not
 * check an account-key hop and was added again after a rotation. An admin device (it holds the
 * root) publishes this statement on `.com`; such a device, at its next unlock, checks it under the
 * account key it derives itself and pins the root it names.
 *
 *   flagship/admin-root-attestation/v1 | username | keyEpoch | irkPubHex | adminRootPubHex | issuedAt
 *
 * Signed twice over the same bytes: by the account key of that epoch (the key every device of the
 * account already trusts) and by the admin root it names (proof of possession). `.com` keeps it
 * only while both still match the account.
 */
import { ed } from "./edSync.js";
import { legacyFieldGuard } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_ADMIN_ROOT_ATTESTATION = "flagship/admin-root-attestation/v1";

export interface AdminRootAttestation {
  username: string;
  keyEpoch: number;
  /** The account key (IRK) of that epoch, hex. */
  irkPubHex: string;
  /** The admin root it vouches for, hex. */
  adminRootPubHex: string;
  issuedAt: number;
}

export interface SignedAdminRootAttestation {
  attestation: AdminRootAttestation;
  irkSignatureHex: string;
  adminRootSignatureHex: string;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

export function canonicalAdminRootAttestation(a: AdminRootAttestation): Bytes {
  legacyFieldGuard("username", a.username);
  if (!Number.isSafeInteger(a.keyEpoch) || a.keyEpoch < 0) throw new Error("keyEpoch");
  if (!Number.isSafeInteger(a.issuedAt) || a.issuedAt < 0) throw new Error("issuedAt");
  if (!HEX64.test(a.irkPubHex) || !HEX64.test(a.adminRootPubHex)) throw new Error("key hex");
  if (a.irkPubHex === a.adminRootPubHex) throw new Error("the admin root is not the account key");
  return new TextEncoder().encode(
    [TAG_ADMIN_ROOT_ATTESTATION, a.username.toLowerCase(), a.keyEpoch, a.irkPubHex, a.adminRootPubHex, a.issuedAt].join("|"),
  );
}

function hexToBytes(h: string): Bytes {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(b: Bytes): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Sign with the account key and the admin root (their 32-byte Ed25519 seeds). */
export function signAdminRootAttestation(a: AdminRootAttestation, irkSeed: Bytes, adminRootSeed: Bytes): SignedAdminRootAttestation {
  const msg = canonicalAdminRootAttestation(a);
  return {
    attestation: { ...a, username: a.username.toLowerCase() },
    irkSignatureHex: toHex(ed.sign(msg, irkSeed)),
    adminRootSignatureHex: toHex(ed.sign(msg, adminRootSeed)),
  };
}

/** Parse the wire form; null when it is not exactly this shape. */
export function parseSignedAdminRootAttestation(raw: unknown): SignedAdminRootAttestation | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const a = o.attestation as Record<string, unknown> | undefined;
  if (!a || typeof a !== "object") return null;
  if (
    typeof a.username !== "string" || typeof a.keyEpoch !== "number" || typeof a.irkPubHex !== "string" ||
    typeof a.adminRootPubHex !== "string" || typeof a.issuedAt !== "number" ||
    typeof o.irkSignatureHex !== "string" || typeof o.adminRootSignatureHex !== "string" ||
    !HEX128.test(o.irkSignatureHex) || !HEX128.test(o.adminRootSignatureHex)
  ) return null;
  const attestation: AdminRootAttestation = {
    username: a.username, keyEpoch: a.keyEpoch, irkPubHex: a.irkPubHex, adminRootPubHex: a.adminRootPubHex, issuedAt: a.issuedAt,
  };
  try {
    canonicalAdminRootAttestation(attestation);
  } catch {
    return null;
  }
  return { attestation, irkSignatureHex: o.irkSignatureHex, adminRootSignatureHex: o.adminRootSignatureHex };
}

/**
 * Check a signed attestation for one account at one epoch under the account key the checker
 * trusts (a device: the IRK it derives from its own UMK; `.com`: the account's registered key).
 * Returns the admin root it vouches for, or null.
 */
export function verifyAdminRootAttestation(
  s: SignedAdminRootAttestation,
  expect: { username: string; keyEpoch: number; irkPubHex: string },
): string | null {
  const a = s.attestation;
  if (a.username.toLowerCase() !== expect.username.toLowerCase()) return null;
  if (a.keyEpoch !== expect.keyEpoch || a.irkPubHex !== expect.irkPubHex.toLowerCase()) return null;
  try {
    const msg = canonicalAdminRootAttestation(a);
    if (!ed.verify(hexToBytes(s.irkSignatureHex), msg, hexToBytes(a.irkPubHex))) return null;
    if (!ed.verify(hexToBytes(s.adminRootSignatureHex), msg, hexToBytes(a.adminRootPubHex))) return null;
  } catch {
    return null;
  }
  return a.adminRootPubHex;
}
