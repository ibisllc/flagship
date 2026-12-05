/**
 * The admin's optional code check on the cloud-recovery download (docs/recovery-passkey-gate.md, owner decision
 * 2026-12-04). While it is on, `.com` releases the wrapped recovery key only for the recovery passkey's assertion AND
 * a current code from an authenticator app. `.com` holds the authenticator secret (it only gates the download, never
 * decryption); turning the check on or off is an admin order:
 *
 *   flagship/recovery-totp/v1|<username lowercase>|<on|off>|<secretDigestHex|none>|<issuedAt>|<nonceHex>
 *
 * signed by the admin root or an admin device (Ed25519, plus the hybrid companion over the same bytes when the
 * signer has a bound ML-DSA key). `secretDigestHex` is SHA-256 of the authenticator secret's base32 text (upper
 * case, no padding) for `on`, `none` for `off`, so the signature names the exact secret it turns on.
 */
import { sha256 } from "@noble/hashes/sha256";
import { hex, legacyFieldGuard } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_RECOVERY_TOTP = "flagship/recovery-totp/v1";

export interface RecoveryTotpChange {
  username: string;
  enabled: boolean;
  secretDigestHex: string;
  issuedAt: number;
  nonceHex: string;
}

const HEX64 = /^[0-9a-f]{64}$/;

export function canonicalRecoveryTotpChange(c: RecoveryTotpChange): Bytes {
  legacyFieldGuard("username", c.username);
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(c.username)) throw new Error("invalid username");
  if (typeof c.enabled !== "boolean") throw new Error("enabled must be a boolean");
  if (c.enabled ? !HEX64.test(c.secretDigestHex) : c.secretDigestHex !== "none") {
    throw new Error("secretDigestHex must be 64 lowercase hex characters when on, none when off");
  }
  if (!Number.isSafeInteger(c.issuedAt) || c.issuedAt < 0) throw new Error("invalid issuedAt");
  if (!/^[0-9a-f]{32}$/.test(c.nonceHex)) throw new Error("nonceHex must be 32 lowercase hex characters");
  return new TextEncoder().encode(
    [TAG_RECOVERY_TOTP, c.username.toLowerCase(), c.enabled ? "on" : "off", c.secretDigestHex, c.issuedAt, c.nonceHex].join("|"),
  );
}

/** SHA-256 (hex) of an authenticator secret's base32 text, normalised to upper case without padding or spaces. */
export function recoveryTotpSecretDigestHex(secretBase32: string): string {
  return hex(sha256(new TextEncoder().encode(secretBase32.replace(/[\s=]/g, "").toUpperCase())));
}

/** Exactly the signed fields with the right types, or null. */
export function parseRecoveryTotpChange(v: unknown): RecoveryTotpChange | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const keys = ["username", "enabled", "secretDigestHex", "issuedAt", "nonceHex"];
  if (Object.keys(o).length !== keys.length || !keys.every((k) => k in o)) return null;
  if (typeof o.username !== "string" || typeof o.enabled !== "boolean" || typeof o.secretDigestHex !== "string") return null;
  if (typeof o.issuedAt !== "number" || typeof o.nonceHex !== "string") return null;
  const c = { username: o.username, enabled: o.enabled, secretDigestHex: o.secretDigestHex, issuedAt: o.issuedAt, nonceHex: o.nonceHex };
  try {
    canonicalRecoveryTotpChange(c);
  } catch {
    return null;
  }
  return c;
}
