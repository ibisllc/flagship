/**
 * The admin's optional code check on the cloud-recovery download (docs/recovery-passkey-gate.md, owner decision
 * 2026-12-04). While it is on, the gated fetch (webauthnRecovery.ts) also needs a current code from an
 * authenticator app beside the recovery passkey's assertion. `.com` holds the authenticator secret, encrypted under
 * `FLAGSHIP_TOTP_KEK`: it only gates the download and never decrypts anything (the wrapped key opens only with the
 * passkey's PRF output over the salt the passphrase selects on the device).
 *
 *   POST /api/users/:u/recovery-totp/begin   no body              a fresh secret + its QR, sealed for the confirm
 *   POST /api/users/:u/recovery-totp         { change, signature, pqSignature?, pending?, code? }
 *
 * `begin` keeps no state: it returns the secret to show once and `pending`, the same secret encrypted under the KEK
 * with the account and the time, so only a secret `.com` minted for this account in the last hour can be turned on.
 * The change (`flagship/recovery-totp/v1`, packages/protocol/src/recoveryTotp.ts) is an admin order: the admin root
 * or an admin device signs it (`authorizeSensitiveComOp`), and when that key has a bound ML-DSA half the hybrid
 * companion over the same bytes is required too. Turning it on names the secret's digest and carries one current
 * code from it, so a typo never locks the owner out; turning it off needs only the admin. Each change must be newer
 * than the stored one, so an old "off" can't be replayed. Both land in the account's Activity.
 */
import {
  PqTrustError,
  canonicalRecoveryTotpChange,
  parseRecoveryTotpChange,
  recoveryTotpSecretDigestHex,
  verifyCriticalSignature,
  verifyPqKeyBinding,
  TAG_RECOVERY_TOTP,
  type PolicyState,
  type VerifiedPqKeyBinding,
  type PqBindingRole,
} from "@flagship/protocol";
import type {
  AuditEventStorage,
  DeviceCapabilityGrantStorage,
  DeviceIdentityStorage,
  PqTrustStorage,
  RecoveryTotpStorage,
  UsernameRecord,
  UsernameStorage,
} from "@flagship/storage";
import * as OTPAuth from "otpauth";
import { ed } from "@flagship/protocol";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { bindingWire } from "./accountPqTrust.js";
import { recordAuditEvent } from "./auditEvents.js";
import { hexToBytes } from "./hex.js";
import { decryptTotpSecret, encodeQrPng, encryptTotpSecret, recordVerifyAttempt, validateTotpCode } from "./totp.js";
import type { HandlerResponse } from "./types.js";

export interface RecoveryTotpDeps {
  usernames: Pick<UsernameStorage, "get">;
  recoveryTotp: RecoveryTotpStorage;
  /** An admin by grant may sign the change (`authorizeSensitiveComOp`). Absent: only the bare admin root. */
  grants?: DeviceCapabilityGrantStorage;
  /** Where the signer's ML-DSA binding lives; with one on file the hybrid companion is required. */
  pqTrust?: Pick<PqTrustStorage, "getBinding">;
  identities?: Pick<DeviceIdentityStorage, "getByPub">;
  auditEvents?: AuditEventStorage;
  /** `FLAGSHIP_TOTP_KEK`; absent ⇒ 503. */
  kekHex?: string;
  issuer?: string;
  now?: () => number;
  randomBytes?: (n: number) => Uint8Array;
}

/** The sentence a non-admin device hears (and the apps show for `recovery-totp-admin-only`). */
export const RECOVERY_TOTP_ADMIN_ONLY = "Only an admin device of this account can change the code check on cloud recovery.";

const MAX_AGE_MS = 5 * 60_000;
const PENDING_TTL_MS = 60 * 60_000;
const PENDING_TAG = "flagship/recovery-totp-pending/v1";
const TOTP_PERIOD_S = 30;

const STRICT: PolicyState = {
  scope: { kind: "installation", id: "recovery-totp" },
  profile: "strict",
  rollout: "enforced",
  generation: 1,
  headDigest: "0".repeat(128),
  enforcedEver: true,
};

function refuse(status: number, code: string, error: string): HandlerResponse {
  return { status, body: { error, code } };
}

const notConfigured = (): HandlerResponse => refuse(503, "totp-not-configured", "TOTP not configured");

function totpFor(secretBytes: Uint8Array, label: string, issuer: string): OTPAuth.TOTP {
  return new OTPAuth.TOTP({
    issuer,
    label,
    issuerInLabel: true,
    algorithm: "SHA1",
    digits: 6,
    period: TOTP_PERIOD_S,
    secret: new OTPAuth.Secret({ buffer: secretBytes.slice().buffer }),
  });
}

/**
 * `POST /api/users/:u/recovery-totp/begin`: a fresh 160-bit secret for the owner to add to an authenticator app,
 * shown once (otpauth URL, base32 text, QR), and `pending` for the confirm. Nothing is stored.
 */
export async function handleRecoveryTotpBegin(deps: RecoveryTotpDeps, username: string): Promise<HandlerResponse> {
  if (!deps.kekHex) return notConfigured();
  const u = username.toLowerCase();
  if (!/^[a-z0-9_.-]{1,64}$/.test(u)) return refuse(400, "malformed", "invalid username");
  if (!(await deps.usernames.get(u))) return refuse(404, "account-not-found", "unknown username");
  const now = (deps.now ?? Date.now)();
  const secretBytes = (deps.randomBytes ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n))))(20);
  const issuer = deps.issuer ?? "Flagship";
  const totp = totpFor(secretBytes, u, issuer);
  const secret = totp.secret.base32;
  const pending = await encryptTotpSecret(new TextEncoder().encode(`${PENDING_TAG}|${u}|${now}|${secret}`), deps.kekHex);
  const otpauthUrl = totp.toString();
  let qrPngBase64 = "";
  try {
    const factory = (await import("qrcode-generator")).default;
    const qr = factory(0, "M");
    qr.addData(otpauthUrl);
    qr.make();
    const n = qr.getModuleCount();
    const matrix: boolean[][] = [];
    for (let r = 0; r < n; r++) {
      const row: boolean[] = [];
      for (let c = 0; c < n; c++) row.push(qr.isDark(r, c));
      matrix.push(row);
    }
    qrPngBase64 = encodeQrPng(matrix, { scale: 4, quietZone: 4 });
  } catch {
    // The otpauth URL and the text secret are enough for manual entry.
  }
  return { status: 200, body: { secret, otpauthUrl, qrPngBase64, issuer, pending, expiresAt: now + PENDING_TTL_MS } };
}

async function openPending(pending: unknown, u: string, kekHex: string, now: number): Promise<string | null> {
  if (typeof pending !== "string" || pending.length > 512) return null;
  let text: string;
  try {
    text = new TextDecoder().decode(await decryptTotpSecret(pending, kekHex));
  } catch {
    return null;
  }
  const parts = text.split("|");
  if (parts.length !== 4 || parts[0] !== PENDING_TAG || parts[1] !== u) return null;
  const at = Number(parts[2]);
  if (!Number.isSafeInteger(at) || at > now + 60_000 || now - at > PENDING_TTL_MS) return null;
  return parts[3]!;
}

/** The signer's verified ML-DSA binding, if it has one on file. */
async function signerBinding(deps: RecoveryTotpDeps, userRec: UsernameRecord, signerHex: string, now: number): Promise<VerifiedPqKeyBinding | null> {
  if (!deps.pqTrust) return null;
  let role: PqBindingRole;
  let subjectId: string;
  if (userRec.adminRootPubHex && signerHex === userRec.adminRootPubHex.toLowerCase()) {
    role = "admin-root";
    subjectId = userRec.username.toLowerCase();
  } else {
    const dev = deps.identities ? await deps.identities.getByPub(userRec.username, signerHex) : undefined;
    if (!dev) return null;
    role = "device";
    subjectId = dev.deviceId;
  }
  const rec = await deps.pqTrust.getBinding(role, subjectId);
  if (!rec || rec.ed25519PubHex.toLowerCase() !== signerHex) return null;
  try {
    return verifyPqKeyBinding(bindingWire(rec), { role, subjectId, ed25519PubHex: signerHex, now: Math.max(now, rec.issuedAt) });
  } catch {
    return null;
  }
}

/** `POST /api/users/:u/recovery-totp`: the admin's signed change, applied when every check passes. */
export async function handleRecoveryTotpChange(deps: RecoveryTotpDeps, username: string, body: unknown): Promise<HandlerResponse> {
  if (!deps.kekHex) return notConfigured();
  const now = (deps.now ?? Date.now)();
  const u = username.toLowerCase();
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const change = parseRecoveryTotpChange(b.change);
  if (!change || typeof b.signature !== "string" || !/^[0-9a-f]{128}$/.test(b.signature)) return refuse(400, "malformed", "malformed change");
  if (change.username.toLowerCase() !== u) return refuse(403, "username-mismatch", "username / url mismatch");
  if (change.issuedAt > now + 60_000 || now - change.issuedAt > MAX_AGE_MS) return refuse(403, "stale-request", "stale request");
  const userRec = await deps.usernames.get(u);
  if (!userRec) return refuse(404, "account-not-found", "unknown username");

  const message = canonicalRecoveryTotpChange(change);
  const sig = hexToBytes(b.signature);
  const authz = await authorizeSensitiveComOp(
    { ...(deps.grants ? { grants: deps.grants } : {}), now: () => now },
    {
      username: u,
      userRec,
      verifyWith: (pub) => {
        try {
          return ed.verify(sig, message, hexToBytes(pub));
        } catch {
          return false;
        }
      },
      now,
    },
  );
  if (!authz.ok) return refuse(403, "recovery-totp-admin-only", RECOVERY_TOTP_ADMIN_ONLY);
  // Hybrid whenever the signer can: a key with a bound ML-DSA half signs the companion too (pq-suites.md §11.2).
  const binding = await signerBinding(deps, userRec, authz.signerPubHex.toLowerCase(), now);
  if (binding) {
    const pq = b.pqSignature as { suite?: unknown; signature?: unknown } | undefined;
    if (!pq || typeof pq !== "object" || typeof pq.suite !== "string" || typeof pq.signature !== "string") {
      return refuse(403, "strict-requires-hybrid", "this change needs the quantum-safe half of the admin's signature");
    }
    try {
      verifyCriticalSignature({
        message,
        expectedPurpose: TAG_RECOVERY_TOTP,
        envelope: { suite: pq.suite as "hybrid-ed25519-mldsa65/v1", signature: pq.signature.toLowerCase() },
        signerEd25519PubHex: authz.signerPubHex.toLowerCase(),
        binding,
        policy: STRICT,
      });
    } catch (e) {
      return refuse(403, e instanceof PqTrustError ? e.code : "bad-signature", "the quantum-safe half of the signature does not verify");
    }
  }

  const stored = await deps.recoveryTotp.get(u);
  if (stored && change.issuedAt <= stored.changedAt) return refuse(409, "recovery-totp-stale", "a newer change is already in place");

  let secretEncrypted: string | undefined;
  if (change.enabled) {
    const secret = await openPending(b.pending, u, deps.kekHex, now);
    if (!secret) return refuse(409, "recovery-totp-pending-expired", "set-up expired; start again");
    if (recoveryTotpSecretDigestHex(secret) !== change.secretDigestHex) return refuse(403, "recovery-totp-secret-mismatch", "the change names another secret");
    const secretBytes = new Uint8Array(OTPAuth.Secret.fromBase32(secret).buffer);
    secretEncrypted = await encryptTotpSecret(secretBytes, deps.kekHex);
    const code = typeof b.code === "string" ? b.code.replace(/\s+/g, "") : "";
    if (!/^[0-9]{6}$/.test(code)) return refuse(400, "invalid-totp-code", "enter the 6-digit code from your authenticator app");
    recordVerifyAttempt(u, now);
    const check = await validateTotpCode({ code, totpSecretEncrypted: secretEncrypted, kekHex: deps.kekHex, now });
    if (!check.valid) return refuse(401, "invalid-totp-code", "that code isn't right; check the time on your phone and try again");
  }

  const orderJson = JSON.stringify({ change, signature: b.signature, ...(b.pqSignature ? { pqSignature: b.pqSignature } : {}) });
  const put = await deps.recoveryTotp.put(
    { username: u, ...(secretEncrypted ? { secretEncrypted } : {}), changedAt: change.issuedAt, orderJson },
    stored ? stored.changedAt : null,
  );
  if (!put) return refuse(409, "recovery-totp-stale", "a newer change is already in place");

  if (deps.auditEvents) {
    try {
      await recordAuditEvent(
        { auditEvents: deps.auditEvents },
        {
          username: u,
          eventKind: change.enabled ? "recovery-totp-on" : "recovery-totp-off",
          detail: change.enabled
            ? "Cloud recovery now asks for a code from an authenticator app"
            : "Cloud recovery no longer asks for a code from an authenticator app",
          devicePrefix: authz.signerPubHex.slice(0, 8),
          postedAt: now,
        },
      );
    } catch {
      // The change is in place; the Activity line is a notice, not a gate.
    }
  }
  return { status: 200, body: { ok: true, totpRequired: change.enabled } };
}
