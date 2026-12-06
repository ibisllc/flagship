/**
 * Each admin person's optional code check on their own recovery download (pq-suites.md §32.1 R2, §29.5
 * `com.recovery-totp`; Q01 P25). While it is on for person P, P's gated download (recoveryEscrow.ts) also needs a
 * current code from P's authenticator app beside P's recovery passkey, and the factor grant `rp3` it mints says so.
 * `.com` holds the authenticator secret, encrypted under `FLAGSHIP_TOTP_KEK`: it only gates the download and never
 * decrypts anything.
 *
 *   POST /api/accounts/:id/recovery-totp/begin   { personId }                       a fresh secret + its QR, sealed for the confirm
 *   POST /api/accounts/:id/recovery-totp         { command, pending?, code? }       the person's `com.recovery-totp`
 *
 * `begin` keeps no state: it returns the secret to show once and `pending`, the same secret encrypted under the KEK
 * with the account, the person and the time, so only a secret `.com` minted for this person in the last hour can be
 * turned on. The change is a credential command through `.com`'s gate (permission `admin`, sensitive): it sets the
 * check of the **signer's own person** only, who must be an admin person of the head (nobody sets another person's
 * factors; members carry none). Turning it on names the secret's digest and carries one current code from it, so a
 * typo never locks the person out; each change must be newer than the stored one. Both land in the account's Activity.
 */
import { recoveryTotpSecretDigestHex, type Command } from "@flagship/protocol";
import type { AuditEventStorage, RecoveryTotpStorage } from "@flagship/storage";
import * as OTPAuth from "otpauth";
import { comAccountCommandState, loadAuthHead, type AuthStateServiceDeps } from "./authStateService.js";
import { recordAuditEvent } from "./auditEvents.js";
import { submitComCommand } from "./commandGate.js";
import { decryptTotpSecret, encodeQrPng, encryptTotpSecret, recordVerifyAttempt, validateTotpCode } from "./totp.js";
import type { HandlerResponseWithHeaders } from "./types.js";

export interface RecoveryTotpDeps extends AuthStateServiceDeps {
  recoveryTotp: RecoveryTotpStorage;
  auditEvents?: AuditEventStorage;
  /** `FLAGSHIP_TOTP_KEK`; absent ⇒ 503. */
  kekHex?: string;
  issuer?: string;
  randomBytes?: (n: number) => Uint8Array;
}

const PENDING_TTL_MS = 60 * 60_000;
const PENDING_TAG = "flagship/recovery-totp-pending/v2";
const TOTP_PERIOD_S = 30;
const ID16 = /^[0-9a-f]{32}$/;
const NO_STORE = { "cache-control": "private, no-store" } as const;

function refuse(code: string, got?: string): HandlerResponseWithHeaders {
  const status =
    code === "auth-state-unknown" || code === "account-not-found"
      ? 404
      : code === "auth-state-stale" || code === "recovery-totp-stale" || code === "recovery-totp-pending-expired"
        ? 409
        : code === "bad-signature" || code === "permission-denied" || code === "signer-unknown" || code === "signer-stale-state" || code === "recovery-totp-admin-only" || code === "recovery-totp-secret-mismatch"
          ? 403
          : code === "invalid-totp-code"
            ? 401
            : code === "totp-not-configured" || code === "nonce-store-failed"
              ? 503
              : 400;
  return { status, body: got === undefined ? { error: code, code } : { error: code, code, got }, headers: { ...NO_STORE } };
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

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

type QrFactory = (t: number, l: "M") => { addData(s: string): void; make(): void; getModuleCount(): number; isDark(r: number, c: number): boolean };

function qrPng(otpauthUrl: string, factory: QrFactory): string {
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
  return encodeQrPng(matrix, { scale: 4, quietZone: 4 });
}

/**
 * `POST /api/accounts/:id/recovery-totp/begin` `{ personId }`: a fresh 160-bit secret for that person to add to an
 * authenticator app, shown once (otpauth URL, base32 text, QR), and `pending` for the confirm. Nothing is stored.
 */
export async function handleRecoveryTotpBegin(deps: RecoveryTotpDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  if (!deps.kekHex) return refuse("totp-not-configured");
  const personId = isObj(input) ? input.personId : undefined;
  if (!ID16.test(accountId) || typeof personId !== "string" || !ID16.test(personId)) return refuse("bad-encoding");
  const state = await comAccountCommandState(deps, accountId);
  if (!state) return refuse("account-not-found");
  const now = (deps.now ?? Date.now)();
  const secretBytes = (deps.randomBytes ?? ((n: number) => crypto.getRandomValues(new Uint8Array(n))))(20);
  const issuer = deps.issuer ?? "Flagship";
  const label = (await deps.store.usernameFor(accountId)) ?? "recovery";
  const totp = totpFor(secretBytes, label, issuer);
  const secret = totp.secret.base32;
  const pending = await encryptTotpSecret(new TextEncoder().encode(`${PENDING_TAG}|${accountId}|${personId}|${now}|${secret}`), deps.kekHex);
  const otpauthUrl = totp.toString();
  let qrPngBase64 = "";
  try {
    qrPngBase64 = qrPng(otpauthUrl, (await import("qrcode-generator")).default as unknown as QrFactory);
  } catch {
    // The otpauth URL and the text secret are enough for manual entry.
  }
  return { status: 200, body: { secret, otpauthUrl, qrPngBase64, issuer, pending, expiresAt: now + PENDING_TTL_MS }, headers: { ...NO_STORE } };
}

async function openPending(pending: unknown, accountId: string, personId: string, kekHex: string, now: number): Promise<string | null> {
  if (typeof pending !== "string" || pending.length > 512) return null;
  let text: string;
  try {
    text = new TextDecoder().decode(await decryptTotpSecret(pending, kekHex));
  } catch {
    return null;
  }
  const parts = text.split("|");
  if (parts.length !== 5 || parts[0] !== PENDING_TAG || parts[1] !== accountId || parts[2] !== personId) return null;
  const at = Number(parts[3]);
  if (!Number.isSafeInteger(at) || at > now + 60_000 || now - at > PENDING_TTL_MS) return null;
  return parts[4]!;
}

/** The signer's own person when it is an admin person of `body`; else null. */
function signerAdminPerson(
  body: { credentials: ReadonlyArray<{ id: string; person?: string }>; people: ReadonlyArray<{ id: string; level: string }> },
  signer: string,
): string | null {
  const person = body.credentials.find((c) => c.id === signer)?.person;
  if (!person) return null;
  return body.people.find((p) => p.id === person)?.level === "admin" ? person : null;
}

/** `POST /api/accounts/:id/recovery-totp` `{ command (com.recovery-totp), pending?, code? }`: the signer's own person. */
export async function handleRecoveryTotpChange(deps: RecoveryTotpDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const kekHex = deps.kekHex;
  if (!kekHex) return refuse("totp-not-configured");
  if (!ID16.test(accountId)) return refuse("bad-encoding");
  const b = isObj(input) ? input : {};
  const command = b.command;
  if (!isObj(command) || command.op !== "com.recovery-totp") return refuse("unsupported-version", String(isObj(command) ? command.op : command));
  const now = (deps.now ?? Date.now)();
  const state = await comAccountCommandState(deps, accountId);
  if (!state) return refuse("auth-state-unknown");
  const effect = async (cmd: Command): Promise<{ refuse?: string; body?: Record<string, unknown> }> => {
    const head = await loadAuthHead(deps.store, accountId);
    const personId = head ? signerAdminPerson(head.body, cmd.signer) : null;
    if (!personId) return { refuse: "recovery-totp-admin-only" };
    const pl = cmd.payload as { enabled: boolean; secretDigest?: string };
    const stored = await deps.recoveryTotp.get(accountId, personId);
    if (stored && cmd.issuedAt <= stored.changedAt) return { refuse: "recovery-totp-stale" };
    let secretEncrypted: string | undefined;
    if (pl.enabled) {
      const secret = await openPending(b.pending, accountId, personId, kekHex, now);
      if (!secret) return { refuse: "recovery-totp-pending-expired" };
      if (recoveryTotpSecretDigestHex(secret) !== pl.secretDigest) return { refuse: "recovery-totp-secret-mismatch" };
      secretEncrypted = await encryptTotpSecret(new Uint8Array(OTPAuth.Secret.fromBase32(secret).buffer), kekHex);
      const code = typeof b.code === "string" ? b.code.replace(/\s+/g, "") : "";
      if (!/^[0-9]{6}$/.test(code)) return { refuse: "invalid-totp-code" };
      recordVerifyAttempt(`${accountId}|${personId}`, now);
      const check = await validateTotpCode({ code, totpSecretEncrypted: secretEncrypted, kekHex, now });
      if (!check.valid) return { refuse: "invalid-totp-code" };
    }
    const put = await deps.recoveryTotp.put(
      { accountId, personId, ...(secretEncrypted ? { secretEncrypted } : {}), changedAt: cmd.issuedAt, commandJson: JSON.stringify(cmd) },
      stored ? stored.changedAt : null,
    );
    if (!put) return { refuse: "recovery-totp-stale" };
    const username = deps.auditEvents ? await deps.store.usernameFor(accountId) : undefined;
    if (deps.auditEvents && username) {
      try {
        await recordAuditEvent(
          { auditEvents: deps.auditEvents },
          {
            username,
            eventKind: pl.enabled ? "recovery-totp-on" : "recovery-totp-off",
            detail: pl.enabled
              ? "An admin's cloud recovery now asks for a code from an authenticator app"
              : "An admin's cloud recovery no longer asks for a code from an authenticator app",
            devicePrefix: cmd.signer.slice(0, 8),
            postedAt: now,
          },
        );
      } catch {
        // The change is in place; the Activity line is a notice, not a gate.
      }
    }
    return { body: { totpRequired: pl.enabled, personId } };
  };
  const r = await submitComCommand({ store: deps.replay, now: () => now }, state, command, effect);
  if (!r.ok) return refuse(r.code, r.got);
  const out = (r.outcome ?? {}) as { refuse?: string; body?: Record<string, unknown> };
  if (out.refuse) return refuse(out.refuse);
  return { status: 200, body: { ok: true, ...(out.body ?? {}), ...(r.alreadyDone ? { alreadyDone: true } : {}) }, headers: { ...NO_STORE } };
}

/** Person `personId`'s encrypted authenticator secret while their code check is on (the download and the grant read it). */
export async function recoveryTotpSecretFor(store: Pick<RecoveryTotpStorage, "get">, accountId: string, personId: string): Promise<string | undefined> {
  return (await store.get(accountId, personId))?.secretEncrypted || undefined;
}
