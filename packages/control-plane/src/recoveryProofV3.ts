/**
 * `rp3`, the factor grant of one admin person (pq-suites.md §32.2 R2): `.com`'s own proof that person P answered with
 * their recovery passkey (+ their TOTP when on) moments ago.
 *
 *   rp3 = "rp3." + grantId(16 hex) + "." + expiresAt + "." + hex(mac)
 *   mac = HMAC-SHA256(secret, "flagship/recovery-proof/v3|<accountId>|<personId>|<grantId>|<recipientKeyId>|<totp on|off>|<expiresAt>")
 *
 * Minted by the gated download (`handleEscrowFetch`), valid 1 h and **single use**: `.com` spends it in exactly one of
 * a `recovery-replace` intake (P = the person recovered), a cancel (P = the canceller) or a standalone
 * `recovery-retire` (P = the person retiring), in the same transaction as that action (`recovery_grants_used`). A grant
 * dies with P's passkey: it verifies only under P's active record. Boxes never see it.
 */
const TAG = "flagship/recovery-proof/v3";
export const RECOVERY_PROOF_TTL_MS = 3_600_000;
const RP3 = /^rp3\.([0-9a-f]{16})\.([0-9]{1,15})\.([0-9a-f]{64})$/;

/** P's active recovery record as the grant sees it: the passkey it was minted for and whether P's TOTP is on. */
export interface RecoveryProofRecipient {
  recipientKeyId: string;
  totpRequired: boolean;
}

/** A grant that verified: spend it with the action it proves. */
export interface FactorGrant {
  grantId: string;
  personId: string;
  expiresAt: number;
}

const keys = new Map<string, ReturnType<typeof crypto.subtle.importKey>>();
function key(secret: string): ReturnType<typeof crypto.subtle.importKey> {
  let k = keys.get(secret);
  if (!k) {
    k = crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    keys.set(secret, k);
    k.catch(() => keys.delete(secret));
  }
  return k;
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

async function mac(secret: string, accountId: string, personId: string, grantId: string, r: RecoveryProofRecipient, expiresAt: number): Promise<string> {
  const msg = [TAG, accountId, personId, grantId, r.recipientKeyId, r.totpRequired ? "on" : "off", String(expiresAt)].join("|");
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", await key(secret), new TextEncoder().encode(msg))));
}

/** A fresh grant for person `personId` of `accountId`, under the record `r` they just answered for. */
export async function mintRecoveryProof(
  secret: string,
  accountId: string,
  personId: string,
  r: RecoveryProofRecipient,
  now: number,
  grantId: string = hex(crypto.getRandomValues(new Uint8Array(8))),
): Promise<string> {
  const expiresAt = now + RECOVERY_PROOF_TTL_MS;
  return `rp3.${grantId}.${expiresAt}.${await mac(secret, accountId, personId, grantId, r, expiresAt)}`;
}

/**
 * The grant `rp3` names when it was minted for this account and person under their current record `r` and has not
 * expired; null otherwise (a missing record — factors retired, passkey deleted — fails too). Whether it was already
 * spent is the transaction's check.
 */
export async function verifyRecoveryProof(
  secret: string,
  rp3: string,
  accountId: string,
  personId: string,
  r: RecoveryProofRecipient | undefined,
  now: number,
): Promise<FactorGrant | null> {
  const m = RP3.exec(rp3);
  if (!m || !r) return null;
  const expiresAt = Number(m[2]);
  if (!Number.isSafeInteger(expiresAt) || now > expiresAt || expiresAt - now > RECOVERY_PROOF_TTL_MS) return null;
  const want = await mac(secret, accountId, personId, m[1]!, r, expiresAt);
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ m[3]!.charCodeAt(i);
  return diff === 0 ? { grantId: m[1]!, personId, expiresAt } : null;
}
