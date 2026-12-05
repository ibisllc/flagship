/**
 * `rp3`, `.com`'s own gate for a `recovery-replace` hop (pq-suites.md §32.2): `rp3.<expiresAt>.<hex mac>` with
 * `mac = HMAC-SHA256(secret, "flagship/recovery-proof/v3|<accountId>|<proposalHash>|<recipientKeyId>|<totp on|off>|<expiresAt>")`,
 * minted on a gated recovery-record download (the recovery surface names the proposal; P12 wires the mint) and valid
 * 1 h. Boxes never see it.
 */
const TAG = "flagship/recovery-proof/v3";
export const RECOVERY_PROOF_TTL_MS = 3_600_000;
const RP3 = /^rp3\.([0-9]{1,16})\.([0-9a-f]{64})$/;

export interface RecoveryProofRecipient {
  recipientKeyId: string;
  totpRequired: boolean;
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

async function mac(secret: string, accountId: string, proposalHash: string, r: RecoveryProofRecipient, expiresAt: number): Promise<string> {
  const msg = [TAG, accountId, proposalHash, r.recipientKeyId, r.totpRequired ? "on" : "off", String(expiresAt)].join("|");
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await key(secret), new TextEncoder().encode(msg)));
  return Array.from(sig, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function mintRecoveryProof(secret: string, accountId: string, proposalHash: string, r: RecoveryProofRecipient, now: number): Promise<string> {
  const expiresAt = now + RECOVERY_PROOF_TTL_MS;
  return `rp3.${expiresAt}.${await mac(secret, accountId, proposalHash, r, expiresAt)}`;
}

/** True when `rp3` was minted for this account and proposal under one of the account's recovery recipients. */
export async function verifyRecoveryProof(
  secret: string,
  rp3: string,
  accountId: string,
  proposalHash: string,
  recipients: readonly RecoveryProofRecipient[],
  now: number,
): Promise<boolean> {
  const m = RP3.exec(rp3);
  if (!m) return false;
  const expiresAt = Number(m[1]);
  if (!Number.isSafeInteger(expiresAt) || now > expiresAt || expiresAt - now > RECOVERY_PROOF_TTL_MS) return false;
  for (const r of recipients) {
    const want = await mac(secret, accountId, proposalHash, r, expiresAt);
    let diff = 0;
    for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ m[2]!.charCodeAt(i);
    if (diff === 0) return true;
  }
  return false;
}
