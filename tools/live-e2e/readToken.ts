// `.com` lists an account's servers only to a bearer of its read token
// (docs/account-read-token.md). The drivers that use a real (non-demo)
// account mint one with the IRK they hold; demo accounts need none.
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { ACCOUNT_READ_TOKEN_LABEL, signDeviceEndpointClaim, type Keypair } from "@flagship/protocol";

const cache = new Map<string, { token: string; expiresAt: number }>();

/**
 * An account with an authorization history mints its read token with a `com.read-token` command signed by one of its
 * credentials (pq-suites.md §29.5); the IRK mints nothing since Q01 P04. `lib/accountHistory.ts` registers each
 * account's minter; an account with no history (or no registered minter) falls back to the old IRK claim, which only
 * a `.com` that still honours it answers.
 */
export type CredentialReadMinter = () => Promise<{ token: string; expiresAt: number }>;
const credentialMinters = new Map<string, CredentialReadMinter>();
export function useCredentialForReads(control: string, username: string, mint: CredentialReadMinter): void {
  credentialMinters.set(`${control}|${username}`, mint);
  for (const k of [...cache.keys()]) if (k.startsWith(`${control}|${username}|`)) cache.delete(k);
}

/** `{ authorization }` for reading `username`'s `/pods`, minted with its IRK. */
export async function accountReadHeaders(
  control: string,
  username: string,
  irk: Keypair,
): Promise<Record<string, string>> {
  const key = `${control}|${username}|${bytesToHex(irk.publicKey)}`;
  const hit = cache.get(key);
  if (hit && Date.now() < hit.expiresAt - 60_000) return { authorization: `Bearer ${hit.token}` };
  const minter = credentialMinters.get(`${control}|${username}`);
  if (minter) {
    try {
      const m = await minter();
      cache.set(key, m);
      return { authorization: `Bearer ${m.token}` };
    } catch {
      // No history yet (a demo account made before the join, a gone account): the claim below says what `.com` makes of it.
    }
  }
  const issuedAt = Date.now();
  const claim = {
    username,
    endpointLabel: ACCOUNT_READ_TOKEN_LABEL,
    phoneIrkPub: irk.publicKey,
    issuedAt,
    expiresAt: issuedAt + 5 * 60_000,
    nonce: new Uint8Array(randomBytes(32)),
  };
  const r = await fetch(`https://${control}/api/accounts/${encodeURIComponent(username)}/read-token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      auth: { ...claim, phoneIrkPub: bytesToHex(claim.phoneIrkPub), nonce: bytesToHex(claim.nonce) },
      authSignature: bytesToHex(signDeviceEndpointClaim(claim, irk)),
    }),
  });
  const body = (await r.json().catch(() => ({}))) as { token?: unknown; expiresAt?: unknown };
  if (!r.ok || typeof body.token !== "string" || typeof body.expiresAt !== "number") {
    throw new Error(`read token refused: ${r.status}`);
  }
  cache.set(key, { token: body.token, expiresAt: body.expiresAt });
  return { authorization: `Bearer ${body.token}` };
}

/** The credential read token `.com`'s phone mailbox lanes take in a body's `readToken` (secretMailbox.ts authPhoneMailbox). */
export async function mailboxReadToken(control: string, username: string, irk: Keypair): Promise<string> {
  const h = await accountReadHeaders(control, username, irk);
  return h.authorization!.slice("Bearer ".length);
}
