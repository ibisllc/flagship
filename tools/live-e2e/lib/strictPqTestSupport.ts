// The account read token through an injected fetch (readToken.ts calls the network directly).
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { ACCOUNT_READ_TOKEN_LABEL, signDeviceEndpointClaim, type Keypair } from "@flagship/protocol";

export async function accountReadHeadersVia(f: typeof fetch, control: string, username: string, irk: Keypair): Promise<Record<string, string>> {
  const issuedAt = Date.now();
  const claim = { username, endpointLabel: ACCOUNT_READ_TOKEN_LABEL, phoneIrkPub: irk.publicKey, issuedAt, expiresAt: issuedAt + 5 * 60_000, nonce: new Uint8Array(randomBytes(32)) };
  const r = await f(`https://${control}/api/accounts/${encodeURIComponent(username)}/read-token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ auth: { ...claim, phoneIrkPub: bytesToHex(claim.phoneIrkPub), nonce: bytesToHex(claim.nonce) }, authSignature: bytesToHex(signDeviceEndpointClaim(claim, irk)) }),
  });
  const body = (await r.json()) as { token?: string };
  if (!r.ok || !body.token) throw new Error(`read token: ${r.status}`);
  return { authorization: `Bearer ${body.token}` };
}
