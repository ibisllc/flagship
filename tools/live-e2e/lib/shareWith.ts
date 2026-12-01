// One account shares a server with another (docs/share-a-server.md §5.1), as the owner's app and the joining admin
// phone do it together: the owner's admin-root grant, the member's acceptance under its per-share member key, and the
// member's admin proof (its per-share admin key, attested by `.com` on a request the member's admin root signs). Posted
// to the box with the owner's paired session, over any fetch (the plain one, or the phone's PQ channel under strict).
import { bytesToHex } from "@noble/hashes/utils";
import {
  deriveShareAdminKey,
  deriveShareMemberKey,
  randomShareId,
  signServerShareAccept,
  signServerShareAcceptAdmin,
  signServerShareGrant,
  signServerShareSession,
  signShareKeyAttestationRequest,
  type Keypair,
  type ServerShareAccept,
  type ServerShareGrant,
  type ServerShareSession,
  type ShareLevel,
} from "@flagship/protocol";

export interface ShareMember {
  username: string;
  umk: Uint8Array;
  adminRoot: Keypair;
}

async function postJsonVia(f: typeof fetch, url: string, body: unknown, headers: Record<string, string> = {}) {
  const r = await f(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(60_000) });
  const text = await r.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: r.status, json, text };
}

/** The share grant, acceptance and admin proof for `member` on `serverDomain`, posted with the owner's session. */
export async function shareServerWith(o: {
  control: string;
  serverDomain: string;
  ownerAdminRoot: Keypair;
  ownerSession: string;
  member: ShareMember;
  level: ShareLevel;
  /** How the box is reached (default: plain fetch). */
  boxFetch?: typeof fetch;
  fetchImpl?: typeof fetch;
}): Promise<{ shareId: string; memberPubHex: string; status: number; text: string }> {
  const f = o.fetchImpl ?? fetch;
  const shareId = randomShareId();
  const member = deriveShareMemberKey({ seed: o.member.umk }, shareId);
  const grant: ServerShareGrant = { serverDomain: o.serverDomain, shareId, memberPubHex: bytesToHex(member.publicKey), level: o.level, unlockAtBoot: false, seeAppData: false, label: "gym co-manager", issuedAt: Date.now() };
  const accept: ServerShareAccept = { serverDomain: o.serverDomain, shareId, memberPubHex: grant.memberPubHex, acceptedAt: Date.now() };
  const key = deriveShareAdminKey({ seed: o.member.umk }, shareId);
  const request = { username: o.member.username, keyPubHex: bytesToHex(key.publicKey), issuedAt: Date.now() };
  const att = await postJsonVia(f, `${o.control.replace(/\/+$/, "")}/api/users/${o.member.username}/share-key-attestation`, { request, signature: bytesToHex(signShareKeyAttestationRequest(request, o.member.adminRoot)) });
  if (att.status !== 200 || !att.json?.attestation) throw new Error(`the member's share-key attestation: HTTP ${att.status} ${att.text.slice(0, 160)}`);
  const admit = { ...accept, keyKind: "share" as const, keyPubHex: request.keyPubHex };
  const r = await postJsonVia(
    o.boxFetch ?? fetch,
    `https://${o.serverDomain}/api/screens/shares`,
    {
      grant,
      signature: bytesToHex(signServerShareGrant(grant, o.ownerAdminRoot)),
      accept,
      acceptSignature: bytesToHex(signServerShareAccept(accept, member)),
      acceptAdmin: { admit, signature: bytesToHex(signServerShareAcceptAdmin(admit, key)), attestation: att.json.attestation },
    },
    { "x-flagship-session": o.ownerSession },
  );
  return { shareId, memberPubHex: grant.memberPubHex, status: r.status, text: r.text };
}

/** A share session opened with `member` (the key the member holds for that share); the box's status and code. */
export async function openShareSession(serverDomain: string, shareId: string, member: Keypair, f: typeof fetch = fetch): Promise<{ status: number; code: string | null }> {
  const n = await f(`https://${serverDomain}/api/shares/nonce`, { signal: AbortSignal.timeout(30_000) });
  const nonce = ((await n.json().catch(() => ({}))) as { nonce?: string }).nonce;
  if (!n.ok || !nonce) throw new Error(`share nonce: HTTP ${n.status}`);
  const session: ServerShareSession = { serverDomain, shareId, memberPubHex: bytesToHex(member.publicKey), nonceHex: nonce, issuedAt: Date.now() };
  const r = await postJsonVia(f, `https://${serverDomain}/api/shares/session`, { session, signature: bytesToHex(signServerShareSession(session, member)) });
  return { status: r.status, code: r.json?.code ?? null };
}
