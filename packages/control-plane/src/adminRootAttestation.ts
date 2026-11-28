/**
 * `PUT /api/users/:u/admin-root-attestation` and what `GET /api/username/:u` serves of it
 * (docs/account-key-rotation.md "Pinning the admin root later").
 *
 * An admin device publishes the account key's statement of the admin root; a device that has no
 * admin-root pin checks it under the account key it derives itself and pins that root, so a later
 * account-key rotation reaches it. `.com` takes it only when both signatures verify and it names the
 * account's current account key, admin root and key epoch, and serves it only while they still are.
 */
import {
  parseSignedAdminRootAttestation,
  verifyAdminRootAttestation,
  type SignedAdminRootAttestation,
} from "@flagship/protocol";
import type { UsernameRecord, UsernameStorage } from "@flagship/storage";
import { conflict, forbidden, malformed, notFound, ok, type HandlerResponse } from "./types.js";

export interface AdminRootAttestationDeps {
  usernames: UsernameStorage;
  now?: () => number;
}

const FUTURE_SKEW_MS = 5 * 60_000;

function currentFor(rec: UsernameRecord, s: SignedAdminRootAttestation): boolean {
  if (!rec.adminRootPubHex) return false;
  const pinned = verifyAdminRootAttestation(s, { username: rec.username, keyEpoch: rec.keyEpoch ?? 0, irkPubHex: rec.irkPubHex.toLowerCase() });
  return pinned !== null && pinned === rec.adminRootPubHex.toLowerCase();
}

/**
 * The attestation to serve with the account, or null when none matches its current keys. Its signatures were
 * checked when it was stored and every device checks them again, so this lookup only compares the keys it names
 * (no signature check on a public read).
 */
export function servedAdminRootAttestation(rec: UsernameRecord): SignedAdminRootAttestation | null {
  if (!rec.adminRootAttestationJson || !rec.adminRootPubHex) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(rec.adminRootAttestationJson);
  } catch {
    return null;
  }
  const s = parseSignedAdminRootAttestation(raw);
  if (!s) return null;
  const a = s.attestation;
  const current =
    a.username.toLowerCase() === rec.username.toLowerCase() && a.keyEpoch === (rec.keyEpoch ?? 0) &&
    a.irkPubHex === rec.irkPubHex.toLowerCase() && a.adminRootPubHex === rec.adminRootPubHex.toLowerCase();
  return current ? s : null;
}

export async function handlePutAdminRootAttestation(
  deps: AdminRootAttestationDeps,
  username: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const s = parseSignedAdminRootAttestation(body);
  if (!s) return malformed("malformed admin-root attestation");
  if (s.attestation.username.toLowerCase() !== username.toLowerCase()) return forbidden("username / url mismatch");
  if (s.attestation.issuedAt > now + FUTURE_SKEW_MS) return forbidden("issued in the future");
  const rec = await deps.usernames.get(username);
  if (!rec) return notFound("username not registered");
  if (!rec.adminRootPubHex) return forbidden("this account has no admin root");
  if (!currentFor(rec, s)) return forbidden("the attestation does not name this account's current keys");
  const held = servedAdminRootAttestation(rec);
  if (held && held.attestation.issuedAt >= s.attestation.issuedAt) return ok({ ok: true, stored: false });
  const stored = await deps.usernames.setAdminRootAttestation(rec.username, JSON.stringify(s), {
    irkPubHex: rec.irkPubHex,
    adminRootPubHex: rec.adminRootPubHex,
    keyEpoch: rec.keyEpoch ?? 0,
  });
  if (!stored) return conflict("the account's keys changed meanwhile");
  return ok({ ok: true, stored: true });
}
