/**
 * `POST /api/accounts/:u/devices/:id/rollover-key-attestation` — `.com`'s word that a device current on SOME
 * account after an account-key change vouched for a rollover key (keyKind `rollover`; docs/account-key-rotation.md
 * "Other owners' servers"). The device signs the request with its account device key twice: the directory headers
 * (an active device, a fresh one-use request id) and `flagship/rollover-key-attestation-request/v1`, which names the
 * key. A device the change removed is revoked, so it gets nothing; an account that never changed its key has nothing
 * to roll over. The attestation names no account, and the key is fresh per relationship, so `.com` learns only that
 * the account moved some relationship, never which.
 */
import {
  canonicalRolloverKeyAttestationRequest,
  isAcceptableEd25519PublicKey,
  ROLLOVER_KEY_ATTESTATION_TTL_MS,
  signAccountKeyAttestation,
  verifyCaSignedAccountKeyAttestation,
  verifyRolloverKeyAttestationRequest,
  type RolloverKeyAttestationRequest,
} from "@flagship/protocol";
import type { UsernameStorage } from "@flagship/storage";
import { authorizeActiveDevice, deviceRefusal, type AccountDirectoryDeps, type DirectoryAuthorization } from "./accountDirectory.js";
import { evaluateCaGate, type CaIssuer, type CaGate } from "./pubkeyCert.js";
import { hexToBytes } from "./hex.js";
import { forbidden, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

/** How far the request's clock may be from `.com`'s. */
const SKEW_MS = 5 * 60_000;

export interface RolloverKeyAttestationDeps extends Pick<AccountDirectoryDeps, "identities" | "nonces" | "freshnessMs"> {
  ca: CaIssuer;
  caGate?: CaGate;
  usernames: UsernameStorage;
  now?: () => number;
}

export async function handleRolloverKeyAttestation(
  deps: RolloverKeyAttestationDeps,
  accountId: string,
  deviceId: string,
  auth: DirectoryAuthorization | undefined,
  body: unknown,
): Promise<HandlerResponseWithHeaders> {
  const u = accountId.toLowerCase();
  const id = deviceId.toLowerCase();
  const path = `/api/accounts/${u}/devices/${id}/rollover-key-attestation`;
  const now = (deps.now ?? Date.now)();
  const caller = await authorizeActiveDevice({ ...deps, now: () => now }, auth, { accountId: u, method: "POST", path });
  if (!caller) return await deviceRefusal({ ...deps, now: () => now }, auth, { accountId: u, method: "POST", path });
  if (caller.deviceId !== id) return forbidden("not authorized");
  const b = body as { request?: Partial<RolloverKeyAttestationRequest>; signature?: unknown } | undefined;
  const r = b?.request;
  if (!r || typeof r !== "object" || typeof b?.signature !== "string" || !/^[0-9a-f]{128}$/.test(b.signature)) {
    return malformed("request and a 64-byte hex signature are required");
  }
  const request: RolloverKeyAttestationRequest = {
    username: r.username as string,
    deviceId: r.deviceId as string,
    keyPubHex: r.keyPubHex as string,
    issuedAt: r.issuedAt as number,
  };
  try {
    canonicalRolloverKeyAttestationRequest(request);
  } catch (e) {
    return malformed((e as Error).message);
  }
  if (request.username.toLowerCase() !== u || request.deviceId !== id) return malformed("request names another account or device");
  if (!isAcceptableEd25519PublicKey(request.keyPubHex)) {
    return { status: 400, body: { error: "keyPubHex is not a usable Ed25519 public key", code: "bad-public-key" } };
  }
  if (Math.abs(now - request.issuedAt) > SKEW_MS) return forbidden("stale request");
  if (!verifyRolloverKeyAttestationRequest(request, hexToBytes(b.signature), hexToBytes(caller.signerPubHex))) {
    return forbidden("invalid signature");
  }
  const user = await deps.usernames.get(u);
  if (!user) return notFound("username not registered");
  if ((user.keyEpoch ?? 0) < 1) {
    return { status: 409, body: { error: "This account's key was never changed, so there is nothing to move.", code: "no-key-change" } };
  }
  const attestation = signAccountKeyAttestation(
    { keyKind: "rollover", keyPubHex: request.keyPubHex, issuedAt: now, expiresAt: now + ROLLOVER_KEY_ATTESTATION_TTL_MS },
    deps.ca.keypair,
  );
  const gateResp = evaluateCaGate(deps.caGate, "AccountKeyAttestation", u, now, () =>
    verifyCaSignedAccountKeyAttestation(attestation, deps.caGate!.caTrustChain, now),
  );
  if (gateResp) return gateResp;
  return ok({ attestation }, { "cache-control": "private, no-store" });
}
