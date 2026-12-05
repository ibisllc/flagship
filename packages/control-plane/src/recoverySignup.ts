/**
 * Account creation from the recovery surface (pq-suites.md §28.3, §32.1, §32.5; owner decision D1; Q01 P12).
 *
 *   POST /api/recovery/signup
 *   { username, hops: [genesis, change], recovery: { passkeyCredentialId, passkeyAttestationObject, blob, umkSeal } }
 *
 * The recovery surface (`recovery.<apex>`) makes the UMK and SRK, the founder's person with that person's recovery
 * authority and escrow KEM key, and its own key-surface admin credential; signs the genesis (key-surface credential +
 * recovery authority), enrols the app origin's browser credential in a `change` hop (the key-surface credential),
 * writes the founder's record v4 and seals UMK ‖ SRK to the founder's escrow KEM key (§32.1 R2). The genesis names the
 * record's digest (`people[0].recovery.escrowDigest = SHA-256(blob)`); the record names the empty state it was written
 * against (the §32.1 anchor fix). R2: no checkpoint; the answer carries the head receipt (`null` until P46 signs one).
 * `.com` verifies the two hops, claims the name (offered to this browser within the hour), binds the
 * random accountId to it, stores the chain and the escrow. It never sees the UMK, the PRF output or any seed.
 *
 * The route is narrow on purpose: the genesis holds exactly the key-surface admin credential and no server, and the
 * change adds exactly one browser credential. Retrying the same body finishes a signup a lost answer interrupted.
 */
import { escrowSealRecipient, recoveryBlobShapeOk, recoveryEscrowDigest, recoveryRecipientKeyId, verifyHop, voiciNameProblem } from "@flagship/protocol";
import type { AuthState } from "@flagship/protocol";
import type { OrgStorage, RecoveryRecordV4Storage, UsernameOfferStorage, UsernameStorage } from "@flagship/storage";
import { sha256 } from "@noble/hashes/sha256";
import { handlePostAuthState, storeGenesis, type AuthStateServiceDeps } from "./authStateService.js";
import { isReservedName } from "./labels.js";
import type { PasskeyPolicy } from "./passkeyAssertion.js";
import { conflict, forbidden, ok, type HandlerResponseWithHeaders } from "./types.js";
import { USERNAME_TAKEN, orgHoldsName } from "./usernameClaim.js";
import { passkeyFromAttestation } from "./webauthnRecovery.js";

export interface RecoverySignupDeps {
  usernames: UsernameStorage;
  offers?: UsernameOfferStorage;
  offerTtlMs?: number;
  orgs?: OrgStorage;
  authState: AuthStateServiceDeps;
  records: RecoveryRecordV4Storage;
  passkeyPolicy: PasskeyPolicy;
}

const NO_STORE = { "cache-control": "private, no-store" } as const;
const PASSKEY_ID = /^(?:[0-9a-f]{2}){16,255}$/;
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const refuse = (status: number, code: string, got?: string): HandlerResponseWithHeaders => ({
  status,
  body: got === undefined ? { error: code, code } : { error: code, code, got },
  headers: { ...NO_STORE },
});
const SIGNATURE_CODES = new Set(["signature-missing", "bad-signature", "mixed-credential", "signer-unknown", "permission-denied", "auth-state-signers"]);
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);

/**
 * A Q01 account has no account key (IRK): its name row carries an unsignable marker instead, unique per account so
 * the registry's "same key re-claims" rule only lets the same account retry. It is a SHA-256 output, not a key anyone
 * holds, so every legacy IRK check fails closed for it.
 */
export function noAccountKeyMarker(accountId: string): string {
  return toHex(sha256(new TextEncoder().encode(`flagship/no-account-key/v1|${accountId}`)));
}

function signupShapeOk(genesis: AuthState, head: AuthState): boolean {
  const g = genesis.body.credentials;
  if (genesis.body.servers.length !== 0 || g.length !== 1 || g[0]!.kind !== "key-surface" || !g[0]!.permissions.includes("admin")) return false;
  if (head.body.transition !== "change" || head.body.servers.length !== 0 || head.body.credentials.length !== 2) return false;
  // The founder's person and its factor set are the genesis's own; the change only adds the browser (R2 people).
  if (JSON.stringify(head.body.people) !== JSON.stringify(genesis.body.people)) return false;
  const founder = genesis.body.people.find((p) => p.id === g[0]!.person);
  if (genesis.body.people.length !== 1 || !founder?.recovery || founder.level !== "admin") return false;
  const kept = head.body.credentials.find((c) => c.id === g[0]!.id);
  const added = head.body.credentials.find((c) => c.id !== g[0]!.id);
  return !!kept && JSON.stringify(kept) === JSON.stringify(g[0]) && added?.kind === "browser";
}

export async function handleRecoverySignup(deps: RecoverySignupDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.authState.now ?? (() => Date.now()))();
  const gym = deps.authState.gym === true;
  if (!isObj(body) || typeof body.username !== "string" || !Array.isArray(body.hops) || body.hops.length !== 2 ||
      !isObj(body.recovery) || body.checkpoint !== undefined) {
    return refuse(400, "bad-encoding");
  }
  const problem = voiciNameProblem(body.username);
  if (problem) return { status: 400, body: { error: "not a valid username", code: "invalid", problem }, headers: { ...NO_STORE } };
  const username = body.username.toLowerCase();
  if (isReservedName(username) || (await orgHoldsName(deps.orgs, username))) return { ...USERNAME_TAKEN, headers: { ...NO_STORE } };

  const g = verifyHop(null, body.hops[0], undefined, now, { gym });
  if (!g.ok) return refuse(SIGNATURE_CODES.has(g.code) ? 403 : 400, g.code, g.got);
  const records = new Map(g.state.records);
  const h = verifyHop(g.state, body.hops[1], records, now, { gym });
  if (!h.ok) return refuse(SIGNATURE_CODES.has(h.code) ? 403 : 400, h.code, h.got);
  if (!signupShapeOk(g.state, h.state)) return refuse(400, "signup-shape");
  const accountId = g.state.body.accountId;

  const r = body.recovery;
  if (Object.keys(r).sort().join(",") !== "blob,passkeyAttestationObject,passkeyCredentialId,umkSeal" ||
      typeof r.passkeyCredentialId !== "string" || !PASSKEY_ID.test(r.passkeyCredentialId) || !recoveryBlobShapeOk(r.blob)) {
    return refuse(400, "bad-encoding");
  }
  // §32.1: the genesis names this blob's digest, and the UMK seal is to the founder's escrow KEM key.
  const founder = g.state.body.people.find((p) => p.id === g.state.body.credentials[0]!.person)!;
  if (recoveryEscrowDigest(r.blob) !== founder.recovery!.escrowDigest) return refuse(400, "recovery-mismatch");
  if (escrowSealRecipient(r.umkSeal) !== founder.recovery!.escrowKemKeyId) return refuse(400, "recovery-mismatch");
  const passkey = await passkeyFromAttestation(r.passkeyAttestationObject, r.passkeyCredentialId, deps.passkeyPolicy);
  if ("response" in passkey) return { ...passkey.response, headers: { ...NO_STORE } };
  const recipientKeyId = recoveryRecipientKeyId(Uint8Array.from(r.passkeyCredentialId.match(/../g)!, (x) => parseInt(x, 16)));

  // The name: offered to some browser within the hour (the suggestion list), unless this account already holds it.
  const marker = noAccountKeyMarker(accountId);
  const existing = await deps.usernames.get(username);
  if (existing && existing.irkPubHex !== marker) return { ...USERNAME_TAKEN, headers: { ...NO_STORE } };
  if (!existing && deps.offers && !(await deps.offers.isOffered(username, now - (deps.offerTtlMs ?? 60 * 60_000)))) {
    return forbidden("that name isn't available — pick one of the suggested handles");
  }
  const bound = await deps.authState.store.accountIdFor(username);
  if (bound !== undefined && bound !== accountId) return { ...USERNAME_TAKEN, headers: { ...NO_STORE } };
  if (!existing) {
    const claimed = await deps.usernames.put({
      username,
      irkPubHex: marker,
      claimedAt: now,
      lastActive: now,
      isDemo: false,
      accountType: "single",
      recoveryWipePolicy: "graceful",
    });
    if (!claimed.ok) return { ...USERNAME_TAKEN, headers: { ...NO_STORE } };
  }

  if (bound === undefined) {
    const stored = await storeGenesis(deps.authState, username, body.hops[0]);
    if (!stored.ok) return conflict(stored.code.replaceAll("-", " "));
  } else if ((await deps.authState.store.stateAt(accountId, 1))?.stateHash !== g.state.stateHash) {
    return conflict("auth state differs");
  }
  const head = await deps.authState.store.head(accountId);
  if (head?.version !== 2) {
    const posted = await handlePostAuthState(deps.authState, accountId, { hops: [body.hops[1]] });
    if (posted.status !== 200) return posted;
  } else if (head.stateHash !== h.state.stateHash) {
    return conflict("auth state differs");
  }

  const held = await deps.records.active(accountId, founder.id);
  if (held) {
    if (held.blob !== r.blob || held.passkeyCredentialId !== r.passkeyCredentialId || held.umkSeal !== r.umkSeal) return conflict("recovery record differs");
  } else {
    await deps.records.stage({
      accountId,
      personId: founder.id,
      escrowDigest: founder.recovery!.escrowDigest,
      state: "staged",
      recipientKeyId,
      passkeyCredentialId: r.passkeyCredentialId,
      passkeyCoseHex: passkey.passkey.coseHex,
      passkeyAlg: passkey.passkey.alg,
      blob: r.blob,
      umkSeal: r.umkSeal as string,
      umkEpoch: g.state.body.umkEpoch,
      createdAt: now,
      updatedAt: now,
    });
    await deps.records.activate(accountId, founder.id, founder.recovery!.escrowDigest, now);
  }
  if (deps.offers) await deps.offers.consume(username);
  const added = h.state.body.credentials.find((c) => c.kind === "browser")!;
  return ok(
    // `receipt`: INTERIM until P46 signs head receipts (§26.7); the surface treats its own just-published head as fresh.
    { ok: true, username, accountId, personId: founder.id, version: h.state.body.version, stateHash: h.state.stateHash, credId: added.id, recordHash: added.recordHash, receipt: null },
    { ...NO_STORE },
  );
}

/**
 * For `.com`'s rp3 (§32.2 R2): person P's active recovery passkey and whether P's download needs the code; undefined
 * when P has no active record (factors retired, passkey deleted). INTERIM until P25: the code flag is the account's
 * (R2 makes TOTP per person).
 */
export async function grantRecipientV4(
  records: RecoveryRecordV4Storage,
  totpRequired: (accountId: string) => Promise<boolean>,
  accountId: string,
  personId: string,
): Promise<{ recipientKeyId: string; totpRequired: boolean } | undefined> {
  const row = await records.active(accountId, personId);
  return row ? { recipientKeyId: row.recipientKeyId, totpRequired: await totpRequired(accountId) } : undefined;
}
