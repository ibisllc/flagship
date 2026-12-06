/**
 * `.com`'s side of the per-person recovery records v4 (pq-suites.md §32.1 R2, §32.5, §32.7; Q01 P12R).
 *
 * - **Staged beside the hop.** A record arrives with the hop (or recovery proposal) that names its `escrowDigest`:
 *   `POST …/auth-state { hops, recovery: [item] }`. It is staged only once that hop verified, and becomes the person's
 *   active record when the hop is the head (`syncEscrow`); a hop naming a digest `.com` does not hold is refused
 *   (`recovery-record-missing`), so no state names a record nobody can download.
 * - **Retired with the factors.** A hop (or a cancel's retire hop) that removes a person's factor set, or the person,
 *   drops every record of that person: a cancel deletes the initiating passkey (§32.3).
 * - **The gated download** (`handleEscrowChallenge`, `handleEscrowFetch`): the person's own recovery passkey signs a
 *   fresh `.com` challenge (RP ID `recovery.<apex>`, exact origins, UP), plus a current code when TOTP is on; `.com`
 *   returns that person's blob, UMK seal and a fresh single-use factor grant `rp3` (§32.2 R2, §32.7 step 3). INTERIM
 *   until P25: the code check is the account's (R2 makes it per person) and the grant shares the challenge secret.
 */
import { escrowSealRecipient, recoveryBlobShapeOk, recoveryEscrowDigest, recoveryRecipientKeyId } from "@flagship/protocol";
import type { AuthRecoverySet, AuthStateBody, RecoveryDelta } from "@flagship/protocol";
import type { RecoveryRecordV4Row, RecoveryRecordV4Storage, WebauthnRecoveryStorage } from "@flagship/storage";
import { challengeNonce, checkRecoveryChallenge, issueRecoveryChallenge, verifyPasskeyAssertion, type PasskeyPolicy } from "./passkeyAssertion.js";
import type { HandlerResponseWithHeaders } from "./types.js";
import { mintRecoveryProof } from "./recoveryProofV3.js";
import { recordVerifyAttempt, validateTotpCode } from "./totp.js";
import { passkeyFromAttestation } from "./recoveryPasskey.js";

export interface RecoveryEscrowDeps {
  records: RecoveryRecordV4Storage;
  passkeyPolicy: PasskeyPolicy;
}

/** One staged record in a request body (§32.1 R2). */
export interface EscrowItem {
  personId: string;
  passkeyCredentialId: string;
  passkeyAttestationObject: string;
  blob: string;
  umkSeal: string;
}

/** At most this many records ride one request (one per admin person a hop sets). */
export const ESCROW_ITEMS_MAX = 8;
const ID16 = /^[0-9a-f]{32}$/;
const PASSKEY_ID = /^(?:[0-9a-f]{2}){16,255}$/;
const NO_STORE = { "cache-control": "private, no-store" } as const;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const refuse = (status: number, code: string): HandlerResponseWithHeaders => ({ status, body: { error: code, code }, headers: { ...NO_STORE } });
const unhex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));

/** The request's `recovery` items, keyed `<personId>|<escrowDigest>`; null when malformed. */
export function parseEscrowItems(raw: unknown): Map<string, EscrowItem> | null {
  const out = new Map<string, EscrowItem>();
  if (raw === undefined) return out;
  if (!Array.isArray(raw) || raw.length > ESCROW_ITEMS_MAX) return null;
  for (const x of raw) {
    if (!isObj(x) || Object.keys(x).sort().join(",") !== "blob,passkeyAttestationObject,passkeyCredentialId,personId,umkSeal") return null;
    if (typeof x.personId !== "string" || !ID16.test(x.personId) || typeof x.passkeyCredentialId !== "string" || !PASSKEY_ID.test(x.passkeyCredentialId) ||
        typeof x.passkeyAttestationObject !== "string" || !recoveryBlobShapeOk(x.blob) || escrowSealRecipient(x.umkSeal) === null) {
      return null;
    }
    out.set(`${x.personId}|${recoveryEscrowDigest(x.blob)}`, x as unknown as EscrowItem);
  }
  return out;
}

/** The factor sets `next` gives a person that `prev` did not (new person, or another digest), by person id. */
export function changedRecoverySets(prev: AuthStateBody | null, next: AuthStateBody): Array<{ personId: string; set: AuthRecoverySet }> {
  const out: Array<{ personId: string; set: AuthRecoverySet }> = [];
  for (const p of next.people) {
    if (!p.recovery) continue;
    const before = prev?.people.find((q) => q.id === p.id)?.recovery;
    if (!before || before.escrowDigest !== p.recovery.escrowDigest || before.id !== p.recovery.id) out.push({ personId: p.id, set: p.recovery });
  }
  return out;
}

/** The persons whose factor set `next` drops (person removed or factors retired). */
export function retiredPersons(prev: AuthStateBody | null, next: AuthStateBody): string[] {
  if (!prev) return [];
  return prev.people.filter((p) => p.recovery && !next.people.find((q) => q.id === p.id)?.recovery).map((p) => p.id);
}

/**
 * Stages the item for `(personId, set)` (validated: digest, the seal's recipient = the set's escrow KEM key, the passkey
 * attestation at the recovery RP), unless `.com` already holds that digest. False when neither is the case.
 */
export async function stageFor(
  deps: RecoveryEscrowDeps,
  accountId: string,
  personId: string,
  set: AuthRecoverySet,
  umkEpoch: number,
  items: ReadonlyMap<string, EscrowItem>,
  now: number,
): Promise<boolean> {
  if (await deps.records.get(accountId, personId, set.escrowDigest)) return true;
  const item = items.get(`${personId}|${set.escrowDigest}`);
  if (!item || escrowSealRecipient(item.umkSeal) !== set.escrowKemKeyId) return false;
  const passkey = await passkeyFromAttestation(item.passkeyAttestationObject, item.passkeyCredentialId, deps.passkeyPolicy);
  if ("response" in passkey) return false;
  const row: RecoveryRecordV4Row = {
    accountId,
    personId,
    escrowDigest: set.escrowDigest,
    state: "staged",
    recipientKeyId: recoveryRecipientKeyId(unhex(item.passkeyCredentialId)),
    passkeyCredentialId: item.passkeyCredentialId,
    passkeyCoseHex: passkey.passkey.coseHex,
    passkeyAlg: passkey.passkey.alg,
    blob: item.blob,
    umkSeal: item.umkSeal,
    umkEpoch,
    previousUmkSeals: [],
    createdAt: now,
    updatedAt: now,
  };
  await deps.records.stage(row);
  return true;
}

/** Before a hop `prev → next` becomes the head: every factor set it introduces has a staged (or held) record. */
export async function stageForHop(
  deps: RecoveryEscrowDeps,
  accountId: string,
  prev: AuthStateBody | null,
  next: AuthStateBody,
  items: ReadonlyMap<string, EscrowItem>,
  now: number,
): Promise<boolean> {
  for (const { personId, set } of changedRecoverySets(prev, next)) {
    if (!(await stageFor(deps, accountId, personId, set, next.umkEpoch, items, now))) return false;
  }
  return true;
}

/** Before a recovery proposal is kept: a delta that gives the person new factors brings their staged record. */
export async function stageForDelta(
  deps: RecoveryEscrowDeps,
  accountId: string,
  base: AuthStateBody,
  delta: RecoveryDelta,
  items: ReadonlyMap<string, EscrowItem>,
  now: number,
): Promise<boolean> {
  if (!delta.recovery) return true;
  const before = base.people.find((p) => p.id === delta.person)?.recovery;
  if (before && before.escrowDigest === delta.recovery.escrowDigest && before.id === delta.recovery.id) return true;
  return await stageFor(deps, accountId, delta.person, delta.recovery, base.umkEpoch, items, now);
}

/** After a hop `prev → next` became the head: activate the records it names, drop those of retired factor sets. */
export async function syncEscrow(records: RecoveryRecordV4Storage, accountId: string, prev: AuthStateBody | null, next: AuthStateBody, now: number): Promise<void> {
  for (const personId of retiredPersons(prev, next)) await records.deletePerson(accountId, personId);
  for (const { personId, set } of changedRecoverySets(prev, next)) await records.activate(accountId, personId, set.escrowDigest, now);
}

// ── the gated download (§32.7 steps 1-3) ───────

const challengeKey = (accountId: string, personId: string) => `escrow-v4|${accountId}|${personId}`;

export interface EscrowDownloadDeps {
  records: RecoveryRecordV4Storage;
  passkeyPolicy: PasskeyPolicy;
  /** `.com`'s passkey challenge secret (`FLAGSHIP_RECOVERY_PROOF_SECRET`). */
  challengeSecret?: string;
  /** Spends a challenge once (the v3 table, shared). */
  challenges: Pick<WebauthnRecoveryStorage, "consumeChallenge">;
  /** The rp3 secret (§32.2, `FLAGSHIP_RECOVERY_GRANT_SECRET`, never the challenge's); unset ⇒ the download answers without a grant. */
  grantSecret?: string;
  /** The code check: the person's encrypted authenticator secret while it is on, and the KEK that opens it. */
  totp?: { secretFor: (accountId: string, personId: string) => Promise<string | undefined>; kekHex?: string };
  now?: () => number;
}

/**
 * `POST /api/recovery/accounts/:id/people/:pid/challenge` → `{ challenge, expiresAt }` for the person's passkey to sign.
 * Stateless, answered alike whether or not the person has a record.
 */
export async function handleEscrowChallenge(deps: Pick<EscrowDownloadDeps, "challengeSecret" | "now">, accountId: string, personId: string): Promise<HandlerResponseWithHeaders> {
  if (!ID16.test(accountId) || !ID16.test(personId)) return refuse(400, "bad-encoding");
  if (!deps.challengeSecret) return refuse(503, "passkey-unavailable");
  const now = (deps.now ?? (() => Date.now()))();
  return { status: 200, body: await issueRecoveryChallenge(deps.challengeSecret, challengeKey(accountId, personId), now), headers: { ...NO_STORE } };
}

/**
 * `POST /api/recovery/accounts/:id/people/:pid/fetch` with `{ passkey: { challenge, assertion }, totpCode? }`: the
 * person's active record, UMK seal and factor grant `rp3` for an assertion of that person's recovery passkey over a
 * fresh challenge, spent once (+ a current code while TOTP is on).
 */
export async function handleEscrowFetch(deps: EscrowDownloadDeps, accountId: string, personId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!ID16.test(accountId) || !ID16.test(personId)) return refuse(400, "bad-encoding");
  if (!deps.challengeSecret) return refuse(503, "passkey-unavailable");
  const now = (deps.now ?? (() => Date.now()))();
  const p = isObj(body) && isObj(body.passkey) ? body.passkey : null;
  if (!p || typeof p.challenge !== "string") return refuse(400, "bad-encoding");
  const row = await deps.records.active(accountId, personId);
  if (!row) return refuse(404, "recovery-retired");
  if (!(await checkRecoveryChallenge(deps.challengeSecret, challengeKey(accountId, personId), p.challenge, now))) return refuse(403, "passkey-challenge");
  const verdict = await verifyPasskeyAssertion({
    coseHex: row.passkeyCoseHex,
    credentialIdHex: row.passkeyCredentialId,
    assertion: p.assertion,
    challenge: p.challenge,
    policy: deps.passkeyPolicy,
  });
  if (!verdict.ok) return refuse(403, "passkey-invalid");
  // The code before the challenge is spent: a mistyped code costs a retry of the fetch, not another passkey sheet.
  const totpSecret = deps.totp ? await deps.totp.secretFor(accountId, personId) : undefined;
  if (totpSecret) {
    if (!deps.totp?.kekHex) return refuse(503, "recovery-totp-unavailable");
    const code = isObj(body) && typeof body.totpCode === "string" ? body.totpCode.replace(/\s+/g, "") : "";
    if (!/^[0-9]{6}$/.test(code)) return refuse(403, "recovery-totp-required");
    recordVerifyAttempt(`${accountId}|${personId}`, now);
    const check = await validateTotpCode({ code, totpSecretEncrypted: totpSecret, kekHex: deps.totp.kekHex, now });
    if (!check.valid || check.method !== "totp") return refuse(403, "recovery-totp-invalid");
  }
  const spent = challengeNonce(p.challenge);
  if (!spent || !(await deps.challenges.consumeChallenge(spent.nonceHex, spent.expiresAt, now))) return refuse(403, "passkey-challenge");
  return {
    status: 200,
    body: {
      accountId,
      personId,
      recipientKeyId: row.recipientKeyId,
      passkeyCredentialId: row.passkeyCredentialId,
      blob: row.blob,
      escrowDigest: row.escrowDigest,
      umkSeal: row.umkSeal,
      umkEpoch: row.umkEpoch,
      // §33.5: the recovering device tries `umkSeal` first, then these (newest first) while a UMK migration is open.
      previousUmkSeals: row.previousUmkSeals,
      ...(deps.grantSecret
        ? { rp3: await mintRecoveryProof(deps.grantSecret, accountId, personId, { recipientKeyId: row.recipientKeyId, totpRequired: !!totpSecret }, now) }
        : {}),
    },
    headers: { ...NO_STORE },
  };
}
