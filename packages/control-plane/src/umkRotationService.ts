/**
 * `.com`'s side of a UMK rotation and of later secret deliveries (pq-suites.md §33.1-§33.3 R2; Q01 P27 and the P28
 * follow-ups). Nothing `.com` keeps here is authority: the hop, the seals and the deliveries are signed by a credential of
 * the account (and the seals are opened only with a person's factors), and each device re-verifies what it fetches
 * against its own chain. `.com` checks enough that nothing it stages could block a recovery:
 *
 * - **Stage** (`POST …/umk-rotation`): the `umk-rotate` hop verifies on `.com`'s head; there is exactly one UMK seal per
 *   admin person with factors, each naming that person's escrow KEM key; and exactly one delivery per other UMK holder of
 *   the new state, each signed by the hop's credential signer. One rotation is staged at a time.
 * - **Commit** (`POST …/auth-state` with the hop): `authStateService` refuses a `umk-rotate` nobody staged
 *   (`409 umk-rotation-not-staged`) and commits the head, the seals (each active recovery row takes the new seal and
 *   epoch) and the rotation in one transaction.
 * - **Deliveries** (`GET …/deliveries?cred=`, read token): a credential's grant deliveries and its UMK deliveries of
 *   committed rotations. **Grant deposits** (`POST …/deliveries`): the approver's signature over a state its own hop
 *   produced, for a credential that state names.
 * - **Done** (`POST …/umk-rotation/<migrationId>/done`): an admin credential's signed statement that every server and
 *   archive finished (§33.2 step 7); `.com` drops the deliveries (the old UMK inside them).
 */
import {
  TAG_GRANT_DELIVERY,
  escrowSealRecipient,
  grantDeliveryStatement,
  enrolSecretsDigest,
  parseHop,
  parseUmkDelivery,
  umkDeliveryStatement,
  umkHolders,
  verifyCredentialSignature,
  verifyHop,
  TAG_UMK_DELIVERY,
  type AuthHop,
  type UmkDelivery,
} from "@flagship/protocol";
import type { UmkRotationStorage } from "@flagship/storage";
import { loadAuthHead, loadStateOf, type AuthStateServiceDeps } from "./authStateService.js";
import type { HandlerResponseWithHeaders } from "./types.js";

export const TAG_UMK_ROTATION_DONE = "flagship/umk-rotation-done/v1";
const NO_STORE = { "cache-control": "private, no-store" } as const;
const ID16 = /^[0-9a-f]{32}$/;
const ID32 = /^[0-9a-f]{64}$/;
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const refuse = (status: number, code: string): HandlerResponseWithHeaders => ({ status, body: { error: code, code }, headers: { ...NO_STORE } });
const okBody = (body: Record<string, unknown>): HandlerResponseWithHeaders => ({ status: 200, body: { ok: true, ...body }, headers: { ...NO_STORE } });
const enc = new TextEncoder();
const nowOf = (deps: { now?: () => number }): number => (deps.now ?? (() => Date.now()))();

export type UmkServiceDeps = AuthStateServiceDeps & { umk: UmkRotationStorage };

/** The rotation's seal list for `hop`'s new state, or null when it is not exactly one valid seal per admin person with factors. */
function checkSeals(hop: AuthHop, seals: unknown): { personId: string; umkSeal: string }[] | null {
  if (!Array.isArray(seals) || seals.length > 64) return null;
  const want = new Map(hop.body.people.filter((p) => p.level === "admin" && p.recovery).map((p) => [p.id, p.recovery!.escrowKemKeyId]));
  const out: { personId: string; umkSeal: string }[] = [];
  for (const s of seals) {
    if (!isObj(s) || Object.keys(s).sort().join() !== "personId,umkSeal" || typeof s.personId !== "string" || typeof s.umkSeal !== "string") return null;
    const key = want.get(s.personId);
    if (!key || escrowSealRecipient(s.umkSeal) !== key || out.some((x) => x.personId === s.personId)) return null;
    out.push({ personId: s.personId, umkSeal: s.umkSeal });
  }
  return out.length === want.size ? out : null;
}

/** `POST /api/accounts/:id/umk-rotation` (§33.2 step 1). */
export async function handleStageUmkRotation(deps: UmkServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!isObj(body) || Object.keys(body).sort().join() !== "compromise,deliveries,hop,umkSeals" || typeof body.compromise !== "boolean") return refuse(400, "bad-encoding");
  const now = nowOf(deps);
  const parsed = parseHop(body.hop, { gym: deps.gym === true });
  if (!parsed.ok) return refuse(400, parsed.code);
  const hop = parsed.hop;
  if (hop.body.transition !== "umk-rotate") return refuse(400, "bad-encoding");
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return refuse(404, "auth-state-unknown");
  if (hop.body.version !== head.body.version + 1 || hop.body.prevHash !== head.stateHash) return refuse(409, "auth-state-conflict");
  const v = verifyHop(head, body.hop, head.records, now, { gym: deps.gym === true });
  if (!v.ok) return refuse(v.code === "auth-state-signers" || v.code === "signer-unknown" ? 403 : 400, v.code);
  const seals = checkSeals(hop, body.umkSeals);
  if (!seals) return refuse(400, "umk-seals");
  const initiator = hop.sigs.find((s) => s.role === "credential")!.cred!;
  const signerEntry = head.body.credentials.find((c) => c.id === initiator)!;
  const signer = head.records.get(signerEntry.recordHash)!;
  if (!Array.isArray(body.deliveries)) return refuse(400, "bad-encoding");
  const holders = umkHolders(hop.body, initiator);
  const deliveries: UmkDelivery[] = [];
  let migrationId: string | null = null;
  for (const raw of body.deliveries) {
    let d: UmkDelivery;
    try {
      d = parseUmkDelivery(raw);
    } catch {
      return refuse(400, "bad-encoding");
    }
    migrationId ??= d.migrationId;
    if (d.accountId !== accountId || d.migrationId !== migrationId || d.initiator !== initiator || d.fromEpoch !== head.body.umkEpoch || d.toEpoch !== hop.body.umkEpoch) {
      return refuse(400, "delivery-mismatch");
    }
    if (verifyCredentialSignature({ edPub: signer.edPub, mldsaPub: signer.mldsaPub }, TAG_UMK_DELIVERY, enc.encode(umkDeliveryStatement(d)), d.sig) !== "ok") {
      return refuse(400, "delivery-mismatch");
    }
    deliveries.push(d);
  }
  const got = deliveries.map((d) => d.credId).sort();
  if (got.length !== holders.length || got.some((c, i) => c !== holders[i])) return refuse(400, "delivery-mismatch");
  // A rotation with no other holder still needs an id: the hop's own hash names it.
  const id = migrationId ?? v.state.stateHash.slice(0, 32);
  await deps.umk.stage({
    accountId,
    migrationId: id,
    fromEpoch: head.body.umkEpoch,
    toEpoch: hop.body.umkEpoch,
    stateHash: v.state.stateHash,
    compromise: body.compromise,
    state: "staged",
    initiator,
    sealsJson: JSON.stringify(seals),
    deliveriesJson: JSON.stringify(deliveries),
    createdAt: now,
    updatedAt: now,
  });
  return okBody({ migrationId: id, stateHash: v.state.stateHash });
}

/**
 * What `authStateService` adds to the commit of a `umk-rotate` hop: the staged rotation for exactly this head, or null
 * (`409 umk-rotation-not-staged`).
 */
export async function umkCommitFor(umk: UmkRotationStorage | undefined, accountId: string, hopStateHash: string, toEpoch: number, at: number) {
  if (!umk) return null;
  const r = await umk.stagedFor(accountId, hopStateHash);
  if (!r || r.toEpoch !== toEpoch) return null;
  return { migrationId: r.migrationId, stateHash: r.stateHash, toEpoch, seals: JSON.parse(r.sealsJson) as { personId: string; umkSeal: string }[], at };
}

/** `GET /api/accounts/:id/deliveries?cred=<credId>` (read token): what is waiting for one credential. */
export async function handleGetDeliveries(deps: UmkServiceDeps, accountId: string, credId: string | null): Promise<HandlerResponseWithHeaders> {
  if (!credId || !ID32.test(credId)) return refuse(400, "bad-encoding");
  const [grants, rotations] = await Promise.all([deps.umk.grants(accountId, credId), deps.umk.committed(accountId)]);
  const umk: unknown[] = [];
  const migrations: unknown[] = [];
  for (const r of rotations) {
    migrations.push({ migrationId: r.migrationId, fromEpoch: r.fromEpoch, toEpoch: r.toEpoch, compromise: r.compromise, initiator: r.initiator });
    for (const d of JSON.parse(r.deliveriesJson) as UmkDelivery[]) if (d.credId === credId) umk.push(d);
  }
  return okBody({ grants: grants.map((g) => JSON.parse(g.bodyJson)), umk, migrations });
}

/** `POST /api/accounts/:id/deliveries`: a grant delivery after a widening or a rotation (§33.1). */
export async function handlePostGrantDelivery(deps: UmkServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!isObj(body) || body.t !== "grant-delivery" || body.v !== 1) return refuse(400, "bad-encoding");
  const keys = ["v", "t", "accountId", "credId", "version", "stateHash", "approver", "secrets", "delivery"];
  if (Object.keys(body).sort().join() !== [...keys].sort().join()) return refuse(400, "bad-encoding");
  const { credId, version, approver, secrets, delivery } = body as Record<string, unknown>;
  if (body.accountId !== accountId || typeof credId !== "string" || !ID32.test(credId) || typeof approver !== "string" || !ID32.test(approver)) return refuse(400, "bad-encoding");
  if (!Number.isSafeInteger(version) || (version as number) < 2 || !Array.isArray(secrets) || secrets.length === 0 || secrets.length > 8 || !isObj(delivery)) return refuse(400, "bad-encoding");
  const head = await deps.store.head(accountId);
  if (!head || (version as number) > head.version) return refuse(409, "auth-state-unknown");
  const recs = await deps.store.records(accountId);
  let at, before;
  try {
    at = await loadStateOf(deps.store, accountId, version as number, recs);
    before = await loadStateOf(deps.store, accountId, (version as number) - 1, recs);
  } catch {
    return refuse(409, "auth-state-unknown");
  }
  if (at.stateHash !== body.stateHash || !at.body.credentials.some((c) => c.id === credId)) return refuse(400, "delivery-mismatch");
  const row = await deps.store.stateAt(accountId, version as number);
  const hop = row ? (JSON.parse(row.hopJson) as Partial<AuthHop>) : null;
  const signer = hop?.sigs?.find((s) => s.role === "credential")?.cred;
  const se = signer === approver ? before.body.credentials.find((c) => c.id === signer) : undefined;
  const rec = se ? before.records.get(se.recordHash) : undefined;
  if (!se || !rec || !se.permissions.includes("admin")) return refuse(400, "delivery-mismatch");
  const statement = grantDeliveryStatement({ accountId, credId, version: version as number, stateHash: at.stateHash, secretsDigest: enrolSecretsDigest(secrets as { name: string; seal: string }[]) });
  if (verifyCredentialSignature({ edPub: rec.edPub, mldsaPub: rec.mldsaPub }, TAG_GRANT_DELIVERY, enc.encode(statement), delivery) !== "ok") return refuse(400, "delivery-mismatch");
  await deps.umk.putGrant({ accountId, credId, version: version as number, bodyJson: JSON.stringify(body), createdAt: nowOf(deps) });
  return okBody({});
}

/** `flagship/umk-rotation-done/v1|<accountId>|<migrationId>`, signed by an admin credential of the head. */
export function umkRotationDoneStatement(accountId: string, migrationId: string): string {
  return [TAG_UMK_ROTATION_DONE, accountId, migrationId].join("|");
}

/** `POST /api/accounts/:id/umk-rotation/<migrationId>/done` { sig } (§33.2 step 7). */
export async function handleUmkRotationDone(deps: UmkServiceDeps, accountId: string, migrationId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  if (!ID16.test(migrationId) || !isObj(body) || !isObj(body.sig) || typeof body.sig.cred !== "string") return refuse(400, "bad-encoding");
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return refuse(404, "auth-state-unknown");
  const sig = body.sig as { cred: string };
  const e = head.body.credentials.find((c) => c.id === sig.cred);
  const rec = e ? head.records.get(e.recordHash) : undefined;
  if (!e || !rec || !e.permissions.includes("admin")) return refuse(403, "permission-denied");
  if (verifyCredentialSignature({ edPub: rec.edPub, mldsaPub: rec.mldsaPub }, TAG_UMK_ROTATION_DONE, enc.encode(umkRotationDoneStatement(accountId, migrationId)), body.sig) !== "ok") {
    return refuse(403, "bad-signature");
  }
  const done = await deps.umk.markDone(accountId, migrationId, nowOf(deps));
  return done ? okBody({}) : refuse(409, "umk-rotation-not-committed");
}
