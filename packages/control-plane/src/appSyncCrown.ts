// `POST /api/app-sync/crown` (docs/app-sync-and-failover.md §10): live sync's write lease. A box that leads an app
// (holds its main name) asks for the crown at a term; `.com` grants it by one compare-and-set per account, app and
// term (`decideCrownClaim`), or answers with the crown it holds. Term 0 only asks. The request is the box's app-sync
// hello on the channel `crown`, signed with its server key as `.com`'s directory holds it. The answer is signed with
// the CA's hybrid key (caKeyPq.ts), so a box can check it and relay it to its peers; without that key `.com` grants
// nothing (`crown-issuer-unavailable`), and no box writes.
//
// An app with a direct name (`<slug>--<creator>.fshp.app`) syncs like any other; its name follows the crown
// (directAccess.ts). When the crown fails over, a server that isn't direct-capable is kept from it for a short window
// while a direct-capable sibling is alive (`direct-preferred`), so the direct link keeps working where it can.
import {
  APP_SYNC_CLAIM_MAX_SKEW_MS,
  APP_SYNC_CROWN_STALE_MS,
  GENESIS_DIGEST,
  TAG_APP_SYNC_CROWN_REQUEST,
  appSyncCrownRequestBytes,
  decideCrownClaim,
  parseAppSyncHello,
  parseServiceId,
  signAppSyncCrown,
  canonicalAppSyncCrown,
  type AppSyncCrown,
  type AppSyncCrownBody,
  type CaHybridSigner,
  type CrownRow,
} from "@flagship/protocol";
import type { PqTrustStorage, ServerStorage, SyncCrownRow, SyncCrownStorage } from "@flagship/storage";
import { DIRECT_PREFER_WINDOW_MS, type DirectCrownPreference } from "./directAccess.js";
import { gateBoxMessage, verifiedStoredStkBinding } from "./pqKeyBindings.js";
import type { HandlerResponseWithHeaders } from "./types.js";

export interface AppSyncCrownDeps {
  /** The CA's hybrid signer; null when `.com` has no ML-DSA seed or no ca-track statement for its key. */
  ca: CaHybridSigner | null;
  servers: Pick<ServerStorage, "get">;
  crowns: SyncCrownStorage;
  /** The direct-name preference on failover (directAccess.ts `directCrownPreference`). Absent: none. */
  direct?: Pick<DirectCrownPreference, "preferredOver">;
  /** Called after the crown moved to another server (or was first granted): the app's direct name follows it. */
  onCrownMoved?: (username: string, serviceId: string, holder: string) => Promise<void>;
  /**
   * The account's signed-policy `sync.apps` right (rightsResolver: its effective plan, or its org's Business), or null
   * when the policy can't be read. A new app's first crown counts against it; a running app's renewal or failover
   * never does. Absent: no limit here (the boxes' own check still applies).
   */
  syncApps?: (username: string, now: number) => Promise<number | "unlimited" | null>;
  /** The servers' STK bindings (D1 0111): a crown request is verified hybrid under the requesting server's. Absent:
   *  no request verifies (no crown without the box's ML-DSA key). */
  pqTrust?: Pick<PqTrustStorage, "forServer">;
  /** The host names a crown request may be addressed to (`.com`'s control apex). */
  hosts: readonly string[];
  now?: () => number;
  staleMs?: number;
}

export interface AppSyncCrownAnswer {
  granted: boolean;
  /** The crown `.com` holds for the app after this request (null: none yet). */
  crown: AppSyncCrown | null;
  /** Why a claim was not granted. `direct-preferred`: a direct-capable sibling takes it first; stand down a moment. */
  reason?: "stale-term" | "held" | "direct-preferred";
}

const refuse = (status: number, code: string, error: string): HandlerResponseWithHeaders => ({ status, body: { error, code } });

function fromHex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** An app counts as syncing while its crown was renewed within this long. */
export const APP_SYNC_ACTIVE_MS = 24 * 3_600_000;

// A renewal answers with the same crown again and again: one ML-DSA signature per crown body, kept per isolate.
const signedCrowns = new Map<string, AppSyncCrown>();

function signCrownCached(body: AppSyncCrownBody, ca: CaHybridSigner): AppSyncCrown {
  const key = `${ca.caPq.caKeyId}|${new TextDecoder().decode(canonicalAppSyncCrown(body))}`;
  const hit = signedCrowns.get(key);
  if (hit) return hit;
  const c = signAppSyncCrown(body, ca);
  if (signedCrowns.size >= 512) signedCrowns.clear();
  signedCrowns.set(key, c);
  return c;
}

export async function handleAppSyncCrown(deps: AppSyncCrownDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const ca = deps.ca;
  if (!ca) return refuse(503, "crown-issuer-unavailable", "Live sync can't be granted right now. Try again later.");
  const b = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
  const hello = b ? parseAppSyncHello(b.hello) : null;
  const pqSignature = b?.pqSignature;
  if (!hello || hello.channel !== "crown" || !pqSignature || typeof pqSignature !== "object") return refuse(400, "malformed", "That crown request can't be read.");
  if (!deps.hosts.map((h) => h.toLowerCase()).includes(hello.to.toLowerCase())) return refuse(403, "wrong-host", "That crown request is for another host.");
  if (Math.abs(now - hello.issuedAt) > APP_SYNC_CLAIM_MAX_SKEW_MS) return refuse(403, "stale", "That crown request is too old: check the server's clock.");
  const id = parseServiceId(hello.serviceId);
  if (!id) return refuse(400, "malformed", "That crown request names no app.");
  const server = await deps.servers.get(hello.from.toLowerCase());
  if (!server || server.revokedAt) return refuse(403, "unknown-server", "That server isn't registered.");
  // Hybrid only (0.5 runbook §11 B3): the STK's Ed25519 and its ML-DSA-65 half bound under it (0111), strict profile.
  const domain = server.serverDomain.toLowerCase();
  const stk = server.identityPubKeyHex.toLowerCase();
  const pq = deps.pqTrust ? await deps.pqTrust.forServer(domain).catch(() => null) : null;
  const binding = pq ? verifiedStoredStkBinding(pq.stkBinding, domain, stk, now) : null;
  if (!binding) return refuse(403, "crown-needs-hybrid", "This server has no quantum-safe key on record, so it can't write synced data yet.");
  let message: Uint8Array;
  try {
    message = appSyncCrownRequestBytes(hello);
  } catch {
    return refuse(400, "malformed", "That crown request can't be read.");
  }
  const refused = gateBoxMessage({
    message,
    purpose: TAG_APP_SYNC_CROWN_REQUEST,
    classicalSignatureHex: "",
    pqSignature,
    stkPubHex: stk,
    binding,
    policy: { scope: { kind: "installation", id: domain }, profile: "strict", rollout: "enforced", generation: 0, headDigest: GENESIS_DIGEST, enforcedEver: true },
  });
  if (refused) return refuse(403, "bad-signature", "That crown request isn't signed by the server.");
  const username = server.username.toLowerCase();
  const holder = server.serverDomain.toLowerCase();
  const sign = (r: SyncCrownRow | null): AppSyncCrown | null =>
    r ? signCrownCached({ username, serviceId: hello.serviceId, term: r.term, holder: r.holder, issuedAt: r.grantedAt }, ca) : null;
  const answer = (a: AppSyncCrownAnswer): HandlerResponseWithHeaders => ({ status: 200, body: a, headers: { "cache-control": "private, no-store" } });

  if (hello.term === 0) {
    const cur = await deps.crowns.get(username, hello.serviceId);
    return answer({ granted: !!cur && cur.holder === holder, crown: sign(cur) });
  }
  // A renewal counts from the time the box signed it, so a replayed request never keeps a crown alive longer.
  const at = Math.min(now, hello.issuedAt);
  // The plan's `sync.apps` right, enforced here where boxes can't change it: an app that isn't syncing now (no crown
  // renewed within a day) may start only while the account syncs fewer apps than its right. Running apps keep going.
  if (deps.syncApps) {
    const since = now - APP_SYNC_ACTIVE_MS;
    const cur = await deps.crowns.get(username, hello.serviceId);
    if (!cur || cur.confirmedAt < since) {
      const limit = await deps.syncApps(username, now);
      if (limit === null) return refuse(503, "rights-policy-unavailable", "Live sync can't start right now. Try again later.");
      const others = (await deps.crowns.listForUserSince(username, since)).filter((r) => r.serviceId !== hello.serviceId).length;
      if (limit !== "unlimited" && others >= limit) {
        return { status: 403, body: { error: "Live sync for another app isn't part of this plan.", code: "sync-plan-limit", limit, syncing: others } };
      }
    }
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    const cur = await deps.crowns.get(username, hello.serviceId);
    const curRow: CrownRow | null = cur ? { term: cur.term, holder: cur.holder, grantedAt: cur.grantedAt, confirmedAt: cur.confirmedAt } : null;
    const d = decideCrownClaim(curRow, { term: hello.term, holder, at }, now, deps.staleMs ?? APP_SYNC_CROWN_STALE_MS);
    if (d.kind === "refuse") return answer({ granted: false, crown: sign(cur), reason: d.reason });
    const staleMs = deps.staleMs ?? APP_SYNC_CROWN_STALE_MS;
    if (d.kind === "replace" && cur && cur.holder !== holder && deps.direct && now < cur.confirmedAt + staleMs + DIRECT_PREFER_WINDOW_MS) {
      const preferred = await deps.direct.preferredOver(username, hello.serviceId, holder, cur.holder, now).catch(() => null);
      if (preferred) return answer({ granted: false, crown: sign(cur), reason: "direct-preferred" });
    }
    const next: SyncCrownRow = { username, serviceId: hello.serviceId, ...d.row };
    const done =
      d.kind === "insert"
        ? await deps.crowns.insert(next)
        : d.kind === "renew"
          ? await deps.crowns.renew(username, hello.serviceId, d.row.term, holder, d.row.confirmedAt)
          : await deps.crowns.replace(cur!, next);
    if (done) {
      if (d.kind !== "renew" && (!cur || cur.holder !== holder) && deps.onCrownMoved) await deps.onCrownMoved(username, hello.serviceId, holder).catch(() => undefined);
      return answer({ granted: true, crown: sign(d.kind === "renew" ? { ...cur!, confirmedAt: d.row.confirmedAt } : next) });
    }
    // Another claim changed the row between the read and the write: decide again on what it left.
  }
  const cur = await deps.crowns.get(username, hello.serviceId);
  return answer({ granted: false, crown: sign(cur), reason: "held" });
}
