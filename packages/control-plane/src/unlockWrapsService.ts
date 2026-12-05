/**
 * `.com`'s disk-unlock wraps (pq-suites.md §30.2; q01-plan-v2 P17), on the `unlock_wraps` table P04 made.
 *
 *  - `POST /api/server/:serverId/unlock-wraps`: a box's whole set of wraps, signed with its STK
 *    (`flagship/unlock-wraps-deposit/v1`). `.com` checks the signature under the STK the account's head names for that
 *    server, that the deposit is for `.com`'s own head version, that its wraps go exactly to the head's unlock holders
 *    for that server, and that it does not go back (an older version, or an older generation at the same version).
 *    The set replaces every wrap held for the server, so a revoked credential's wrap is gone with it.
 *  - `POST /api/accounts/:id/unlock-wrap`: a credential's own wrap for one server, for a `com.unlock-wraps-read`
 *    command (`unlock:<server>`, §29.5). `.com` serves only the signer's own row.
 */
import { holderKey, unlockHolders, verifyUnlockWrapsDeposit, UnlockWrapError, hexToBytes, type UnlockWrapsDepositBody } from "@flagship/protocol";
import type { AuthStateStorage } from "@flagship/storage";
import { comAccountCommandState, loadAuthHead, type AuthStateServiceDeps } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

const NO_STORE = { "cache-control": "private, no-store" } as const;
const SERVER_ID_RE = /^[0-9a-f]{64}$/;

function refuse(code: string, got?: string): HandlerResponseWithHeaders {
  const status =
    code === "auth-state-unknown" || code === "not-found"
      ? 404
      : code === "auth-state-rollback" || code === "auth-state-stale-deposit"
        ? 409
        : code === "bad-signature" || code === "permission-denied" || code === "signer-unknown" || code === "wrong-server" || code === "auth-state-stale"
          ? 403
          : 400;
  return { status, body: got === undefined ? { error: code, code } : { error: code, code, got }, headers: { ...NO_STORE } };
}

export interface UnlockWrapsDeps {
  store: AuthStateStorage;
  now?: () => number;
}

export async function handlePostUnlockWraps(deps: UnlockWrapsDeps, serverId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  if (!SERVER_ID_RE.test(serverId)) return refuse("bad-encoding", "serverId");
  const now = (deps.now ?? Date.now)();
  const accountId = (input as { body?: { accountId?: unknown } } | null)?.body?.accountId;
  if (typeof accountId !== "string" || !/^[0-9a-f]{32}$/.test(accountId)) return refuse("bad-encoding", "accountId");
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return refuse("auth-state-unknown");
  const server = head.body.servers.find((s) => s.serverId === serverId);
  if (!server) return refuse("wrong-server");
  let body: UnlockWrapsDepositBody;
  try {
    body = verifyUnlockWrapsDeposit(input, hexToBytes(server.stkEd + server.stkMldsa), serverId);
  } catch (e) {
    if (e instanceof UnlockWrapError) return refuse(e.code);
    throw e;
  }
  // The box deposits for the head it fetched from here: a higher version is one .com never accepted, a lower one is
  // a box behind (it deposits again after its next sync).
  if (body.authVersion > head.body.version) return refuse("auth-state-unknown");
  if (body.authVersion < head.body.version) return refuse("auth-state-stale-deposit");
  const holders = unlockHolders(head, serverId, now).map(holderKey).sort();
  const got = body.wraps
    .map((w) => {
      const c = head.body.credentials.find((x) => x.id === w.credId);
      return c ? holderKey({ id: c.id, recordHash: c.recordHash }) : `${w.credId}:?`;
    })
    .sort();
  if (holders.length !== got.length || holders.some((h, i) => h !== got[i])) return refuse("permission-denied", "the wraps do not match the unlock holders of the head");
  const prev = await deps.store.unlockWrapHead(serverId);
  if (prev && (prev.authVersion > body.authVersion || (prev.authVersion === body.authVersion && prev.shareGen > body.shareGen))) return refuse("auth-state-rollback");
  await deps.store.replaceUnlockWraps(
    serverId,
    body.wraps.map((w) => ({ serverId, credId: w.credId, accountId, authVersion: body.authVersion, shareGen: body.shareGen, wrapJson: JSON.stringify(w), updatedAt: now })),
  );
  return ok({ ok: true, stored: body.wraps.length, shareGen: body.shareGen, authVersion: body.authVersion }, { ...NO_STORE });
}

export async function handleReadUnlockWrap(deps: AuthStateServiceDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const state = await comAccountCommandState(deps, accountId);
  const r = await submitComCommand({ store: deps.replay, now: () => now }, state, input, async (cmd) => {
    if (cmd.op !== "com.unlock-wraps-read") throw new Error("not an unlock-wraps-read command");
    const server = (cmd.payload as { server: string }).server;
    const row = await deps.store.unlockWrap(server, cmd.signer);
    return row && row.accountId === accountId ? { wrap: JSON.parse(row.wrapJson) as unknown } : { wrap: null };
  });
  if (!r.ok) return refuse(r.code, r.got);
  if (r.op !== "com.unlock-wraps-read") return refuse("unsupported-version", r.op);
  const wrap = (r.outcome as { wrap: unknown }).wrap;
  if (!wrap) return refuse("not-found");
  return ok({ wrap }, { ...NO_STORE });
}
