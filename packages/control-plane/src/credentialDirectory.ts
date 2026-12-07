/**
 * The account's display name, each credential's own device name and its push tokens in 0.5 (pq-suites.md §28.1.1,
 * §29.5 `com.profile-write`, `com.device-label`, `com.push-token`; Q01 P15). Each write is a credential command
 * through `.com`'s gate; the reads take the account read token. `.com` keeps ciphertext only: the name and labels are
 * sealed on a device under keys from the directory key, which `.com` never holds.
 */
import { labelDigest, profileDigest, pushTokenDigest, isLowerHex, type Command } from "@flagship/protocol";
import type { CredentialDirectoryStorage, PushTokenStorage } from "@flagship/storage";
import { comAccountCommandState, type AuthStateServiceDeps } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import { bytesToHex } from "./hex.js";
import { checkWebPushSubscription, webPushSubscriptionEndpoint, type PushEndpointPolicy } from "./pushEndpointGuard.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

const NO_STORE = { "cache-control": "private, no-store" } as const;
const MAX_CIPHERTEXT_HEX = 2 * 1024;
const MAX_LABEL_HEX = 2 * (12 + 256 + 16);
const MAX_PROVIDER_TOKEN = 4_096;
const ANDROID_PLATFORMS = new Set(["fcm", "unifiedpush"]);

export interface CredentialDirectoryDeps extends AuthStateServiceDeps {
  directory: CredentialDirectoryStorage;
  pushTokens: PushTokenStorage;
  pushEndpointPolicy?: PushEndpointPolicy;
  checkPushEndpointHost?: (url: URL) => Promise<boolean>;
}

function refuse(code: string, got?: string): HandlerResponseWithHeaders {
  const status =
    code === "auth-state-unknown" || code === "not-found"
      ? 404
      : code === "auth-state-stale" || code === "stale-revision"
        ? 409
        : code === "bad-signature" || code === "permission-denied" || code === "signer-unknown" || code === "signer-stale-state"
          ? 403
          : code === "nonce-store-failed"
            ? 503
            : 400;
  return { status, body: got === undefined ? { error: code, code } : { error: code, code, got }, headers: { ...NO_STORE } };
}

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** Runs `command` (one `op`) through the gate for `accountId`, `effect` once; the effect's `{ refuse }` is the reply. */
async function runOp(
  deps: CredentialDirectoryDeps,
  accountId: string,
  op: string,
  command: unknown,
  effect: (cmd: Command) => Promise<{ refuse?: string; body?: Record<string, unknown> }>,
): Promise<HandlerResponseWithHeaders> {
  if (!isObj(command) || command.op !== op) return refuse("unsupported-version", String(isObj(command) ? command.op : command));
  const now = (deps.now ?? Date.now)();
  const state = await comAccountCommandState(deps, accountId);
  const r = await submitComCommand({ store: deps.replay, now: () => now }, state, command, effect);
  if (!r.ok) return refuse(r.code, r.got);
  const out = (r.outcome ?? {}) as { refuse?: string; body?: Record<string, unknown> };
  if (out.refuse) return refuse(out.refuse);
  return ok({ ok: true, ...(out.body ?? {}), ...(r.alreadyDone ? { alreadyDone: true } : {}) }, { ...NO_STORE });
}

// ── display name ───────────────────────────────────────────────────────────

/** `POST /api/accounts/:id/profile` `{ command (com.profile-write), profile: { nonceHex, ciphertextHex } }`. */
export async function handlePostProfile(deps: CredentialDirectoryDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const body = isObj(input) ? input : {};
  const p = body.profile;
  if (!isObj(p) || !isLowerHex(p.nonceHex, 12) || !isLowerHex(p.ciphertextHex) || (p.ciphertextHex as string).length < 34 || (p.ciphertextHex as string).length > MAX_CIPHERTEXT_HEX) {
    return refuse("bad-encoding");
  }
  const nonceHex = p.nonceHex as string;
  const ciphertextHex = p.ciphertextHex as string;
  return runOp(deps, accountId, "com.profile-write", body.command, async (cmd) => {
    const pl = cmd.payload as { revision: number; keyVersion: number; profileDigest: string };
    if (pl.revision < 1 || pl.keyVersion < 1) return { refuse: "bad-encoding" };
    if (profileDigest(nonceHex, ciphertextHex) !== pl.profileDigest) return { refuse: "bad-encoding" };
    const now = (deps.now ?? Date.now)();
    const stored = await deps.directory.putProfile({ accountId, revision: pl.revision, keyVersion: pl.keyVersion, nonceHex, ciphertextHex, signerCred: cmd.signer, updatedAt: now });
    return stored ? { body: { revision: pl.revision } } : { refuse: "stale-revision" };
  });
}

/** `GET /api/accounts/:id/profile` (read token checked by the route): the sealed name, or `{ profile: null }`. */
export async function handleGetProfile(deps: Pick<CredentialDirectoryDeps, "directory">, accountId: string): Promise<HandlerResponseWithHeaders> {
  const row = await deps.directory.getProfile(accountId);
  return ok(
    { profile: row ? { accountId: row.accountId, revision: row.revision, keyVersion: row.keyVersion, nonceHex: row.nonceHex, ciphertextHex: row.ciphertextHex, updatedAt: row.updatedAt } : null },
    { ...NO_STORE },
  );
}

// ── device labels ──────────────────────────────────────────────────────────

/** `POST /api/accounts/:id/device-label` `{ command (com.device-label), label }`: the signer's own label only. */
export async function handlePostDeviceLabel(deps: CredentialDirectoryDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const body = isObj(input) ? input : {};
  const label = body.label;
  if (!isLowerHex(label) || label.length < 2 * 29 || label.length > MAX_LABEL_HEX) return refuse("bad-encoding");
  return runOp(deps, accountId, "com.device-label", body.command, async (cmd) => {
    if (labelDigest(label) !== (cmd.payload as { labelDigest: string }).labelDigest) return { refuse: "bad-encoding" };
    await deps.directory.putLabel(accountId, cmd.signer, label, (deps.now ?? Date.now)());
    return {};
  });
}

/** `GET /api/accounts/:id/device-labels` (read token checked by the route): `{ labels: { <credId>: <label hex> } }`. */
export async function handleGetDeviceLabels(deps: Pick<CredentialDirectoryDeps, "directory">, accountId: string): Promise<HandlerResponseWithHeaders> {
  const rows = await deps.directory.listLabels(accountId);
  return ok({ labels: Object.fromEntries(rows.map((r) => [r.credId, r.labelHex])) }, { ...NO_STORE });
}

// ── push tokens ────────────────────────────────────────────────────────────

/**
 * `POST /api/accounts/:id/push-token` `{ command (com.push-token), providerToken }`. A register keeps the token for the
 * signing credential (device id = credId) under the account's current name, replacing its other Android transport; a
 * revoke drops that credential's matching token.
 */
export async function handlePostPushToken(deps: CredentialDirectoryDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const body = isObj(input) ? input : {};
  const token = body.providerToken;
  if (typeof token !== "string" || token.trim().length === 0 || token.length > MAX_PROVIDER_TOKEN) return refuse("bad-encoding");
  const username = await deps.store.usernameFor(accountId);
  if (!username) return refuse("auth-state-unknown");
  const cmdIn = isObj(body.command) ? body.command : null;
  const pre = isObj(cmdIn?.payload) ? (cmdIn!.payload as Record<string, unknown>) : {};
  if (pre.change === "register" && (pre.platform === "webpush" || pre.platform === "unifiedpush")) {
    const checked = checkWebPushSubscription(token, deps.pushEndpointPolicy);
    if (!checked.ok) return refuse("bad-encoding", `push endpoint refused: ${checked.reason}`);
    if (deps.checkPushEndpointHost && !(await deps.checkPushEndpointHost(checked.url))) return refuse("bad-encoding", "push endpoint host");
  }
  return runOp(deps, accountId, "com.push-token", body.command, async (cmd) => {
    const pl = cmd.payload as { change: "register" | "revoke"; platform: "apns" | "fcm" | "webpush" | "unifiedpush"; tokenDigest: string; pushKey?: string };
    if (pushTokenDigest(token) !== pl.tokenDigest) return { refuse: "bad-encoding" };
    const mine = (await deps.pushTokens.listByUser(username)).filter((t) => t.deviceId === cmd.signer);
    if (pl.change === "revoke") {
      for (const t of mine) if (t.platform === pl.platform && t.providerToken === token) await deps.pushTokens.remove(t.tokenId);
      return {};
    }
    if (!pl.pushKey) return { refuse: "bad-encoding" };
    const now = (deps.now ?? Date.now)();
    const endpoint = pl.platform === "webpush" ? webPushSubscriptionEndpoint(token) : undefined;
    const same = mine.find((t) => t.platform === pl.platform && (t.providerToken === token
      || (endpoint !== undefined && webPushSubscriptionEndpoint(t.providerToken) === endpoint)));
    const tokenId = same?.tokenId ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    await deps.pushTokens.put({
      tokenId,
      username,
      deviceId: cmd.signer,
      platform: pl.platform,
      providerToken: token,
      pushX25519PubHex: pl.pushKey,
      registrationSignatureHex: cmd.sig?.ed ?? "",
      registeredAt: same?.registeredAt ?? now,
      lastSeenAt: now,
      quarantineUntil: 0,
    });
    if (ANDROID_PLATFORMS.has(pl.platform)) {
      for (const t of mine) if (t.tokenId !== tokenId && ANDROID_PLATFORMS.has(t.platform)) await deps.pushTokens.remove(t.tokenId);
    }
    return { body: { tokenId } };
  });
}
