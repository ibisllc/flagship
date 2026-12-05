/**
 * Account read tokens (docs/account-read-token.md).
 *
 * An account's server inventory (`/pods`, `/stream`), device history
 * (`/audit`) and app names (`/apps/aliases`, `/apps/<id>/links`) are served
 * only to a bearer of a read token for that account. A token is minted at
 * `POST /api/accounts/<u>/read-token` by a credential of the account's
 * authorization state (a `com.read-token` command, pq-suites.md §29.5) or by
 * one of the account's servers (a `box-read-token-request/v1` signed with its
 * STK). Device keys and the IRK mint nothing (Q01 P04).
 *
 * The token is `art1.<b64url(claims)>.<b64url(HMAC-SHA256)>`, keyed by the
 * Worker secret `ACCOUNT_READ_TOKEN_SECRET`; only `.com` reads it. Every read
 * re-checks that the signer is still current (the credential still in the
 * account's head with the same record, the server not revoked), so a revoked
 * credential is cut off on its next request. Demo accounts are keyless by design and need no token.
 */

import {
  credentialIn,
  type AuthStateBody,
  verifyBoxReadTokenRequestFast,
  type BoxReadTokenRequest,
  type CommandReplayStore,
} from "@flagship/protocol";
import type {
  AuthStateStorage,
  DemoUsersStorage,
  DeviceIdentityStorage,
  ServerStorage,
  UsernameStorage,
} from "@flagship/storage";
import type { DirectoryNonceStore } from "./accountDirectory.js";
import { currentDemoRow } from "./accountGone.js";
import { comAccountCommandState } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import { hexToBytes } from "./hex.js";
import { forbidden, ok, type HandlerResponseWithHeaders } from "./types.js";

const PREFIX = "art1";
const ACCOUNT_ID_RE = /^[0-9a-f]{32}$/;
const MAC_CONTEXT = "flagship/account-read-token/v1";
export const CREDENTIAL_TOKEN_TTL_MS = 30 * 24 * 60 * 60_000;
export const BOX_TOKEN_TTL_MS = 24 * 60 * 60_000;
const FRESHNESS_MS = 5 * 60_000;

/** Who minted the token: `c:<credId>` or `s:<serverDomain>`. */
export interface AccountReadTokenClaims {
  u: string;
  sub: string;
  /** The credential's recordHash, or the server's STK, at mint time (lowercase hex). */
  k: string;
  iat: number;
  exp: number;
}

export interface AccountReadTokenDeps {
  /** Unset ⇒ nothing can be minted and only demo accounts can be read. */
  secret: string | undefined;
  usernames: UsernameStorage;
  /** Kept for callers that still wire it; read tokens no longer consult device rows. */
  identities?: DeviceIdentityStorage;
  servers: ServerStorage;
  demoUsers: DemoUsersStorage;
  nonces: DirectoryNonceStore;
  /** The accounts' authorization state; unset ⇒ no credential token mints or passes. */
  authStates?: AuthStateStorage;
  /** The account's execute-once store for `com.read-token` (D1 `command_nonces`). */
  commandReplay?: (accountId: string) => CommandReplayStore;
  now?: () => number;
}

export interface ReadTokenMintInput {
  /** The credential path (`{command}`, a `com.read-token` command) or the server path (`{box, signature}`). */
  body?: unknown;
}

const READ_HEADERS = { "cache-control": "private, no-store", vary: "authorization" } as const;

const unauthorized = (reason: string): HandlerResponseWithHeaders => ({
  status: 401,
  body: { error: reason },
  headers: { ...READ_HEADERS },
});

export async function handleMintAccountReadToken(
  deps: AccountReadTokenDeps,
  username: string,
  input: ReadTokenMintInput,
): Promise<HandlerResponseWithHeaders> {
  if (!deps.secret) return { status: 503, body: { error: "read tokens aren't configured" } };
  // The path names the account by its accountId (32 hex, survives a rename) or by its current name.
  let u = username.toLowerCase();
  if (ACCOUNT_ID_RE.test(u)) {
    const name = deps.authStates ? await deps.authStates.usernameFor(u) : null;
    if (!name) return { status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { ...READ_HEADERS } };
    u = name.toLowerCase();
  }
  const now = (deps.now ?? (() => Date.now()))();
  const body = input.body as { command?: unknown } | undefined;
  if (body && typeof body === "object" && "command" in body) return await mintForCredential(deps, deps.secret, u, body.command, now);
  const signer = await authorizeSigner(deps, u, input, now);
  if (!signer) return forbidden("not authorized");
  const claims: AccountReadTokenClaims = { u, sub: signer.sub, k: signer.key, iat: now, exp: now + signer.ttlMs };
  const token = await encode(claims, deps.secret);
  return ok({ token, expiresAt: claims.exp }, { ...READ_HEADERS });
}

/**
 * The credential path: a `com.read-token` command (§29.5, any unexpired credential of the head) through `.com`'s
 * command gate. The token's `iat` is the run's own time, kept as the outcome, so a repeated identical command gets
 * the same token back without a second run.
 */
async function mintForCredential(
  deps: AccountReadTokenDeps,
  secret: string,
  u: string,
  command: unknown,
  now: number,
): Promise<HandlerResponseWithHeaders> {
  if (!deps.authStates || !deps.commandReplay) return { status: 503, body: { error: "authorization state isn't configured" }, headers: { ...READ_HEADERS } };
  // Another op is refused before the gate, so it reserves nothing (§29.4).
  if ((command as { op?: unknown } | null)?.op !== "com.read-token") {
    return { status: 400, body: { error: "unsupported-version", code: "unsupported-version" }, headers: { ...READ_HEADERS } };
  }
  const accountId = await deps.authStates.accountIdFor(u);
  const state = accountId ? await comAccountCommandState({ store: deps.authStates, replay: deps.commandReplay, now: () => now }, accountId) : null;
  const r = await submitComCommand({ store: deps.commandReplay, now: () => now }, state, command, async (cmd) => {
    if (cmd.op !== "com.read-token") throw new Error("not a read-token command");
    return { iat: now };
  });
  if (!r.ok) {
    const status = r.code === "auth-state-unknown" ? 404 : r.code === "bad-encoding" || r.code === "unsupported-version" ? 400 : 403;
    return { status, body: { error: r.code, code: r.code, ...(r.got !== undefined ? { got: r.got } : {}) }, headers: { ...READ_HEADERS } };
  }
  if (r.op !== "com.read-token" || r.state !== "done") return { status: 400, body: { error: "unsupported-version", code: "unsupported-version", got: r.op }, headers: { ...READ_HEADERS } };
  const signer = (command as { signer: string }).signer;
  const entry = state!.head.body.credentials.find((c) => c.id === signer)!;
  const iat = (r.outcome as { iat: number }).iat;
  const claims: AccountReadTokenClaims = { u, sub: `c:${signer}`, k: entry.recordHash, iat, exp: iat + CREDENTIAL_TOKEN_TTL_MS };
  // The account's current name, for a credential that was enrolled by accountId (a browser that joined over QR pipe v3).
  return ok({ token: await encode(claims, secret), expiresAt: claims.exp, username: u }, { ...READ_HEADERS });
}

async function authorizeSigner(
  deps: AccountReadTokenDeps,
  u: string,
  input: ReadTokenMintInput,
  now: number,
): Promise<{ sub: string; key: string; ttlMs: number } | null> {
  const body = input.body as { box?: Partial<BoxReadTokenRequest>; signature?: unknown } | undefined;
  if (body?.box) return await authorizeBox(deps, u, body.box, body.signature, now);
  return null;
}

async function authorizeBox(
  deps: AccountReadTokenDeps,
  u: string,
  r: Partial<BoxReadTokenRequest>,
  signature: unknown,
  now: number,
): Promise<{ sub: string; key: string; ttlMs: number } | null> {
  if (
    typeof r.username !== "string" || r.username.toLowerCase() !== u ||
    typeof r.serverDomain !== "string" || typeof r.stkPubHex !== "string" ||
    typeof r.issuedAt !== "number" || typeof r.nonceHex !== "string" ||
    typeof signature !== "string"
  ) return null;
  if (Math.abs(now - r.issuedAt) > FRESHNESS_MS) return null;
  const domain = r.serverDomain.toLowerCase();
  const server = await deps.servers.get(domain);
  if (!server || server.revokedAt || server.username.toLowerCase() !== u) return null;
  if (server.identityPubKeyHex.toLowerCase() !== r.stkPubHex) return null;
  const request = r as BoxReadTokenRequest;
  if (!(await verifyBoxReadTokenRequestFast(request, signature, hexToBytes(server.identityPubKeyHex)))) return null;
  if (!(await deps.nonces.claim(`read-token|box|${domain}|${r.nonceHex}`, now + FRESHNESS_MS, now))) return null;
  return { sub: `s:${domain}`, key: r.stkPubHex, ttlMs: BOX_TOKEN_TTL_MS };
}

export interface AccountReadOptions {
  /** Narrows which signers' tokens pass, by the claims' `sub` (`c:<credId>`, `s:<serverDomain>`). */
  allow?: (sub: string) => boolean;
}

/** Only the account's own credentials: the people, not its servers. */
export const ACCOUNT_KEY_HOLDERS_ONLY: AccountReadOptions = {
  allow: (sub) => sub.startsWith("c:"),
};

/**
 * Only the named server itself: its own deposits (SWK, CGK, pairing order, entitlement) are
 * consume-once, so an anonymous read could take them before the box does.
 */
export function thisServerOnly(serverDomain: string): AccountReadOptions {
  const want = `s:${serverDomain.toLowerCase()}`;
  return { allow: (sub) => sub === want };
}

/**
 * Gate a server's consume-once read of its own deposit: the bearer must be that server's own
 * read token (minted with its STK). An unknown server answers the same 401, so the route says
 * nothing about which names exist. Demo accounts read without a token, as everywhere else.
 */
export async function requireServerRead(
  deps: AccountReadTokenDeps,
  serverDomain: string,
  authorization: string | null | undefined,
): Promise<AccountReadCheck> {
  const domain = serverDomain.toLowerCase();
  // Started together (one D1 round trip on the Worker), and remembered for the checks below: the
  // server's row and the demo flag of the account its name says (`<server>.<account>.<apex>`).
  const named = domain.split(".")[1];
  const [reg] = await Promise.all([
    deps.servers.get(domain),
    named ? deps.demoUsers.get(named) : undefined,
    named ? deps.usernames.get(named) : undefined,
  ]);
  if (!reg || reg.revokedAt) return { ok: false, response: unauthorized("this server's read token is required") };
  return await requireAccountRead(deps, reg.username, authorization, thisServerOnly(domain));
}

/** `sub`: who minted the token (`c:<credId>`, `s:<serverDomain>`), absent for a demo account. */
export type AccountReadCheck = { ok: true; demo: boolean; sub?: string } | { ok: false; response: HandlerResponseWithHeaders };

/**
 * Gate a read of `username`'s private state on the request's
 * `authorization: Bearer <token>`. Demo accounts pass without one.
 */
export async function requireAccountRead(
  deps: AccountReadTokenDeps,
  username: string,
  authorization: string | null | undefined,
  opts: AccountReadOptions = {},
): Promise<AccountReadCheck> {
  const u = username.toLowerCase();
  const [demo, user] = await Promise.all([deps.demoUsers.get(u), deps.usernames.get(u)]);
  const isDemo = currentDemoRow(demo, user);
  const denied = { ok: false as const, response: unauthorized("an account read token is required") };
  const match = /^Bearer\s+(\S+)$/i.exec(authorization ?? "");
  // A demo account reads without a token, but a valid one still names its signer: reads issued to the signer
  // (the feature-rights document's audience) need it, or a demo account's box refuses its own rights.
  if (isDemo) {
    if (!match || !deps.secret) return { ok: true, demo: true };
    const c = await decode(match[1]!, deps.secret);
    const t = (deps.now ?? (() => Date.now()))();
    if (!c || c.u !== u || t >= c.exp || (opts.allow && !opts.allow(c.sub)) || !(await signerStillCurrent(deps, c))) return { ok: true, demo: true };
    return { ok: true, demo: true, sub: c.sub };
  }
  if (!match || !deps.secret) return denied;
  const claims = await decode(match[1]!, deps.secret);
  const now = (deps.now ?? (() => Date.now()))();
  if (!claims || claims.u !== u || now >= claims.exp) return denied;
  if (opts.allow && !opts.allow(claims.sub)) return denied;
  if (!(await signerStillCurrent(deps, claims))) return denied;
  return { ok: true, demo: false, sub: claims.sub };
}

async function signerStillCurrent(deps: AccountReadTokenDeps, c: AccountReadTokenClaims): Promise<boolean> {
  if (c.sub.startsWith("c:")) {
    if (!deps.authStates) return false;
    // The head's credential entry carries the recordHash the token was minted for, so no record is read.
    const row = await deps.authStates.headForName(c.u);
    const body = row ? (JSON.parse(row.hopJson) as { body: AuthStateBody }).body : null;
    const entry = body ? credentialIn(body, c.sub.slice(2), (deps.now ?? (() => Date.now()))()) : undefined;
    return !!entry && entry.recordHash === c.k;
  }
  if (c.sub.startsWith("s:")) {
    const server = await deps.servers.get(c.sub.slice(2));
    return !!server && !server.revokedAt && server.username.toLowerCase() === c.u
      && server.identityPubKeyHex.toLowerCase() === c.k;
  }
  return false;
}

/** The headers every gated read answers with, so no cache keeps one account's state. */
export const ACCOUNT_READ_HEADERS: Readonly<Record<string, string>> = READ_HEADERS;

async function encode(claims: AccountReadTokenClaims, secret: string): Promise<string> {
  return encodeReadToken(PREFIX, MAC_CONTEXT, claims, secret);
}

/** `<prefix>.<b64url(claims)>.<b64url(HMAC-SHA256(secret, context|payload))>`: one shape for every read token. */
export async function encodeReadToken(prefix: string, context: string, claims: object, secret: string): Promise<string> {
  const payload = b64urlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  return `${prefix}.${payload}.${b64urlEncode(await hmac(secret, `${context}|${payload}`))}`;
}

// A token whose MAC checked out is remembered, keyed by the whole token string
// and the secret it was checked under, so the same bearer token (an app sends
// it on every poll) costs one HMAC per isolate rather than one per request.
// Only the MAC and the claims are remembered: expiry (`exp`) and whether the
// signer is still current are judged on every call, so a revoked device or a
// rotated root loses access on its next request exactly as before. A token the
// secret does not vouch for is never stored.
const VERIFIED_TOKENS = new Map<string, { secret: string; context: string; claims: unknown }>();
const VERIFIED_TOKENS_MAX = 512;

async function decode(token: string, secret: string): Promise<AccountReadTokenClaims | null> {
  return decodeReadToken(PREFIX, MAC_CONTEXT, token, secret, (c): c is AccountReadTokenClaims => {
    const x = c as Partial<AccountReadTokenClaims>;
    return typeof x.u === "string" && typeof x.sub === "string" && typeof x.k === "string" && typeof x.exp === "number";
  });
}

/** The claims of a token whose MAC verifies under `secret` and `context` and whose shape `valid` accepts, else null. */
export async function decodeReadToken<T>(
  prefix: string,
  context: string,
  token: string,
  secret: string,
  valid: (c: unknown) => c is T,
): Promise<T | null> {
  const seen = VERIFIED_TOKENS.get(token);
  if (seen && seen.secret === secret && seen.context === context) return seen.claims as T;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== prefix) return null;
  try {
    const expected = await hmac(secret, `${context}|${parts[1]}`);
    if (!timingSafeEqual(expected, b64urlDecode(parts[2]!))) return null;
    const c: unknown = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]!)));
    if (!valid(c)) return null;
    if (VERIFIED_TOKENS.size >= VERIFIED_TOKENS_MAX) VERIFIED_TOKENS.delete(VERIFIED_TOKENS.keys().next().value!);
    VERIFIED_TOKENS.set(token, { secret, context, claims: c });
    return c;
  } catch {
    return null;
  }
}

/**
 * The claims of a bearer token that carries a valid MAC, or null. Says nothing
 * about expiry or whether the signer is still current: it exists so the route
 * can start the reads the gate will make together with its own.
 */
export async function peekAccountReadToken(
  secret: string | undefined,
  authorization: string | null | undefined,
): Promise<AccountReadTokenClaims | null> {
  const match = /^Bearer\s+(\S+)$/i.exec(authorization ?? "");
  if (!match || !secret) return null;
  return decode(match[1]!, secret);
}

// The imported HMAC key, kept per secret: importing it is most of the work.
const hmacKeys = new Map<string, ReturnType<typeof crypto.subtle.importKey>>();

async function hmac(secret: string, message: string): Promise<Uint8Array> {
  let key = hmacKeys.get(secret);
  if (!key) {
    key = crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    hmacKeys.set(secret, key);
    key.catch(() => hmacKeys.delete(secret));
  }
  return new Uint8Array(await crypto.subtle.sign("HMAC", await key, new TextEncoder().encode(message)));
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
