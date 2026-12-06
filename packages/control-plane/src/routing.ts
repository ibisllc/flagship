import {
  rckRegisterServerRef,
  verifyRegisterRck,
  verifySetRoutingTarget,
  type RegisterRck,
  type SetRoutingTarget,
} from "@flagship/protocol";
import type { CommandReplayStore } from "@flagship/protocol";
import type { AuthStateStorage } from "@flagship/storage";
import { userZoneOf } from "@flagship/services-zone";
import { comAccountCommandState } from "./authStateService.js";
import { submitComCommand } from "./commandGate.js";
import type {
  DeviceCapabilityGrantStorage,
  RoutingStorage,
  UsernameStorage,
} from "@flagship/storage";
import { addServerRefused, authorizeAddServer, authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { HEX64, HEX128, equalHex, hexToBytes, bytesToHex } from "./hex.js";
import { validateServerLabel } from "./labels.js";
import {
  conflict, forbidden, malformed, notFound, ok,
  type HandlerResponseWithHeaders,
} from "./types.js";
import { badEd25519Key } from "./edKey.js";

// M6 (Thread G): ring-buffer of recently-seen (subdomain, nonce) pairs
// for SetRoutingTarget replay defense. The freshness window already
// rejects requests older than 5min, but within that window an attacker
// who captured a valid signed envelope could replay it. The ring
// catches in-window duplicates with O(1) lookups.
//
// 256 slots × ~50 bytes per entry = 13 KB max — negligible memory
// across a Worker instance. Module-level state intentionally;
// per-process is the right scope (replay defense is best-effort across
// CF Workers' isolate ephemerality, but combined with the storage-level
// monotonic nonce check it's belt + suspenders).
const REPLAY_RING_SIZE = 256;
const seenRoutingNonces: Array<string> = [];
const seenRoutingNonceSet = new Set<string>();

function rememberRoutingNonce(subdomain: string, nonce: string): boolean {
  const key = `${subdomain}|${nonce}`;
  if (seenRoutingNonceSet.has(key)) return false; // duplicate, reject
  seenRoutingNonces.push(key);
  seenRoutingNonceSet.add(key);
  while (seenRoutingNonces.length > REPLAY_RING_SIZE) {
    const evicted = seenRoutingNonces.shift();
    if (evicted !== undefined) seenRoutingNonceSet.delete(evicted);
  }
  return true;
}

/** Test-only: reset the in-process ring (used by vitest to isolate cases). */
export function __resetRoutingReplayRing(): void {
  seenRoutingNonces.length = 0;
  seenRoutingNonceSet.clear();
}

export interface RoutingDeps {
  routing: RoutingStorage;
  usernames: UsernameStorage;
  /**
   * Slice D — device-grant store for the master-admin authority gate. RCK
   * register grants control of a subdomain's routing target, so it is a
   * SENSITIVE op (v1-sec GAP 4): it routes through `authorizeSensitiveComOp`.
   * Optional — absent ⇒ only the bare admin root satisfies the open gate; and
   * when no admin root is pinned the gate is the legacy owner-IRK verify,
   * byte-identical to the pre-D behavior.
   */
  grants?: DeviceCapabilityGrantStorage;
  /**
   * The data-plane apex subdomains live under — `flagship.services` in
   * prod, `gym.flagship.services` in the test env (docs/ui-test-gym.md
   * §6.5). Used only in the RCK subdomain namespace guard (not in
   * canonical bytes). Defaults to the prod literal so prod is byte-identical.
   */
  apex?: string;
  freshnessMs?: number;
  now?: () => number;
  /** The account's authorization state, for `com.rck-register` commands (pq-suites.md §35). */
  authState?: { store: AuthStateStorage; replay: (accountId: string) => CommandReplayStore };
  /** Refuse the pre-0.5 IRK/admin-root signed request on a real account (a demo account keeps it). */
  requireCommand?: boolean;
}

interface RegisterBody {
  /** The 0.5 form: a `com.rck-register` command whose `server` is `rckRegisterServerRef(subdomain)`. */
  command?: unknown;
  subdomain?: string;
  request?: {
    username?: string;
    subdomain?: string;
    rckPubKey?: string;
    issuedAt?: number;
  };
  signature?: string;
}

interface SetTargetBody {
  request?: {
    subdomain?: string;
    newTargetIdentityPubKey?: string;
    issuedAt?: number;
    nonce?: string;
  };
  signature?: string;
}

const NONCE_HEX = /^[0-9a-f]{16,128}$/;

export async function handleRegisterRck(
  deps: RoutingDeps,
  body: RegisterBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? (() => Date.now()))();
  const freshnessMs = deps.freshnessMs ?? 5 * 60_000;
  if (body?.command !== undefined) return registerRckByCommand(deps, body.command, body.subdomain, now);
  const r = body?.request;
  if (
    !r ||
    typeof r.username !== "string" ||
    typeof r.subdomain !== "string" ||
    typeof r.rckPubKey !== "string" ||
    !HEX64.test(r.rckPubKey) ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed body");
  }
  const badRck = badEd25519Key(r.rckPubKey);
  if (badRck) return badRck;
  if (Math.abs(now - r.issuedAt) > freshnessMs) return malformed("stale request");

  const userRec = await deps.usernames.get(r.username);
  if (!userRec) return notFound("username not registered");

  const claim: RegisterRck = {
    username: r.username,
    subdomain: r.subdomain,
    rckPubKey: hexToBytes(r.rckPubKey),
    issuedAt: r.issuedAt,
  };
  const sig = hexToBytes(body.signature);
  // SENSITIVE (v1-sec GAP 4): claiming a subdomain's routing target is an
  // authority-bearing op, and a step of adding a server, which is admin-only
  // (owner rule 2026-10-16): on a real account only the admin root (or an
  // admin-granted device) signs it, and an account with no admin root can't.
  // A demo account keeps the sensitive-op gate it had.
  const gateDeps = { grants: deps.grants, now: deps.now };
  const gateArgs = {
    username: r.username.toLowerCase(),
    userRec,
    verifyWith: (pub: string) => verifyRegisterRck(claim, sig, hexToBytes(pub)),
  };
  if (userRec.isDemo) {
    const authz = await authorizeSensitiveComOp(gateDeps, gateArgs);
    if (!authz.ok) return forbidden("invalid signature");
  } else {
    if (deps.requireCommand) return addServerRefused();
    const authz = await authorizeAddServer(gateDeps, gateArgs);
    if (!authz.ok) return addServerRefused();
  }
  return registerRckClaim(deps, r.username, r.subdomain, r.rckPubKey, now);
}

/**
 * `com.rck-register` (admin, sensitive; Q01 P34, closes D15): the credential's authority replaces the IRK / admin-root
 * signature. The command names the server and the RCK; the account is the command's `accountId`, which must own the
 * user zone of the subdomain.
 */
async function registerRckByCommand(deps: RoutingDeps, input: unknown, subdomainIn: unknown, now: number): Promise<HandlerResponseWithHeaders> {
  if (!deps.authState) return { status: 503, body: { error: "authorization state isn't configured" } };
  const command = input as { op?: unknown; accountId?: unknown; payload?: { server?: unknown; rckPub?: unknown } } | null;
  if (!command || typeof command !== "object" || command.op !== "com.rck-register") {
    return { status: 400, body: { error: "unsupported-version", code: "unsupported-version", got: String(command?.op) } };
  }
  const accountId = command.accountId;
  if (typeof accountId !== "string" || !/^[0-9a-f]{32}$/.test(accountId)) return { status: 400, body: { error: "bad-encoding", code: "bad-encoding" } };
  const subdomain = typeof subdomainIn === "string" ? subdomainIn.toLowerCase() : null;
  const rck = command.payload?.rckPub;
  if (subdomain === null || typeof rck !== "string" || !HEX64.test(rck)) return malformed("malformed body");
  if (command.payload?.server !== rckRegisterServerRef(subdomain)) return malformed("the command names another server");
  const badRck = badEd25519Key(rck);
  if (badRck) return badRck;
  const zone = userZoneOf(subdomain, deps.apex ?? "flagship.services");
  if (!zone) return malformed("subdomain must be <server>.<user>.<apex>");
  const username = zone.slice(0, zone.indexOf("."));
  const userRec = await deps.usernames.get(username);
  if (!userRec) return notFound("username not registered");
  const store = deps.authState.store;
  const state = await comAccountCommandState({ store, replay: deps.authState.replay, now: () => now }, accountId);
  let reply: HandlerResponseWithHeaders | null = null;
  const r = await submitComCommand({ store: deps.authState.replay, now: () => now }, state, command, async () => {
    if ((await store.accountIdFor(username)) !== accountId) {
      reply = forbidden("the request isn't bound to this account");
    } else {
      reply = await registerRckClaim(deps, username, subdomain, rck, now);
    }
    return { status: reply.status, body: reply.body };
  });
  if (!r.ok) {
    const status = r.code === "auth-state-unknown" ? 404 : r.code === "bad-encoding" || r.code === "unsupported-version" ? 400 : r.code === "nonce-store-failed" ? 503 : 403;
    return { status, body: { error: r.code, code: r.code, ...(r.got !== undefined ? { got: r.got } : {}) } };
  }
  if (reply) return reply;
  const prior = r.outcome as { status: number; body: unknown } | undefined;
  return prior ? { status: prior.status, body: prior.body } : { status: 409, body: { error: "in-progress", code: "in-progress" } };
}

async function registerRckClaim(
  deps: RoutingDeps,
  username: string,
  subdomain: string,
  rckPubKey: string,
  now: number,
): Promise<HandlerResponseWithHeaders> {
  const r = { username, subdomain, rckPubKey };

  // Subdomain must be `<server>.<user>.<apex>` and the user segment must
  // match the username — defends against claiming someone else's subdomain
  // even with a valid IRK.
  const expectedSuffix = `.${r.username}.${deps.apex ?? "flagship.services"}`;
  if (
    !r.subdomain.endsWith(expectedSuffix) ||
    r.subdomain.length === expectedSuffix.length
  ) {
    return malformed(`subdomain must end with ${expectedSuffix}`);
  }

  // M5 (Thread G): validate the leftmost <server> label's shape. Same
  // rule as auth-code serverName (validateServerLabel — an RFC-1123 DNS
  // label: interior hyphens allowed, no leading/trailing hyphen).
  // Catches trailing-dot, empty-leftmost, leading/trailing-hyphen, or
  // unicode-in-label attempts before they reach storage.
  const serverLabel = r.subdomain.slice(0, r.subdomain.length - expectedSuffix.length);
  const labelV = validateServerLabel(serverLabel);
  if (!labelV.ok) {
    return malformed(`invalid server label: ${labelV.reason}`);
  }

  // A retry of the same pending order may carry a fresh RCK, so a claim that
  // no box has activated yet (empty routing target) may be replaced by the
  // SAME account's new one. Reached only after the admin-authority check
  // above, and the new key is covered by that signature. Nothing reads the
  // RCK except SetRoutingTarget, so nothing depends on the old key until a
  // target exists. The swap is one conditional write: if a box set the
  // target in the meantime it changes nothing and register() answers 409.
  const existing = await deps.routing.get(r.subdomain);
  if (
    existing &&
    existing.rckPubKeyHex !== r.rckPubKey &&
    existing.username === r.username &&
    existing.currentTargetHex === ""
  ) {
    const swapped = await deps.routing.replaceUnactivatedRck(
      r.subdomain,
      r.username,
      r.rckPubKey,
      now,
    );
    if (swapped) return ok({ ok: true, subdomain: r.subdomain });
  }

  const out = await deps.routing.register({
    subdomain: r.subdomain,
    username: r.username,
    rckPubKeyHex: r.rckPubKey,
    currentTargetHex: "",
    registeredAt: now,
    lastTargetUpdate: 0,
    lastTargetNonce: "",
  });
  if (!out.ok) return conflict(out.reason);
  return ok({ ok: true, subdomain: r.subdomain });
}

export async function handleSetRoutingTarget(
  deps: RoutingDeps,
  body: SetTargetBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? (() => Date.now()))();
  const freshnessMs = deps.freshnessMs ?? 5 * 60_000;
  const r = body?.request;
  if (
    !r ||
    typeof r.subdomain !== "string" ||
    typeof r.newTargetIdentityPubKey !== "string" ||
    !HEX64.test(r.newTargetIdentityPubKey) ||
    typeof r.issuedAt !== "number" ||
    typeof r.nonce !== "string" ||
    !NONCE_HEX.test(r.nonce) ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed body");
  }
  const badTarget = badEd25519Key(r.newTargetIdentityPubKey);
  if (badTarget) return badTarget;
  if (Math.abs(now - r.issuedAt) > freshnessMs) return malformed("stale request");

  const route = await deps.routing.get(r.subdomain);
  if (!route) return notFound("subdomain not registered");

  const claim: SetRoutingTarget = {
    subdomain: r.subdomain,
    newTargetIdentityPubKey: hexToBytes(r.newTargetIdentityPubKey),
    issuedAt: r.issuedAt,
    nonce: hexToBytes(r.nonce),
  };
  const sig = hexToBytes(body.signature);
  if (!verifySetRoutingTarget(claim, sig, hexToBytes(route.rckPubKeyHex))) {
    return forbidden("invalid signature");
  }

  // M6: reject in-window replays. The storage layer's monotonic
  // lastTargetNonce already rejects regressions, but a single signed
  // envelope used twice in quick succession could otherwise toggle state.
  if (!rememberRoutingNonce(r.subdomain, r.nonce)) {
    return conflict("nonce already seen in window");
  }

  const out = await deps.routing.setTarget(
    r.subdomain,
    r.newTargetIdentityPubKey,
    r.nonce,
    now,
  );
  if (!out.ok) {
    return out.reason === "unknown subdomain" ? notFound(out.reason) : conflict(out.reason);
  }
  return ok({ ok: true, subdomain: r.subdomain, currentTarget: r.newTargetIdentityPubKey });
}

export async function handleRoutingLookup(
  deps: RoutingDeps,
  subdomain: string,
): Promise<HandlerResponseWithHeaders> {
  const r = await deps.routing.get(subdomain);
  if (!r) return notFound("subdomain not registered");
  return ok({
    subdomain: r.subdomain,
    username: r.username,
    rckPubKey: r.rckPubKeyHex,
    currentTarget: r.currentTargetHex,
    lastTargetUpdate: r.lastTargetUpdate,
  });
}

/** Helper: when a server registers, set it as the current target if no
 *  prior target was set (first-server-wins for an empty subdomain). The
 *  phone can later override with a signed SetRoutingTarget. */
export async function setRoutingTargetFromRegistration(
  routing: RoutingStorage,
  subdomain: string,
  serverIdentityPubKeyHex: string,
  now: number,
): Promise<void> {
  const r = await routing.get(subdomain);
  if (!r) return; // no RCK registered yet; routing is "free"
  if (r.currentTargetHex && r.currentTargetHex !== serverIdentityPubKeyHex) return;
  await routing.setTarget(subdomain, serverIdentityPubKeyHex, "00".repeat(8), now);
}

export { equalHex };
