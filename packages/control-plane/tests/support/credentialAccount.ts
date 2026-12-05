/**
 * A real 0.5 account for tests (pq-suites.md §28-§29): the auth-state vectors' genesis (`g1`) bound to a test
 * username, and a credential read token minted the only way `.com` mints one now, by a `com.read-token` command
 * signed with the §26.6.1 fixture seeds of the account's admin phone.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { InMemoryCommandReplayStore, signCommand, type Command } from "@flagship/protocol";
import { InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import { handleMintAccountReadToken, type AccountReadTokenDeps } from "../../src/accountReadToken.js";
import { storeGenesis } from "../../src/authStateService.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));

const fx = (label: string): Uint8Array => new Uint8Array(createHash("sha256").update(`flagship/q01-fixture/v1|${label}`).digest());

export const FIXTURE_ACCOUNT_ID: string = V.fixtures.accountId;
export const GENESIS_HOP: unknown = V.fixtures.hops.g1;
export const GENESIS_STATE_HASH: string = V.fixtures.stateHashes.g1;
export const READ_TOKEN_SECRET = "test-read-token-secret";

export interface FixtureCredential {
  id: string;
  recordHash: string;
  edSeed: Uint8Array;
  mldsaSeed: Uint8Array;
  /** The checkpoint key's secret (Ed25519 seed ‖ ML-DSA ξ; O-13); only phones and key surfaces hold one. */
  checkpointSecret: Uint8Array;
}

/** One of the fixture credentials (`admin-phone`, `admin-phone-2`, `member-phone`, `browser`, ...). */
export function fixtureCredential(name: string): FixtureCredential {
  const c = V.fixtures.credentials[name];
  if (!c) throw new Error(`no fixture credential ${name}`);
  return {
    id: c.id,
    recordHash: c.recordHash,
    edSeed: fx(`${name}/ed`),
    mldsaSeed: fx(`${name}/mldsa`),
    checkpointSecret: new Uint8Array([...fx(`${name}/ckpt-ed`), ...fx(`${name}/ckpt-mldsa`)]),
  };
}

/** Binds `username` to the fixture account and stores its genesis as the head (version 1). */
export async function seedCredentialAccount(store: AuthStateStorage, username: string): Promise<void> {
  const r = await storeGenesis({ store, replay: () => new InMemoryCommandReplayStore() }, username.toLowerCase(), GENESIS_HOP);
  if (!r.ok) throw new Error(`seed failed: ${r.code}`);
}

/** A command of the fixture account (at the genesis head unless told otherwise), signed by `cred` (defaults: admin phone, now). */
export function fixtureCommand(
  op: string,
  payload: Record<string, unknown>,
  opts: { cred?: FixtureCredential; now?: number; serverId?: string; nonce?: string; authVersion?: number; stateHash?: string } = {},
): Command {
  const cred = opts.cred ?? fixtureCredential("admin-phone");
  const now = opts.now ?? Date.now();
  const nonce = opts.nonce ?? createHash("sha256").update(`${op}|${now}|${Math.random()}`).digest("hex").slice(0, 32);
  return signCommand(
    {
      v: 1,
      op,
      accountId: FIXTURE_ACCOUNT_ID,
      serverId: opts.serverId ?? "*",
      signer: cred.id,
      authVersion: opts.authVersion ?? 1,
      stateHash: opts.stateHash ?? GENESIS_STATE_HASH,
      payload,
      nonce,
      issuedAt: now,
      expiresAt: now + 240_000,
    } as Parameters<typeof signCommand>[0],
    cred.edSeed,
    cred.mldsaSeed,
  );
}

/**
 * Adds the credential path to read-token deps (an in-memory auth-state store and replay store, the test secret)
 * unless the deps already carry them.
 */
export function withCredentialReads<T extends Omit<AccountReadTokenDeps, "secret"> & { secret?: string | undefined }>(
  deps: T,
): T & AccountReadTokenDeps & { authStates: AuthStateStorage } {
  const replay = new InMemoryCommandReplayStore();
  return {
    ...deps,
    secret: deps.secret ?? READ_TOKEN_SECRET,
    authStates: deps.authStates ?? new InMemoryAuthStateStorage(),
    commandReplay: deps.commandReplay ?? (() => replay),
  };
}

/**
 * Seeds `username` (once per store) and mints its credential read token with a fresh `com.read-token` command.
 * Throws when the mint is refused, with the refusal.
 */
export async function credentialReadToken(
  deps: AccountReadTokenDeps & { authStates: AuthStateStorage },
  username: string,
  opts: { cred?: FixtureCredential; now?: number } = {},
): Promise<string> {
  if ((await deps.authStates.accountIdFor(username.toLowerCase())) === undefined) await seedCredentialAccount(deps.authStates, username);
  const now = opts.now ?? (deps.now ?? Date.now)();
  const command = fixtureCommand("com.read-token", { scope: "account" }, { ...(opts.cred ? { cred: opts.cred } : {}), now });
  const r = await handleMintAccountReadToken(deps, username, { body: { command } });
  if (r.status !== 200) throw new Error(`read token refused: ${r.status} ${JSON.stringify(r.body)}`);
  return (r.body as { token: string }).token;
}
