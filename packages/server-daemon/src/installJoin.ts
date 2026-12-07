/**
 * The server join at install (pq-suites.md §28.12): the box fills the slot the creating admin reserved in the account
 * history, with its own keys, and does not go on until the account holds exactly them.
 *
 *   1. the chain from `.com`, verified from the genesis the recipe pins (and reaching the recipe's head);
 *   2. the recipe's signed `authPin`, which names this order and the slot key derived from the enrolment secret;
 *   3. a `server-join` hop signed by that key and by the box's STK (both halves), published compare-and-set;
 *   4. the chain read again until the head lists this box's own keys.
 *
 * `.com` can withhold the chain or refuse the post (the install then fails with the install-time key still in place);
 * it cannot join other keys, and a recipe whose slot another machine filled is refused for good. Orders are accepted
 * only once the daemon's holder adopts a head naming these keys (receipt-covered, §28.5).
 */
import { randomBytes } from "node:crypto";
import { link, mkdir, mkdtemp, open, readFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  buildServerJoinHop,
  decisionFields,
  deriveJoinKey,
  effectiveHead,
  hybridSealKeygen,
  hybridSigKeygen,
  parseRecipeAuthPin,
  pqKeyId,
  SUITE_HYBRID_SEAL_V1,
  SUITE_HYBRID_SIG_ED25519_MLDSA65_V1,
  verifyHop,
  verifyRecipeAuthPin,
  type AuthServerEntry,
  type AuthState,
  type Bytes,
  type ServerJoinSigner,
} from "@flagship/protocol";
import { AUTHORITY_PIN_FILE, authorityPinJson, checkAuthorityPin } from "@flagship/keyd";
import type { AuthStatePin } from "./authState/holder.js";
import { HttpAuthStateSource } from "./authState/source.js";
import { bootPqPaths, seedFromPkcs8Pem } from "./bootPq.js";
import { writeFileDurable } from "./durableFile.js";
import { mintReadToken } from "./installDiskBackup.js";

const MAX_PAGES = 64;
const HEX32 = /^[0-9a-f]{64}$/;
const hex = (b: Bytes): string => Buffer.from(b).toString("hex");

export class InstallJoinError extends Error {
  constructor(
    readonly code: "auth-state" | "behind-recipe" | "bad-pin" | "slot-unavailable" | "refused",
    message: string,
  ) {
    super(message);
    this.name = "InstallJoinError";
  }
}

/** The box's own entry without the unlock mode, which the admin chose in the slot. */
export type OwnServerKeys = Omit<AuthServerEntry, "unlockMode">;

export function serverIdOf(stkPubHex: string, mldsaPubHex: string): string {
  return hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, Buffer.from(stkPubHex + mldsaPubHex, "hex")));
}

/**
 * The boot key's state id (§30): Ed25519 ‖ ML-DSA of the key on `/boot`. A box without one (no disk encryption) names
 * a key nobody holds, so nothing can ever be unlocked or signed with it.
 */
export async function bootKeyIdOf(bootDir: string): Promise<string> {
  const p = bootPqPaths("/nonexistent", bootDir);
  const pem = await readFile(p.bootPem, "utf8").catch(() => null);
  const mldsa = (await readFile(p.mldsa, "utf8").catch(() => "")).trim();
  const edSeed = pem ? seedFromPkcs8Pem(pem) : new Uint8Array(randomBytes(32));
  const mldsaSeed = pem && HEX32.test(mldsa) ? Uint8Array.from(Buffer.from(mldsa, "hex")) : new Uint8Array(randomBytes(32));
  if (pem && !HEX32.test(mldsa)) throw new Error("the boot key's ML-DSA half is missing (provision-pq runs before the join)");
  try {
    return hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, hybridSigKeygen(edSeed, mldsaSeed).publicKey));
  } finally {
    edSeed.fill(0);
    mldsaSeed.fill(0);
  }
}

/**
 * The box receive key's seed: keyd's when it has one, else the installer's file, made now if absent
 * (`flagship-keyd migrate` moves it into keyd with the STK).
 */
export async function installBoxKemSeed(p: { identityDir: string; keydStateDir: string }): Promise<string> {
  for (const path of [join(p.keydStateDir, "identity-kem.key"), join(p.identityDir, "identity-kem.priv.hex")]) {
    const t = (await readFile(path, "utf8").catch(() => "")).trim();
    if (HEX32.test(t)) return t;
  }
  const fresh = randomBytes(32).toString("hex");
  await writeFileDurable(join(p.identityDir, "identity-kem.priv.hex"), `${fresh}\n`, 0o600);
  return fresh;
}

export const boxKemIdOfPublic = (kemPubHex: string): string => hex(pqKeyId(SUITE_HYBRID_SEAL_V1, Buffer.from(kemPubHex, "hex")));
export const boxKemIdOfSeed = (seedHex: string): string => boxKemIdOfPublic(hex(hybridSealKeygen(Buffer.from(seedHex, "hex")).publicKey));

export async function installAuthorityAlreadyPinned(keydStateDir: string, pin: AuthStatePin): Promise<boolean> {
  try {
    const file = await readFile(join(keydStateDir, AUTHORITY_PIN_FILE), "utf8");
    const held = checkAuthorityPin(JSON.parse(file));
    if (held.accountId !== pin.accountId || held.genesisHash !== pin.genesisHash) {
      throw new InstallJoinError("bad-pin", "keyd is already pinned to a different account");
    }
    return true;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
}

/** The verified recipe on installers that still hold the STK before keyd starts. The custody migration
 * hands the complete state directory to keyd. Never replace an existing authority file. */
export async function persistInstallAuthorityPin(keydStateDir: string, pin: AuthStatePin): Promise<void> {
  const checked = checkAuthorityPin({
    v: 1, accountId: pin.accountId, genesisHash: pin.genesisHash,
    head: { version: pin.headVersion, stateHash: pin.headHash },
  });
  if (await installAuthorityAlreadyPinned(keydStateDir, pin)) return;
  const created = await mkdir(keydStateDir, { recursive: true, mode: 0o700 });
  if (created) {
    const parent = await open(dirname(created), "r");
    try {
      await parent.sync();
    } finally {
      await parent.close();
    }
  }
  const temp = await mkdtemp(join(keydStateDir, ".authority-"));
  try {
    const candidate = join(temp, AUTHORITY_PIN_FILE);
    await writeFileDurable(candidate, authorityPinJson(checked));
    try {
      await link(candidate, join(keydStateDir, AUTHORITY_PIN_FILE));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      if (!(await installAuthorityAlreadyPinned(keydStateDir, pin))) throw e;
    }
    const dir = await open(keydStateDir, "r");
    try {
      await dir.sync();
    } finally {
      await dir.close();
    }
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

export interface InstallJoinOptions {
  controlOrigin: string;
  username: string;
  serverDomain: string;
  pin: AuthStatePin;
  authPin: unknown;
  serial: string;
  /** The recipe's 32-byte enrolment secret. */
  enrolmentSecret: Bytes;
  keys: OwnServerKeys;
  stkPub: Bytes;
  signAsBox: (m: Bytes) => Bytes;
  /** Hybrid-signs as the box (keyd `sign.hybrid`, or the installer's STK seeds). */
  signJoin: ServerJoinSigner;
  pinAuthority?: (pin: AuthStatePin) => Promise<void>;
  fetchImpl?: typeof fetch;
  now?: () => number;
  gym?: boolean;
}

/** The chain `.com` serves, replayed from the pinned genesis; entries are verified, never taken on its word. */
async function readHead(o: InstallJoinOptions, source: HttpAuthStateSource, now: number): Promise<AuthState> {
  const first = await source.chain(o.pin.accountId, 1);
  const entries = [...first.entries];
  for (let page = 1; page < MAX_PAGES && first.head && entries.length < first.head.version; page++) {
    const more = await source.chain(o.pin.accountId, entries.length + 1);
    if (more.entries.length === 0) break;
    entries.push(...more.entries);
  }
  const states: AuthState[] = [];
  const r = effectiveHead(entries, {
    now, holder: "box", opts: { gym: o.gym === true }, verifyDecision: decisionFields, waitPassed: () => true,
    onState: (s) => states.push(s),
  });
  const genesis = states[0];
  if (!r.ok || !genesis || genesis.stateHash !== o.pin.genesisHash || genesis.body.accountId !== o.pin.accountId) {
    throw new InstallJoinError("auth-state", "no authorization state from the recipe's genesis could be verified");
  }
  const atPin = o.pin.headVersion === undefined ? undefined : states[o.pin.headVersion - 1];
  if (o.pin.headVersion !== undefined && (!atPin || atPin.stateHash !== o.pin.headHash)) {
    throw new InstallJoinError("behind-recipe", "the account's authorization state does not reach the recipe's");
  }
  return states[states.length - 1]!;
}

const holdsKeys = (head: AuthState, serverDomain: string, k: OwnServerKeys): boolean => {
  const e = head.body.servers.find((s) => s.domain === serverDomain);
  return !!e && e.serverId === k.serverId && e.stkEd === k.stkEd && e.stkMldsa === k.stkMldsa && e.bootKeyId === k.bootKeyId && e.boxKemId === k.boxKemId;
};

/**
 * One attempt: verify, fill the slot (or see it filled with these keys already), and confirm the head lists them.
 * `slot-unavailable` is final: the slot is gone, revoked or another machine's.
 */
export async function joinOnce(o: InstallJoinOptions): Promise<{ version: number; serverId: string }> {
  const fetchImpl = o.fetchImpl ?? fetch;
  const now = o.now ?? Date.now;
  const controlOrigin = o.controlOrigin.replace(/\/+$/, "");
  const token = await mintReadToken({ username: o.username, serverDomain: o.serverDomain, stkPub: o.stkPub, signAsBox: o.signAsBox, controlOrigin }, fetchImpl, now());
  const source = new HttpAuthStateSource({ controlOrigin, authorization: async () => token, fetchImpl });
  const domain = o.serverDomain.toLowerCase();
  let head = await readHead(o, source, now());
  const joined = holdsKeys(head, domain, o.keys);
  if (joined && !o.pinAuthority) return { version: head.body.version, serverId: o.keys.serverId };

  const signedPin = parseRecipeAuthPin(o.authPin);
  if (typeof signedPin === "string" || signedPin.accountId !== o.pin.accountId
    || signedPin.genesisHash !== o.pin.genesisHash || signedPin.headVersion !== o.pin.headVersion
    || signedPin.headHash !== o.pin.headHash) {
    throw new InstallJoinError("bad-pin", "the recipe's state does not match its signed account pin");
  }
  const signed = verifyRecipeAuthPin(o.authPin, { serverDomain: o.serverDomain, serial: o.serial }, head, now());
  if (signed !== "ok") throw new InstallJoinError("bad-pin", `the recipe's account pin is not signed for this order by an admin device (${signed})`);
  const keyId = deriveJoinKey(o.enrolmentSecret).pub.id;
  if (signedPin.joinKeyId !== keyId) throw new InstallJoinError("bad-pin", "the recipe's pin names another enrolment key");
  if (joined) {
    await o.pinAuthority?.(o.pin);
    return { version: head.body.version, serverId: o.keys.serverId };
  }
  const slot = head.body.slots?.find((s) => s.domain === domain && s.enrolKey.id === keyId);
  if (!slot) {
    throw new InstallJoinError("slot-unavailable", "this recipe's slot in the account is gone: it was used by another machine or taken back. Create the server again.");
  }
  const hop = await buildServerJoinHop(
    head.body, { ...o.keys, domain, unlockMode: slot.unlockMode }, o.enrolmentSecret, o.signJoin, Math.max(now(), head.body.issuedAt + 1),
  );
  const check = verifyHop(head, hop, undefined, hop.body.issuedAt, { gym: o.gym === true });
  if (!check.ok) {
    if (check.code === "expired") throw new InstallJoinError("slot-unavailable", "this recipe's slot in the account has expired. Create the server again.");
    throw new InstallJoinError("refused", `the join does not verify (${check.code})`);
  }
  await o.pinAuthority?.(o.pin);
  const res = await fetchImpl(`${controlOrigin}/api/accounts/${o.pin.accountId}/auth-state`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ hops: [hop] }),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok && res.status !== 409) {
    const code = ((await res.json().catch(() => ({}))) as { code?: string }).code ?? `http-${res.status}`;
    throw new InstallJoinError("refused", `.com refused the join (${code})`);
  }
  // Committed means the account history, read back, lists exactly these keys.
  head = await readHead(o, source, now());
  if (holdsKeys(head, domain, o.keys)) return { version: head.body.version, serverId: o.keys.serverId };
  throw new InstallJoinError("refused", "the account history does not hold this server's keys yet");
}

/** `joinOnce` until it succeeds or `waitMs` passes; a final refusal throws at once. */
export async function joinAccount(
  o: InstallJoinOptions & { waitMs?: number; pollMs?: number; sleep?: (ms: number) => Promise<void>; log?: (m: string) => void },
): Promise<{ version: number; serverId: string }> {
  const now = o.now ?? Date.now;
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const deadline = now() + (o.waitMs ?? 10 * 60_000);
  for (;;) {
    try {
      return await joinOnce(o);
    } catch (e) {
      if (e instanceof InstallJoinError && (e.code === "slot-unavailable" || e.code === "bad-pin")) throw e;
      o.log?.(`[join] not joined yet: ${(e as Error).message}`);
      if (now() >= deadline) throw e;
    }
    await sleep(o.pollMs ?? 10_000);
  }
}
