/**
 * The server join (pq-suites.md §28.12, reserved slot): how a `servers` entry enters the authorization state.
 *
 * The creating admin's `change` reserves `{ domain, enrolment key }` before the box exists. The key is derived from the
 * recipe's one-time enrolment secret, so only a machine holding the recipe can sign with it. At install the box makes
 * its own keys and appends a `server-join` hop signed by that key AND by its own STK (both halves). The hop removes the
 * slot, so a recipe enrols one server, once; the verifier rules are in `authState.ts`.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  applyServerJoin,
  serverJoinMessage,
  sortHopSigs,
  stateHash,
  TAG_SERVER_JOIN,
  type AuthHop,
  type AuthJoinSlot,
  type AuthServerEntry,
  type AuthSignerKey,
  type AuthStateBody,
} from "./authState.js";
import { credentialId } from "./credential.js";
import { hybridSign, hybridSigKeygen } from "./pqHybrid.js";
import type { Bytes } from "./types.js";

export const TAG_SERVER_JOIN_KEY_ED = "flagship/server-join-key/ed25519/v1";
export const TAG_SERVER_JOIN_KEY_MLDSA = "flagship/server-join-key/mldsa65/v1";

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export interface JoinKey {
  /** edSeed ‖ mldsaSeed. */
  secretKey: Bytes;
  pub: AuthSignerKey;
}

/** The slot's one-time key from the recipe's 32-byte enrolment secret (the same secret the first-contact proof uses). */
export function deriveJoinKey(enrolmentSecret: Bytes): JoinKey {
  if (enrolmentSecret.length !== 32) throw new Error("the enrollment secret is 32 bytes");
  const derive = (info: string) => hkdf(sha256, enrolmentSecret, new Uint8Array(32), enc.encode(info), 32);
  const secretKey = new Uint8Array(64);
  secretKey.set(derive(TAG_SERVER_JOIN_KEY_ED), 0);
  secretKey.set(derive(TAG_SERVER_JOIN_KEY_MLDSA), 32);
  const { publicKey } = hybridSigKeygen(secretKey.subarray(0, 32), secretKey.subarray(32));
  const edPub = publicKey.subarray(0, 32);
  const mldsaPub = publicKey.subarray(32);
  return { secretKey, pub: { id: credentialId(edPub, mldsaPub), edPub: hex(edPub), mldsaPub: hex(mldsaPub) } };
}

export interface ReserveArgs {
  domain: string;
  enrolKey: AuthSignerKey;
  expiresAt: number;
  unlockMode: "approve" | "lease";
  /** The admin credential that signs the `change`. */
  signer: string;
}

/**
 * The `slots` of the `change` that reserves a server (replacing any slot already held for the domain, and dropping the
 * expired ones). A domain that already has a server is reserved as its replacement: its key leaves the state when the
 * new one joins, never before.
 */
export function reserveJoinSlots(body: Pick<AuthStateBody, "servers" | "slots">, a: ReserveArgs, now: number): AuthJoinSlot[] {
  const held = body.servers.find((s) => s.domain === a.domain);
  const slot: AuthJoinSlot = {
    domain: a.domain,
    enrolKey: a.enrolKey,
    expiresAt: a.expiresAt,
    unlockMode: a.unlockMode,
    by: a.signer,
    ...(held ? { replaces: held.serverId } : {}),
  };
  const kept = (body.slots ?? []).filter((s) => s.domain !== a.domain && s.expiresAt > now);
  return [...kept, slot].sort((x, y) => (x.domain < y.domain ? -1 : 1));
}

/** `body` without the slot held for `domain` (a revoking `change` starts from it), or null when none is held. */
export function withoutJoinSlot(body: AuthStateBody, domain: string): AuthStateBody | null {
  if (!body.slots?.some((s) => s.domain === domain)) return null;
  const slots = body.slots.filter((s) => s.domain !== domain);
  const { slots: _s, ...rest } = body;
  return { ...rest, ...(slots.length ? { slots } : {}) };
}

/** Hybrid-signs a message as the box (its STK and ML-DSA key), purpose `flagship/server-join/v1`: ed ‖ mldsa. */
export type ServerJoinSigner = (message: Bytes) => Bytes | Promise<Bytes>;

const halves = (role: "join-slot" | "server", sig: Bytes) => ({ role, ed: hex(sig.subarray(0, 64)), mldsa: hex(sig.subarray(64)) });

/**
 * The box's `server-join` hop on `head` (its verified current state). Throws `slot-unavailable` when the head holds no
 * slot for the entry's domain under this recipe's key.
 */
export async function buildServerJoinHop(
  head: AuthStateBody,
  entry: AuthServerEntry,
  enrolmentSecret: Bytes,
  signAsServer: ServerJoinSigner,
  issuedAt: number,
  opts: { deterministic?: boolean } = {},
): Promise<AuthHop> {
  const key = deriveJoinKey(enrolmentSecret);
  try {
    const slot = head.slots?.find((s) => s.domain === entry.domain);
    if (!slot || slot.enrolKey.id !== key.pub.id) throw Object.assign(new Error("slot-unavailable"), { code: "slot-unavailable" });
    const body = applyServerJoin(head, entry, issuedAt);
    const hash = stateHash(body);
    const slotSig = hybridSign(key.secretKey, TAG_SERVER_JOIN, serverJoinMessage("slot", body.accountId, hash), opts);
    const serverSig = await signAsServer(serverJoinMessage("server", body.accountId, hash));
    return { body, sigs: sortHopSigs([halves("join-slot", slotSig), halves("server", serverSig)]), records: [] };
  } finally {
    key.secretKey.fill(0);
  }
}
