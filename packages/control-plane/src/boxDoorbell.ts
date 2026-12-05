/**
 * The box doorbell: what a box would find if it polled `.com` right now,
 * answered on the heartbeat reply it already reads.
 *
 * Why: a box used to poll about a dozen `.com` lanes every 5 minutes (and the
 * alias list every minute), thousands of requests a day each, nearly all
 * answered "nothing". The Workers Free plan allows 100,000 requests a day for
 * everybody, so boxes alone capped it at about twenty accounts. The heartbeat
 * reply now carries this doorbell; a box that has a fresh one skips a poll the
 * doorbell says is empty (packages/server-daemon/src/doorbell.ts).
 *
 * Two kinds of answer:
 *
 *   lanes   Names of lanes with something waiting. A lane absent from the list
 *           would answer the box's poll with a 404 (nothing to collect), by the
 *           same rule the lane's own handler applies.
 *   stamps  A short digest of the body a list endpoint would return right now
 *           (aliases, device grants, admin-root rotations). The digest is of the
 *           real handler's own answer, so anything that changes what the box
 *           would read changes the stamp. A box refetches only when its stamp
 *           differs from the one it fetched under.
 *
 * Nothing here decides anything for the box: it only tells it when a poll can
 * be skipped, and the box still polls on a slow safety interval and whenever the
 * doorbell is missing or stale, so a doorbell that is wrong costs delay, never
 * a lost order.
 */

import { sha256 } from "@noble/hashes/sha256";
import type {
  AdminRootRotationStorage,
  DeviceCapabilityGrantStorage,
  DeviceIdentityStorage,
  SecretMailboxStorage,
  ServerMigrationStorage,
  ServerRecord,
  ServerTransferStorage,
  UserServiceAliasStorage,
  UsernameStorage,
  AccountKeyRotationStorage,
} from "@flagship/storage";
import type { HeadReceiptWire } from "@flagship/protocol";
import { bytesToHex } from "./hex.js";
import { handleListAdminRootRotations } from "./adminRootRotation.js";
import { accountKeyLaneStamp, buildAccountKeyLane } from "./accountKeyRotation.js";
import { handleListAccountDeviceGrants } from "./deviceCapabilityGrants.js";
import { handleListAppAliases } from "./serviceRename.js";
import { findMigrationAssignment } from "./serverMigration.js";
import { isRehomeReady } from "./serverTransfer.js";

export interface BoxDoorbell {
  v: 1;
  /** Lanes with something waiting: any of `swk`, `cgk`, `pairing`, `entitlement-deposit`,
   *  `rehome`, `migration` (box orders arrive by the box command lane, whose stamp is below). */
  lanes: string[];
  /** `commands`: a digest of the command lane's rows for this box (boxCommandLane.ts); absent without them. */
  stamps: { aliases: string; grants: string; rotations: string; keyRotations?: string; commands?: string };
  /**
   * The account's key epoch as `.com` holds it (account master-key rotation). A hint only: a box that
   * sees it above its own refuses requests signed with the old account key until it has verified the
   * hop itself, so a lying `.com` can delay a box, never move it.
   */
  keyEpoch?: number;
  /**
   * The account's head receipt (pq-suites.md §26.7, §28.7 R2): what keeps the box's held head fresh without a
   * chain fetch. The box verifies it under the receipt key certificate itself; absent without a receipt key.
   */
  receipt?: HeadReceiptWire;
}

export interface BoxDoorbellDeps {
  secretMailbox: Pick<SecretMailboxStorage, "pendingDepositPurposes">;
  serverMigrations: Pick<ServerMigrationStorage, "listForUser">;
  serverTransfers: Pick<ServerTransferStorage, "getOffer">;
  userServiceAliases: UserServiceAliasStorage;
  grants: DeviceCapabilityGrantStorage;
  identities: DeviceIdentityStorage;
  usernames: UsernameStorage;
  rotations: AdminRootRotationStorage;
  /** Account master-key rotation lane; absent, the doorbell carries no key epoch or stamp. */
  accountKeyRotations?: AccountKeyRotationStorage;
  /** The account's current head receipt by username; absent or null, the doorbell carries none. */
  headReceipt?: (username: string) => Promise<HeadReceiptWire | null>;
  /** The hashes of the commands the lane holds for this box, or null when `.com` cannot tell which box it is. */
  commandHashes?: (username: string, serverDomain: string, now: number) => Promise<string[] | null>;
  now?: () => number;
}

/** A short, stable digest of a handler's JSON answer. */
function stampOf(body: unknown): string {
  return bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(body)))).slice(0, 24);
}

/** Everything is read together (one round trip through RequestD1). */
export async function buildBoxDoorbell(
  deps: BoxDoorbellDeps,
  server: Pick<ServerRecord, "serverDomain" | "username" | "identityPubKeyHex">,
): Promise<BoxDoorbell> {
  const now = (deps.now ?? (() => Date.now()))();
  const host = server.serverDomain.toLowerCase();
  const user = server.username.toLowerCase();
  const keyLaneP = deps.accountKeyRotations
    ? buildAccountKeyLane({ usernames: deps.usernames, rotations: deps.accountKeyRotations, adminRootRotations: deps.rotations }, user)
    : Promise.resolve(null);
  const [purposes, sessions, transfer, aliases, grants, rotations, keyLane, receipt, commands] = await Promise.all([
    deps.secretMailbox.pendingDepositPurposes(server.serverDomain, now),
    deps.serverMigrations.listForUser(server.username),
    deps.serverTransfers.getOffer(server.serverDomain, now),
    handleListAppAliases({ userServiceAliases: deps.userServiceAliases }, user),
    handleListAccountDeviceGrants({ storage: deps.grants, identities: deps.identities, usernames: deps.usernames }, user),
    handleListAdminRootRotations({ usernames: deps.usernames, rotations: deps.rotations }, user),
    keyLaneP,
    deps.headReceipt ? deps.headReceipt(user).catch(() => null) : Promise.resolve(null),
    deps.commandHashes ? deps.commandHashes(user, host, now).catch(() => null) : Promise.resolve(null),
  ]);
  const lanes = new Set<string>(purposes);
  if (findMigrationAssignment(sessions, host)) lanes.add("migration");
  if (isRehomeReady(transfer)) lanes.add("rehome");
  return {
    v: 1,
    lanes: [...lanes].sort(),
    stamps: {
      aliases: stampOf(aliases.body),
      grants: stampOf(grants.body),
      rotations: stampOf(rotations.body),
      ...(keyLane ? { keyRotations: accountKeyLaneStamp(keyLane.lane) } : {}),
      ...(commands ? { commands: stampOf(commands) } : {}),
    },
    ...(keyLane ? { keyEpoch: keyLane.keyEpoch } : {}),
    ...(receipt ? { receipt } : {}),
  };
}
