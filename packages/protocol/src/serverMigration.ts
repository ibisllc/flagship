/**
 * Server migration — move a server to new hardware, SAME owner + SAME `<server>.<user>` name/identity
 * (docs/server-migration.md).
 *
 * The owner's authority is a `server.migrate` command (pq-suites.md §29.5, Q01 P29c) and, for the two admin controls at
 * `.com`, a `com.migration-control` command: neither is a message of this file. What stays here are the two STK-signed
 * phase messages of the NEW box, which `.com` checks against the box's registered identity:
 *
 * - {@link ServerMigrationAttach} — the NEW box announces itself (phase 2). `.com` additionally checks the claimed key IS
 *   the directory-bound identity of `newServerDomain`, that the pod belongs to the same account and that the session
 *   names it as its target.
 *
 * - {@link ServerMigrationAck} — the new box's STK-signed phase reports (`pre-seeded` after the restore completes;
 *   `take-over` after the final delta is applied). The take-over ack is the fail-safe key-off signal: it is what lets
 *   `.com` mark the eviction successor-confirmed (the old box's wipe gate) and rebind the directory identity.
 *
 * Canonical bytes are `|`-joined, field-guarded, `flagship/<purpose>/v1` tagged (canonicalBase.ts conventions);
 * hostnames/hex are lowercased into the bytes so casing never changes a signature.
 */
import { ed } from "./edSync.js";
import { legacyFieldGuard } from "./canonicalBase.js";
import type { Bytes, Keypair } from "./types.js";

const TAG_MIGRATION_ATTACH = "flagship/server-migration-attach/v1";
const TAG_MIGRATION_ACK = "flagship/server-migration-ack/v1";

export interface ServerMigrationAttach {
  /** The migrating (old) pod FQDN this attach targets. */
  serverDomain: string;
  /** The new box's OWN registered pod FQDN (the provisional second-pod name). */
  newServerDomain: string;
  /** The new box's registered identity (STK) pubkey, hex — the signer. */
  newStkPubHex: string;
  issuedAt: number;
}

export type MigrationAckPhase = "pre-seeded" | "take-over";

export interface ServerMigrationAck {
  /** The migrating (old) pod FQDN. */
  serverDomain: string;
  /** The acking box's STK pubkey, hex — must equal the session's attached new STK. */
  stkPubHex: string;
  phase: MigrationAckPhase;
  issuedAt: number;
}

function canonicalServerMigrationAttach(a: ServerMigrationAttach): Bytes {
  legacyFieldGuard("serverDomain", a.serverDomain);
  legacyFieldGuard("newServerDomain", a.newServerDomain);
  legacyFieldGuard("newStkPubHex", a.newStkPubHex);
  return new TextEncoder().encode(
    [
      TAG_MIGRATION_ATTACH,
      a.serverDomain.toLowerCase(),
      a.newServerDomain.toLowerCase(),
      a.newStkPubHex.toLowerCase(),
      a.issuedAt,
    ].join("|"),
  );
}

function canonicalServerMigrationAck(a: ServerMigrationAck): Bytes {
  legacyFieldGuard("serverDomain", a.serverDomain);
  legacyFieldGuard("stkPubHex", a.stkPubHex);
  legacyFieldGuard("phase", a.phase);
  return new TextEncoder().encode(
    [
      TAG_MIGRATION_ACK,
      a.serverDomain.toLowerCase(),
      a.stkPubHex.toLowerCase(),
      a.phase,
      a.issuedAt,
    ].join("|"),
  );
}

/** Signed by the NEW box's registered identity (STK) key. */
export function signServerMigrationAttach(a: ServerMigrationAttach, stk: Keypair): Bytes {
  return ed.sign(canonicalServerMigrationAttach(a), stk.privateKey);
}

export function verifyServerMigrationAttach(
  a: ServerMigrationAttach,
  sig: Bytes,
  stkPub: Bytes,
): boolean {
  try {
    return ed.verify(sig, canonicalServerMigrationAttach(a), stkPub);
  } catch {
    return false;
  }
}

/** Signed by the attached new box's STK key. */
export function signServerMigrationAck(a: ServerMigrationAck, stk: Keypair): Bytes {
  return ed.sign(canonicalServerMigrationAck(a), stk.privateKey);
}

export function verifyServerMigrationAck(
  a: ServerMigrationAck,
  sig: Bytes,
  stkPub: Bytes,
): boolean {
  try {
    return ed.verify(sig, canonicalServerMigrationAck(a), stkPub);
  } catch {
    return false;
  }
}
