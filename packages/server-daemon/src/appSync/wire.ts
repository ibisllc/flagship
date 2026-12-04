/**
 * What two servers say to each other for a live app sync (docs/app-sync-and-failover.md §4, §5). Every request from a
 * standby carries a hello signed with its server key (keyd purpose `flagship/app-sync-hello/v1`), checked by the
 * primary against `.com`'s server directory and the current sync order. The hello's bytes live in the protocol
 * package (appSyncCrown.ts), because `.com` checks the same hello when a box asks for the crown (channel `crown`).
 */
import { appSyncHelloBytes, parseAppSyncHello, TAG_APP_SYNC_HELLO, type AppSyncHello, type AppSyncHelloChannel } from "@flagship/protocol";

export { TAG_APP_SYNC_HELLO };
export const APP_SYNC_STREAM_PATH = "/api/app-sync/stream";
export const APP_SYNC_PEER_PREFIX = "/api/app-sync/peer";
/** How far a hello's time may be from the primary's clock. */
export const HELLO_MAX_SKEW_MS = 5 * 60_000;

/**
 * What the hello opens: the replication stream, the files manifest, an archive of the files a standby asks for, the
 * pairing, the peer's view of the app, or (to `.com`) the crown.
 */
export type HelloChannel = AppSyncHelloChannel;
export type SyncHello = AppSyncHello;

export const syncHelloBytes = (h: SyncHello): Uint8Array => appSyncHelloBytes(h);
export const parseHello = (v: unknown): SyncHello | null => parseAppSyncHello(v);

/** A relative path of plain segments inside the files folder. */
export function isSafeRelativePath(p: string): boolean {
  if (p.length === 0 || p.length > 1024 || p.startsWith("/") || p.includes("\\") || p.includes("\0")) return false;
  return p.split("/").every((s) => s !== "" && s !== "." && s !== "..");
}

/** The replication role a primary makes for one standby (Postgres identifiers: lowercase, short, no user input). */
export function replicationRoleFor(standbyFqdn: string, keyOf: (s: string) => string): string {
  return `flagship_repl_${keyOf(standbyFqdn).slice(0, 16)}`;
}

/** The physical replication slot a primary keeps for one standby. */
export function replicationSlotFor(standbyFqdn: string, keyOf: (s: string) => string): string {
  return `flagship_slot_${keyOf(standbyFqdn).slice(0, 16)}`;
}
