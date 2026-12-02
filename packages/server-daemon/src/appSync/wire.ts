/**
 * What two servers say to each other for a live app sync (docs/app-sync-and-failover.md §4, §5). Every request from a
 * standby carries a hello signed with its server key (keyd purpose `flagship/app-sync-hello/v1`), checked by the
 * primary against `.com`'s server directory and the current sync order.
 */
import { legacyFieldGuard } from "@flagship/protocol";

export const TAG_APP_SYNC_HELLO = "flagship/app-sync-hello/v1";
export const APP_SYNC_STREAM_PATH = "/api/app-sync/stream";
export const APP_SYNC_PEER_PREFIX = "/api/app-sync/peer";
/** How far a hello's time may be from the primary's clock. */
export const HELLO_MAX_SKEW_MS = 5 * 60_000;

/**
 * What the hello opens: the replication stream, the files manifest, an archive of the files a standby asks for, the
 * pairing, or the peer's view of the app.
 */
export type HelloChannel = "stream" | "files" | "tar" | "pair" | "state";

export interface SyncHello {
  /** The standby's server FQDN. */
  from: string;
  /** The primary's server FQDN. */
  to: string;
  serviceId: string;
  channel: HelloChannel;
  /** The order's issuedAt the standby works under (both sides must agree on the order). */
  orderIssuedAt: number;
  /** The standby's highest known term: a primary that sees a higher one stops being primary. */
  term: number;
  /** `tar` only: SHA-256 (hex) of the request body, the NUL-joined paths asked for. */
  digest?: string;
  issuedAt: number;
}

export function syncHelloBytes(h: SyncHello): Uint8Array {
  for (const [k, v] of [["from", h.from], ["to", h.to], ["serviceId", h.serviceId], ["channel", h.channel]] as const) {
    if (!v) throw new Error(`app-sync hello: empty ${k}`);
    legacyFieldGuard(k, v);
  }
  if ((h.channel === "tar") !== (h.digest !== undefined)) throw new Error("app-sync hello: a digest goes with the tar channel only");
  if (h.digest !== undefined && !/^[0-9a-f]{64}$/.test(h.digest)) throw new Error("app-sync hello: bad digest");
  for (const [k, v] of [["orderIssuedAt", h.orderIssuedAt], ["term", h.term], ["issuedAt", h.issuedAt]] as const) {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error(`app-sync hello: bad ${k}`);
  }
  return new TextEncoder().encode(
    [TAG_APP_SYNC_HELLO, h.from, h.to, h.serviceId, h.channel, h.orderIssuedAt, h.term, h.digest ?? "", h.issuedAt].join("|"),
  );
}

export function parseHello(v: unknown): SyncHello | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  const channels: HelloChannel[] = ["stream", "files", "tar", "pair", "state"];
  if (typeof r.from !== "string" || typeof r.to !== "string" || typeof r.serviceId !== "string") return null;
  if (typeof r.channel !== "string" || !channels.includes(r.channel as HelloChannel)) return null;
  for (const k of ["orderIssuedAt", "term", "issuedAt"] as const) if (typeof r[k] !== "number") return null;
  if (r.digest !== undefined && typeof r.digest !== "string") return null;
  const h: SyncHello = {
    from: r.from,
    to: r.to,
    serviceId: r.serviceId,
    channel: r.channel as HelloChannel,
    orderIssuedAt: r.orderIssuedAt as number,
    term: r.term as number,
    ...(r.digest !== undefined ? { digest: r.digest as string } : {}),
    issuedAt: r.issuedAt as number,
  };
  try {
    syncHelloBytes(h);
  } catch {
    return null;
  }
  return h;
}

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
