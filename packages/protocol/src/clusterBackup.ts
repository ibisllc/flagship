/**
 * Cluster backup (docs/plans-and-backup-offer.md §10.3): the account's own servers keep a copy of each other's
 * newest scheduled archive. The archive is sealed under the account's keys, so a holder keeps ciphertext only.
 *
 * Placement: one holder per source, the eligible sibling with the highest
 * SHA-256("flagship/cluster-placement/v1|<source>|<holder>") (rendezvous hashing). The source is never a candidate.
 *
 * Frames from the source to the holder are signed by the source's box key:
 *
 *   flagship/cluster-backup-frame/v1|<op>|<from>|<to>|<archiveId>|<offset>|<bodySha256>|<issuedAt>
 *
 * op: `offer` (body: the generation's description, JSON), `put` (body: bytes at `offset`), `commit`, `release`
 * (the holder drops this source's copies), `status` (the holder answers what it holds for the source).
 */
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";

export const TAG_CLUSTER_PLACEMENT = "flagship/cluster-placement/v1";
export const TAG_CLUSTER_FRAME = "flagship/cluster-backup-frame/v1";
export const CLUSTER_FRAME_OPS = ["offer", "put", "commit", "release", "status"] as const;
export type ClusterFrameOp = (typeof CLUSTER_FRAME_OPS)[number];

/** Servers in a Pro cluster (Pro Max: any number). */
export const CLUSTER_PRO_MAX_SERVERS = 3;
/** Bytes one `put` carries at most. */
export const CLUSTER_CHUNK_BYTES = 8 * 1024 * 1024;
export const CLUSTER_FRAME_SKEW_MS = 5 * 60_000;

const enc = (s: string) => new TextEncoder().encode(s);
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const DOMAIN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;

export function clusterPlacementScore(source: string, holder: string): string {
  return toHex(sha256(enc([TAG_CLUSTER_PLACEMENT, source.toLowerCase(), holder.toLowerCase()].join("|"))));
}

/**
 * The holders for `source`, best first, among `candidates` (the source itself and duplicates dropped). The first
 * `copies` are where copies go; the rest is the order to fall back in.
 */
export function clusterHolders(source: string, candidates: readonly string[]): string[] {
  const self = source.toLowerCase();
  const uniq = [...new Set(candidates.map((c) => c.toLowerCase()))].filter((c) => c !== self);
  return uniq
    .map((c) => ({ c, s: clusterPlacementScore(self, c) }))
    .sort((a, b) => (a.s < b.s ? 1 : a.s > b.s ? -1 : 0))
    .map((x) => x.c);
}

/**
 * Which of the account's servers (in server order) take part under a plan: Pro the first
 * {@link CLUSTER_PRO_MAX_SERVERS}, Pro Max every one, Free none.
 */
export function clusterMembers(ordered: readonly string[], tier: string): string[] {
  if (tier === "maker") return [...ordered];
  if (tier === "hobby") return ordered.slice(0, CLUSTER_PRO_MAX_SERVERS);
  return [];
}

export interface ClusterFrame {
  op: ClusterFrameOp;
  from: string;
  to: string;
  /** Empty for `release` and `status`. */
  archiveId: string;
  offset: number;
  /** SHA-256 hex of the request body (of the empty body when there is none). */
  bodySha256: string;
  issuedAt: number;
}

export function clusterFrameCanonicalBytes(f: ClusterFrame): Bytes {
  if (!(CLUSTER_FRAME_OPS as readonly string[]).includes(f.op)) throw new Error("cluster-frame: bad op");
  if (!DOMAIN.test(f.from) || !DOMAIN.test(f.to) || f.from === f.to) throw new Error("cluster-frame: bad server");
  const named = f.op === "offer" || f.op === "put" || f.op === "commit";
  if (named ? !HEX32.test(f.archiveId) : f.archiveId !== "") throw new Error("cluster-frame: bad archiveId");
  if (!Number.isSafeInteger(f.offset) || f.offset < 0 || (f.op !== "put" && f.offset !== 0)) throw new Error("cluster-frame: bad offset");
  if (!HEX64.test(f.bodySha256)) throw new Error("cluster-frame: bad body digest");
  if (!Number.isSafeInteger(f.issuedAt) || f.issuedAt < 0) throw new Error("cluster-frame: bad issuedAt");
  return enc([TAG_CLUSTER_FRAME, f.op, f.from, f.to, f.archiveId, String(f.offset), f.bodySha256, String(f.issuedAt)].join("|"));
}

export function clusterBodySha256(body: Bytes): string {
  return toHex(sha256(body));
}

/** What an `offer` carries: the generation the source will send. */
export interface ClusterOffer {
  archiveId: string;
  createdAt: number;
  /** Size and SHA-256 of the whole `.flagship` file. */
  bytes: number;
  sha256: string;
}

export function parseClusterOffer(v: unknown): ClusterOffer | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const x = v as Record<string, unknown>;
  if (typeof x.archiveId !== "string" || !HEX32.test(x.archiveId)) return null;
  if (typeof x.sha256 !== "string" || !HEX64.test(x.sha256)) return null;
  if (typeof x.bytes !== "number" || !Number.isSafeInteger(x.bytes) || x.bytes <= 0) return null;
  if (typeof x.createdAt !== "number" || !Number.isSafeInteger(x.createdAt) || x.createdAt < 0) return null;
  return { archiveId: x.archiveId, createdAt: x.createdAt, bytes: x.bytes, sha256: x.sha256 };
}
