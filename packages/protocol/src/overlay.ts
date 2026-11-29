/**
 * The overlay network, stage 1 (docs/overlay-network.md): addresses derived from keys in one fixed
 * Flagship ULA /48, and the path picker that applies the privacy rule.
 *
 *   digest  = SHA-512(UTF-8("flagship/overlay-address/v1|" + role + "|") || publicKey)
 *   address = fd21:4e7e:dae4 (6 bytes) || digest[0..10]
 *
 * An address is a name, not a credential: a peer is trusted for its key, and the address only has to
 * be the one that key derives.
 */
import { sha512 } from "@noble/hashes/sha2.js";
import type { Bytes } from "./types.js";

/** Chosen once at random (RFC 4193 §3.2, Global ID 0x214e7edae4, 2026-11-28). Never changes. */
export const OVERLAY_PREFIX = "fd21:4e7e:dae4::/48";
export const OVERLAY_PREFIX_BYTES: Readonly<Uint8Array> = Uint8Array.of(0xfd, 0x21, 0x4e, 0x7e, 0xda, 0xe4);
const TAG = "flagship/overlay-address/v1";

export type OverlayRole = "box-stk" | "device";
export const OVERLAY_ROLES: readonly OverlayRole[] = ["box-stk", "device"];

export function overlayAddressBytes(role: OverlayRole, publicKey: Bytes): Uint8Array {
  if (!OVERLAY_ROLES.includes(role)) throw new Error("unknown overlay role");
  if (publicKey.length !== 32) throw new Error("overlay keys are 32-byte Ed25519 keys");
  const head = new TextEncoder().encode(`${TAG}|${role}|`);
  const input = new Uint8Array(head.length + 32);
  input.set(head, 0);
  input.set(publicKey, head.length);
  const out = new Uint8Array(16);
  out.set(OVERLAY_PREFIX_BYTES, 0);
  out.set(sha512(input).subarray(0, 10), 6);
  return out;
}

export function overlayAddress(role: OverlayRole, publicKey: Bytes): string {
  return formatIpv6(overlayAddressBytes(role, publicKey));
}

/** 16 bytes from any valid IPv6 text (no zone, no IPv4 tail), or null. */
export function parseIpv6(text: string): Uint8Array | null {
  if (typeof text !== "string" || text.length === 0 || text.length > 39) return null;
  if (!/^[0-9a-fA-F:]+$/.test(text)) return null;
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    for (const g of s.split(":")) {
      if (g.length === 0 || g.length > 4) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = groups(halves[0]!);
  const tail = halves.length === 2 ? groups(halves[1]!) : [];
  if (!head || !tail) return null;
  let all: number[];
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    all = [...head, ...new Array<number>(fill).fill(0), ...tail];
  } else {
    if (head.length !== 8) return null;
    all = head;
  }
  const out = new Uint8Array(16);
  all.forEach((g, i) => {
    out[2 * i] = g >> 8;
    out[2 * i + 1] = g & 0xff;
  });
  return out;
}

/** RFC 5952 text: lowercase, no leading zeros, the longest run of 2+ zero groups as "::" (leftmost on a tie). */
export function formatIpv6(bytes: Bytes): string {
  if (bytes.length !== 16) throw new Error("an IPv6 address is 16 bytes");
  const g: number[] = [];
  for (let i = 0; i < 8; i++) g.push((bytes[2 * i]! << 8) | bytes[2 * i + 1]!);
  let bestAt = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      bestAt = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (a: number[]) => a.map((x) => x.toString(16)).join(":");
  if (bestLen < 2) return hex(g);
  return `${hex(g.slice(0, bestAt))}::${hex(g.slice(bestAt + bestLen))}`;
}

/** True for any IPv6 text inside the Flagship /48. */
export function isOverlayAddress(text: string): boolean {
  const b = parseIpv6(text);
  return b !== null && OVERLAY_PREFIX_BYTES.every((x, i) => b[i] === x);
}

export type OverlayAddressRefusal = "malformed" | "not-overlay" | "bad-key" | "key-mismatch";

/** Null when [address] is the one [publicKey] derives in [role]; else why not (checked in this order). */
export function checkOverlayAddress(address: string, role: OverlayRole, publicKey: Bytes): OverlayAddressRefusal | null {
  const b = parseIpv6(address);
  if (!b) return "malformed";
  if (!OVERLAY_PREFIX_BYTES.every((x, i) => b[i] === x)) return "not-overlay";
  if (publicKey.length !== 32 || !OVERLAY_ROLES.includes(role)) return "bad-key";
  const want = overlayAddressBytes(role, publicKey);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= want[i]! ^ b[i]!;
  return diff === 0 ? null : "key-mismatch";
}

// ---- The path picker (docs/overlay-network.md §4.2) ----

/** How much the caller and the peer already trust each other. Everything but `stranger` may see addresses. */
export type PeerTrust = "own" | "co-manager" | "member" | "stranger";
/** `udp-direct`: QUIC over UDP after hole punching (§9.1); same privacy class as `lan` and `direct`. */
export type PeerPathKind = "lan" | "udp-direct" | "direct" | "relay";
export const PEER_PATH_KINDS: readonly PeerPathKind[] = ["lan", "udp-direct", "direct", "relay"];
export type PeerPathState = "proven" | "unknown" | "failed";

export interface PeerPathInput {
  id: string;
  kind: PeerPathKind;
  state: PeerPathState;
}

export interface PeerPathPolicy {
  trust: PeerTrust;
  /** The owner's opt-in to show strangers the network address (with the warning). Off unless an order turns it on. */
  strangerDirectOptIn?: boolean;
  /** Try unproven paths inline (a box, whose connection is its own proof) instead of probing them first (a phone). */
  tryUnproven?: boolean;
}

export interface PeerPathPick {
  /** Attempt order; the relay, when given, is always last. */
  use: string[];
  /** Unproven paths to probe in the background (never with tryUnproven). */
  probe: string[];
  refused: { id: string; reason: "stranger-ip-hidden" }[];
  /** Failed paths left out of this pick. */
  skipped: string[];
}

/** A path that shows each side the other's network address. */
export function pathShowsAddress(kind: PeerPathKind): boolean {
  return kind !== "relay";
}

export function mayShowAddress(policy: PeerPathPolicy): boolean {
  return policy.trust !== "stranger" || policy.strangerDirectOptIn === true;
}

export function pickPeerPaths(paths: readonly PeerPathInput[], policy: PeerPathPolicy): PeerPathPick {
  const pick: PeerPathPick = { use: [], probe: [], refused: [], skipped: [] };
  const relays: string[] = [];
  type AddressKind = Exclude<PeerPathKind, "relay">;
  const proven: Record<AddressKind, string[]> = { lan: [], "udp-direct": [], direct: [] };
  const unknown: Record<AddressKind, string[]> = { lan: [], "udp-direct": [], direct: [] };
  for (const p of paths) {
    if (p.kind === "relay") {
      relays.push(p.id);
      continue;
    }
    if (!mayShowAddress(policy)) {
      pick.refused.push({ id: p.id, reason: "stranger-ip-hidden" });
      continue;
    }
    if (p.state === "failed") pick.skipped.push(p.id);
    else if (p.state === "proven") proven[p.kind].push(p.id);
    else unknown[p.kind].push(p.id);
  }
  // A proven LAN path, then a punched UDP path, then TCP to a public address (§9.1).
  pick.use.push(...proven.lan, ...proven["udp-direct"], ...proven.direct);
  const untried = [...unknown.lan, ...unknown["udp-direct"], ...unknown.direct];
  if (policy.tryUnproven) pick.use.push(...untried);
  else pick.probe.push(...untried);
  pick.use.push(...relays);
  return pick;
}
