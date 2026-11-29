/**
 * The transport layer (docs/overlay-network.md §4): one way for the box to reach a peer. Providers
 * offer paths (the relay, a direct public address, the LAN), the shared picker orders them under the
 * privacy rule, and a route tries them in that order, dropping a path at its first failure. Every
 * path carries the same request to `https://<peer>`: TLS, SNI and the certificate check are the
 * peer's own on each one, so a path is a way to reach, never a reason to trust.
 */
import {
  isLanAddress,
  isOverlayAddress,
  isPublicAddress,
  pickPeerPaths,
  type LanEndpoint,
  type PeerPathKind,
  type PeerTrust,
} from "@flagship/protocol";
import type { LanFetch } from "../appCopy/lanFetch.js";

export interface PeerPath {
  id: string;
  kind: PeerPathKind;
  /** The address to dial for `lan` and `direct`; the relay goes by the peer's name. */
  endpoint?: LanEndpoint;
}

/** A source of paths to one peer. */
export type PathProvider = () => PeerPath[];

type Init = Parameters<LanFetch>[2];
export type RelayFetch = (url: string, init: Init) => Promise<Response>;

export interface PeerRouteOptions {
  trust: PeerTrust;
  providers: PathProvider[];
  /** Dials a `lan` or `direct` endpoint; null keeps the route on the relay. */
  endpointFetch: LanFetch | null;
  relayFetch: RelayFetch;
  /** A box's connection proves the peer itself (WebPKI on its name), so unproven paths are tried inline. */
  tryUnproven?: boolean;
  strangerDirectOptIn?: boolean;
  /** A path failed and the route moved on (its error, and the path it moves to). */
  onFallback?: (failed: PeerPath, error: Error) => void;
}

export interface PeerRoute {
  /** The path the next request takes first. */
  current(): PeerPath | null;
  /** Sends one request along the best working path; a non-relay failure moves to the next one. */
  fetch(url: string, init: Init): Promise<{ res: Response; path: PeerPath }>;
}

export const RELAY_PATH: PeerPath = { id: "relay", kind: "relay" };
export const relayProvider: PathProvider = () => [RELAY_PATH];

function endpointOk(e: unknown): e is LanEndpoint {
  const x = e as LanEndpoint | null;
  return typeof x?.address === "string" && Number.isInteger(x.port) && x.port > 0 && x.port < 65536;
}

const pathId = (kind: PeerPathKind, e: LanEndpoint) => `${kind}|${e.address.toLowerCase()}|${e.port}`;

/**
 * A local address of the peer to try: one on this box's own /24 (or /64) first. Never one of this
 * box's own addresses: every box can carry the same private address on an internal bridge, and
 * dialling it reaches this box. One endpoint only, as LAN-direct always did.
 */
export function pickLanEndpoint(offered: unknown, own: string[]): LanEndpoint | null {
  if (!Array.isArray(offered)) return null;
  const self = new Set(own.map((a) => a.toLowerCase()));
  const ok = offered.filter((e): e is LanEndpoint => endpointOk(e) && isLanAddress(e.address) && !self.has(e.address.toLowerCase()));
  const prefix = (a: string) => (a.includes(":") ? a.split(":").slice(0, 4).join(":") : a.split(".").slice(0, 3).join("."));
  const mine = new Set(own.map(prefix));
  return ok.find((e) => mine.has(prefix(e.address))) ?? ok[0] ?? null;
}

/** LAN-direct as a provider: the peer's offered LAN endpoints (docs/lan-direct.md). */
export function lanProvider(offered: unknown, own: string[]): PathProvider {
  const e = pickLanEndpoint(offered, own);
  return () => (e ? [{ id: pathId("lan", e), kind: "lan", endpoint: e }] : []);
}

/** The overlay's UDP path as a provider: the loopback end of a QUIC connection the overlay punched and dialed. */
export function udpProvider(endpoint: LanEndpoint | null): PathProvider {
  return () => (endpoint ? [{ id: pathId("udp-direct", endpoint), kind: "udp-direct", endpoint }] : []);
}

/** Direct access as a provider: the peer's public endpoints (IPv6 first, then a forwarded IPv4), at most 2. */
export function directProvider(offered: unknown, own: string[]): PathProvider {
  const self = new Set(own.map((a) => a.toLowerCase()));
  const ok = Array.isArray(offered)
    ? offered.filter(
        (e): e is LanEndpoint =>
          endpointOk(e) && isPublicAddress(e.address) && !isOverlayAddress(e.address) && !self.has(e.address.toLowerCase()),
      )
    : [];
  const sorted = [...ok.filter((e) => e.address.includes(":")), ...ok.filter((e) => !e.address.includes(":"))].slice(0, 2);
  return () => sorted.map((e) => ({ id: pathId("direct", e), kind: "direct", endpoint: e }));
}

export function openPeerRoute(o: PeerRouteOptions): PeerRoute {
  const known = new Map<string, PeerPath>();
  for (const provide of o.providers) for (const p of provide()) if (!known.has(p.id)) known.set(p.id, p);
  if (!o.endpointFetch) for (const [id, p] of known) if (p.kind !== "relay") known.delete(id);
  const failed = new Set<string>();
  const proven = new Set<string>();
  const order = (): PeerPath[] =>
    pickPeerPaths(
      [...known.values()].map((p) => ({ id: p.id, kind: p.kind, state: failed.has(p.id) ? "failed" : proven.has(p.id) ? "proven" : "unknown" })),
      { trust: o.trust, tryUnproven: o.tryUnproven ?? false, strangerDirectOptIn: o.strangerDirectOptIn ?? false },
    ).use.map((id) => known.get(id)!);

  return {
    current: () => order()[0] ?? null,
    async fetch(url, init) {
      const paths = order();
      if (paths.length === 0) throw new Error("no path to this peer");
      for (const [i, p] of paths.entries()) {
        if (p.kind === "relay") return { res: await o.relayFetch(url, init), path: p };
        try {
          const res = await o.endpointFetch!(p.endpoint!, url, init);
          proven.add(p.id);
          return { res, path: p };
        } catch (e) {
          failed.add(p.id);
          if (i < paths.length - 1) o.onFallback?.(p, e as Error);
          else throw e;
        }
      }
      throw new Error("no path to this peer");
    },
  };
}
