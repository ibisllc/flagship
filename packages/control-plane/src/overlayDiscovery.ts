/**
 * Overlay discovery (docs/overlay-network.md §5): where the account's own servers can be reached right
 * now, for the holders of the account's read token (its own devices and servers). `.com` only helps
 * peers find endpoints: the address is derived from the STK it already holds, readers re-derive it and
 * trust a key only through their own pin. It never lists a LAN address (those stay between a box and
 * its devices), a device's endpoints, or anything about shares.
 */
import {
  OVERLAY_PREFIX,
  isPublicAddress,
  overlayAddress,
  parseDirectAccessOrder,
} from "@flagship/protocol";
import type { DirectAccessStorage, ServerStorage } from "@flagship/storage";
import { parseAddressUpdate } from "./directAccess.js";
import { hexToBytes } from "./hex.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

export interface OverlayDiscoveryDeps {
  servers: ServerStorage;
  directAccess?: DirectAccessStorage;
}

export type OverlayPath = { kind: "relay"; host: string } | { kind: "direct"; address: string; port: number };

export interface OverlayNode {
  role: "box-stk";
  serverDomain: string;
  publicKeyHex: string;
  address: string;
  paths: OverlayPath[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_DIRECT = 8;

function json(s: string | null | undefined): unknown {
  try {
    return s ? JSON.parse(s) : null;
  } catch {
    return null;
  }
}

export async function buildOverlayDiscovery(deps: OverlayDiscoveryDeps, username: string): Promise<{ prefix: string; nodes: OverlayNode[] }> {
  const u = username.toLowerCase();
  const [servers, orders] = await Promise.all([
    deps.servers.listForUser(u),
    deps.directAccess ? deps.directAccess.listOrdersForUser(u) : Promise.resolve([]),
  ]);
  const direct = new Map<string, OverlayPath[]>();
  for (const o of orders) {
    if (!o.enabled) continue;
    const order = parseDirectAccessOrder(json(o.orderJson));
    if (!order || !order.enabled) continue;
    const update = parseAddressUpdate(json(o.updateJson));
    // The box's newest accepted update for this order, else the order's exact addresses (what DNS publishes).
    const addresses = update && update.orderSha256 === o.orderSha256 ? update.addresses : order.addresses;
    const port = update && update.orderSha256 === o.orderSha256 ? update.port : order.port;
    direct.set(
      o.serverDomain.toLowerCase(),
      addresses.filter(isPublicAddress).slice(0, MAX_DIRECT).map((address) => ({ kind: "direct", address, port })),
    );
  }
  const nodes: OverlayNode[] = [];
  for (const s of servers) {
    if (s.revokedAt) continue;
    const key = s.identityPubKeyHex.toLowerCase();
    if (!HEX64.test(key)) continue;
    const domain = s.serverDomain.toLowerCase();
    nodes.push({
      role: "box-stk",
      serverDomain: domain,
      publicKeyHex: key,
      address: overlayAddress("box-stk", hexToBytes(key)),
      paths: [{ kind: "relay", host: domain }, ...(direct.get(domain) ?? [])],
    });
  }
  nodes.sort((a, b) => (a.serverDomain < b.serverDomain ? -1 : a.serverDomain > b.serverDomain ? 1 : 0));
  return { prefix: OVERLAY_PREFIX, nodes };
}

/** `GET /api/users/<u>/overlay`, behind the account read token (the route gates it like /pods). */
export async function handleGetOverlayDiscovery(deps: OverlayDiscoveryDeps, username: string): Promise<HandlerResponseWithHeaders> {
  return ok(await buildOverlayDiscovery(deps, username));
}
