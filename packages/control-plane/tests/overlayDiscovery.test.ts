import { describe, expect, it } from "vitest";
import {
  checkOverlayAddress,
  directAccessOrderSha256,
  ed,
  type DirectAccessOrder,
} from "@flagship/protocol";
import type { DirectAccessRecord, ServerRecord } from "@flagship/storage";
import { buildOverlayDiscovery, type OverlayDiscoveryDeps } from "../src/overlayDiscovery.js";

const U = "plucky-avocet";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const stk = (n: number) => hex(ed.getPublicKey(new Uint8Array(32).fill(n)));
const server = (name: string, n: number, extra: Partial<ServerRecord> = {}): ServerRecord => ({
  serverDomain: `${name}.${U}.flagship.services`,
  username: U,
  identityPubKeyHex: stk(n),
  registeredAt: 1,
  ...extra,
});

const order: DirectAccessOrder = {
  serverDomain: `home.${U}.flagship.services`,
  enabled: true,
  addresses: ["81.2.69.142", "2a02:8010:6400:1::10"],
  prefixes: ["2a02:8010:6400::/48"],
  port: 443,
  issuedAt: 1_900_000_000_000,
};
const record = (o: DirectAccessOrder, update?: object): DirectAccessRecord => ({
  serverDomain: o.serverDomain,
  username: U,
  orderJson: JSON.stringify(o),
  signatureHex: "00".repeat(64),
  orderSha256: directAccessOrderSha256(o),
  enabled: o.enabled,
  issuedAt: o.issuedAt,
  updateJson: update ? JSON.stringify(update) : null,
  updatedAt: o.issuedAt,
});

function deps(servers: ServerRecord[], orders: DirectAccessRecord[] = []): OverlayDiscoveryDeps {
  return {
    servers: { listForUser: async () => servers } as unknown as OverlayDiscoveryDeps["servers"],
    directAccess: { listOrdersForUser: async () => orders } as unknown as NonNullable<OverlayDiscoveryDeps["directAccess"]>,
  };
}

describe("overlay discovery on .com (docs/overlay-network.md §5)", () => {
  it("lists each live server with the address its STK derives and the relay path", async () => {
    const r = await buildOverlayDiscovery(deps([server("home", 1), server("cabin", 2)]), U);
    expect(r.prefix).toBe("fd21:4e7e:dae4::/48");
    expect(r.nodes.map((n) => n.serverDomain)).toEqual([`cabin.${U}.flagship.services`, `home.${U}.flagship.services`]);
    for (const n of r.nodes) {
      expect(checkOverlayAddress(n.address, "box-stk", Buffer.from(n.publicKeyHex, "hex"))).toBeNull();
      expect(n.paths).toEqual([{ kind: "relay", host: n.serverDomain }]);
    }
  });

  it("leaves revoked servers out", async () => {
    const r = await buildOverlayDiscovery(deps([server("home", 1), server("old", 3, { revokedAt: 5, revocationReason: "lost" })]), U);
    expect(r.nodes.map((n) => n.serverDomain)).toEqual([`home.${U}.flagship.services`]);
  });

  it("adds direct endpoints only while the owner's direct access is on", async () => {
    const on = await buildOverlayDiscovery(deps([server("home", 1)], [record(order)]), U);
    expect(on.nodes[0]!.paths.slice(1)).toEqual([
      { kind: "direct", address: "81.2.69.142", port: 443 },
      { kind: "direct", address: "2a02:8010:6400:1::10", port: 443 },
    ]);
    const off = await buildOverlayDiscovery(deps([server("home", 1)], [record({ ...order, enabled: false, addresses: [], prefixes: [] })]), U);
    expect(off.nodes[0]!.paths).toHaveLength(1);
  });

  it("follows the box's newest update for the order in force, and never lists a private address", async () => {
    const update = {
      serverDomain: order.serverDomain,
      orderSha256: directAccessOrderSha256(order),
      addresses: ["2a02:8010:6400:1::22"],
      port: 443,
      issuedAt: order.issuedAt + 1,
    };
    const r = await buildOverlayDiscovery(deps([server("home", 1)], [record(order, update)]), U);
    expect(r.nodes[0]!.paths.slice(1)).toEqual([{ kind: "direct", address: "2a02:8010:6400:1::22", port: 443 }]);
    const stale = await buildOverlayDiscovery(deps([server("home", 1)], [record(order, { ...update, orderSha256: "ab".repeat(32) })]), U);
    expect(stale.nodes[0]!.paths.slice(1).map((p) => (p as { address: string }).address)).toEqual(order.addresses);
    const json = JSON.stringify(r);
    expect(json).not.toMatch(/192\.168\.|"10\.|fd00:/);
  });
});
