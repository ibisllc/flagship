/**
 * The owner's server order on the box (docs/server-order.md; Q01 P29: a `server.order` command, adopted through the
 * box command gate, commandRoute.test.ts): gossip frames carry the held command to siblings; leadership follows the
 * order and passes down it while higher servers are down.
 */
import { describe, expect, it } from "vitest";
import { ed, macGossip, openGossip, sealGossip, type Command, type GossipAnnouncement, type Keypair } from "@flagship/protocol";
import { buildGossipIngestHandler } from "../src/gossip/gossipHttp.js";
import { buildGossipLoop } from "../src/gossip/gossipLoop.js";
import { SiblingView } from "../src/gossip/siblingView.js";
import { accountLeader, leadsSnapshot, type SelfMember } from "../src/gossip/election.js";
import type { RouteClaimer } from "../src/gossip/routeClaimer.js";

const USER = "harry";
const CGK = new Uint8Array(32).fill(7);
const key = (seed: number): Keypair => {
  const privateKey = new Uint8Array(32).fill(seed);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
};
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const [A, B, C] = [hex(key(10).publicKey), hex(key(11).publicKey), hex(key(12).publicKey)];

function orderCommand(issuedAt: number): { command: Command } {
  return {
    command: {
      v: 1, op: "server.order", accountId: "11".repeat(16), serverId: "*", signer: "22".repeat(32), authVersion: 2, stateHash: "33".repeat(32),
      payload: { order: ["44".repeat(32)], opId: "55".repeat(16) }, nonce: "66".repeat(16), issuedAt, expiresAt: issuedAt + 60_000,
      sig: { cred: "22".repeat(32), ed: "00", mldsa: "00" },
    } as unknown as Command,
  };
}

describe("gossip carries the order", () => {
  class NoopClaimer implements RouteClaimer {
    holds() { return false; }
    async claim() {}
    async release() {}
  }

  it("a frame carries the held order and its date; a sibling's ingest offers it", async () => {
    const order = orderCommand(100);
    let posted: Uint8Array | null = null;
    const loop = buildGossipLoop({
      cgk: CGK,
      view: new SiblingView(10_000),
      claimer: new NoopClaimer(),
      broadcastUrl: "https://broadcast--harry.flagship.services",
      fetchImpl: (async (_u: string, init?: { body?: Uint8Array }) => {
        posted = init?.body ?? null;
        return { ok: true, status: 204 } as Response;
      }) as unknown as typeof fetch,
      now: () => 1000,
      readSelf: () => ({ user: USER, name: "a.harry.flagship.services", birthAuthHex: A, birthDate: 1, order, services: [] }),
    });
    await loop.tick();
    const frame = JSON.parse(Buffer.from(openGossip(posted!, CGK)).toString("utf8")) as {
      announcement: GossipAnnouncement; serverOrder: { command: Command };
    };
    expect(frame.announcement.orderDate).toBe(100);
    expect(frame.serverOrder).toEqual(order);

    const offered: unknown[] = [];
    const ingest = buildGossipIngestHandler({
      cgk: CGK, view: new SiblingView(10_000), user: USER, selfId: "b.harry.flagship.services",
      onServerOrder: (raw) => void offered.push(raw),
    });
    const plaintext = new TextEncoder().encode(
      JSON.stringify({ announcement: frame.announcement, mac: macGossip(frame.announcement, CGK), serverOrder: order }),
    );
    await ingest({ method: "POST", path: "/internal/gossip", headers: {}, body: Buffer.from(sealGossip(plaintext, CGK)) });
    expect(offered).toEqual([order]);
  });
});

describe("leadership follows the order", () => {
  const self = (rank: number | null, services: string[] = ["blog"]): SelfMember => ({
    id: "a.harry.flagship.services", domain: "a.harry.flagship.services", stkHex: A, birthDate: 1, orderRank: rank, services,
  });
  const sib = (domain: string, stkHex: string, rank: number | null, liveness: "live" | "unreachable" = "live") => ({
    id: domain, domain, stkHex, birthDate: 5, orderRank: rank, liveness, services: ["blog"],
  });

  it("the first live server in the order leads; the role passes down and comes back", () => {
    const b = sib("b.harry.flagship.services", B, 0);
    const c = sib("c.harry.flagship.services", C, 1);
    expect(accountLeader({ self: self(2), liveSiblings: [b, c] })).toBe("b.harry.flagship.services");
    expect(leadsSnapshot({ self: self(2), liveSiblings: [b, c] }).blog?.leaderFqdn).toBe("b.harry.flagship.services");
    const bDown = { ...b, liveness: "unreachable" as const };
    expect(accountLeader({ self: self(2), liveSiblings: [bDown, c] })).toBe("c.harry.flagship.services");
    expect(accountLeader({ self: self(2), liveSiblings: [c] })).toBe("c.harry.flagship.services");
    expect(accountLeader({ self: self(2), liveSiblings: [b, c] })).toBe("b.harry.flagship.services");
  });

  it("an unlisted server comes after every listed one", () => {
    const c = sib("c.harry.flagship.services", C, 0);
    expect(accountLeader({ self: self(null), liveSiblings: [c] })).toBe("c.harry.flagship.services");
  });
});

