import { describe, expect, it } from "vitest";
import {
  directProvider,
  lanProvider,
  openPeerRoute,
  relayProvider,
  type PeerRouteOptions,
} from "../src/transport/peerTransport.js";

const init = { method: "POST", headers: {}, body: "{}" };
const URL_ = "https://home2.alice.flagship.services/api/app-copy/export";

function harness(over: Partial<PeerRouteOptions> & { failing?: Set<string> } = {}) {
  const calls: string[] = [];
  const failing = over.failing ?? new Set<string>();
  const route = openPeerRoute({
    trust: "own",
    tryUnproven: true,
    providers: over.providers ?? [
      lanProvider([{ address: "192.168.1.20", port: 443 }], ["192.168.1.10"]),
      directProvider([{ address: "81.2.69.142", port: 443 }, { address: "2a02:8010:6400:1::10", port: 443 }], []),
      relayProvider,
    ],
    endpointFetch: async (e) => {
      calls.push(e.address);
      if (failing.has(e.address)) throw new Error("no answer");
      return new Response("ok");
    },
    relayFetch: async () => {
      calls.push("relay");
      return new Response("relayed");
    },
    ...over,
  });
  return { route, calls };
}

describe("the box's transport layer (docs/overlay-network.md §4)", () => {
  it("prefers the LAN, then a direct IPv6, then a forwarded IPv4, then the relay", async () => {
    const failing = new Set(["192.168.1.20", "2a02:8010:6400:1::10", "81.2.69.142"]);
    const fellBack: string[] = [];
    const { route, calls } = harness({ failing, onFallback: (p) => fellBack.push(p.kind) });
    const { path } = await route.fetch(URL_, init);
    expect(path.kind).toBe("relay");
    expect(calls).toEqual(["192.168.1.20", "2a02:8010:6400:1::10", "81.2.69.142", "relay"]);
    expect(fellBack).toEqual(["lan", "direct", "direct"]);
  });

  it("drops a failing path for good and keeps a working one", async () => {
    const { route, calls } = harness({ failing: new Set(["192.168.1.20"]) });
    expect((await route.fetch(URL_, init)).path.kind).toBe("direct");
    expect((await route.fetch(URL_, init)).path.kind).toBe("direct");
    expect(calls).toEqual(["192.168.1.20", "2a02:8010:6400:1::10", "2a02:8010:6400:1::10"]);
    expect(route.current()?.endpoint?.address).toBe("2a02:8010:6400:1::10");
  });

  it("always has the relay, and a relay failure is the request's", async () => {
    const { route } = harness({ providers: [relayProvider], relayFetch: async () => Promise.reject(new Error("relay down")) });
    await expect(route.fetch(URL_, init)).rejects.toThrow("relay down");
    expect(route.current()?.kind).toBe("relay");
  });

  it("never dials an address for a stranger unless the owner opted in", async () => {
    const stranger = harness({ trust: "stranger" });
    expect((await stranger.route.fetch(URL_, init)).path.kind).toBe("relay");
    expect(stranger.calls).toEqual(["relay"]);
    const optedIn = harness({ trust: "stranger", strangerDirectOptIn: true });
    expect((await optedIn.route.fetch(URL_, init)).path.kind).toBe("lan");
  });

  it("stays on the relay with no endpoint fetch (a relay-only box)", async () => {
    const { route, calls } = harness({ endpointFetch: null });
    expect(route.current()?.kind).toBe("relay");
    await route.fetch(URL_, init);
    expect(calls).toEqual(["relay"]);
  });

  it("offers only real LAN and public endpoints", () => {
    expect(lanProvider([{ address: "8.8.8.8", port: 443 }, { address: "fd21:4e7e:dae4::1", port: 443 }], [])()).toEqual([]);
    expect(
      directProvider(
        [
          { address: "192.168.1.2", port: 443 },
          { address: "fd21:4e7e:dae4::1", port: 443 },
          { address: "2001:db8::1", port: 443 },
          { address: "81.2.69.142", port: 0 },
          { address: "81.2.69.142", port: 443 },
        ],
        ["81.2.69.142"],
      )(),
    ).toEqual([]);
    expect(directProvider("nope", [])()).toEqual([]);
  });
});
