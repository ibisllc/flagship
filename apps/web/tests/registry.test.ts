import { describe, expect, it, vi } from "vitest";
import {
  TunnelRegistry,
  type RegisteredTunnel,
  type StreamCallbacks,
} from "../src/tunnel/registry.js";

function fakeTunnel(podCanonical: string): RegisteredTunnel {
  const streams = new Map<number, StreamCallbacks>();
  let nextStream = 1;
  return {
    podCanonical,
    send: vi.fn(),
    attachStream: (streamId, cbs) => streams.set(streamId, cbs),
    detachStream: (streamId) => streams.delete(streamId),
    nextStreamId: () => nextStream++,
  };
}

describe("TunnelRegistry — allocator-backed (N12b)", () => {
  it("registers a pod and finds it by its canonical", () => {
    const reg = new TunnelRegistry();
    const t = fakeTunnel("home.harry.flagship.services");
    const r = reg.register({ tunnel: t, canonicals: ["home.harry.flagship.services"] });
    expect(r.shortenedsHeld).toEqual([]); // pod-root canonical has no shortened
    expect(reg.findBySni("home.harry.flagship.services")).toBe(t);
  });

  it("a self-authored app's canonical wins the user-zone shortened", () => {
    const reg = new TunnelRegistry();
    const t = fakeTunnel("home.harry.flagship.services");
    reg.register({
      tunnel: t,
      canonicals: ["notes.home.harry.flagship.services"],
    });
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBe(t);
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(t);
  });

  it("preserves existing shortened on second pod (FCFS)", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const office = fakeTunnel("office.harry.flagship.services");
    reg.register({ tunnel: home, canonicals: ["notes.home.harry.flagship.services"] });
    reg.register({ tunnel: office, canonicals: ["notes.office.harry.flagship.services"] });
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(home);
  });

  it("explicit transfer reassigns the slot to the requester", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const office = fakeTunnel("office.harry.flagship.services");
    reg.register({ tunnel: home, canonicals: ["notes.home.harry.flagship.services"] });
    reg.register({ tunnel: office, canonicals: ["notes.office.harry.flagship.services"] });
    const r = reg.requestTransfer({
      podCanonical: office.podCanonical,
      fqdn: "notes.harry.flagship.services",
    });
    expect(r.ok).toBe(true);
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(office);
  });

  it("unregister removes the pod and redistributes orphans to a survivor", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const office = fakeTunnel("office.harry.flagship.services");
    reg.register({ tunnel: home, canonicals: ["notes.home.harry.flagship.services"] });
    reg.register({ tunnel: office, canonicals: ["notes.office.harry.flagship.services"] });
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(home);
    reg.unregister(home.podCanonical);
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(office);
  });

  it("findBySni is case-insensitive", () => {
    const reg = new TunnelRegistry();
    const t = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: t, canonicals: ["notes.home.harry.flagship.services"] });
    expect(reg.findBySni("NOTES.HOME.HARRY.flagship.services")).toBe(t);
  });

  it("size reflects the number of registered tunnels", () => {
    const reg = new TunnelRegistry();
    expect(reg.size()).toBe(0);
    reg.register({
      tunnel: fakeTunnel("home.harry.flagship.services"),
      canonicals: ["notes.home.harry.flagship.services"],
    });
    expect(reg.size()).toBe(1);
  });
});

describe("TunnelRegistry — A′ per-box wildcard routing", () => {
  it("a box claiming [<canonical>, *.<canonical>] receives service SNI one label under it", () => {
    const reg = new TunnelRegistry();
    const t = fakeTunnel("home.harry.flagship.services");
    reg.register({
      tunnel: t,
      canonicals: [
        "home.harry.flagship.services",
        "*.home.harry.flagship.services",
      ],
    });
    // Apex — also the SNI an ACME TLS-ALPN-01 validation arrives on.
    expect(reg.findBySni("home.harry.flagship.services")).toBe(t);
    // Hierarchical canonical service name = wildcard scope.
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBe(t);
    // Two labels deep is OUTSIDE the wildcard cert — must not route.
    expect(reg.findBySni("a.notes.home.harry.flagship.services")).toBeUndefined();
  });

  it("tier-2 <service>.<user> resolves via the slot allocator, independent of any wildcard", () => {
    const reg = new TunnelRegistry();
    const t = fakeTunnel("home.harry.flagship.services");
    reg.register({
      tunnel: t,
      canonicals: [
        "notes.home.harry.flagship.services",
        "*.home.harry.flagship.services",
      ],
    });
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(t);
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBe(t);
  });

  it("a user-zone wildcard claim is inert — it cannot hijack a sibling box's traffic", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const attic = fakeTunnel("attic.harry.flagship.services");
    reg.register({
      tunnel: home,
      canonicals: ["notes.home.harry.flagship.services"],
    });
    reg.register({
      tunnel: attic,
      canonicals: ["attic.harry.flagship.services", "*.harry.flagship.services"],
    });
    expect(reg.findBySni("home.harry.flagship.services")).toBe(home);
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBe(home);
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(home);
    // The wildcard bought attic nothing beyond its own name.
    expect(reg.findBySni("attic.harry.flagship.services")).toBe(attic);
  });

  it("another box's per-box wildcard claim is equally inert (even with the victim offline)", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const attic = fakeTunnel("attic.harry.flagship.services");
    reg.register({ tunnel: home, canonicals: ["home.harry.flagship.services"] });
    reg.register({
      tunnel: attic,
      canonicals: ["attic.harry.flagship.services", "*.home.harry.flagship.services"],
    });
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBe(home);
    reg.unregister(home.podCanonical);
    expect(reg.findBySni("notes.home.harry.flagship.services")).toBeUndefined();
    expect(reg.findBySni("home.harry.flagship.services")).toBeUndefined();
  });
});

describe("TunnelRegistry — custom-domain redirections (#86)", () => {
  it("resolves a custom fqdn to the pod's tunnel; removeRedirection clears it", () => {
    const reg = new TunnelRegistry();
    const pod = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: pod, canonicals: ["home.harry.flagship.services"] });
    expect(reg.findBySni("shop.example.com")).toBeUndefined();

    reg.addRedirection("Shop.Example.COM", "home.harry.flagship.services");
    expect(reg.redirectionCount()).toBe(1);
    expect(reg.findBySni("shop.example.com")).toBe(pod); // case-normalized

    reg.removeRedirection("shop.example.com");
    expect(reg.findBySni("shop.example.com")).toBeUndefined();
    expect(reg.redirectionCount()).toBe(0);
  });

  it("never shadows first-party flagship.services routing (consulted last)", () => {
    const reg = new TunnelRegistry();
    const pod = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: pod, canonicals: ["notes.home.harry.flagship.services"] });
    // A (mis)configured redirection for a real canonical must not win.
    reg.addRedirection("notes.harry.flagship.services", "home.harry.flagship.services");
    expect(reg.findBySni("notes.harry.flagship.services")).toBe(pod); // native path
  });

  it("survives a pod reconnect (keyed on podCanonical, not the WS object)", () => {
    const reg = new TunnelRegistry();
    const t1 = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: t1, canonicals: ["home.harry.flagship.services"] });
    reg.addRedirection("shop.example.com", "home.harry.flagship.services");
    expect(reg.findBySni("shop.example.com")).toBe(t1);

    // Reconnect: same canonical, brand-new tunnel object.
    const t2 = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: t2, canonicals: ["home.harry.flagship.services"] });
    expect(reg.findBySni("shop.example.com")).toBe(t2);
  });

  it("loadRedirections replaces the whole set (cold-start pull)", () => {
    const reg = new TunnelRegistry();
    const pod = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: pod, canonicals: ["home.harry.flagship.services"] });
    reg.addRedirection("old.example.com", "home.harry.flagship.services");
    reg.loadRedirections([
      ["a.example.com", "home.harry.flagship.services"],
      ["b.example.com", "home.harry.flagship.services"],
    ]);
    expect(reg.redirectionCount()).toBe(2);
    expect(reg.findBySni("old.example.com")).toBeUndefined();
    expect(reg.findBySni("a.example.com")).toBe(pod);
  });

  it("a redirection to an unknown pod resolves to undefined (no throw)", () => {
    const reg = new TunnelRegistry();
    reg.addRedirection("shop.example.com", "ghost.nobody.flagship.services");
    expect(reg.findBySni("shop.example.com")).toBeUndefined();
  });
  it("a redirection to an app's main name follows whoever holds the slot (0.5)", () => {
    const reg = new TunnelRegistry();
    const home = fakeTunnel("home.harry.flagship.services");
    const office = fakeTunnel("office.harry.flagship.services");
    reg.register({ tunnel: home, canonicals: ["notes.home.harry.flagship.services"] });
    reg.register({ tunnel: office, canonicals: ["notes.office.harry.flagship.services"] });
    reg.addRedirection("www.example.com", "notes.harry.flagship.services");
    reg.addRedirection("example.com", "notes.harry.flagship.services");
    expect(reg.findBySni("www.example.com")).toBe(home);
    reg.requestTransfer({ podCanonical: office.podCanonical, fqdn: "notes.harry.flagship.services" });
    expect(reg.findBySni("www.example.com")).toBe(office);
    reg.unregister(office.podCanonical);
    expect(reg.findBySni("example.com")).toBe(home);
    reg.unregister(home.podCanonical);
    expect(reg.findBySni("www.example.com")).toBeUndefined();
  });

  it("a redirection never chains through another redirection", () => {
    const reg = new TunnelRegistry();
    const pod = fakeTunnel("home.harry.flagship.services");
    reg.register({ tunnel: pod, canonicals: ["home.harry.flagship.services"] });
    reg.addRedirection("a.example.com", "home.harry.flagship.services");
    reg.addRedirection("b.example.com", "a.example.com");
    expect(reg.findBySni("b.example.com")).toBeUndefined();
  });
});
