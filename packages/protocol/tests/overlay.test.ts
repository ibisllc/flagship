import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  OVERLAY_PREFIX,
  checkOverlayAddress,
  formatIpv6,
  isLanAddress,
  isOverlayAddress,
  overlayAddress,
  parseIpv6,
  pickPeerPaths,
  type OverlayRole,
  type PeerPathInput,
  type PeerPathPolicy,
} from "../src/index.js";

const dir = new URL("../test-vectors/overlay/", import.meta.url);
const addresses = JSON.parse(readFileSync(new URL("addresses.json", dir), "utf8"));
const paths = JSON.parse(readFileSync(new URL("paths.json", dir), "utf8"));
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

describe("overlay addresses (docs/overlay-network.md §2)", () => {
  it("uses the one Flagship /48", () => {
    expect(addresses.prefix).toBe(OVERLAY_PREFIX);
    expect(OVERLAY_PREFIX).toBe("fd21:4e7e:dae4::/48");
  });

  it("derives every vector", () => {
    for (const d of addresses.derive) {
      expect(overlayAddress(d.role as OverlayRole, unhex(d.publicKeyHex))).toBe(d.address);
      expect(isOverlayAddress(d.address)).toBe(true);
    }
  });

  it("gives one key different addresses in different roles", () => {
    const [a, b] = addresses.derive;
    expect(a.publicKeyHex).toBe(b.publicKeyHex);
    expect(a.address).not.toBe(b.address);
  });

  it("formats RFC 5952 and parses any spelling", () => {
    for (const f of addresses.format) expect(formatIpv6(unhex(f.hex))).toBe(f.text);
    for (const p of addresses.parse) {
      const b = parseIpv6(p.text);
      expect(b ? hex(b) : null, p.text).toBe(p.hex);
    }
  });

  it("checks an address against its key, in order", () => {
    for (const c of addresses.check) {
      expect(checkOverlayAddress(c.address, c.role, unhex(c.publicKeyHex)) ?? "ok", JSON.stringify(c)).toBe(c.result);
    }
  });

  it("never counts an overlay address as LAN", () => {
    for (const l of addresses.lan) {
      expect(isOverlayAddress(l.address), l.address).toBe(l.overlay);
      expect(isLanAddress(l.address), l.address).toBe(l.lan);
    }
  });
});

describe("the path picker (docs/overlay-network.md §4.2)", () => {
  for (const c of paths.cases as { name: string; paths: PeerPathInput[]; policy: PeerPathPolicy; expect: unknown }[]) {
    it(c.name, () => expect(pickPeerPaths(c.paths, c.policy)).toEqual(c.expect));
  }

  it("never lets a stranger see an address path without the opt-in", () => {
    const all: PeerPathInput[] = [
      { id: "l", kind: "lan", state: "proven" },
      { id: "d", kind: "direct", state: "proven" },
      { id: "r", kind: "relay", state: "failed" },
    ];
    for (const tryUnproven of [false, true]) {
      expect(pickPeerPaths(all, { trust: "stranger", tryUnproven }).use).toEqual(["r"]);
    }
  });
});
