/**
 * Q01 P36 (B-19): a box offers another Flagship machine only the hybrid key exchange. A peer that can't do it fails
 * the handshake; the box does not fall back to a classical group. Machines that aren't Flagship's keep Node's defaults.
 */
import { createServer, type Server } from "node:tls";
import { connect } from "node:tls";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { makeLanFetch } from "../src/appCopy/lanFetch.js";
import { OutboundNet, PEER_ECDH_CURVE } from "../src/outboundProxy/outboundNet.js";
import { selfSigned } from "./helpers/selfSignedTls.js";

let server: Server | null = null;
afterEach(async () => {
  await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
  server = null;
});

async function start(curve?: string) {
  const m = await selfSigned("peer.test");
  server = createServer({ cert: m.cert, key: m.key, ...(curve ? { ecdhCurve: curve } : {}) }, (s) => {
    s.on("data", () => s.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok"));
    s.on("error", () => {});
  });
  await new Promise<void>((r) => server!.listen(0, "127.0.0.1", () => r()));
  return { port: (server.address() as AddressInfo).port, cert: m.cert };
}

describe("hybrid-only key exchange between Flagship machines", () => {
  it("peerWsOptions and the LAN fetch ask for the hybrid group only", async () => {
    expect(new OutboundNet().peerWsOptions("wss://x.example/").ecdhCurve).toBe(PEER_ECDH_CURVE);
    const hybrid = await start();
    const lan = makeLanFetch({ ca: hybrid.cert });
    const ok = await lan({ address: "127.0.0.1", port: hybrid.port }, "https://peer.test/x", { method: "GET", headers: {}, body: "" });
    expect(ok.status).toBe(200);
  });

  it("a peer that only offers a classical group is refused, with no fallback", async () => {
    const classical = await start("X25519");
    const lan = makeLanFetch({ ca: classical.cert });
    await expect(lan({ address: "127.0.0.1", port: classical.port }, "https://peer.test/x", { method: "GET", headers: {}, body: "" })).rejects.toThrow();
    await expect(
      new Promise((resolve, reject) => {
        const ws = new WebSocket(`wss://127.0.0.1:${classical.port}/`, { ca: classical.cert, servername: "peer.test", ...new OutboundNet().peerWsOptions("wss://x/") });
        ws.once("open", resolve);
        ws.once("error", reject);
      }),
    ).rejects.toThrow();
  });

  it("another server keeps Node's defaults (a classical-only provider still works through the plain client)", async () => {
    const classical = await start("X25519");
    const ok = await new Promise<boolean>((resolve) => {
      const c = connect({ port: classical.port, host: "127.0.0.1", rejectUnauthorized: false }, () => {
        c.destroy();
        resolve(true);
      });
      c.on("error", () => resolve(false));
    });
    expect(ok).toBe(true);
  });
});
