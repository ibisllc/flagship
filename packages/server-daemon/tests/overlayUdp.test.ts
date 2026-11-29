import { EventEmitter } from "node:events";
import { createSocket } from "node:dgram";
import { existsSync } from "node:fs";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import https from "node:https";
import { createInterface } from "node:readline";
import { startLanListener } from "../src/lanDirect.js";
import { selfSigned } from "./helpers/selfSignedTls.js";
import { describe, expect, it } from "vitest";
import { checkOverlayQuicPeer, ed, overlayAddress, stunBindingResponse, stunRequestTransactionId, type PunchOffer } from "@flagship/protocol";
import { buildOverlayPunchHttp, fetchUdpEchoEndpoints, hostCandidateAddresses, OverlayUdp, OVERLAY_PUNCH_PATH, pinnedOverlayBinary } from "../src/transport/overlayUdp.js";
import type { HttpRequest } from "../src/runtime.js";

const stk = (() => {
  const privateKey = new Uint8Array(32).fill(0x31);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
})();
const stkHex = Buffer.from(stk.publicKey).toString("hex");
const NOW = 1_800_000_000_000;
const SPKI = "5a".repeat(32);

/** The binary's line protocol, in-process: records every request. */
function fakeChild() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const child = Object.assign(new EventEmitter(), { stdin, stdout, stderr: new PassThrough(), kill: () => true });
  const seen: Array<Record<string, unknown>> = [];
  let buf = "";
  stdin.on("data", (d: Buffer) => {
    buf += d.toString();
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const req = JSON.parse(buf.slice(0, i)) as Record<string, unknown>;
      buf = buf.slice(i + 1);
      seen.push(req);
      const answer =
        req.op === "reflect"
          ? { id: req.id, ok: true, answers: [
              { server: "149.248.216.86:3478", address: "93.184.216.34", port: 40000 },
              { server: "149.248.216.86:3479", address: "93.184.216.34", port: 40000 },
            ] }
          : { id: req.id, ok: true };
      stdout.write(`${JSON.stringify(answer)}\n`);
    }
  });
  setTimeout(() => stdout.write(`${JSON.stringify({ ev: "ready", port: 4433, spkiSha256: SPKI })}\n`), 1);
  return { child, seen };
}

async function overlay(opts: { stranger?: boolean } = {}) {
  const f = fakeChild();
  const o = new OverlayUdp({
    binary: "/fake/flagship-overlay",
    backendPort: 1,
    stkPubHex: stkHex,
    sign: (m) => ed.sign(m, stk.privateKey),
    echoEndpoints: async () => [{ address: "149.248.216.86", port: 3478 }, { address: "149.248.216.86", port: 3479 }],
    hostAddresses: () => ["192.168.1.20", "2a02:8010:6400:7::1"],
    strangerDirect: () => opts.stranger === true,
    now: () => NOW,
    log: () => {},
    spawnChild: () => f.child as never,
  });
  expect(await o.start()).toBe(true);
  return { o, seen: f.seen };
}

const offer: PunchOffer = {
  v: 1,
  nonce: "ab".repeat(16),
  candidates: [
    { kind: "srflx", address: "198.51.100.7".replace("198.51.100", "203.0.114"), port: 61000 },
    { kind: "host", address: "192.168.1.40", port: 50000 },
  ],
  mapping: "independent",
};

describe("the overlay's UDP path on the box (docs/overlay-network.md §9)", () => {
  it("answers an owner device with its candidates and an STK-vouched outer key, and punches toward the offer", async () => {
    const { o, seen } = await overlay();
    const a = await o.answerPunch(offer, "own");
    expect(a && "quicKey" in a).toBe(true);
    if (!a || !("quicKey" in a)) return;
    expect(a.candidates).toEqual([
      { kind: "srflx", address: "93.184.216.34", port: 40000 },
      { kind: "host", address: "192.168.1.20", port: 4433 },
      { kind: "host", address: "2a02:8010:6400:7::1", port: 4433 },
    ]);
    expect(a.mapping).toBe("independent");
    expect(a.windowMs).toBe(3000);
    // The phone's check of the outer key against the overlay address of the STK it pinned.
    const check = {
      binding: a.quicKey.binding,
      signatureHex: a.quicKey.signatureHex,
      dialedAddress: overlayAddress("box-stk", stk.publicKey),
      role: "box-stk" as const,
      trustedKeyHex: stkHex,
      presentedSpkiSha256: SPKI,
      now: NOW + 1000,
    };
    expect(checkOverlayQuicPeer(check)).toBeNull();
    expect(checkOverlayQuicPeer({ ...check, presentedSpkiSha256: "00".repeat(32) })).toBe("spki-mismatch");
    const punch = seen.find((r) => r.op === "punch")!;
    expect(punch.targets).toEqual(["192.168.1.40:50000", "203.0.114.7:61000"]);
    expect(punch.allow).toEqual(["203.0.114.7", "192.168.1.40"]);
    expect(punch.nonce).toBe(offer.nonce);
    o.close();
  });

  it("never shows a stranger a candidate, and never punches for one", async () => {
    const { o, seen } = await overlay();
    expect(await o.answerPunch(offer, "stranger")).toEqual({ v: 1, nonce: offer.nonce, refused: "stranger-ip-hidden" });
    expect(seen.some((r) => r.op === "punch" || r.op === "reflect")).toBe(false);
    o.close();
    const withOptIn = await overlay({ stranger: true });
    const a = await withOptIn.o.answerPunch(offer, "stranger");
    expect(a && "candidates" in a && a.candidates.length > 0).toBe(true);
    withOptIn.o.close();
  });

  it("refuses an unreadable offer, and a box without the binary says not-available", async () => {
    const { o } = await overlay();
    expect(await o.answerPunch({ ...offer, candidates: [{ kind: "host", address: "127.0.0.1", port: 1 }] }, "own")).toBeNull();
    o.close();
    const none = new OverlayUdp({ binary: null, backendPort: 1, stkPubHex: stkHex, sign: () => new Uint8Array(64), echoEndpoints: async () => [], hostAddresses: () => [], strangerDirect: () => false });
    expect(await none.start()).toBe(false);
    expect(await none.answerPunch(offer, "own")).toEqual({ v: 1, nonce: offer.nonce, refused: "not-available" });
  });

  it("offers only LAN and public interface addresses as host candidates", () => {
    expect(hostCandidateAddresses(["127.0.0.1", "192.168.1.20", "169.254.1.1", "100.64.0.9", "fd21:4e7e:dae4::1", "fe80::1", "2a02:8010:6400:7::1", "93.184.216.34"])).toEqual([
      "192.168.1.20",
      "2a02:8010:6400:7::1",
      "93.184.216.34",
    ]);
  });

  it("serves the punch route to owner devices only, and answers even without the provider", async () => {
    const { o } = await overlay();
    const req = (body: unknown): HttpRequest => ({ method: "POST", url: OVERLAY_PUNCH_PATH, headers: {}, body: Buffer.from(JSON.stringify(body)) }) as unknown as HttpRequest;
    const open = buildOverlayPunchHttp({ overlay: o, denyCompanion: () => null });
    const r = await open(OVERLAY_PUNCH_PATH, "POST", req({ offer }));
    expect(JSON.parse(String(r!.body)).quicKey.binding.nodeKeyHex).toBe(stkHex);
    const companion = buildOverlayPunchHttp({ overlay: o, denyCompanion: () => ({ status: 403, headers: {}, body: "{}" }) });
    expect((await companion(OVERLAY_PUNCH_PATH, "POST", req({ offer })))!.status).toBe(403);
    const without = buildOverlayPunchHttp({ overlay: null, denyCompanion: () => null });
    expect(JSON.parse(String((await without(OVERLAY_PUNCH_PATH, "POST", req({ offer })))!.body))).toEqual({ v: 1, nonce: offer.nonce, refused: "not-available" });
    expect((await open(OVERLAY_PUNCH_PATH, "POST", req({ offer: { v: 1 } })))!.status).toBe(400);
    o.close();
  });

  it("runs only a binary the release pins", () => {
    expect(pinnedOverlayBinary("/nonexistent", {}).reason).toBe("no-binary");
    expect(pinnedOverlayBinary("/nonexistent", { FLAGSHIP_OVERLAY_UDP: "0" }).reason).toBe("switched-off");
  });

  it("reads the echo endpoints .com names", async () => {
    const fake = (async () => new Response(JSON.stringify({ udpEcho: [{ address: "149.248.216.86", port: 3478 }, { address: 1, port: 2 }] }))) as unknown as typeof fetch;
    expect(await fetchUdpEchoEndpoints("https://flagshipserver.com", fake)).toEqual([{ address: "149.248.216.86", port: 3478 }]);
    expect(await fetchUdpEchoEndpoints(undefined, fake)).toEqual([]);
  });

  const built = fileURLToPath(new URL("../../../rust/target/debug/flagship-overlay", import.meta.url));
  it.skipIf(!existsSync(built))("speaks the line protocol with the real binary (reflect against a local echo)", async () => {
    const echo = createSocket("udp4");
    await new Promise<void>((r) => echo.bind(0, "127.0.0.1", () => r()));
    echo.on("message", (m, rinfo) => {
      const tx = stunRequestTransactionId(m);
      if (tx) echo.send(stunBindingResponse(tx, rinfo.address, rinfo.port), rinfo.port, rinfo.address);
    });
    const o = new OverlayUdp({
      binary: built,
      backendPort: 9,
      listenPort: 0,
      stkPubHex: stkHex,
      sign: (m) => ed.sign(m, stk.privateKey),
      echoEndpoints: async () => [{ address: "127.0.0.1", port: echo.address().port }],
      hostAddresses: () => [],
      strangerDirect: () => false,
      log: () => {},
    });
    try {
      expect(await o.start()).toBe(true);
      const answers = await o.reflect();
      expect(answers).toHaveLength(1);
      expect(answers[0]!.mapped.address).toBe("127.0.0.1");
      expect(o.quicKey()!.binding.spkiSha256).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      o.close();
      echo.close();
    }
  });

  it.skipIf(!existsSync(built))("carries the box's own TLS end to end: binary to binary over QUIC, into the zone gate", async () => {
    const zone = "home.alice.flagship.services";
    const { cert, key } = await selfSigned(zone);
    const tls = https.createServer({ cert, key }, (_req, res) => res.end("hello from the box"));
    await new Promise<void>((r) => tls.listen(0, "127.0.0.1", () => r()));
    const forwarder = await startLanListener({ port: 0, backendPort: (tls.address() as { port: number }).port, zone, listAddresses: () => ["127.0.0.1"], ingress: "public", log: () => {} });
    const run = (args: string[]) => {
      const c = spawn(built, args, { stdio: ["pipe", "pipe", "pipe"] });
      const lines: Array<Record<string, unknown>> = [];
      const waiters: Array<() => void> = [];
      createInterface({ input: c.stdout }).on("line", (l) => {
        lines.push(JSON.parse(l) as Record<string, unknown>);
        waiters.splice(0).forEach((w) => w());
      });
      const next = async (pred: (m: Record<string, unknown>) => boolean) => {
        for (;;) {
          const hit = lines.find(pred);
          if (hit) return hit;
          await new Promise<void>((r) => waiters.push(r));
        }
      };
      return { c, next, send: (o: unknown) => c.stdin.write(`${JSON.stringify(o)}\n`) };
    };
    const server = run(["--listen", "127.0.0.1:0", "--backend", `127.0.0.1:${forwarder.endpoints()[0]!.port}`]);
    const client = run(["--listen", "127.0.0.1:0", "--backend", "127.0.0.1:9"]);
    try {
      const sReady = await server.next((m) => m.ev === "ready");
      await client.next((m) => m.ev === "ready");
      // Not named by any offer: refused before the handshake.
      client.send({ id: 1, op: "dial", targets: [`127.0.0.1:${sReady.port}`], spkiSha256: sReady.spkiSha256, windowMs: 1000 });
      expect((await client.next((m) => m.id === 1)).ok).toBe(false);
      server.send({ id: 2, op: "punch", nonce: "ab".repeat(16), targets: [], allow: ["127.0.0.1"], windowMs: 100 });
      await server.next((m) => m.id === 2);
      // A key the binding doesn't name fails the outer handshake.
      client.send({ id: 3, op: "dial", targets: [`127.0.0.1:${sReady.port}`], spkiSha256: "00".repeat(32), windowMs: 1000 });
      expect((await client.next((m) => m.id === 3)).ok).toBe(false);
      client.send({ id: 4, op: "dial", targets: [`127.0.0.1:${sReady.port}`], spkiSha256: sReady.spkiSha256, windowMs: 3000 });
      const dialed = await client.next((m) => m.id === 4);
      expect(dialed.ok).toBe(true);
      const body = await new Promise<string>((resolve, reject) => {
        const req = https.request(
          { host: "127.0.0.1", port: dialed.localPort as number, servername: zone, path: "/", ca: cert, checkServerIdentity: () => undefined },
          (res) => {
            let b = "";
            res.on("data", (d) => (b += d));
            res.on("end", () => resolve(b));
          },
        );
        req.on("error", reject);
        req.end();
      });
      expect(body).toBe("hello from the box");
    } finally {
      server.c.kill();
      client.c.kill();
      await forwarder.close();
      tls.close();
    }
  });
});
