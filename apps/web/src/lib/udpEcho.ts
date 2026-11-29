import { createSocket, type Socket } from "node:dgram";
import { stunBindingResponse, stunRequestTransactionId, unmapIpv4 } from "@flagship/protocol";

/**
 * The UDP address echo (docs/overlay-network.md §9.2), the TS relay's twin of the Rust relay's `udp_echo.rs`: a STUN
 * Binding responder on one or two ports. A box or a phone asks two echo endpoints from the socket it will punch from
 * and compares the answers to learn whether its NAT maps per destination. The answer names the source the datagram
 * came from; nothing is kept but a per-address rate limit.
 */

export const UDP_ECHO_MAX_PER_WINDOW = 40;
export const UDP_ECHO_WINDOW_MS = 10_000;
const MAX_TRACKED = 50_000;

export class EchoLimiter {
  private readonly seen = new Map<string, { at: number; n: number }>();
  allow(ip: string, now: number): boolean {
    if (this.seen.size >= MAX_TRACKED && !this.seen.has(ip)) this.seen.clear();
    let e = this.seen.get(ip);
    if (!e || now - e.at >= UDP_ECHO_WINDOW_MS) {
      e = { at: now, n: 0 };
      this.seen.set(ip, e);
    }
    if (e.n >= UDP_ECHO_MAX_PER_WINDOW) return false;
    e.n++;
    return true;
  }
}

/** The answer to one datagram, or null when it isn't a Binding request. */
export function udpEchoAnswer(packet: Uint8Array, address: string, port: number): Uint8Array | null {
  const tx = stunRequestTransactionId(packet);
  if (!tx) return null;
  try {
    return stunBindingResponse(tx, unmapIpv4(address), port);
  } catch {
    return null;
  }
}

/** `RELAY_UDP_ECHO_PORTS`: at most two ports; anything else turns the echo off. */
export function parseUdpEchoPorts(v: string | undefined): number[] {
  if (!v || !v.trim()) return [];
  const out: number[] = [];
  for (const p of v.split(",").map((s) => s.trim()).filter(Boolean)) {
    const n = Number(p);
    if (!/^[0-9]{1,5}$/.test(p) || n < 1 || n > 65535) return [];
    if (!out.includes(n)) out.push(n);
  }
  return out.length <= 2 ? out : [];
}

export interface RunningUdpEcho {
  ports: number[];
  close(): Promise<void>;
}

/** Bind every port on `host` (on Fly: `fly-global-services`) and answer until closed. */
export async function startUdpEcho(host: string, ports: number[], now: () => number = Date.now): Promise<RunningUdpEcho> {
  const limiter = new EchoLimiter();
  const sockets: Socket[] = [];
  const bound: number[] = [];
  for (const port of ports) {
    const sock = createSocket({ type: host.includes(":") ? "udp6" : "udp4" });
    await new Promise<void>((resolve, reject) => {
      sock.once("error", reject);
      sock.bind(port, host, () => {
        sock.removeListener("error", reject);
        resolve();
      });
    });
    sock.on("error", () => {});
    sock.on("message", (msg, rinfo) => {
      const reply = udpEchoAnswer(msg, rinfo.address, rinfo.port);
      if (!reply || !limiter.allow(unmapIpv4(rinfo.address), now())) return;
      sock.send(reply, rinfo.port, rinfo.address);
    });
    sockets.push(sock);
    bound.push(sock.address().port);
  }
  return {
    ports: bound,
    close: async () => {
      await Promise.all(sockets.map((s) => new Promise<void>((r) => s.close(() => r()))));
    },
  };
}
