/**
 * The replication stream between two servers (docs/app-sync-and-failover.md §4): a WebSocket from the standby to the
 * primary that carries a Postgres connection byte for byte. Its first message is the standby's signed hello; the
 * primary checks it, then bridges the socket to its app instance's port. On the standby, a loopback-only TCP listener
 * opens one such socket per connection, so `pg_basebackup` and the standby's WAL receiver connect to it as to a local
 * server. The bytes inside are Postgres's own protocol under the replication role's SCRAM password; the socket itself
 * rides the same relayed TLS (or LAN or direct address) as every box-to-box call, and ends on the primary.
 */
import { PEER_ECDH_CURVE } from "../outboundProxy/outboundNet.js";
import { createServer, connect, type Server, type Socket } from "node:net";
import type { IncomingMessage } from "node:http";
import { WebSocketServer, WebSocket, type RawData } from "ws";
import type { UpgradeRequest } from "../runtime.js";
import { APP_SYNC_STREAM_PATH, parseHello, type SyncHello } from "./wire.js";

const HELLO_TIMEOUT_MS = 10_000;

export type StreamVerdict = { ok: true; host: string; port: number } | { ok: false; status: number; reason: string };

export interface StreamServerDeps {
  /** Check a hello and its signature; on success, the instance address to bridge to. */
  verify(hello: SyncHello, signatureHex: string): Promise<StreamVerdict>;
  log?: (m: string) => void;
}

const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

function reject(socket: UpgradeRequest["socket"], status: number, reason: string): void {
  try {
    socket.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } catch {
    socket.destroy();
  }
}

/** Pipe a WebSocket and a TCP socket both ways; either closing ends both. */
export function bridge(ws: WebSocket, tcp: Socket): void {
  let closed = false;
  const end = () => {
    if (closed) return;
    closed = true;
    tcp.destroy();
    try {
      ws.close();
    } catch {
      ws.terminate();
    }
  };
  ws.on("message", (data: RawData) => {
    const chunk = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
    if (!tcp.write(chunk)) {
      (ws as unknown as { _socket?: Socket })._socket?.pause();
      tcp.once("drain", () => (ws as unknown as { _socket?: Socket })._socket?.resume());
    }
  });
  tcp.on("data", (chunk: Buffer) => {
    if (ws.readyState !== WebSocket.OPEN) return end();
    ws.send(chunk, { binary: true });
    if (ws.bufferedAmount > 8 * 1024 * 1024) {
      tcp.pause();
      const wait = setInterval(() => {
        if (ws.readyState !== WebSocket.OPEN) {
          clearInterval(wait);
          return end();
        }
        if (ws.bufferedAmount < 1024 * 1024) {
          clearInterval(wait);
          tcp.resume();
        }
      }, 20);
    }
  });
  ws.on("close", end);
  ws.on("error", end);
  tcp.on("close", end);
  tcp.on("error", end);
}

/** The primary's upgrade handler for `/api/app-sync/stream`. */
export function acceptStreamUpgrade(req: UpgradeRequest, deps: StreamServerDeps): boolean {
  if (req.path !== APP_SYNC_STREAM_PATH) return false;
  const fakeReq = { headers: req.headers, method: req.method, url: req.path } as unknown as IncomingMessage;
  wss.handleUpgrade(fakeReq, req.socket as unknown as Socket, req.headBuffer, (ws) => {
    const timer = setTimeout(() => ws.close(4408, "no hello"), HELLO_TIMEOUT_MS);
    ws.once("message", (data: RawData) => {
      clearTimeout(timer);
      let msg: { hello?: unknown; signature?: unknown };
      try {
        msg = JSON.parse(String(data));
      } catch {
        return ws.close(4400, "bad hello");
      }
      const hello = parseHello(msg.hello);
      if (!hello || hello.channel !== "stream" || typeof msg.signature !== "string") return ws.close(4400, "bad hello");
      deps
        .verify(hello, msg.signature)
        .then((v) => {
          if (!v.ok) return ws.close(4403, v.reason.slice(0, 120));
          const tcp = connect({ host: v.host, port: v.port });
          tcp.once("connect", () => {
            ws.send(JSON.stringify({ ok: true }));
            bridge(ws, tcp);
          });
          tcp.once("error", (e) => {
            deps.log?.(`app-sync stream ${hello.serviceId} from ${hello.from}: instance unreachable: ${e.message}`);
            ws.close(4503, "database unreachable");
          });
        })
        .catch((e: Error) => ws.close(4500, e.message.slice(0, 120)));
    });
  });
  return true;
}

export interface StreamClientDeps {
  /** The primary's stream URL (`wss://<primary>/api/app-sync/stream`). */
  url: string;
  /** A fresh signed hello per connection. */
  hello: () => { hello: SyncHello; signature: string } | Promise<{ hello: SyncHello; signature: string }>;
  /** A fixed port (the standby instance's primary_conninfo names it); 0 or absent: any free port. */
  port?: number;
  /** Where the listener binds: loopback, or the apps network's gateway so the standby instance reaches it. */
  host: string;
  /** Extra socket options (the outbound proxy's agent). */
  wsOptions?: ConstructorParameters<typeof WebSocket>[2];
  connectTimeoutMs?: number;
  log?: (m: string) => void;
}

/** The standby's local end: a listener whose every connection is tunnelled to the primary's instance. */
export async function openStreamListener(deps: StreamClientDeps): Promise<{ port: number; close(): Promise<void> }> {
  const sockets = new Set<Socket>();
  const server: Server = createServer((tcp) => {
    sockets.add(tcp);
    tcp.on("close", () => sockets.delete(tcp));
    tcp.pause();
    const ws = new WebSocket(deps.url, { ...(deps.wsOptions ?? {}), ecdhCurve: PEER_ECDH_CURVE });
    const timer = setTimeout(() => ws.terminate(), deps.connectTimeoutMs ?? 15_000);
    ws.once("open", async () => {
      try {
        ws.send(JSON.stringify(await deps.hello()));
      } catch (e) {
        deps.log?.(`app-sync stream: no hello: ${(e as Error).message}`);
        tcp.destroy();
        return ws.close();
      }
      ws.once("message", (data: RawData) => {
        clearTimeout(timer);
        let ok = false;
        try {
          ok = (JSON.parse(String(data)) as { ok?: unknown }).ok === true;
        } catch {
          ok = false;
        }
        if (!ok) {
          tcp.destroy();
          return ws.close();
        }
        bridge(ws, tcp);
        tcp.resume();
      });
    });
    ws.once("close", (code, reason) => {
      clearTimeout(timer);
      if (code >= 4000) deps.log?.(`app-sync stream refused by the primary: ${code} ${String(reason)}`);
      tcp.destroy();
    });
    ws.once("error", (e) => {
      clearTimeout(timer);
      deps.log?.(`app-sync stream: ${e.message}`);
      tcp.destroy();
    });
  });
  await new Promise<void>((resolve, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(deps.port ?? 0, deps.host, () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("app-sync: no listener port");
  return {
    port: addr.port,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}
