import type { TunnelFailureCode } from "@flagship/protocol";
import { connect as netConnect, type Socket } from "node:net";
import type { Duplex } from "node:stream";
import { WebSocket } from "ws";
import { outboundNet } from "../outboundProxy/outboundNet.js";
import type { EventEmitter } from "node:events";
import {
  closeFrame,
  dataFrame,
  decodeFrame,
  encodeFrame,
  FRAME_CLOSE,
  FRAME_CLOSE_REMOTE,
  FRAME_DATA,
  FRAME_DOMAIN_GRANTED,
  FRAME_HELLO,
  FRAME_HELLO_ACK,
  FRAME_OPEN,
  FRAME_OUTBOUND_CREDIT,
  FRAME_OUTBOUND_RESULT,
  CAPABILITY_DRAIN_V1,
  CAPABILITY_OUTBOUND_V1,
  CAPABILITY_PB_MAIL_V1,
  CAPABILITY_MESH_V1,
  FRAME_ATTACHMENT,
  FRAME_MOVE_HINT,
  attachmentFrame,
  parseAttachmentResult,
  parseMoveHintFrame,
  type AttachmentFramePayload,
  type AttachmentResultPayload,
  type MoveHintFramePayload,
  FRAME_DRAIN_NOTICE,
  parseDrainNotice,
  FRAME_PB_MAIL_REQ,
  MailAssembler,
  mailboxAnnounceFrame,
  mailResponseFrames,
  type MailboxAnnouncement,
  isOutboundStreamId,
  OUTBOUND_STREAM_ID_BASE,
  OUTBOUND_STREAM_ID_MAX,
  outboundOpenFrame,
  parseHelloAck,
  parseOutboundCredit,
  parseOutboundResult,
  requestTransferFrame,
  type Frame,
} from "@flagship/tunnel-protocol";
import {
  OutboundStream,
  RelayError,
  relayRefused,
  relayUnavailable,
} from "./outboundStream.js";
import {
  serviceEntitlementCertId,
  rootEntitlementCertId,
  signTunnelHelloV2,
  signTunnelHelloV3,
  type ServiceEntitlement,
  type Bytes,
  type Keypair,
  type RootEntitlement,
  type TunnelHelloV2,
} from "@flagship/protocol";
import type { MeshRelay, MoveTarget, RelayCheckFailure } from "./relayMesh.js";
import type { MoveHintReason } from "@flagship/protocol";

export interface BackendTarget {
  host: string;
  port: number;
}

export type BackendResolver = (sni: string) => BackendTarget | null;

/**
 * Snapshot of the entitlement certs the daemon currently holds. The
 * daemon caches these on disk (re-loaded on boot) and presents them
 * on every HELLO. The phone re-issues + ships fresh certs whenever
 * apps change OR on rolling refresh before TTL.
 */
export interface EntitlementBundle {
  rootEntitlement: RootEntitlement;
  rootEntitlementSig: Bytes;
  /** Optional. Pods can boot with no apps yet (root-only HELLO). */
  serviceEntitlement?: ServiceEntitlement | null;
  serviceEntitlementSig?: Bytes | null;
}

/**
 * Minimal WebSocket-shaped surface the tunnel client consumes. The `ws`
 * package's `WebSocket` satisfies it; tests supply an `EventEmitter`-
 * based double that exposes the same methods so we can drive open / close
 * / ping / pong synthetically.
 */
export interface TunnelWebSocketLike extends EventEmitter {
  readonly readyState: number;
  binaryType: string;
  close(code?: number, data?: string): void;
  send(data: Uint8Array | string, options?: { binary?: boolean }): void;
  ping(data?: unknown, mask?: boolean, cb?: (err: Error) => void): void;
}

/**
 * Factory the tunnel client uses to create its underlying WebSocket.
 * Production passes a thin wrapper over `new WebSocket(url)`; tests pass
 * a factory that returns a controllable double. The factory returns the
 * three numeric ready-state constants alongside the socket so the client
 * doesn't have to import them globally.
 */
export interface WebSocketFactory {
  (url: string): TunnelWebSocketLike;
  readonly OPEN: number;
  readonly CLOSED: number;
}

export const defaultWebSocketFactory: WebSocketFactory = Object.assign(
  ((url: string) => {
    const ws = new WebSocket(url, outboundNet.peerWsOptions(url)) as unknown as TunnelWebSocketLike;
    ws.binaryType = "arraybuffer";
    return ws;
  }) as (url: string) => TunnelWebSocketLike,
  { OPEN: WebSocket.OPEN as number, CLOSED: WebSocket.CLOSED as number },
);

export interface ServingHelloFields {
  /** The box's pinned sensitive-order key (admin root, else IRK), lowercase hex; null when it pins none. */
  servingAdminKey: string | null;
  /** The box's stored signed `serving-policy/v1` as `{record, signature}`, or null. */
  servingPolicy: { record: unknown; signature: string } | null;
  /**
   * Mesh (relay-mesh.md §9.5): the box's best leases (at most 8, the best per signer), so a mesh relay never fetches
   * them from `.com`. A relay that predates the field ignores it.
   */
  servingLeases?: Array<{ record: unknown; signature: string; delegation?: { record: unknown; signature: string } }>;
}

/**
 * `mesh-v1` on the box (relay-mesh.md §9.1-9.2). With it the HELLO offers the capability; a mesh relay's accepting
 * HELLO_ACK names its `relayId` and `relayBlessing`, and once `verifyAck` accepts them the client signs and sends an
 * attachment for that relay, and renews it every `renewMs`. A relay that answers without them is served as before.
 */
export interface TunnelMeshOptions {
  verifyAck(e: { relayId?: string; relayBlessing?: unknown; hubSig?: string; nonce: Uint8Array }): Promise<{ ok: true; relay: MeshRelay } | { ok: false; reason: string }>;
  signAttachment(relay: MeshRelay, attachedAt: number): Promise<AttachmentFramePayload>;
  /** Default `ATTACH_RENEW_MS` (10 min). */
  renewMs?: number;
  /** The relay's answer to an attachment (`clock`: the box's clock is off by more than 60 s). */
  onAttachmentResult?(r: AttachmentResultPayload, relay: MeshRelay): void;
  log?(m: string): void;
}

export interface TunnelClientOptions {
  /** ws:// or wss:// URL of the control-plane tunnel hub. */
  hubUrl: string;
  /**
   * Signs the HELLO envelope's canonical bytes with the pod's STK. Prefer the
   * closure form: the internet-facing tunnel client then never holds the box
   * identity seed — it holds only "sign this" (custodian-backed in production).
   * `signingKey` (a raw Keypair) is the legacy form, kept for callers (e.g. the
   * hub e2e harness) that still hand over a keypair. Exactly one is required.
   */
  sign?: (msg: Bytes) => Bytes;
  signingKey?: Keypair;
  /**
   * Source of fresh entitlement bundles. Called every HELLO so the
   * pod can pick up rotated certs on the fly. The serverId for HELLO
   * is taken from `bundle.rootEntitlement.podCanonical`.
   */
  getEntitlements?: () => EntitlementBundle | Promise<EntitlementBundle>;
  /**
   * The hybrid hello (pq-suites.md §36). While `ready()` is true (`.com` holds the STK's hybrid binding and keyd signs
   * with both keys) the HELLO is version 3: no certificates, one statement signed by the STK's two keys. Otherwise the
   * version 2 hello from `getEntitlements` is sent, as before.
   */
  hybridHello?: { serverId: string; stkPubHex: string; signHybrid: (msg: Bytes) => Bytes; /** The box-stk binding as `.com` holds it; the relay checks it against what `.com` committed. */ binding: () => unknown; ready: () => boolean; /** Set when a relay refused version 3 as unsupported; version 2 is used from then on (when there is a bundle). */ unsupported?: boolean };
  /** Given an SNI hostname, return the local backend to forward to. */
  resolveBackend: BackendResolver;
  /**
   * Called when the hub broadcasts a domain-granted event (FRAME 0x12).
   * Daemon plumbs into the in-pod live-siblings router so apps observe
   * the grant via /api/live_siblings/poll. Optional.
   */
  onDomainGranted?: (e: { fqdn: string; ownerServerId: string }) => void;
  /**
   * Relay-trust hook (docs/maintainer-trust-enforcement.md, task #5).
   * Fires on every accepting HELLO_ACK with the hub's presented
   * ServiceBlessing + hubSig (either may be undefined when the hub is on
   * old code) and the box's HELLO nonce that the hub signed. The daemon
   * verifies the blessing + proof-of-possession and, under ENFORCE,
   * drives lockdown/SOS. This client itself NEVER refuses to relay —
   * enforcement is the callback's job. Errors thrown by the callback are
   * swallowed (best-effort, must never wedge the tunnel).
   */
  onHelloAckTrust?: (e: {
    serviceBlessing: unknown;
    hubSig: string | undefined;
    nonce: Uint8Array;
  }) => void;
  /**
   * Fires when the underlying WS closes (clean shutdown, network drop,
   * keep-alive timeout). The supervisor listens to this to schedule a
   * reconnect. Single-shot.
   */
  onClose?: () => void;
  /**
   * `drain-v1`: when set, the HELLO offers the capability and a hub that is shutting down
   * calls this with how long it will keep this tunnel up. The supervisor dials a new tunnel
   * at once and lets this one's streams finish.
   */
  onDrain?: (graceMs: number) => void;
  /**
   * If set (>0), send a WS ping every `keepAlive.intervalMs`. If
   * `keepAlive.maxMissedPongs` ticks pass without a pong, the socket
   * is force-closed (which fires onClose so the supervisor reconnects).
   * Default: disabled (single-attempt callers don't need it).
   */
  keepAlive?: {
    intervalMs: number;
    maxMissedPongs: number;
  };
  /**
   * Peer-backup mailboxes (docs/peer-backup.md §5.3). When the hub offers
   * `pb-mail-v1`, the client announces these after every HELLO_ACK and each
   * hour, and hands each sealed request to `onMail`.
   */
  /** `relayId`: this tunnel's verified mesh relay, for relay-bound announcements (relay-mesh.md §7.6). */
  mailboxAnnouncements?: (relayId?: string) => Promise<MailboxAnnouncement[]>;
  onMail?: (mailboxId: string, envelope: Uint8Array) => Promise<Uint8Array>;
  /**
   * The serving authority (docs/architecture-v2/serving-wiring.md §2-3): every HELLO carries the box's pinned
   * admin key and its stored owner-signed serving policy, so the relay can require both keys to agree and never
   * take `.com`'s copy of the policy alone. Unsigned by the HELLO: the policy carries the admin's own signature.
   */
  servingHello?: () => ServingHelloFields;
  /** `mesh-v1`: attachments for a mesh relay (see TunnelMeshOptions). */
  mesh?: TunnelMeshOptions;
  /** A verified mesh tunnel's MOVE_HINT frames (the supervisor decides; the client only parses). */
  onMoveHint?: (p: MoveHintFramePayload) => void;
  /** Test seam — clock for `attachedAt`. */
  now?: () => number;
  /** Test seam — replace WebSocket constructor + ready-state constants. */
  wsFactory?: WebSocketFactory;
  /** Test seam — replace setInterval/clearInterval (keep-alive cadence). */
  setIntervalImpl?: typeof setInterval;
  clearIntervalImpl?: typeof clearInterval;
}

export interface TunnelClient {
  /** Resolves once HELLO_ACK is received and registration is confirmed. */
  ready(): Promise<void>;
  /**
   * Re-send a HELLO with the latest entitlement bundle. Used after
   * the phone delivers fresh certs (new app installed, rotation).
   * Idempotent.
   */
  rehello(): Promise<void>;
  /**
   * Ask the hub to transfer ownership of `fqdn` to this pod. The hub
   * validates the pod has a derivable claim (via the cert it
   * presented at HELLO) and atomically reassigns. Result surfaces via
   * the next FRAME_DOMAIN_GRANTED broadcast.
   */
  requestTransfer(fqdn: string): void;
  /**
   * Close every open application stream (local socket + a CLOSE to the hub)
   * while keeping the WS up. Relay-trust lockdown uses this so streams opened
   * before the hub was found untrusted don't keep flowing. Returns the count.
   */
  closeStreams(): number;
  /**
   * Whether this connection can carry box-initiated outbound streams: the
   * hub accepted the HELLO and advertised `outbound-v1`. Never send an
   * outbound open otherwise, because an older hub closes the tunnel on it.
   */
  outboundAvailable?(): boolean;
  /**
   * Ask the hub to connect to `host:port` and return the byte stream. Rejects
   * with a `RelayError` (unavailable / refused / timeout / lost).
   */
  openOutbound?(host: string, port: number): Promise<Duplex>;
  /** The verified mesh relay this tunnel is attached to, or null (non-mesh relay, unverified blessing). */
  meshRelay?(): MeshRelay | null;
  /**
   * Settles once the first accepting HELLO_ACK has been handled: the verified relay once it ANSWERED the first
   * attachment `ok` (relay-mesh.md §9.3: a move commits only then), else null (not a mesh relay, a blessing that didn't
   * verify, a refused attachment, a refused HELLO, or a closed socket).
   */
  attached?(): Promise<MeshRelay | null>;
  /** The relay's refusal code for this tunnel's first attachment, or null (none sent, accepted, or not answered yet). */
  attachmentRefusal?(): string | null;
  /**
   * The tunnel is being retired (a move or a drain replaced it): stop renewing its attachment, so a late renewal never
   * outranks the replacement's (§5.2, §9.3). Its open streams keep flowing until it closes.
   */
  retire?(): void;
  close(): Promise<void>;
}

/** How long the hub gets to resolve + connect before an open gives up. */
const OUTBOUND_OPEN_TIMEOUT_MS = 20_000;

export function startTunnelClient(opts: TunnelClientOptions): TunnelClient {
  const factory = opts.wsFactory ?? defaultWebSocketFactory;
  const ws = factory(opts.hubUrl);
  ws.binaryType = "arraybuffer";
  const setIntervalFn = opts.setIntervalImpl ?? setInterval;
  const clearIntervalFn = opts.clearIntervalImpl ?? clearInterval;

  const streams = new Map<number, Socket>();
  const outbound = new Map<number, OutboundStream>();
  const outboundOpening = new Map<
    number,
    { host: string; resolve: (s: OutboundStream) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }
  >();
  let nextOutbound = OUTBOUND_STREAM_ID_BASE + 1;
  let hubCapabilities: string[] = [];
  let acked = false;
  let buffered: Uint8Array = new Uint8Array(0);
  let resolveReady!: () => void;
  let rejectReady!: (e: Error) => void;
  const ready = new Promise<void>((res, rej) => {
    resolveReady = res;
    rejectReady = rej;
  });
  let lastIssuedAt = 0;
  // The nonce of the most recently sent HELLO — the hub signs THIS in the
  // HELLO_ACK's hubSig, so the relay-trust verifier checks against it.
  let lastHelloNonce: Uint8Array = new Uint8Array(0);
  let keepAliveTimer: ReturnType<typeof setInterval> | null = null;
  let announceTimer: ReturnType<typeof setInterval> | null = null;
  const mailIn = new Map<number, MailAssembler>();
  let missedPongs = 0;
  let onCloseFired = false;
  const nowFn = opts.now ?? (() => Date.now());
  let meshRelay: MeshRelay | null = null;
  let meshHandled = false;
  let renewTimer: ReturnType<typeof setInterval> | null = null;
  let retired = false;
  let firstAttachmentSent = false;
  let firstAttachmentAnswered = false;
  let attachRefusal: string | null = null;
  let attachedOk = false;
  let resolveAttached!: (r: MeshRelay | null) => void;
  const attachedP = new Promise<MeshRelay | null>((r) => (resolveAttached = r));
  const meshLog = opts.mesh?.log ?? ((m: string) => console.log(m));

  function send(frame: Frame): void {
    if (ws.readyState === factory.OPEN) ws.send(encodeFrame(frame), { binary: true });
  }

  function stopKeepAlive(): void {
    if (keepAliveTimer !== null) {
      clearIntervalFn(keepAliveTimer);
      keepAliveTimer = null;
    }
  }

  function announceMailboxes(): void {
    if (!opts.mailboxAnnouncements || !hubCapabilities.includes(CAPABILITY_PB_MAIL_V1)) return;
    // §7.6: once the mesh relay accepted the attachment, bind the announcements to it.
    const bound = attachedOk ? meshRelay?.relayId : undefined;
    void opts
      .mailboxAnnouncements(bound)
      .then((a) => {
        if (a.length > 0) send(mailboxAnnounceFrame(a));
      })
      .catch(() => {
        /* the next hour tries again */
      });
  }

  function handleMailFrame(f: Frame): void {
    let a = mailIn.get(f.streamId);
    if (!a) {
      a = new MailAssembler("req");
      mailIn.set(f.streamId, a);
    }
    let r;
    try {
      r = a.push(f.payload);
    } catch {
      mailIn.delete(f.streamId);
      for (const fr of mailResponseFrames(f.streamId, 400, new Uint8Array(0))) send(fr);
      return;
    }
    if (!r.done) return;
    mailIn.delete(f.streamId);
    const mailboxId = a.mailboxId;
    const handler = opts.onMail;
    if (!handler) {
      for (const fr of mailResponseFrames(f.streamId, 404, new Uint8Array(0))) send(fr);
      return;
    }
    void handler(mailboxId, r.body).then(
      (reply) => {
        for (const fr of mailResponseFrames(f.streamId, 200, reply)) send(fr);
      },
      () => {
        for (const fr of mailResponseFrames(f.streamId, 400, new Uint8Array(0))) send(fr);
      },
    );
  }

  function fireOnClose(): void {
    if (onCloseFired) return;
    onCloseFired = true;
    stopKeepAlive();
    if (announceTimer !== null) {
      clearIntervalFn(announceTimer);
      announceTimer = null;
    }
    if (renewTimer !== null) {
      clearIntervalFn(renewTimer);
      renewTimer = null;
    }
    resolveAttached(null);
    try {
      opts.onClose?.();
    } catch {
      /* swallow — the supervisor's onClose is best-effort */
    }
  }

  function servingFields(): Partial<ServingHelloFields> {
    if (!opts.servingHello) return {};
    try {
      const f = opts.servingHello();
      return {
        servingAdminKey: f.servingAdminKey,
        servingPolicy: f.servingPolicy,
        ...(opts.mesh && f.servingLeases && f.servingLeases.length > 0 ? { servingLeases: f.servingLeases } : {}),
      };
    } catch {
      return { servingAdminKey: null, servingPolicy: null };
    }
  }

  let sentV3 = false;
  async function sendHello(): Promise<void> {
    const hybrid = opts.hybridHello?.ready() && !(opts.hybridHello.unsupported && opts.getEntitlements) ? opts.hybridHello : null;
    sentV3 = hybrid !== null;
    if (!hybrid && !opts.getEntitlements) throw new Error("tunnel client requires `getEntitlements` or a ready `hybridHello`");
    const bundle = hybrid ? null : await opts.getEntitlements!();
    const nonce = new Uint8Array(32);
    crypto.getRandomValues(nonce);
    lastHelloNonce = nonce;
    let issuedAt = Date.now();
    if (issuedAt <= lastIssuedAt) issuedAt = lastIssuedAt + 1;
    lastIssuedAt = issuedAt;
    if (hybrid) {
      const serverId = hybrid.serverId.toLowerCase();
      const env = signTunnelHelloV3({ serverId, nonce, issuedAt }, hybrid.stkPubHex.toLowerCase(), hybrid.signHybrid);
      send({
        streamId: 0,
        type: FRAME_HELLO,
        payload: new TextEncoder().encode(
          JSON.stringify({
            version: 3,
            serverId,
            nonce: bytesToHex(nonce),
            issuedAt,
            signature: env.signature,
            binding: hybrid.binding(),
            ...(opts.onDrain || opts.mesh
              ? { capabilities: [...(opts.onDrain ? [CAPABILITY_DRAIN_V1] : []), ...(opts.mesh ? [CAPABILITY_MESH_V1] : [])] }
              : {}),
            ...servingFields(),
          }),
        ),
      });
      return;
    }
    if (!bundle) throw new Error("no entitlement bundle");
    const rootCertId = await rootEntitlementCertId(bundle.rootEntitlement);
    const appCertId = bundle.serviceEntitlement
      ? await serviceEntitlementCertId(bundle.serviceEntitlement)
      : "";
    const envelope: TunnelHelloV2 = {
      serverId: bundle.rootEntitlement.podCanonical,
      rootEntitlementCertId: rootCertId,
      serviceEntitlementCertId: appCertId,
      nonce,
      issuedAt,
    };
    // signTunnelHelloV2 accepts a Keypair OR a sign(msg) closure (MsgSigner),
    // so either option form yields byte-identical signatures.
    const signer = opts.sign ?? opts.signingKey;
    if (!signer) throw new Error("tunnel client requires `sign` or `signingKey`");
    const signature = signTunnelHelloV2(envelope, signer);
    const payload = JSON.stringify({
      version: 2,
      serverId: bundle.rootEntitlement.podCanonical,
      rootEntitlement: {
        username: bundle.rootEntitlement.username,
        podPubKey: bytesToHex(bundle.rootEntitlement.podPubKey),
        podCanonical: bundle.rootEntitlement.podCanonical,
        issuedAt: bundle.rootEntitlement.issuedAt,
      },
      rootEntitlementSig: bytesToHex(bundle.rootEntitlementSig),
      rootEntitlementCertId: rootCertId,
      serviceEntitlement: bundle.serviceEntitlement
        ? {
            username: bundle.serviceEntitlement.username,
            podPubKey: bytesToHex(bundle.serviceEntitlement.podPubKey),
            canonicals: bundle.serviceEntitlement.canonicals,
            issuedAt: bundle.serviceEntitlement.issuedAt,
            expiresAt: bundle.serviceEntitlement.expiresAt,
          }
        : null,
      serviceEntitlementSig: bundle.serviceEntitlementSig ? bytesToHex(bundle.serviceEntitlementSig) : null,
      serviceEntitlementCertId: appCertId,
      nonce: bytesToHex(nonce),
      issuedAt,
      signature: bytesToHex(signature),
      ...(opts.onDrain || opts.mesh
        ? { capabilities: [...(opts.onDrain ? [CAPABILITY_DRAIN_V1] : []), ...(opts.mesh ? [CAPABILITY_MESH_V1] : [])] }
        : {}),
      ...servingFields(),
    });
    send({
      streamId: 0,
      type: FRAME_HELLO,
      payload: new TextEncoder().encode(payload),
    });
  }

  ws.on("open", () => {
    void sendHello().catch((error: unknown) => {
      rejectReady(error instanceof Error ? error : new Error("HELLO construction failed"));
      try {
        ws.close();
      } catch {
        // Reconnection must still run when the socket cannot complete its close handshake.
      } finally {
        fireOnClose();
      }
    });
    if (opts.keepAlive && opts.keepAlive.intervalMs > 0) {
      // Reset on every (re)connection. We start counting missed pongs
      // immediately: each tick increments the counter then issues a
      // ping; the 'pong' handler resets the counter. Once the counter
      // reaches maxMissedPongs we force-close the socket, which fires
      // the 'close' handler → onClose → supervisor reconnect.
      missedPongs = 0;
      keepAliveTimer = setIntervalFn(() => {
        missedPongs += 1;
        if (missedPongs > opts.keepAlive!.maxMissedPongs) {
          // Stop the timer before close() so a delayed close event
          // can't re-enter this branch.
          stopKeepAlive();
          try {
            ws.close();
          } catch {
            /* if close throws the supervisor still picks up via onClose */
          }
          // Some test doubles never emit "close" after close(); fire
          // onClose directly so the supervisor isn't wedged.
          fireOnClose();
          return;
        }
        try {
          ws.ping();
        } catch {
          /* ignore — the next tick will keep counting and force-close */
        }
      }, opts.keepAlive.intervalMs);
      // Don't keep Node alive on a tunnel client that's otherwise idle.
      (keepAliveTimer as { unref?: () => void }).unref?.();
    }
  });

  ws.on("pong", () => {
    missedPongs = 0;
  });

  ws.on("message", (raw: ArrayBuffer | Buffer | Buffer[]) => {
    const incoming = toUint8(raw);
    buffered = concat(buffered, incoming);
    while (true) {
      const r = decodeFrame(buffered, {
        drainNotice: hubCapabilities.includes(CAPABILITY_DRAIN_V1),
        mesh: !!opts.mesh && hubCapabilities.includes(CAPABILITY_MESH_V1),
      });
      if (r.kind === "incomplete") return;
      if (r.kind === "error") {
        rejectReady(new Error(r.reason));
        ws.close();
        return;
      }
      buffered = buffered.subarray(r.consumed);
      handleFrame(r.frame);
    }
  });

  ws.on("close", () => {
    for (const sock of streams.values()) sock.destroy();
    streams.clear();
    mailIn.clear();
    acked = false;
    for (const [id, o] of outboundOpening) {
      clearTimeout(o.timer);
      outboundOpening.delete(id);
      o.reject(relayUnavailable());
    }
    for (const s of [...outbound.values()]) s.lost();
    outbound.clear();
    fireOnClose();
  });

  ws.on("error", (e) => {
    rejectReady(e instanceof Error ? e : new Error(String(e)));
    // An error before open typically means the WS will close immediately
    // after. The close handler will fire onClose; we don't double-fire here.
  });

  function handleFrame(f: Frame): void {
    if (f.type === FRAME_DOMAIN_GRANTED) {
      if (!opts.onDomainGranted) return;
      try {
        const body = JSON.parse(new TextDecoder().decode(f.payload)) as {
          fqdn?: unknown;
          ownerServerId?: unknown;
        };
        if (typeof body.fqdn === "string" && typeof body.ownerServerId === "string") {
          opts.onDomainGranted({ fqdn: body.fqdn, ownerServerId: body.ownerServerId });
        }
      } catch {
        /* malformed; drop */
      }
      return;
    }
    if (f.type === FRAME_HELLO_ACK) {
      const body = parseHelloAck(f.payload);
      if (!body) {
        rejectReady(new Error("HELLO_ACK payload not JSON"));
        return;
      }
      // Relay-trust (OBSERVE): hand the presented blessing + hubSig + the
      // nonce we signed in HELLO to the daemon. Best-effort + never wedges
      // the tunnel — the box keeps relaying regardless of the verdict.
      if (body.ok && opts.onHelloAckTrust) {
        try {
          opts.onHelloAckTrust({
            serviceBlessing: body.serviceBlessing,
            hubSig: body.hubSig,
            nonce: lastHelloNonce,
          });
        } catch {
          /* swallow — relay-trust observation must never break the tunnel */
        }
      }
      if (body.ok) {
        acked = true;
        hubCapabilities = body.capabilities ?? [];
        const attachedAt = nowFn();
        resolveReady();
        if (!meshHandled) {
          meshHandled = true;
          void startMesh(body, attachedAt, lastHelloNonce);
        }
        announceMailboxes();
        if (announceTimer === null && opts.mailboxAnnouncements && hubCapabilities.includes(CAPABILITY_PB_MAIL_V1)) {
          announceTimer = setIntervalFn(announceMailboxes, 60 * 60_000);
        }
      } else {
        // A relay that predates version 3 answers "HELLO version must be 2": use the certificates from now on.
        if (sentV3 && opts.hybridHello && /version must be 2|hybrid hello is not supported/.test(body.reason ?? "")) opts.hybridHello.unsupported = true;
        rejectReady(new Error(body.reason ?? "HELLO_ACK rejected"));
        if (!meshHandled) {
          meshHandled = true;
          resolveAttached(null);
        }
      }
      return;
    }
    if (f.type === FRAME_ATTACHMENT) {
      const r = parseAttachmentResult(f.payload);
      if (!r || !meshRelay) return;
      if (firstAttachmentSent && !firstAttachmentAnswered) {
        firstAttachmentAnswered = true;
        if (r.ok) {
          attachedOk = true;
          resolveAttached(meshRelay);
          // Re-announce the mailboxes bound to this relay (relay-mesh.md §7.6).
          announceMailboxes();
        } else {
          attachRefusal = r.code;
          resolveAttached(null);
        }
      }
      if (!r.ok) meshLog(`[relay-mesh] relay ${meshRelay.relayId} refused the attachment: ${r.code}${r.code === "clock" ? " (this server's clock is off by more than a minute)" : ""}`);
      try {
        opts.mesh?.onAttachmentResult?.(r, meshRelay);
      } catch {
        /* diagnostics only */
      }
      return;
    }
    if (f.type === FRAME_MOVE_HINT) {
      const p = parseMoveHintFrame(f.payload);
      // Only a tunnel whose relay proved its blessed key may move the box.
      if (!p || !meshRelay || !opts.onMoveHint) return;
      try {
        opts.onMoveHint(p);
      } catch {
        /* the hint is advice; the tunnel stays */
      }
      return;
    }
    if (f.type === FRAME_PB_MAIL_REQ) {
      handleMailFrame(f);
      return;
    }
    if (f.type === FRAME_DRAIN_NOTICE) {
      const graceMs = parseDrainNotice(f.payload);
      if (graceMs === null || !opts.onDrain) return;
      try {
        opts.onDrain(graceMs);
      } catch {
        /* the hub closes the tunnel at the end of the grace anyway */
      }
      return;
    }
    if (isOutboundStreamId(f.streamId)) {
      handleOutboundFrame(f);
      return;
    }
    if (f.type === FRAME_OPEN) {
      const sni = new TextDecoder().decode(f.payload);
      const target = opts.resolveBackend(sni);
      if (!target) {
        send(closeFrame(f.streamId, true));
        return;
      }
      const sock = netConnect(target.port, target.host);
      streams.set(f.streamId, sock);
      sock.on("data", (chunk: Buffer) => {
        send(
          dataFrame(
            f.streamId,
            new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength),
          ),
        );
      });
      sock.on("end", () => send(closeFrame(f.streamId, true)));
      sock.on("close", () => streams.delete(f.streamId));
      sock.on("error", () => {
        send(closeFrame(f.streamId, true));
        sock.destroy();
        streams.delete(f.streamId);
      });
      return;
    }
    if (f.type === FRAME_DATA) {
      const sock = streams.get(f.streamId);
      if (sock) sock.write(Buffer.from(f.payload));
      return;
    }
    if (f.type === FRAME_CLOSE || f.type === FRAME_CLOSE_REMOTE) {
      const sock = streams.get(f.streamId);
      if (sock) sock.end();
      streams.delete(f.streamId);
      return;
    }
  }

  async function startMesh(body: { relayId?: string; relayBlessing?: unknown; hubSig?: string }, attachedAt: number, ackNonce: Uint8Array): Promise<void> {
    const mesh = opts.mesh;
    if (!mesh || !hubCapabilities.includes(CAPABILITY_MESH_V1) || body.relayId === undefined) {
      resolveAttached(null);
      return;
    }
    try {
      const v = await mesh.verifyAck({ relayId: body.relayId, relayBlessing: body.relayBlessing, hubSig: body.hubSig, nonce: ackNonce });
      if (!v.ok) {
        // §9.2: still served, no attachment; a `full` relay announces the box as legacy.
        meshLog(`[relay-mesh] relay ${body.relayId} didn't prove its blessing (${v.reason}); no attachment sent`);
        resolveAttached(null);
        return;
      }
      if (onCloseFired) {
        resolveAttached(null);
        return;
      }
      meshRelay = v.relay;
      const first = await mesh.signAttachment(v.relay, attachedAt);
      if (onCloseFired) {
        resolveAttached(null);
        return;
      }
      firstAttachmentSent = true;
      send(attachmentFrame(first));
      const renew = () => {
        const relay = meshRelay;
        if (!relay || onCloseFired || retired) return;
        void mesh.signAttachment(relay, attachedAt).then(
          (p) => send(attachmentFrame(p)),
          (e: unknown) => meshLog(`[relay-mesh] couldn't sign the attachment renewal: ${(e as Error).message}`),
        );
      };
      if (renewTimer === null && !onCloseFired && !retired) {
        renewTimer = setIntervalFn(renew, mesh.renewMs ?? 10 * 60_000);
        (renewTimer as { unref?: () => void }).unref?.();
      }
      // `attached` settles on the relay's answer (FRAME_ATTACHMENT result) or the close.
    } catch (e) {
      meshLog(`[relay-mesh] attachment failed: ${(e as Error).message}`);
      meshRelay = null;
      resolveAttached(null);
    }
  }

  function handleOutboundFrame(f: Frame): void {
    if (f.type === FRAME_OUTBOUND_RESULT) {
      const waiting = outboundOpening.get(f.streamId);
      const result = parseOutboundResult(f.payload);
      if (!waiting || !result) return;
      clearTimeout(waiting.timer);
      outboundOpening.delete(f.streamId);
      if (!result.ok) {
        outbound.get(f.streamId)?.abandon();
        outbound.delete(f.streamId);
        waiting.reject(relayRefused(waiting.host, result.reason ?? "connect-failed"));
        return;
      }
      const s = outbound.get(f.streamId);
      if (!s) return;
      s.markOpen();
      waiting.resolve(s);
      return;
    }
    const s = outbound.get(f.streamId);
    if (!s) return;
    if (f.type === FRAME_DATA) s.receive(f.payload);
    else if (f.type === FRAME_OUTBOUND_CREDIT) {
      const n = parseOutboundCredit(f.payload);
      if (n !== null) s.addCredit(n);
    } else if (f.type === FRAME_CLOSE || f.type === FRAME_CLOSE_REMOTE) s.remoteClose();
  }

  function outboundAvailable(): boolean {
    return acked && ws.readyState === factory.OPEN && hubCapabilities.includes(CAPABILITY_OUTBOUND_V1);
  }

  function takeOutboundId(): number {
    for (let i = 0; i < 1024; i++) {
      const id = nextOutbound;
      nextOutbound = nextOutbound >= OUTBOUND_STREAM_ID_MAX ? OUTBOUND_STREAM_ID_BASE + 1 : nextOutbound + 1;
      if (!outbound.has(id)) return id;
    }
    throw relayUnavailable();
  }

  function openOutbound(host: string, port: number): Promise<Duplex> {
    if (!outboundAvailable()) return Promise.reject(relayUnavailable());
    const id = takeOutboundId();
    const stream = new OutboundStream(id, send, () => {
      if (outbound.get(id) === stream) outbound.delete(id);
    });
    outbound.set(id, stream);
    return new Promise<Duplex>((resolve, reject) => {
      const timer = setTimeout(() => {
        outboundOpening.delete(id);
        stream.destroy();
        reject(new RelayError("timeout", `the Flagship relay took too long to reach ${host}, so the AI call wasn't sent`));
      }, OUTBOUND_OPEN_TIMEOUT_MS);
      (timer as { unref?: () => void }).unref?.();
      outboundOpening.set(id, { host, resolve, reject, timer });
      send(outboundOpenFrame(id, { host, port }));
    });
  }

  return {
    ready: () => ready,
    rehello: () => sendHello(),
    outboundAvailable,
    openOutbound,
    meshRelay: () => meshRelay,
    attached: () => attachedP,
    attachmentRefusal: () => attachRefusal,
    retire: () => {
      retired = true;
      if (renewTimer !== null) {
        clearIntervalFn(renewTimer);
        renewTimer = null;
      }
    },
    requestTransfer: (fqdn: string) => {
      send(requestTransferFrame({ fqdn: fqdn.toLowerCase() }));
    },
    closeStreams: () => {
      const ids = [...streams.keys()];
      for (const id of ids) {
        const sock = streams.get(id);
        streams.delete(id);
        send(closeFrame(id, true));
        sock?.destroy();
      }
      return ids.length;
    },
    close: () =>
      new Promise<void>((resolve) => {
        // Mark close as expected so the supervisor's onClose hook (if
        // any) treats the disconnect as terminal, not a candidate for
        // reconnect. Easiest signal is to fire it ourselves now so
        // when the WS close event later arrives the second fire is a
        // no-op.
        fireOnClose();
        if (ws.readyState === factory.CLOSED) return resolve();
        ws.once("close", () => resolve());
        ws.close();
      }),
  };
}

function toUint8(raw: ArrayBuffer | Buffer | Buffer[]): Uint8Array {
  if (Array.isArray(raw)) {
    let total = 0;
    for (const b of raw) total += b.length;
    const out = new Uint8Array(total);
    let p = 0;
    for (const b of raw) {
      out.set(new Uint8Array(b.buffer, b.byteOffset, b.byteLength), p);
      p += b.length;
    }
    return out;
  }
  if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
  return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/* ------------------------------------------------------------------ */
/*  Supervisor: reconnects on any WS close with jittered backoff.     */
/* ------------------------------------------------------------------ */

export interface SupervisedTunnelClient {
  /**
   * Resolves once the FIRST connection's HELLO_ACK lands. Reconnects
   * after this point are silent; observers should listen to onReconnect
   * if they care.
   */
  ready(): Promise<void>;
  /**
   * The number of full-reconnect attempts the supervisor has issued
   * since startup (does not include the initial dial). Tests and ops
   * dashboards consume this.
   */
  reconnectCount(): number;
  /**
   * Whether the supervisor currently has a live (HELLO_ACKed) inner client.
   */
  isConnected(): boolean;
  /**
   * Re-send the HELLO on the live client (if any). No-op if disconnected.
   * The next reconnect picks up the new entitlements via getEntitlements.
   */
  rehello(): Promise<void>;
  /** Ask the live client (if any) to transfer ownership of an FQDN. */
  requestTransfer(fqdn: string): void;
  /** Close the live client's application streams (if any); the WS stays up. */
  closeStreams(): number;
  /** Whether the live connection can carry outbound streams (see TunnelClient). */
  outboundAvailable(): boolean;
  /** Open an outbound stream on the live connection; rejects `RelayError` when none. */
  openOutbound(host: string, port: number): Promise<Duplex>;
  /** The live tunnel's verified mesh relay, or null. */
  meshRelay(): MeshRelay | null;
  /** Whether a make-before-break move is in flight. */
  moving(): boolean;
  /** Run the hourly relay check now (tests, diagnostics). */
  checkRelayNow(): Promise<void>;
  /**
   * Drop the live connection and dial again now, e.g. after the box's
   * outbound proxy changed, so the hub sees the new path.
   */
  reconnect(): void;
  /** Stop supervising. Cancels any pending reconnect timer + closes the live WS. */
  close(): Promise<void>;
}

export function tunnelFailureCode(error: unknown): TunnelFailureCode {
  const e = error as { code?: unknown; message?: unknown } | null;
  if (typeof e?.code === "string") {
    if (["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN"].includes(e.code)) return "transport";
    if (["ERR_TLS_CERT_ALTNAME_INVALID", "CERT_HAS_EXPIRED", "DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"].includes(e.code)) return "tls";
  }
  if (e?.message === "no hybrid binding on file" || (typeof e?.message === "string" && e.message.startsWith("hybrid hello refused:"))) return "hello-binding";
  if (e?.message === "serverId not registered with .com") return "hello-registration";
  if (e?.message === "HELLO_ACK rejected" || e?.message === "hybrid-required") return "hello-refused";
  if (e?.message === "HELLO construction failed" || e?.message === "no entitlement bundle") return "hello-build";
  return "unknown";
}

const MOVE_DIAL_TIMEOUT_MS_DEFAULT = 10_000;
const MOVE_OLD_TUNNEL_GRACE_MS_DEFAULT = 30_000;
const BOX_RELAY_CHECK_MS_DEFAULT = 60 * 60_000;

/**
 * The supervisor's half of the mesh (relay-mesh.md §9.3-9.4), used only with `mesh`: whether to act on a hint (the
 * daemon's RelayMeshBox), the move bookkeeping, and the hourly relay check.
 */
export interface SupervisorMeshOptions {
  checkHint(p: MoveHintFramePayload, current: MeshRelay): Promise<{ ok: true; target: MoveTarget } | { ok: false; reason: string; toRelayId: string | null }>;
  checkRelay(current: MeshRelay): Promise<{ ok: true } | { ok: false; reason: RelayCheckFailure }>;
  recordMove(reason: MoveHintReason): Promise<void>;
  recordFailed(relayId: string): Promise<void>;
  onMoved?(e: { from: string; to: string | null; reason: MoveHintReason | "relay-check"; why?: RelayCheckFailure }): void;
  onRefused?(e: { from: string; to: string | null; reason: string }): void;
  /** Default 10 s (`MOVE_DIAL_TIMEOUT_MS`). */
  dialTimeoutMs?: number;
  /** Default 30 s (`MOVE_OLD_TUNNEL_GRACE_MS`). */
  graceMs?: number;
  /** Default 1 h (`BOX_RELAY_CHECK_MS`). */
  checkIntervalMs?: number;
}

export interface SupervisorOptions {
  /**
   * Max jitter applied to the daemon's INITIAL dial (not reconnects).
   * Default 30s; matches the `random()*30s` smear the design calls for
   * so a fleet of daemons coming up at the same time doesn't thundering-
   * herd the hub. Set to 0 in tests for deterministic startup.
   */
  initialJitterMs?: number;
  /** Default 1s. Reconnect delay grows as random(0, min(maxMs, base * 2^n)). */
  baseReconnectMs?: number;
  /** Cap on the reconnect delay. Default 60s. */
  maxReconnectMs?: number;
  /** Keep-alive cadence injected into every reconnect's inner client. Default 30s. */
  keepAliveIntervalMs?: number;
  /** Pongs missed before the supervisor force-closes + reconnects. Default 3. */
  maxMissedPongs?: number;
  /** Test seam — replace Math.random. */
  random?: () => number;
  /** Test seam — replace setTimeout/clearTimeout (reconnect delay + initial jitter). */
  setTimeoutImpl?: typeof setTimeout;
  clearTimeoutImpl?: typeof clearTimeout;
  /** Test seam — replace setInterval/clearInterval (keep-alive). */
  setIntervalImpl?: typeof setInterval;
  clearIntervalImpl?: typeof clearInterval;
  /** Test seam — replace the WebSocket constructor used by every inner client. */
  wsFactory?: WebSocketFactory;
  /**
   * Test seam — replace the inner-client builder. Production uses
   * startTunnelClient; tests can pass a synchronous double.
   */
  startClient?: (opts: TunnelClientOptions) => TunnelClient;
  /**
   * Fires every time the supervisor begins a reconnect attempt (after
   * the backoff delay). Receives the 1-indexed attempt number. Useful
   * for tests + observability.
   */
  onReconnectAttempt?: (attempt: number) => void;
  /** Fires whenever an inner client is closed (clean or not). */
  onDisconnect?: () => void;
  onConnected?: () => void;
  onFailure?: (code: TunnelFailureCode) => void;
  /** Mesh moves and relay checks; needs `mesh` too. */
  meshSupervisor?: SupervisorMeshOptions;
}

export type SuperviseTunnelClientOptions = TunnelClientOptions & SupervisorOptions;

/**
 * Wrap `startTunnelClient` in a reconnect supervisor. The supervisor:
 *
 *   1. Smears the FIRST dial across `initialJitterMs` (default 30s) so a
 *      fleet of daemons coming up at the same time doesn't synchronize.
 *   2. On any WS close, schedules a reconnect with full-jitter exponential
 *      backoff: `delay = random(0, min(maxReconnectMs, base * 2^attempt))`.
 *   3. Never gives up. A long-lived daemon whose hub is down for a week
 *      will keep retrying once a minute (the cap) forever.
 *   4. Drives a 30s keep-alive ping on every connected inner client; 3
 *      missed pongs (≈90s) declare the connection dead.
 *
 * `ready()` resolves on the FIRST successful HELLO_ACK. Subsequent
 * reconnects don't reject ready — the daemon has its TLS server up and
 * apps continue serving local traffic; only the hub-fronted requests
 * pause until reconnect.
 */
export function superviseTunnelClient(
  opts: SuperviseTunnelClientOptions,
): SupervisedTunnelClient {
  const initialJitterMs = opts.initialJitterMs ?? 30_000;
  const baseReconnectMs = opts.baseReconnectMs ?? 1_000;
  const maxReconnectMs = opts.maxReconnectMs ?? 60_000;
  const keepAliveIntervalMs = opts.keepAliveIntervalMs ?? 30_000;
  const maxMissedPongs = opts.maxMissedPongs ?? 3;
  const random = opts.random ?? Math.random;
  const setTimeoutFn = opts.setTimeoutImpl ?? setTimeout;
  const clearTimeoutFn = opts.clearTimeoutImpl ?? clearTimeout;
  const startClient = opts.startClient ?? startTunnelClient;

  let stopped = false;
  let attempt = 0;
  let totalDials = 0;
  let reconnectCount = 0;
  let live: TunnelClient | null = null;
  // Clients whose hub sent DRAIN_NOTICE: still serving their streams, no longer `live`.
  const retiring = new Set<TunnelClient>();
  let pendingTimer: ReturnType<typeof setTimeout> | null = null;
  let resolveReady!: () => void;
  let rejectReady!: (e: Error) => void;
  const ready = new Promise<void>((res, rej) => {
    resolveReady = res;
    rejectReady = rej;
  });
  let readyResolved = false;
  const meshSup = opts.mesh ? opts.meshSupervisor : undefined;
  let moving = false;
  // A make-before-break dial that is not live yet (relay-mesh.md §9.3).
  let candidate: TunnelClient | null = null;
  let candidateClosed: (() => void) | null = null;
  let checkTimer: ReturnType<typeof setInterval> | null = null;
  if (meshSup) {
    checkTimer = (opts.setIntervalImpl ?? setInterval)(() => void relayCheck(), meshSup.checkIntervalMs ?? BOX_RELAY_CHECK_MS_DEFAULT);
    (checkTimer as { unref?: () => void }).unref?.();
  }

  function fullJitterDelay(): number {
    // RFC: random(0, min(max, base * 2^attempt))
    const exp = Math.min(maxReconnectMs, baseReconnectMs * Math.pow(2, attempt));
    return Math.floor(random() * exp);
  }

  /** The options every inner client shares; the caller adds the lifecycle hooks. */
  function baseClientOptions(url: string): TunnelClientOptions {
    return {
      hubUrl: url,
      ...(opts.sign ? { sign: opts.sign } : {}),
      ...(opts.signingKey ? { signingKey: opts.signingKey } : {}),
      ...(opts.getEntitlements ? { getEntitlements: opts.getEntitlements } : {}),
      ...(opts.hybridHello ? { hybridHello: opts.hybridHello } : {}),
      resolveBackend: opts.resolveBackend,
      onDomainGranted: opts.onDomainGranted,
      onHelloAckTrust: opts.onHelloAckTrust,
      ...(opts.servingHello ? { servingHello: opts.servingHello } : {}),
      ...(opts.mailboxAnnouncements ? { mailboxAnnouncements: opts.mailboxAnnouncements } : {}),
      ...(opts.onMail ? { onMail: opts.onMail } : {}),
      ...(opts.mesh ? { mesh: opts.mesh } : {}),
      ...(opts.now ? { now: opts.now } : {}),
      keepAlive: { intervalMs: keepAliveIntervalMs, maxMissedPongs },
      wsFactory: opts.wsFactory,
      setIntervalImpl: opts.setIntervalImpl,
      clearIntervalImpl: opts.clearIntervalImpl,
    };
  }

  /** A client that is (or was) live closed: forget it and reconnect, unless it was retiring or replaced. */
  function handleClose(c: TunnelClient): void {
    if (c === candidate) {
      candidate = null;
      candidateClosed?.();
      return;
    }
    if (retiring.delete(c)) return;
    // A replaced client's late close must not forget its successor.
    if (c !== live) return;
    // Forget the live ref + schedule the next reconnect. We don't
    // distinguish "graceful close" from "network drop" here —
    // either way the supervisor reconnects until close() is called.
    live = null;
    opts.onDisconnect?.();
    if (stopped) return;
    scheduleReconnect();
  }

  function retireAfter(old: TunnelClient, graceMs: number): void {
    retiring.add(old);
    // §9.3: a retiring tunnel never renews its attachment again (a renewal would outrank nothing now, since the
    // newer tunnel's attachedAt wins, but it would keep a stale attachment alive past the grace).
    old.retire?.();
    const t = setTimeoutFn(() => {
      if (retiring.delete(old)) void old.close();
    }, graceMs);
    (t as { unref?: () => void }).unref?.();
  }

  function handleDrain(c: TunnelClient, graceMs: number): void {
    if (stopped || c !== live) return;
    live = null;
    if (pendingTimer !== null) {
      clearTimeoutFn(pendingTimer);
      pendingTimer = null;
    }
    attempt = 0;
    startOne();
    retireAfter(c, graceMs);
  }

  function startOne(): void {
    if (stopped) return;
    attempt += 1;
    totalDials += 1;
    if (totalDials > 1) reconnectCount += 1;
    opts.onReconnectAttempt?.(attempt);
    let client: TunnelClient;
    let self: TunnelClient | null = null;
    let closedDuringStart = false;
    try {
      client = startClient({
        ...baseClientOptions(opts.hubUrl),
        onClose: () => {
          if (self === null) {
            closedDuringStart = true;
            live = null;
            opts.onDisconnect?.();
            if (!stopped) scheduleReconnect();
            return;
          }
          handleClose(self);
        },
        onDrain: (graceMs) => {
          if (self !== null) handleDrain(self, graceMs);
        },
        ...(meshSup ? { onMoveHint: (p: MoveHintFramePayload) => self !== null && void handleHint(self, p) } : {}),
      });
    } catch (e) {
      // Synchronous startClient failures (test seam) — treat as a failed
      // attempt and schedule the next try. Don't reject ready; the
      // supervisor by design retries forever.
      live = null;
      try { opts.onFailure?.(tunnelFailureCode(e)); } catch {}
      scheduleReconnect();
      return;
    }
    self = client;
    if (closedDuringStart) return;
    live = client;
    client.ready().then(
      () => {
        try { opts.onConnected?.(); } catch {}
        if (!readyResolved) {
          readyResolved = true;
          // Reset the backoff counter once we're authenticated.
          attempt = 0;
          resolveReady();
        } else {
          // Successful reconnect — reset backoff so the NEXT drop starts
          // from base again.
          attempt = 0;
        }
      },
      (e) => {
        try { opts.onFailure?.(tunnelFailureCode(e)); } catch {}
        // The inner client's ready() rejected (bad HELLO_ACK, bad frame).
        // The WS close handler will fire and trigger reconnect; we don't
        // reject the supervisor's ready on first attempt either — keep
        // retrying.
        if (!readyResolved && attempt >= Number.MAX_SAFE_INTEGER) {
          // unreachable; here to keep rejectReady referenced
          rejectReady(e instanceof Error ? e : new Error(String(e)));
        }
      },
    );
  }

  /**
   * Make-before-break (relay-mesh.md §9.3): dial `url` beside the live tunnel, require an accepting HELLO_ACK within
   * the dial timeout whose relay proved `expect`'s key (the client then sends its attachment for it), and only then
   * make it live; the old tunnel keeps its open streams (and any OPEN its relay still sends) for the grace, then
   * closes. Any failure leaves the live tunnel as it was.
   */
  async function moveTo(url: string, expect: { relayId: string; relayKey: string } | null): Promise<{ ok: true; relay: MeshRelay | null } | { ok: false; why: "busy" | "timeout" | "closed" | "refused" | "wrong-relay" | "superseded" }> {
    const old = live;
    if (stopped || moving || old === null) return { ok: false, why: "busy" };
    moving = true;
    let client: TunnelClient | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      let self: TunnelClient | null = null;
      const closed = new Promise<"closed">((r) => (candidateClosed = () => r("closed")));
      try {
        client = startClient({
          ...baseClientOptions(url),
          onClose: () => {
            if (self === null) candidateClosed?.();
            else handleClose(self);
          },
          onDrain: (graceMs) => {
            if (self !== null) handleDrain(self, graceMs);
          },
          ...(meshSup ? { onMoveHint: (p: MoveHintFramePayload) => self !== null && void handleHint(self, p) } : {}),
        });
      } catch {
        return { ok: false, why: "closed" };
      }
      self = client;
      candidate = client;
      const c = client;
      const timeout = new Promise<"timeout">((r) => {
        timer = setTimeoutFn(() => r("timeout"), meshSup?.dialTimeoutMs ?? MOVE_DIAL_TIMEOUT_MS_DEFAULT);
        (timer as { unref?: () => void }).unref?.();
      });
      // §9.3: the move commits only once the new relay answered the attachment `ok` (within the dial timeout).
      const acked = c.ready().then(
        async () => {
          const relay = c.attached ? await c.attached() : null;
          return c.attachmentRefusal?.() ? ("refused" as const) : { relay };
        },
        () => "refused" as const,
      );
      const outcome = await Promise.race([acked, closed, timeout]);
      if (typeof outcome === "string") return { ok: false, why: outcome };
      if (expect && (!outcome.relay || outcome.relay.relayId !== expect.relayId || outcome.relay.relayKey !== expect.relayKey)) {
        return { ok: false, why: "wrong-relay" };
      }
      if (stopped || candidate !== c) return { ok: false, why: "closed" };
      if (live !== old && live !== null) return { ok: false, why: "superseded" };
      candidate = null;
      client = null;
      if (pendingTimer !== null) {
        clearTimeoutFn(pendingTimer);
        pendingTimer = null;
      }
      attempt = 0;
      if (live === old) retireAfter(old, meshSup?.graceMs ?? MOVE_OLD_TUNNEL_GRACE_MS_DEFAULT);
      live = c;
      return { ok: true, relay: outcome.relay };
    } finally {
      if (timer !== null) clearTimeoutFn(timer);
      moving = false;
      candidateClosed = null;
      // A candidate that didn't become live goes away; its close is no longer ours to handle.
      if (client !== null) {
        const c: TunnelClient = client;
        if (candidate === c) candidate = null;
        void c.close();
      }
    }
  }

  async function handleHint(c: TunnelClient, p: MoveHintFramePayload): Promise<void> {
    if (!meshSup || stopped || c !== live || moving) return;
    const current = c.meshRelay?.() ?? null;
    if (!current) return;
    let r: Awaited<ReturnType<SupervisorMeshOptions["checkHint"]>>;
    try {
      r = await meshSup.checkHint(p, current);
    } catch {
      return;
    }
    if (!r.ok) {
      meshSup.onRefused?.({ from: current.relayId, to: r.toRelayId, reason: r.reason });
      return;
    }
    if (c !== live || moving || stopped) return;
    const target = r.target;
    await meshSup.recordMove(target.reason).catch(() => {});
    const res = await moveTo(target.url, { relayId: target.relayId, relayKey: target.relayKey });
    if (res.ok) {
      meshSup.onMoved?.({ from: current.relayId, to: target.relayId, reason: target.reason });
      return;
    }
    if (res.why === "busy" || res.why === "superseded") return;
    await meshSup.recordFailed(target.relayId).catch(() => {});
    meshSup.onRefused?.({ from: current.relayId, to: target.relayId, reason: "dial-failed" });
  }

  /** §9.4: leave a relay whose blessing ran out or that left the directory, through the load-balanced name. */
  async function relayCheck(): Promise<void> {
    const c = live;
    const current = c?.meshRelay?.() ?? null;
    if (!meshSup || !c || !current || moving || stopped) return;
    let r: Awaited<ReturnType<SupervisorMeshOptions["checkRelay"]>>;
    try {
      r = await meshSup.checkRelay(current);
    } catch {
      return;
    }
    if (r.ok || c !== live) return;
    const res = await moveTo(opts.hubUrl, null);
    if (res.ok && res.relay?.relayId !== current.relayId) {
      meshSup.onMoved?.({ from: current.relayId, to: res.relay?.relayId ?? null, reason: "relay-check", why: r.reason });
    }
  }

  function scheduleReconnect(): void {
    if (stopped) return;
    if (pendingTimer !== null) return; // already armed
    const delay = fullJitterDelay();
    pendingTimer = setTimeoutFn(() => {
      pendingTimer = null;
      startOne();
    }, delay);
    (pendingTimer as { unref?: () => void }).unref?.();
  }

  // Initial dial: smear across `initialJitterMs`. We treat the first
  // dial as a regular `attempt=1` so backoff after its close uses
  // attempt=2's window. Importantly the initial jitter fires ONLY ONCE.
  const initialDelay = initialJitterMs > 0 ? Math.floor(random() * initialJitterMs) : 0;
  pendingTimer = setTimeoutFn(() => {
    pendingTimer = null;
    startOne();
  }, initialDelay);
  (pendingTimer as { unref?: () => void }).unref?.();

  return {
    ready: () => ready,
    reconnectCount: () => reconnectCount,
    isConnected: () => live !== null,
    rehello: async () => {
      if (live) await live.rehello();
    },
    requestTransfer: (fqdn: string) => {
      live?.requestTransfer(fqdn);
    },
    closeStreams: () => live?.closeStreams() ?? 0,
    outboundAvailable: () => live?.outboundAvailable?.() ?? false,
    openOutbound: (host: string, port: number) =>
      live?.openOutbound ? live.openOutbound(host, port) : Promise.reject(relayUnavailable()),
    meshRelay: () => live?.meshRelay?.() ?? null,
    moving: () => moving,
    checkRelayNow: () => relayCheck(),
    reconnect: () => {
      if (stopped) return;
      attempt = 0;
      if (pendingTimer !== null) {
        clearTimeoutFn(pendingTimer);
        pendingTimer = null;
        startOne();
        return;
      }
      void live?.close();
    },
    close: async () => {
      stopped = true;
      if (pendingTimer !== null) {
        clearTimeoutFn(pendingTimer);
        pendingTimer = null;
      }
      if (checkTimer !== null) {
        (opts.clearIntervalImpl ?? clearInterval)(checkTimer);
        checkTimer = null;
      }
      const cand = candidate;
      candidate = null;
      if (cand) void cand.close();
      const c = live;
      live = null;
      const old = [...retiring];
      retiring.clear();
      await Promise.all([...(c ? [c] : []), ...old].map((x) => x.close()));
    },
  };
}
