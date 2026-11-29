/**
 * The overlay's UDP path on the box (docs/overlay-network.md §9): the daemon's half of the `udp-direct` provider.
 *
 * QUIC lives in the release's pinned Rust binary (`installer/rust/flagship-overlay`, rust/crates/flagship-overlay),
 * run as a child that owns one UDP socket; it carries the STUN echo client, the punch datagrams and quinn on that
 * socket, so the mapping a peer punches toward is the one the connection uses. This side decides everything a
 * peer may learn and do:
 *
 *   - candidates go only to a caller the picker lets see an address (an owner device over the paired-session gate,
 *     a sibling over the app-copy channel; a stranger only while the owner's opt-in is on), and only in answer to an
 *     offer that came over a channel already authenticated end to end. `.com` never sees one;
 *   - host candidates are the box's LAN and public interface addresses (never loopback, link-local, CGNAT or an
 *     overlay address), server-reflexive ones what two relay echo endpoints saw;
 *   - the binary takes a QUIC connection only from an address the offer named;
 *   - the outer key is vouched for by the STK (`flagship/overlay-quic-key/v1`, through keyd), so the caller checks it
 *     against the overlay address it dialed before the inner TLS starts.
 *
 * Every stream ends in the loopback forwarder here, which admits only the box's own zone at the TLS gate and pipes
 * into the same TLS server the tunnel feeds. No binary, a binary whose SHA-256 the release doesn't pin, or
 * `FLAGSHIP_OVERLAY_UDP=0`: the provider is not available and every peer stays on the paths it had.
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import {
  candidateProblem,
  classifyNatMapping,
  mayShowAddress,
  offerableCandidates,
  OVERLAY_PUNCH_WINDOW_MS,
  OVERLAY_QUIC_KEY_MAX_TTL_MS,
  parsePunchAnswer,
  parsePunchOffer,
  planPunch,
  signOverlayQuicKey,
  type EchoAnswer,
  type LanEndpoint,
  type NatMapping,
  type OverlayCandidate,
  type OverlayQuicKey,
  type PeerTrust,
  type PunchAnswer,
  type PunchOffer,
} from "@flagship/protocol";
import type { HttpRequest, HttpResponse } from "../runtime.js";

export const OVERLAY_PUNCH_PATH = "/api/screens/overlay/punch";
export const OVERLAY_BINARY_REL = "installer/rust/flagship-overlay";
const REFLECT_TTL_MS = 60_000;
const ECHO_TTL_MS = 10 * 60_000;
const REQUEST_TIMEOUT_MS = 8_000;

export interface OverlayUdpOptions {
  /** The verified binary, or null (not available). */
  binary: string | null;
  /** The loopback port the binary pipes each stream into (the forwarder in front of the TLS server). */
  backendPort: number;
  /** The UDP port to listen on (0: any). */
  listenPort?: number;
  stkPubHex: string;
  sign: (msg: Uint8Array) => Uint8Array;
  /** The relays' UDP echo endpoints (`.com`'s /api/services/endpoints `udpEcho`). */
  echoEndpoints: () => Promise<LanEndpoint[]>;
  /** The box's interface addresses that may be host candidates. */
  hostAddresses: () => string[];
  /** The owner's opt-in for strangers (transport/strangerDirect.ts). */
  strangerDirect: () => boolean;
  now?: () => number;
  log?: (m: string) => void;
  /** Tests: run something else in place of the binary. */
  spawnChild?: (bin: string, args: string[]) => ChildProcessWithoutNullStreams;
}

/** The binary the release pins, or null with the reason (logged once by the caller). */
export function pinnedOverlayBinary(releasePath: string, env: NodeJS.ProcessEnv = process.env): { path: string | null; reason: string } {
  if (env.FLAGSHIP_OVERLAY_UDP === "0") return { path: null, reason: "switched-off" };
  if (env.FLAGSHIP_OVERLAY_BIN) return { path: env.FLAGSHIP_OVERLAY_BIN, reason: "override" };
  const bin = `${releasePath}/${OVERLAY_BINARY_REL}`;
  if (!existsSync(bin)) return { path: null, reason: "no-binary" };
  try {
    const pins = JSON.parse(readFileSync(`${releasePath}/installer/rust/PINS.json`, "utf8")) as { binaries?: Record<string, string> };
    const want = pins.binaries?.["flagship-overlay"];
    if (!want || !/^[0-9a-f]{64}$/.test(want)) return { path: null, reason: "unpinned" };
    const have = createHash("sha256").update(readFileSync(bin)).digest("hex");
    return have === want ? { path: bin, reason: "pinned" } : { path: null, reason: "hash-mismatch" };
  } catch {
    return { path: null, reason: "unpinned" };
  }
}

interface Pending {
  resolve: (v: Record<string, unknown>) => void;
  timer: NodeJS.Timeout;
}

export class OverlayUdp {
  private child: ChildProcessWithoutNullStreams | null = null;
  private ready: { port: number; spkiSha256: string } | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private reflected: { at: number; answers: EchoAnswer[] } | null = null;
  private echo: { at: number; list: LanEndpoint[] } | null = null;
  private binding: { key: OverlayQuicKey; signatureHex: string } | null = null;
  private readonly now: () => number;
  private readonly log: (m: string) => void;

  constructor(private readonly opts: OverlayUdpOptions) {
    this.now = opts.now ?? Date.now;
    this.log = opts.log ?? ((m) => console.log(`[overlay] ${m}`));
  }

  /** Start the binary; resolves false (and the provider stays unavailable) when it can't. Never throws. */
  async start(): Promise<boolean> {
    if (!this.opts.binary) return false;
    const args = ["--listen", `0.0.0.0:${this.opts.listenPort ?? 0}`, "--backend", `127.0.0.1:${this.opts.backendPort}`];
    try {
      this.child = (this.opts.spawnChild ?? ((b, a) => spawn(b, a, { stdio: ["pipe", "pipe", "pipe"] })))(this.opts.binary, args);
    } catch (e) {
      this.log(`not started (${(e as Error).message}); the relay and the other paths work as before`);
      return false;
    }
    const child = this.child;
    const gotReady = new Promise<boolean>((resolve) => {
      const lines = createInterface({ input: child.stdout });
      lines.on("line", (line) => {
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(line) as Record<string, unknown>;
        } catch {
          return;
        }
        if (msg.ev === "ready" && typeof msg.port === "number" && typeof msg.spkiSha256 === "string" && /^[0-9a-f]{64}$/.test(msg.spkiSha256)) {
          this.ready = { port: msg.port, spkiSha256: msg.spkiSha256 };
          this.binding = null;
          resolve(true);
          return;
        }
        const id = typeof msg.id === "number" ? msg.id : -1;
        const p = this.pending.get(id);
        if (p) {
          clearTimeout(p.timer);
          this.pending.delete(id);
          p.resolve(msg);
        }
      });
      child.once("exit", (code) => {
        this.ready = null;
        this.child = null;
        for (const [, p] of this.pending) {
          clearTimeout(p.timer);
          p.resolve({ ok: false, error: "the overlay process ended" });
        }
        this.pending.clear();
        this.log(`process ended (${code}); the relay and the other paths work as before`);
        resolve(false);
      });
      child.once("error", () => resolve(false));
    });
    child.stderr.on("data", () => {});
    const ok = await Promise.race([gotReady, new Promise<boolean>((r) => setTimeout(() => r(false), 10_000).unref())]);
    if (ok) this.log(`listening on UDP :${this.ready!.port}`);
    return ok;
  }

  available(): boolean {
    return this.ready !== null && this.child !== null;
  }

  close(): void {
    this.child?.stdin.end();
    this.child?.kill();
    this.child = null;
    this.ready = null;
  }

  private request(body: Record<string, unknown>, timeoutMs = REQUEST_TIMEOUT_MS): Promise<Record<string, unknown>> {
    const child = this.child;
    if (!child) return Promise.resolve({ ok: false, error: "not running" });
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve({ ok: false, error: "timeout" });
      }, timeoutMs);
      timer.unref();
      this.pending.set(id, { resolve, timer });
      child.stdin.write(`${JSON.stringify({ id, ...body })}\n`);
    });
  }

  /** The STK's binding for the current outer key, re-signed when the key or the day changes. */
  quicKey(): { binding: OverlayQuicKey; signatureHex: string } | null {
    if (!this.ready) return null;
    const now = this.now();
    const b = this.binding;
    if (b && b.key.spkiSha256 === this.ready.spkiSha256 && b.key.expiresAt - now > 60 * 60_000) return { binding: b.key, signatureHex: b.signatureHex };
    const key: OverlayQuicKey = {
      role: "box-stk",
      nodeKeyHex: this.opts.stkPubHex.toLowerCase(),
      spkiSha256: this.ready.spkiSha256,
      issuedAt: now,
      expiresAt: now + OVERLAY_QUIC_KEY_MAX_TTL_MS,
    };
    const signatureHex = Buffer.from(signOverlayQuicKey(key, this.opts.sign)).toString("hex");
    this.binding = { key, signatureHex };
    return { binding: key, signatureHex };
  }

  private async echoList(): Promise<LanEndpoint[]> {
    const now = this.now();
    if (this.echo && now - this.echo.at < ECHO_TTL_MS) return this.echo.list;
    const list = await this.opts.echoEndpoints().catch(() => [] as LanEndpoint[]);
    this.echo = { at: now, list };
    return list;
  }

  /** This socket's reflexive answers, refreshed at most once a minute. */
  async reflect(): Promise<EchoAnswer[]> {
    const now = this.now();
    if (this.reflected && now - this.reflected.at < REFLECT_TTL_MS) return this.reflected.answers;
    const servers = (await this.echoList()).slice(0, 4).map((e) => (e.address.includes(":") ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`));
    if (servers.length === 0 || !this.available()) return [];
    const r = await this.request({ op: "reflect", servers, timeoutMs: 1500 });
    const answers: EchoAnswer[] = Array.isArray(r.answers)
      ? (r.answers as Array<{ server?: unknown; address?: unknown; port?: unknown }>)
          .filter((a) => typeof a.server === "string" && typeof a.address === "string" && typeof a.port === "number")
          .map((a) => ({ server: a.server as string, mapped: { address: a.address as string, port: a.port as number } }))
      : [];
    this.reflected = { at: now, answers };
    return answers;
  }

  /** This side's candidates and mapping. */
  async localSide(): Promise<{ candidates: OverlayCandidate[]; mapping: NatMapping }> {
    const port = this.ready?.port;
    if (!port) return { candidates: [], mapping: "unknown" };
    const answers = await this.reflect();
    const host: OverlayCandidate[] = this.opts.hostAddresses().map((address) => ({ kind: "host", address, port }));
    const srflx: OverlayCandidate[] = answers.map((a) => ({ kind: "srflx", address: a.mapped.address, port: a.mapped.port }));
    return { candidates: offerableCandidates([...srflx, ...host]), mapping: classifyNatMapping(answers) };
  }

  /**
   * The box's answer to a caller's offer. The caller's trust is decided by the route it came in on, never by the
   * offer: a peer the picker may not show an address gets a refusal and no candidate.
   */
  async answerPunch(raw: unknown, trust: PeerTrust): Promise<PunchAnswer | null> {
    const offer = parsePunchOffer(raw);
    if (!offer) return null;
    const refused = (r: "not-available" | "stranger-ip-hidden" | "no-candidates" | "symmetric-nat"): PunchAnswer => ({ v: 1, nonce: offer.nonce, refused: r });
    if (!mayShowAddress({ trust, strangerDirectOptIn: this.opts.strangerDirect() })) return refused("stranger-ip-hidden");
    if (!this.available()) return refused("not-available");
    const local = await this.localSide();
    const plan = planPunch(local, offer);
    if (!plan.try) return refused(plan.reason);
    const quicKey = this.quicKey();
    if (!quicKey) return refused("not-available");
    const allow = [...new Set(offer.candidates.map((c) => c.address))];
    const sent = await this.request({
      op: "punch",
      nonce: offer.nonce,
      targets: plan.targets.map((t) => (t.address.includes(":") ? `[${t.address}]:${t.port}` : `${t.address}:${t.port}`)),
      allow,
      windowMs: OVERLAY_PUNCH_WINDOW_MS,
    });
    if (sent.ok !== true) return refused("not-available");
    return { v: 1, nonce: offer.nonce, candidates: local.candidates, mapping: local.mapping, quicKey, windowMs: OVERLAY_PUNCH_WINDOW_MS };
  }

  /** The offer this box sends a sibling (box to box). */
  async makeOffer(): Promise<PunchOffer | null> {
    if (!this.available()) return null;
    const local = await this.localSide();
    if (local.candidates.length === 0) return null;
    const nonce = randomBytes(16).toString("hex");
    return { v: 1, nonce, candidates: local.candidates, mapping: local.mapping };
  }

  /**
   * Dial a sibling from its answer, after checking that its STK (the one this box pinned for it) signed the outer key.
   * Resolves the loopback endpoint that carries one connection to it per TCP connection, or null.
   */
  async dial(rawAnswer: unknown, offer: PunchOffer, peerStkHex: string, check: (answer: Extract<PunchAnswer, { quicKey: unknown }>) => boolean): Promise<LanEndpoint | null> {
    const answer = parsePunchAnswer(rawAnswer);
    if (!answer || "refused" in answer || answer.nonce !== offer.nonce) return null;
    if (answer.quicKey.binding.nodeKeyHex !== peerStkHex.toLowerCase() || !check(answer)) return null;
    const plan = planPunch(offer, answer);
    if (!plan.try) return null;
    const r = await this.request(
      {
        op: "dial",
        targets: plan.targets.map((t) => (t.address.includes(":") ? `[${t.address}]:${t.port}` : `${t.address}:${t.port}`)),
        spkiSha256: answer.quicKey.binding.spkiSha256,
        windowMs: Math.min(answer.windowMs, OVERLAY_PUNCH_WINDOW_MS),
      },
      OVERLAY_PUNCH_WINDOW_MS + 2000,
    );
    return r.ok === true && typeof r.localPort === "number" ? { address: "127.0.0.1", port: r.localPort } : null;
  }
}

/** Candidates the box may offer from its interface addresses (LAN and public; never special-purpose ones). */
export function hostCandidateAddresses(addresses: readonly string[]): string[] {
  return addresses.filter((a) => candidateProblem({ kind: "host", address: a, port: 1 }) === null);
}

/**
 *   POST /api/screens/overlay/punch   {offer} → PunchAnswer
 * Behind the paired-session gate: the caller is an owner device (`own`). A companion (remote browser) session can't
 * punch. 503 `not-available` is never sent: a box without the provider answers the offer with `refused`.
 */
export function buildOverlayPunchHttp(deps: { overlay: OverlayUdp | null; denyCompanion: (req: HttpRequest) => HttpResponse | null }) {
  const J = { "content-type": "application/json", "cache-control": "no-store" };
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  return async function handle(path: string, method: string, req: HttpRequest): Promise<HttpResponse | null> {
    if (path !== OVERLAY_PUNCH_PATH) return null;
    if (method !== "POST") return json(405, { error: "method not allowed" });
    const denied = deps.denyCompanion(req);
    if (denied) return denied;
    let body: { offer?: unknown } | null;
    try {
      body = JSON.parse(req.body.toString("utf-8")) as { offer?: unknown };
    } catch {
      return json(400, { error: "body must be JSON", code: "malformed" });
    }
    const offer = parsePunchOffer(body?.offer);
    if (!offer) return json(400, { error: "that punch offer can't be read", code: "malformed" });
    if (!deps.overlay) return json(200, { v: 1, nonce: offer.nonce, refused: "not-available" });
    const answer = await deps.overlay.answerPunch(offer, "own");
    return json(200, answer);
  };
}

/** The relays' UDP echo endpoints from `.com` (`/api/services/endpoints` `udpEcho`); empty when it can't say. */
export async function fetchUdpEchoEndpoints(comBaseUrl: string | undefined, fetchImpl: typeof fetch = fetch): Promise<LanEndpoint[]> {
  if (!comBaseUrl) return [];
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetchImpl(`${comBaseUrl.replace(/\/+$/, "")}/api/services/endpoints`, { signal: ctrl.signal });
    if (!res.ok) return [];
    const body = (await res.json()) as { udpEcho?: unknown };
    if (!Array.isArray(body.udpEcho)) return [];
    return (body.udpEcho as Array<{ address?: unknown; port?: unknown }>)
      .filter((e) => typeof e.address === "string" && Number.isInteger(e.port) && (e.port as number) > 0 && (e.port as number) < 65536)
      .slice(0, 4)
      .map((e) => ({ address: e.address as string, port: e.port as number }));
  } catch {
    return [];
  } finally {
    clearTimeout(t);
  }
}
