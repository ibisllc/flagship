/**
 * The owner's opt-in for showing strangers a direct path (docs/overlay-network.md §10, §4.2 rule 1).
 *
 * A path other than the relay shows each side the other's network address. The picker gives one to a stranger (an
 * anonymous caller, a visitor nobody approved) only while this is on. It is a per-server sensitive order
 * (`flagship/overlay-stranger-direct/v1`, protocol/overlayPunch.ts), signed by an admin device behind a fresh
 * biometric after the address warning, and checked here under the account's admin root (the IRK only on a box that
 * pins none). Off by default; a damaged state file turns it off and refuses every order signed before now.
 */
import {
  canonicalOverlayStrangerOrder,
  parseOverlayStrangerOrder,
  verifyOverlayStrangerOrder,
  type OverlayStrangerOrder,
} from "@flagship/protocol";
import { authorizeSensitiveOrder } from "../adminAuthorityLocal.js";
import type { DirectAuthority } from "../directAccess.js";
import { keepCorruptAside, readStateFile, writeFileDurable } from "../durableFile.js";
import { languageFor, t } from "../i18n/index.js";
import { hybridOrderSignature } from "../pqAuthority.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import { trustedNow } from "../trustedClock.js";

export const STRANGER_DIRECT_PATH = "/api/screens/overlay/stranger-direct";

export interface StrangerDirectView {
  on: boolean;
  issuedAt: number | null;
}

interface SignedOrder {
  order: OverlayStrangerOrder;
  signatureHex: string;
  pqSignature?: unknown;
}

interface State {
  version: 1;
  floorIssuedAt: number;
  current: SignedOrder | null;
}

export type StrangerDirectResult =
  | { ok: true; view: StrangerDirectView; change: "on" | "off" | "unchanged" }
  | { ok: false; status: number; error: string; code: string };

const HEX_SIG = /^[0-9a-fA-F]{128}$/;

export class StrangerDirectController {
  private state: State = { version: 1, floorIssuedAt: 0, current: null };
  private ready: Promise<void> | null = null;
  private chain: Promise<unknown> = Promise.resolve();
  private readonly now: () => number;

  constructor(
    private readonly opts: {
      serverDomain: string;
      authority: () => DirectAuthority;
      /** `<dataDir>/overlay-stranger-direct.json`. */
      statePath: string;
      activity?: (kind: string, detail: string) => void;
      now?: () => number;
      maxSkewMs?: number;
      log?: (m: string) => void;
    },
  ) {
    this.now = opts.now ?? trustedNow;
  }

  start(): Promise<void> {
    if (!this.ready) this.ready = this.serial(() => this.load()).catch((e) => this.opts.log?.(`[overlay] stranger opt-in failed to load: ${(e as Error).message}`));
    return this.ready;
  }

  /** What the picker reads: true only while a verified order says on. */
  enabled(): boolean {
    return this.state.current?.order.enabled === true;
  }

  view(): StrangerDirectView {
    const c = this.state.current;
    return { on: c?.order.enabled === true, issuedAt: c ? c.order.issuedAt : null };
  }

  async take(body: unknown, lang = "en"): Promise<StrangerDirectResult> {
    await this.start();
    return this.serial(() => this.apply(body, lang));
  }

  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.catch(() => {});
    return run;
  }

  private async load(): Promise<void> {
    const read = await readStateFile(this.opts.statePath);
    if (read.kind === "missing") return;
    if (read.kind === "ok") {
      try {
        const s = JSON.parse(read.text) as State;
        if (s && s.version === 1 && typeof s.floorIssuedAt === "number") {
          const current = s.current ? this.reverify(s.current) : null;
          this.state = { version: 1, floorIssuedAt: s.floorIssuedAt, current };
          if (s.current && !current) await this.save();
          return;
        }
        throw new Error("not an overlay stranger state");
      } catch (e) {
        await keepCorruptAside(this.opts.statePath, e, "Direct paths for strangers were turned off.");
      }
    } else {
      await keepCorruptAside(this.opts.statePath, read.error, "Direct paths for strangers were turned off.");
    }
    this.state = { version: 1, floorIssuedAt: this.now(), current: null };
    await this.save();
  }

  /** A saved order counts only while it still verifies under today's authority (an admin-root rotation voids it). */
  private reverify(saved: SignedOrder): SignedOrder | null {
    const order = parseOverlayStrangerOrder(saved.order);
    if (!order || typeof saved.signatureHex !== "string" || !HEX_SIG.test(saved.signatureHex)) return null;
    if (order.serverDomain.toLowerCase() !== this.opts.serverDomain.toLowerCase()) return null;
    return this.authorized(order, saved.signatureHex, saved.pqSignature) ? { ...saved, order } : null;
  }

  private authorized(order: OverlayStrangerOrder, signatureHex: string, pqSignature: unknown): boolean {
    const a = this.opts.authority();
    try {
      return authorizeSensitiveOrder({
        order,
        signature: Uint8Array.from(Buffer.from(signatureHex, "hex")),
        verify: verifyOverlayStrangerOrder,
        ownerIrkPub: a.ownerIrkPub,
        ...(a.adminRootPub ? { adminRootPub: a.adminRootPub } : {}),
        username: a.username,
        ...(a.activeGrants ? { activeGrants: a.activeGrants } : {}),
        now: this.now(),
        hybrid: hybridOrderSignature(canonicalOverlayStrangerOrder(order), pqSignature),
      });
    } catch {
      return false;
    }
  }

  private async save(): Promise<void> {
    await writeFileDurable(this.opts.statePath, JSON.stringify(this.state));
  }

  private async apply(body: unknown, lang: string): Promise<StrangerDirectResult> {
    const refuse = (status: number, code: string, error: string): StrangerDirectResult => ({ ok: false, status, code, error });
    const b = body as { order?: unknown; signatureHex?: unknown; pqSignature?: unknown } | null;
    const order = b && typeof b === "object" ? parseOverlayStrangerOrder(b.order) : null;
    if (!order || typeof b!.signatureHex !== "string" || !HEX_SIG.test(b!.signatureHex)) {
      return refuse(400, "malformed", t(lang, "That setting can't be read."));
    }
    if (order.serverDomain.toLowerCase() !== this.opts.serverDomain.toLowerCase()) {
      return refuse(422, "wrong-server", t(lang, "That setting is for another server."));
    }
    const signatureHex = b!.signatureHex.toLowerCase();
    if (!this.authorized(order, signatureHex, b!.pqSignature)) {
      return refuse(403, "not-admin", t(lang, "This server takes this setting only from an admin device of this account."));
    }
    if (order.issuedAt <= this.state.floorIssuedAt) {
      return refuse(409, "replayed", t(lang, "That setting is older than the last change. Try again."));
    }
    const skew = this.opts.maxSkewMs ?? 10 * 60_000;
    if (Math.abs(this.now() - order.issuedAt) > skew) {
      return refuse(422, "stale", t(lang, "This device's clock is too far from the server's. Check the time and try again."));
    }
    const was = this.enabled();
    this.state = {
      version: 1,
      floorIssuedAt: order.issuedAt,
      current: { order, signatureHex, ...(b!.pqSignature !== undefined && b!.pqSignature !== null ? { pqSignature: b!.pqSignature } : {}) },
    };
    await this.save();
    const change = order.enabled === was ? "unchanged" : order.enabled ? "on" : "off";
    if (change !== "unchanged") {
      this.opts.activity?.(
        `server.overlay.stranger-direct.${change}`,
        order.enabled
          ? "Direct paths for strangers turned on: people outside the account may be offered a direct path, which shows them this server's network address."
          : "Direct paths for strangers turned off: people outside the account reach this server only through the relay.",
      );
    }
    return { ok: true, view: this.view(), change };
  }
}

/**
 *   GET  /api/screens/overlay/stranger-direct   → StrangerDirectView
 *   POST /api/screens/overlay/stranger-direct   {order, signatureHex, pqSignature?} → {ok, change, strangerDirect}
 * A refusal is `{error, code}` with the sentence to show. Companion sessions can't post.
 */
export function buildStrangerDirectHttp(deps: { controller: StrangerDirectController; denyCompanion: (req: HttpRequest) => HttpResponse | null }) {
  const J = { "content-type": "application/json", "cache-control": "no-store" };
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  return async function handle(path: string, method: string, req: HttpRequest): Promise<HttpResponse | null> {
    if (path !== STRANGER_DIRECT_PATH) return null;
    await deps.controller.start();
    if (method === "GET") return json(200, deps.controller.view());
    if (method !== "POST") return json(405, { error: "method not allowed" });
    const denied = deps.denyCompanion(req);
    if (denied) return denied;
    let body: unknown;
    try {
      body = req.body.length === 0 ? null : JSON.parse(req.body.toString("utf-8"));
    } catch {
      return json(400, { error: "body must be JSON", code: "malformed" });
    }
    const r = await deps.controller.take(body, languageFor(req.headers));
    if (!r.ok) return json(r.status, { error: r.error, code: r.code });
    return json(200, { ok: true, change: r.change, strangerDirect: r.view });
  };
}
