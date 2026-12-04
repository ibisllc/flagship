/**
 * The account's (or org's) feature rights as this box can prove them (0.5 runbook §11 B4): the newest signed
 * `flagship/feature-rights/v1` document `.com` issued to THIS box (audience `s:<fqdn>`), verified through the CA
 * chain and the CA's hybrid key (featureRightsDocument.ts), refreshed every three hours with jitter and at once
 * after a spend, a plan change, a rotation or a reconnect (callers ask with `refreshSoon`).
 *
 * Offline: the held document counts until its signed expiry for anything NEW (`limit`, `flag`); paid features
 * already running keep the held rights until the document's signed `runningUntil` (paid-through + 7 days, owner
 * 2026-12-04; `runningLimit`, `runningFlag`). Past that every right is unknown: nothing that exists is deleted
 * (callers decide per feature). An unreachable `.com` is never a downgrade. A document never replaces the held one with an older key epoch, policy revision or issue time, or
 * another incarnation (rightsUpdateRefusal); the mark of the newest accepted one survives restarts, so a replayed old
 * document can't roll the box back. Writes are whole-file and fsynced (durableFile.ts).
 */
import { readFile } from "node:fs/promises";
import {
  authorizedCaKeysOrFailClosed,
  heldMarkOf,
  rightsUpdateRefusal,
  verifyFeatureRights,
  type CaLeasePqPin,
  type CaTrustChain,
  type CapabilityId,
  type FeatureRightsDocument,
  type HeldRightsMark,
  type LimitValue,
  type RightValue,
  type Rights,
  type RightsSubjectKind,
} from "@flagship/protocol";
import { writeFileDurable } from "./durableFile.js";

export interface RightsCheckOptions {
  /** Where the newest verified document and its mark are kept. */
  path: string;
  subjectKind: RightsSubjectKind;
  /** The username, or the org id. */
  subjectId: string;
  /** This box's audience: `s:<its fqdn>`. */
  audience: string;
  chain: () => CaTrustChain | null;
  /** The ca-track holder's PQ bindings (`.maintainers/ca-pq/bindings`). */
  holderBindings: () => readonly unknown[];
  /** `GET /api/users/<u>/feature-rights` or `/api/orgs/<id>/feature-rights` with the box's read token. */
  fetchRights: () => Promise<unknown | null>;
  pinnedMandateHash?: string;
  caLeasePqPin?: CaLeasePqPin;
  now?: () => number;
  log?: (m: string) => void;
}

interface Stored {
  doc: FeatureRightsDocument | null;
  mark: HeldRightsMark | null;
}

export type RightsState = "known" | "unknown";

export class RightsCheck {
  private held: { doc: FeatureRightsDocument; rights: Rights } | null = null;
  private mark: HeldRightsMark | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private lastRefreshAt = 0;
  private listeners: Array<() => void> = [];
  private inflight: Promise<RightsState> | null = null;

  constructor(private readonly opts: RightsCheckOptions) {}

  private now(): number {
    return (this.opts.now ?? Date.now)();
  }

  private verify(raw: unknown): { doc: FeatureRightsDocument; rights: Rights } | null {
    // Running features may use a document past its expiry (until runningUntil); `state()` tells fresh from not.
    const gate = this.opts.pinnedMandateHash !== undefined
      ? authorizedCaKeysOrFailClosed(this.opts.chain(), this.now(), this.opts.pinnedMandateHash)
      : authorizedCaKeysOrFailClosed(this.opts.chain(), this.now());
    if (!gate.ok) {
      this.opts.log?.(`[rights] no authorized CA key: ${gate.reason}`);
      return null;
    }
    const v = verifyFeatureRights(raw, {
      subjectKind: this.opts.subjectKind,
      subjectId: this.opts.subjectId.toLowerCase(),
      audience: this.opts.audience,
      now: this.now(),
      authorizedCaKeys: gate.keys,
      holderBindings: this.opts.holderBindings(),
      allowRunning: true,
      ...(this.opts.caLeasePqPin ? { pin: this.opts.caLeasePqPin } : {}),
    });
    if (!v.ok) {
      this.opts.log?.(`[rights] document refused: ${v.reason}`);
      return null;
    }
    return { doc: v.value.doc, rights: v.value.rights };
  }

  async load(): Promise<void> {
    let s: Stored | null = null;
    try {
      s = JSON.parse(await readFile(this.opts.path, "utf8")) as Stored;
    } catch {
      s = null;
    }
    this.mark = s?.mark ?? null;
    // An expired document still restores the mark; it just grants nothing.
    this.held = s?.doc ? this.verify(s.doc) : null;
  }

  /** Fetch and verify a fresh document; never replaces a newer one. Concurrent calls share one fetch. */
  refresh(): Promise<RightsState> {
    this.inflight ??= this.refreshNow().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async refreshNow(): Promise<RightsState> {
    this.lastRefreshAt = this.now();
    const before = this.held?.doc.signature ?? null;
    const got = await this.opts.fetchRights().catch(() => null);
    const v = got ? this.verify(got) : null;
    if (v) {
      const refusal = rightsUpdateRefusal(this.mark, heldMarkOf(v.doc));
      if (refusal) {
        this.opts.log?.(`[rights] kept the held document: ${refusal}`);
      } else {
        this.held = v;
        this.mark = heldMarkOf(v.doc);
        await writeFileDurable(this.opts.path, JSON.stringify({ doc: v.doc, mark: this.mark } satisfies Stored), 0o600).catch((e) =>
          this.opts.log?.(`[rights] couldn't keep the document: ${(e as Error).message}`),
        );
      }
    }
    if ((this.held?.doc.signature ?? null) !== before) this.tell();
    return this.state();
  }

  /** A refresh at most every `minMs`: after a spend, a rotation, a reconnect or a refusal that a new right may lift. */
  async refreshSoon(minMs = 60_000): Promise<RightsState> {
    if (this.now() - this.lastRefreshAt < minMs) return this.state();
    return this.refresh();
  }

  /** `known` while the held document is in date. */
  state(): RightsState {
    const d = this.held?.doc;
    const now = this.now();
    return d && now < d.expiresAt ? "known" : "unknown";
  }

  /** One right, or null while unknown (no document, or the held one expired). A missing right is never a grant. */
  right(id: CapabilityId): RightValue | null {
    if (this.state() !== "known") return null;
    const v = this.held!.rights[id];
    return v === undefined ? (false as RightValue) : v;
  }

  /** A limit right, or null while unknown. */
  limit(id: CapabilityId): LimitValue | null {
    const v = this.right(id);
    if (v === null) return null;
    return typeof v === "number" || v === "unlimited" ? v : 0;
  }

  /** A flag right, or null while unknown. */
  flag(id: CapabilityId): boolean | null {
    const v = this.right(id);
    return v === null ? null : v === true;
  }

  /**
   * One right for a feature ALREADY RUNNING: the fresh document's, else the held one's until its signed
   * `runningUntil` even when `.com` can't be reached, then null (unknown). Never for starting anything new.
   */
  runningRight(id: CapabilityId): RightValue | null {
    if (this.state() === "known") return this.right(id);
    const d = this.held?.doc;
    if (!d || this.now() >= d.runningUntil) return null;
    const v = this.held!.rights[id];
    return v === undefined ? (false as RightValue) : v;
  }

  runningLimit(id: CapabilityId): LimitValue | null {
    const v = this.runningRight(id);
    if (v === null) return null;
    return typeof v === "number" || v === "unlimited" ? v : 0;
  }

  runningFlag(id: CapabilityId): boolean | null {
    const v = this.runningRight(id);
    return v === null ? null : v === true;
  }

  /** True once even the running grace of the held document has passed (held document, but nothing left to use). */
  runningEnded(): boolean {
    const d = this.held?.doc;
    return !!d && this.now() >= d.runningUntil;
  }

  /** The plan label and policy revision of the held document (status pages). */
  summary(): { plan: string; policyRevision: number; expiresAt: number; runningUntil: number } | null {
    const d = this.held?.doc;
    return d ? { plan: d.plan, policyRevision: d.policyRevision, expiresAt: d.expiresAt, runningUntil: d.runningUntil } : null;
  }

  onChange(cb: () => void): void {
    this.listeners.push(cb);
  }

  private tell(): void {
    for (const l of this.listeners) {
      try {
        l();
      } catch {
        /* a listener must not break the check */
      }
    }
  }

  /** Every ~3 h, jittered ±10 %, so a fleet doesn't refresh in step. */
  start(everyMs = 3 * 3_600_000): void {
    if (this.timer) return;
    const next = () => {
      const jitter = everyMs * 0.1 * (Math.random() * 2 - 1);
      this.timer = setTimeout(() => {
        void this.refresh().catch(() => {}).finally(next);
      }, Math.max(60_000, everyMs + jitter));
      if (typeof this.timer.unref === "function") this.timer.unref();
    };
    void this.refresh().catch(() => {});
    next();
  }

  stop(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
}

/** How many of `others` (apps already syncing) a limit leaves room beside, for one more: null while unknown. */
export function limitLeavesRoom(limit: LimitValue | null, others: number): boolean | null {
  if (limit === null) return null;
  if (limit === "unlimited") return true;
  return others < limit;
}
