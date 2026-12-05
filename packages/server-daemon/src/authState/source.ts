/**
 * Where the box reads the account's authorization chain and checkpoints from. `.com` stores and relays both
 * (q01-plan-v2 P04) but cannot mint either, so everything read here is verified by the holder before use.
 *
 * The HTTP adapter follows the routes the plan names (`GET /api/accounts/:id/auth-state`, `…/auth-state/head`,
 * `…/checkpoint`). The plan does not fix their response bodies; the shapes below are this package's reading and are
 * listed as an open question for P04 (cloud-reports/q01-p05.md). Only this file changes if P04 differs.
 */
import type { AuthHeadRef } from "@flagship/protocol";

export interface AuthStateSource {
  /** The newest head `.com` holds, or null when it holds none. */
  head(accountId: string): Promise<AuthHeadRef | null>;
  /** Hops with `version ≥ fromVersion`, oldest first (may be truncated; the holder asks again). */
  hops(accountId: string, fromVersion: number): Promise<unknown[]>;
  /** Checkpoints `.com` relays, newest first. */
  checkpoints(accountId: string): Promise<unknown[]>;
  /**
   * The `recovery.cancel` command `.com` accepted for this proposal, if any (`GET /api/accounts/:id/recovery-pending`,
   * P25; §32.3). Optional until P25 exists.
   */
  recoveryCancel?(accountId: string, proposalHash: string): Promise<unknown | null>;
}

export interface HttpAuthStateSourceOptions {
  /** `https://<control apex>`, no trailing slash. */
  controlOrigin: string;
  /** The box's bearer for account reads (its read token), or null to send none. */
  authorization: () => Promise<string | null>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;

export class HttpAuthStateSource implements AuthStateSource {
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: HttpAuthStateSourceOptions) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  private async get(path: string): Promise<unknown | null> {
    const auth = await this.opts.authorization();
    const res = await this.fetchImpl(`${this.opts.controlOrigin}${path}`, {
      headers: { accept: "application/json", ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 20_000),
    });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`auth-state source: ${path.split("?")[0]} answered ${res.status}`);
    return res.json();
  }

  private base(accountId: string): string {
    if (!HEX16.test(accountId)) throw new Error("auth-state source: bad accountId");
    return `/api/accounts/${accountId}`;
  }

  async head(accountId: string): Promise<AuthHeadRef | null> {
    const j = (await this.get(`${this.base(accountId)}/auth-state/head`)) as { version?: unknown; stateHash?: unknown } | null;
    if (!j) return null;
    if (typeof j.version !== "number" || !Number.isSafeInteger(j.version) || j.version < 1 || typeof j.stateHash !== "string" || !HEX32.test(j.stateHash)) {
      throw new Error("auth-state source: malformed head");
    }
    return { version: j.version, stateHash: j.stateHash };
  }

  async hops(accountId: string, fromVersion: number): Promise<unknown[]> {
    const j = (await this.get(`${this.base(accountId)}/auth-state?from=${fromVersion}`)) as { hops?: unknown } | null;
    if (!j) return [];
    if (!Array.isArray(j.hops)) throw new Error("auth-state source: malformed hops");
    return j.hops;
  }

  async recoveryCancel(accountId: string, proposalHash: string): Promise<unknown | null> {
    const j = (await this.get(`${this.base(accountId)}/recovery-pending`)) as { proposalHash?: unknown; cancel?: unknown } | null;
    if (!j || j.proposalHash !== proposalHash || j.cancel === undefined || j.cancel === null) return null;
    return j.cancel;
  }

  async checkpoints(accountId: string): Promise<unknown[]> {
    const j = (await this.get(`${this.base(accountId)}/checkpoint`)) as { checkpoints?: unknown } | null;
    if (!j) return [];
    if (!Array.isArray(j.checkpoints)) throw new Error("auth-state source: malformed checkpoints");
    return j.checkpoints;
  }
}
