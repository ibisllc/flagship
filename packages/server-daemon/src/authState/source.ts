/**
 * Where the box reads the account's authorization chain from. `.com` stores and relays it (q01-plan-v2 P04) but
 * cannot mint it, so everything read here is verified by the holder before use: hops and effect entries under §28.3,
 * receipts and decisions under the certified receipt keys (§26.7.1).
 *
 * The HTTP adapter reads `.com`'s routes as P04R serves them (control-plane `authStateService.ts`):
 * `GET /api/accounts/:id/auth-state/head` → `{ version, stateHash, receipt? }`; `GET …/auth-state?after=<v>` →
 * `{ head, hops, recovery?, receipt? }` with every entry above `v` (hops and effect entries, oldest first; entry `i`
 * of the answer is version `v + 1 + i`) and `.com`'s recovery record (with the cancel and decision it honoured);
 * `GET /api/receipt-keys` → `{ certs }`; `POST /api/transparency/equivocation` with `{ proof }`.
 */
import type { AuthHeadRef } from "@flagship/protocol";

export interface SourceHead extends AuthHeadRef {
  /** `.com`'s head receipt, unverified. */
  receipt?: unknown;
}

export interface SourceChain {
  /** `.com`'s head when it answered. */
  head: AuthHeadRef | null;
  /** Entries with version ≥ the requested one, oldest first (may be truncated; the holder asks again). */
  entries: unknown[];
  /** `.com`'s recovery record `{ proposalHash, state, hop, cancel?, decision?, … }`, unverified. */
  recovery?: unknown;
  receipt?: unknown;
}

export interface AuthStateSource {
  /** The newest head `.com` holds, or null when it holds none. */
  head(accountId: string): Promise<SourceHead | null>;
  /** The entries from `fromVersion` up, with the recovery record and a receipt. */
  chain(accountId: string, fromVersion: number): Promise<SourceChain>;
  /** The receipt-key certificates `.com` serves (each still needs the baked CA pin). */
  receiptKeyCerts?(): Promise<unknown[]>;
  /** Sends an equivocation proof to `.com`'s public transparency inbox. */
  postEquivocation?(proof: unknown): Promise<void>;
}

export interface HttpAuthStateSourceOptions {
  /** `https://<control apex>`, no trailing slash. */
  controlOrigin: string;
  /** The box's bearer for account reads (its read token), or null to send none. */
  authorization: () => Promise<string | null>;
  fetchImpl?: typeof fetch;
  /** POSTs (the transparency inbox needs no bearer). Defaults to `fetchImpl`. */
  postImpl?: typeof fetch;
  timeoutMs?: number;
}

const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;

function headRef(x: unknown): AuthHeadRef | null {
  const j = x as { version?: unknown; stateHash?: unknown } | null;
  if (!j || typeof j !== "object") return null;
  if (typeof j.version !== "number" || !Number.isSafeInteger(j.version) || j.version < 1 || typeof j.stateHash !== "string" || !HEX32.test(j.stateHash)) return null;
  return { version: j.version, stateHash: j.stateHash };
}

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

  async head(accountId: string): Promise<SourceHead | null> {
    const j = (await this.get(`${this.base(accountId)}/auth-state/head`)) as { receipt?: unknown } | null;
    if (!j) return null;
    const ref = headRef(j);
    if (!ref) throw new Error("auth-state source: malformed head");
    return { ...ref, ...(j.receipt !== undefined ? { receipt: j.receipt } : {}) };
  }

  async chain(accountId: string, fromVersion: number): Promise<SourceChain> {
    if (!Number.isSafeInteger(fromVersion) || fromVersion < 1) throw new Error("auth-state source: bad fromVersion");
    const j = (await this.get(`${this.base(accountId)}/auth-state?after=${fromVersion - 1}`)) as
      | { head?: unknown; hops?: unknown; recovery?: unknown; receipt?: unknown }
      | null;
    if (!j) return { head: null, entries: [] };
    if (!Array.isArray(j.hops)) throw new Error("auth-state source: malformed hops");
    return {
      head: headRef(j.head),
      entries: j.hops,
      ...(j.recovery !== undefined ? { recovery: j.recovery } : {}),
      ...(j.receipt !== undefined ? { receipt: j.receipt } : {}),
    };
  }

  async receiptKeyCerts(): Promise<unknown[]> {
    const j = (await this.get("/api/receipt-keys")) as { certs?: unknown } | null;
    return j && Array.isArray(j.certs) ? j.certs : [];
  }

  async postEquivocation(proof: unknown): Promise<void> {
    const post = this.opts.postImpl ?? this.fetchImpl;
    const res = await post(`${this.opts.controlOrigin}/api/transparency/equivocation`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ proof }),
      signal: AbortSignal.timeout(this.opts.timeoutMs ?? 20_000),
    });
    if (!res.ok) throw new Error(`auth-state source: the transparency inbox answered ${res.status}`);
  }
}
