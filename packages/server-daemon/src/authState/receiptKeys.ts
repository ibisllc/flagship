/**
 * The receipt keys a box trusts (pq-suites.md §26.7.1): the certificates in its checkout
 * (`release/head-receipt-keys.json`) plus `.com`'s `GET /api/receipt-keys`, each kept only if it verifies under the
 * baked CA pin (`CA_LEASE_PQ_PIN.keyIds`). `.com` cannot add a key: a certificate it serves still needs the CA.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { CA_LEASE_PQ_PIN, receiptKeysFrom, verifyReceiptKeyCert, type ReceiptCaPin, type ReceiptKey, type ReceiptKeyCertWire } from "@flagship/protocol";

export const RECEIPT_KEYS_FILE = "release/head-receipt-keys.json";
export const RECEIPT_KEYS_REFRESH_MS = 6 * 3_600_000;

export interface ReceiptKeyRingOptions {
  /** The box's checkout (`/opt/flagship`); null to read no committed file. */
  repoPath: string | null;
  /** `GET <control apex>/api/receipt-keys` → `{ certs }`; unset: only the checkout. */
  fetchCerts?: () => Promise<unknown[]>;
  caPin?: ReceiptCaPin;
  now: () => number;
  log?: (m: string) => void;
}

export class ReceiptKeyRing {
  private committed: unknown[] = [];
  private served: unknown[] = [];
  private cache: { at: number; keys: ReceiptKey[] } | null = null;
  private lastFetch = 0;

  constructor(private readonly opts: ReceiptKeyRingOptions) {}

  async load(): Promise<void> {
    if (this.opts.repoPath) {
      try {
        const j = JSON.parse(await readFile(join(this.opts.repoPath, RECEIPT_KEYS_FILE), "utf8")) as { certs?: unknown };
        this.committed = Array.isArray(j.certs) ? j.certs : [];
      } catch {
        this.committed = [];
      }
    }
    this.cache = null;
    await this.refresh(true);
  }

  /** Fetches `.com`'s certificates at most every 6 h (or now with `force`); never throws. */
  async refresh(force = false): Promise<void> {
    if (!this.opts.fetchCerts) return;
    const t = Date.now();
    if (!force && t - this.lastFetch < RECEIPT_KEYS_REFRESH_MS) return;
    this.lastFetch = t;
    try {
      const certs = await this.opts.fetchCerts();
      if (Array.isArray(certs)) {
        this.served = certs;
        this.cache = null;
      }
    } catch (e) {
      this.opts.log?.(`[receipts] could not read .com's receipt keys (${(e as Error).message})`);
    }
  }

  certificate(keyId: string): ReceiptKeyCertWire | null {
    const now = this.opts.now();
    for (const cert of [...this.committed, ...this.served]) {
      const checked = verifyReceiptKeyCert(cert, this.opts.caPin ?? CA_LEASE_PQ_PIN, now);
      if (checked.ok && checked.key.keyId === keyId) return cert as ReceiptKeyCertWire;
    }
    return null;
  }

  /** The certified keys at the box's clock (re-verified each minute). */
  keys(): ReceiptKey[] {
    const now = this.opts.now();
    if (this.cache && now - this.cache.at < 60_000 && now >= this.cache.at) return this.cache.keys;
    const keys = receiptKeysFrom([...this.committed, ...this.served], this.opts.caPin ?? { keyIds: CA_LEASE_PQ_PIN.keyIds }, now);
    this.cache = { at: now, keys };
    return keys;
  }
}
