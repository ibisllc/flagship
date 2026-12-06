import { readFile } from "node:fs/promises";
import { writeFileDurable } from "../durableFile.js";

export const DB_WRITE_MAX_SKEW_MS = 10 * 60_000;

/**
 * Each signed order works once (the app-copy orders use it). The key is the order itself (service,
 * store, statement hash, issuedAt); it is remembered past the freshness
 * window, on disk when a path is given, so a restart can't reopen it.
 */
export class DbWriteLedger {
  private used = new Map<string, number>();
  private loading: Promise<void> | null = null;
  private chain: Promise<void> = Promise.resolve();

  constructor(
    private readonly path: string | null,
    private readonly now: () => number = () => Date.now(),
    private readonly keepMs = 2 * DB_WRITE_MAX_SKEW_MS + 60_000,
  ) {}

  private load(): Promise<void> {
    this.loading ??= (async () => {
      if (!this.path) return;
      try {
        const raw: unknown = JSON.parse(await readFile(this.path, "utf8"));
        if (!raw || typeof raw !== "object" || Array.isArray(raw) || !("used" in raw) ||
            !raw.used || typeof raw.used !== "object" || Array.isArray(raw.used)) throw new Error("invalid copy ledger");
        for (const [k, t] of Object.entries(raw.used)) {
          if (typeof t !== "number" || !Number.isFinite(t)) throw new Error("invalid copy ledger");
          this.used.set(k, t);
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    })();
    return this.loading;
  }

  /** True the first time `key` is claimed (within the keep window). */
  async claim(key: string): Promise<boolean> {
    await this.load();
    const t = this.now();
    for (const [k, at] of this.used) if (at < t - this.keepMs) this.used.delete(k);
    if (this.used.has(key)) return false;
    this.used.set(key, t);
    await this.save();
    return true;
  }

  private save(): Promise<void> {
    const path = this.path;
    if (!path) return Promise.resolve();
    const body = JSON.stringify({ used: Object.fromEntries(this.used) });
    const next = this.chain.then(async () => {
      await writeFileDurable(path, body);
    });
    this.chain = next.catch(() => {});
    return next;
  }
}
