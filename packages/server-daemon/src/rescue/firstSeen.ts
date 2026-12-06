/**
 * The box's own record of when it first saw each credential in its accepted head (pq-suites.md §29.5, Q01 P29c follow-up).
 * The account history carries no time a credential became an admin, so the 24-hour cooling of a newly enrolled admin
 * before it may run `server.rescue` is counted from this box-local first sight, never from anything `.com` or the
 * credential's own signer says. A box that has no record (a fresh start, an upgrade, a damaged file) counts every
 * credential it sees as first seen now: rescue then waits one cooling period, which fails safe.
 */
import { join } from "node:path";
import { keepCorruptAside, readStateFile, writeFileDurable } from "../durableFile.js";

export const RESCUE_COOLING_MS = 24 * 3600_000;
export const FIRST_SEEN_FILE = "rescue-first-seen.json";
/** Credentials remembered; an account never lists more than a few hundred. */
const KEPT = 4096;

interface HeadLike {
  body: { credentials: readonly { id: string }[] };
}

export class CredentialFirstSeen {
  private seen = new Map<string, number>();
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly o: { dataDir: string; now: () => number; log?: (m: string) => void }) {}

  private get path(): string {
    return join(this.o.dataDir, FIRST_SEEN_FILE);
  }

  async load(): Promise<void> {
    const r = await readStateFile(this.path);
    if (r.kind === "missing") return;
    try {
      if (r.kind === "unreadable") throw r.error;
      const j = JSON.parse(r.text) as { v?: unknown; seen?: unknown };
      if (j.v !== 1 || typeof j.seen !== "object" || j.seen === null) throw new Error("not a first-seen file");
      const m = new Map<string, number>();
      for (const [id, at] of Object.entries(j.seen as Record<string, unknown>)) {
        if (/^[0-9a-f]{64}$/.test(id) && typeof at === "number" && Number.isSafeInteger(at) && at > 0) m.set(id, at);
      }
      this.seen = m;
    } catch (e) {
      this.o.log?.(`[rescue] the first-seen record was unreadable and was set aside: ${(e as Error).message}`);
      await keepCorruptAside(this.path, e, "every credential counts as first seen now").catch(() => undefined);
      this.seen = new Map();
    }
  }

  /** Records every credential of `head` not seen before at `now`; forgets those no longer listed. */
  observe(head: HeadLike): Promise<void> {
    const now = this.o.now();
    const ids = new Set(head.body.credentials.map((c) => c.id));
    let changed = false;
    for (const id of ids) {
      if (!this.seen.has(id)) {
        this.seen.set(id, now);
        changed = true;
      }
    }
    for (const id of [...this.seen.keys()]) {
      if (!ids.has(id)) {
        this.seen.delete(id);
        changed = true;
      }
    }
    while (this.seen.size > KEPT) {
      this.seen.delete(this.seen.keys().next().value as string);
      changed = true;
    }
    if (!changed) return this.queue;
    const body = JSON.stringify({ v: 1, seen: Object.fromEntries(this.seen) });
    this.queue = this.queue.then(() => writeFileDurable(this.path, body)).catch((e: Error) => this.o.log?.(`[rescue] the first-seen record was not saved: ${e.message}`));
    return this.queue;
  }

  /** When the box first saw `credentialId`, or null if it has not (then it is not cooled and not listed). */
  firstSeenAt(credentialId: string): number | null {
    return this.seen.get(credentialId) ?? null;
  }
}
