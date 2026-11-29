/**
 * App members after a rename (docs/naming-recovery-and-name-change.md §5, "App members after a rename"). A visitor's
 * per-app id is derived from the hosting account's zone, so a rename gives every member a new id: members join again
 * through fresh invites. When the box applies a rename it notes, per app, the members it held then; the member list
 * (`GET /api/screens/services/:id/members`, memberRoles.ts) marks them `linkChanged`, and the apps offer "Send a new
 * invite". The note lives beside the access state (`flagship-access/`), so Migrate carries it; a member who joins again
 * gets a new id, which was never noted.
 */
import { readStateFile, writeFileDurable } from "./durableFile.js";

interface RenamedMembersFile {
  v: 1;
  /** Every rename this box applied, oldest first. */
  renames: Array<{ at: number; from: string; to: string }>;
  /** serviceRef → the member ids it held before a rename. */
  members: Record<string, string[]>;
}

const empty = (): RenamedMembersFile => ({ v: 1, renames: [], members: {} });
const HEX64 = /^[0-9a-f]{64}$/;

export class RenamedMembers {
  private data: RenamedMembersFile = empty();
  private sets = new Map<string, Set<string>>();

  constructor(private readonly path: string, private readonly log: (m: string) => void = () => {}) {}

  async load(): Promise<void> {
    const read = await readStateFile(this.path);
    if (read.kind !== "ok") return;
    try {
      const v = JSON.parse(read.text) as Partial<RenamedMembersFile>;
      const members: Record<string, string[]> = {};
      for (const [ref, list] of Object.entries(v.members ?? {})) {
        if (Array.isArray(list)) members[ref] = list.filter((a): a is string => typeof a === "string" && HEX64.test(a));
      }
      const renames = Array.isArray(v.renames) ? v.renames.filter((r) => r && typeof r.at === "number" && typeof r.from === "string" && typeof r.to === "string") : [];
      this.data = { v: 1, renames, members };
    } catch (e) {
      this.log(`[renamed-members] unreadable (${(e as Error).message}); no member is marked`);
      this.data = empty();
    }
    this.index();
  }

  /** The rename `from` → `to` at `at`: every member id listed in `allow` (serviceRef → ids) is noted. Idempotent. */
  async note(at: number, from: string, to: string, allow: Readonly<Record<string, readonly string[]>>): Promise<void> {
    if (!this.data.renames.some((r) => r.from === from && r.to === to)) this.data.renames.push({ at, from, to });
    for (const [ref, ids] of Object.entries(allow)) {
      const have = new Set(this.data.members[ref] ?? []);
      for (const id of ids) if (HEX64.test(id.toLowerCase())) have.add(id.toLowerCase());
      if (have.size) this.data.members[ref] = [...have].sort();
    }
    this.index();
    await writeFileDurable(this.path, JSON.stringify(this.data));
  }

  /** Did `aid` join `serviceRef` before a rename (its link names the old account)? */
  linkChanged(serviceRef: string, aid: string): boolean {
    return this.sets.get(serviceRef)?.has(aid.toLowerCase()) ?? false;
  }

  /** The last rename this box applied, or null. */
  lastRename(): { at: number; from: string; to: string } | null {
    return this.data.renames[this.data.renames.length - 1] ?? null;
  }

  private index(): void {
    this.sets = new Map(Object.entries(this.data.members).map(([ref, ids]) => [ref, new Set(ids)]));
  }
}

/** The process's one note, set at start-up (index.ts); the member list reads it. */
export const renamedMembersRef: { current: RenamedMembers | null } = { current: null };
