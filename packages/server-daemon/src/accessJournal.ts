/**
 * One access list per app across the account's servers (docs/service-access-
 * gating.md, "One list per app"): the signed entries that changed an app's
 * access, kept per app so the app's servers can hand them to each other.
 *
 * Every entry carries its own proof (an admin-signed order, a withdraw signed
 * by an admin or the creating device, a join backed by the signed create and
 * the joiner's own redeem signature), so whichever box hands an entry over is
 * never trusted: each box verifies every entry itself before applying it.
 * Applying is idempotent and "latest order wins" per target, so the order in
 * which entries arrive doesn't matter.
 *
 * One entry is kept per key: the newest order for a target, the first join of
 * a person through an invite, the first withdraw of an invite, and per share
 * whose co-manager invited people to the app the newest grant, or its end.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { keepCorruptAside, withFileLock } from "./durableFile.js";
import type { AccessExecutionReceipt, Command } from "@flagship/protocol";
import type { AccessWrites, AppFacts } from "./accessWrites.js";

export type AccessOrderEntry = { kind: "rank" | "mode" | "remove" | "withdraw-order"; command: Command; receipt?: AccessExecutionReceipt };

export type AccessEntry =
  /**
   * An owner's admin command (`members.rank`, `members.access-mode`, `members.remove`,
   * `members.invite-withdraw`, Q01 P30) the lead server ran and
   * relays: each box checks the command itself against the account history at the state it names
   * (`authState/holder.ts` `verifyRelayedBoxCommand`), so a sibling never takes the lead's word for who the admin is.
   */
  | AccessOrderEntry
  | {
      kind: "join";
      create: Record<string, unknown>;
      createSig: string;
      redeem: { secretHash: string; visitorAID: string; redeemedAt: number; aidSig: string };
    }
  | {
      kind: "accept";
      create: Record<string, unknown>;
      createSig: string;
      accept: { inviteId: string; serviceRef: string; contactAID: string; acceptedAt: number };
      acceptSig: string;
    }
  | { kind: "withdraw"; revoke: { inviteId: string; issuedAt: number }; signature: string }
  /**
   * A co-manager who invited people to the app (docs/service-access-gating.md
   * "Co-manager invites"): the owner's signed share grant
   * (`flagship/server-share/v1`, its level), and once the share ended the
   * owner's signed revoke or the co-manager's signed leave. Lets the app's
   * other servers, which don't hold the share, check the inviter is still a
   * co-manager at "Can manage".
   */
  | {
      kind: "share";
      grant: Record<string, unknown>;
      signature: string;
      end?: ShareEnd;
      /**
       * How the member key moved since the key the grant names (identityRollover.ts): the app's other servers follow
       * it, and a leave is signed by the last key.
       */
      rollovers?: Record<string, unknown>[];
    }
  /**
   * A member's app id moved to the one their new account key gives (identityRollover.ts): the signed rollover. The
   * first move from an id is kept.
   */
  | { kind: "aid-rollover"; rollover: Record<string, unknown> };

/** How a share ended, with its proof. */
export type ShareEnd =
  | { kind: "revoke"; revoke: Record<string, unknown>; signature: string }
  | { kind: "leave"; leave: Record<string, unknown>; signature: string };

/** An owner command entry, which carries the box's execution receipt. */
export function isOrderEntry(e: AccessEntry): e is AccessOrderEntry {
  return e.kind === "rank" || e.kind === "mode" || e.kind === "remove" || e.kind === "withdraw-order";
}

/** Which entry an entry supersedes (one per key) and how it orders against it. */
export function entryKey(e: AccessEntry): string {
  switch (e.kind) {
    case "rank":
      return `rank:${String(e.command.payload.target)}`;
    case "mode":
      return "mode";
    case "remove":
      return `remove:${String(e.command.payload.target)}`;
    case "withdraw-order":
      return `withdraw:${String(e.command.payload.inviteId)}`;
    case "join":
      return `join:${String(e.create.inviteId)}/${e.redeem.visitorAID.toLowerCase()}`;
    case "accept":
      return `join:${e.accept.inviteId}/${e.accept.contactAID.toLowerCase()}`;
    case "withdraw":
      return `withdraw:${e.revoke.inviteId}`;
    case "share":
      return `share:${String(e.grant.shareId)}`;
    case "aid-rollover":
      return `aid-rollover:${String((e.rollover.rollover as Record<string, unknown> | undefined)?.oldAidPubHex ?? "")}`;
  }
}

/** The time that orders entries under one key (later wins for orders; first wins for joins/withdraws). */
function entryTime(e: AccessEntry): number {
  switch (e.kind) {
    case "rank":
    case "mode":
    case "remove":
    case "withdraw-order":
      return e.command.issuedAt;
    case "join":
      return e.redeem.redeemedAt;
    case "accept":
      return e.accept.acceptedAt;
    case "withdraw":
      return e.revoke.issuedAt;
    case "share":
      return Number(e.grant.issuedAt);
    case "aid-rollover":
      return Number((e.rollover.rollover as Record<string, unknown> | undefined)?.issuedAt);
  }
}

function latestWins(e: AccessEntry): boolean {
  return e.kind === "rank" || e.kind === "mode" || e.kind === "remove";
}

/** Whether `e` replaces `prev` under the same key. A share's end is final; otherwise the newer grant. */
function supersedes(e: AccessEntry, prev: AccessEntry): boolean {
  if (e.kind === "share" && prev.kind === "share") {
    if (prev.end) return false;
    if (e.end) return true;
    // The same grant with more of the member key's moves (a rollover since) replaces it.
    if (entryTime(e) === entryTime(prev)) return (e.rollovers?.length ?? 0) > (prev.rollovers?.length ?? 0);
    return entryTime(e) > entryTime(prev);
  }
  return latestWins(e) && entryTime(e) > entryTime(prev);
}

export function entryHash(e: AccessEntry): string {
  return createHash("sha256").update(stableJson(e)).digest("hex");
}

/** Shape-check an untrusted entry (no signature check: the applier verifies). */
export function parseEntry(v: unknown): AccessEntry | null {
  if (!v || typeof v !== "object") return null;
  const r = v as Record<string, unknown>;
  const sig = (s: unknown) => typeof s === "string" && /^[0-9a-f]{128}$/i.test(s);
  const obj = (o: unknown): o is Record<string, unknown> => !!o && typeof o === "object" && !Array.isArray(o);
  switch (r.kind) {
    case "rank":
    case "mode":
    case "remove":
    case "withdraw-order": {
      const c = r.command;
      if (!obj(c) || typeof c.op !== "string" || !obj(c.payload) || typeof c.issuedAt !== "number" || typeof c.serverId !== "string" || !obj(c.sig)) return null;
      const want = r.kind === "rank" ? "members.rank" : r.kind === "mode" ? "members.access-mode" : r.kind === "remove" ? "members.remove" : "members.invite-withdraw";
      const receipt = r.receipt;
      if (c.op !== want || typeof c.payload.ref !== "string" || (receipt !== undefined && !obj(receipt))) return null;
      if (Object.keys(r).length !== (receipt === undefined ? 2 : 3)) return null;
      if ((r.kind === "rank" || r.kind === "remove") && typeof c.payload.target !== "string") return null;
      if (r.kind === "withdraw-order" && typeof c.payload.inviteId !== "string") return null;
      return r as unknown as AccessEntry;
    }
    case "join": {
      const d = r.redeem as Record<string, unknown> | undefined;
      if (!obj(r.create) || !sig(r.createSig) || !obj(d)) return null;
      if (typeof d.secretHash !== "string" || typeof d.visitorAID !== "string" || typeof d.redeemedAt !== "number" || !sig(d.aidSig)) return null;
      return r as unknown as AccessEntry;
    }
    case "accept": {
      const a = r.accept as Record<string, unknown> | undefined;
      if (!obj(r.create) || !sig(r.createSig) || !obj(a) || !sig(r.acceptSig)) return null;
      if (typeof a.inviteId !== "string" || typeof a.serviceRef !== "string" || typeof a.contactAID !== "string" || typeof a.acceptedAt !== "number") return null;
      return r as unknown as AccessEntry;
    }
    case "withdraw": {
      const rv = r.revoke as Record<string, unknown> | undefined;
      if (!obj(rv) || typeof rv.inviteId !== "string" || typeof rv.issuedAt !== "number" || !sig(r.signature)) return null;
      return r as unknown as AccessEntry;
    }
    case "share": {
      const g = r.grant as Record<string, unknown> | undefined;
      if (!obj(g) || !sig(r.signature) || typeof g.shareId !== "string" || typeof g.issuedAt !== "number") return null;
      if (r.end !== undefined) {
        const end = r.end as Record<string, unknown>;
        if (!obj(end) || !sig(end.signature)) return null;
        if (!(end.kind === "revoke" && obj(end.revoke)) && !(end.kind === "leave" && obj(end.leave))) return null;
      }
      if (r.rollovers !== undefined && (!Array.isArray(r.rollovers) || r.rollovers.length > 16 || !r.rollovers.every(obj))) return null;
      return r as unknown as AccessEntry;
    }
    case "aid-rollover": {
      const o = r.rollover as Record<string, unknown> | undefined;
      const inner = o?.rollover as Record<string, unknown> | undefined;
      if (!obj(o) || !obj(inner) || typeof inner.oldAidPubHex !== "string" || typeof inner.issuedAt !== "number") return null;
      return r as unknown as AccessEntry;
    }
    default:
      return null;
  }
}

/** Entries kept per app, at most. */
export const JOURNAL_CAP = 20_000;

interface AppJournal {
  entries: Record<string, AccessEntry>;
  /** Other servers seen running this app (so a restart knows to catch up first). */
  peers: string[];
}

export class AccessJournal {
  private byApp = new Map<string, AppJournal>();
  private lost = false;
  private readonly offered: Array<(serviceRef: string, e: AccessEntry) => void> = [];

  /** Told of every entry offered to the journal, kept or not (keyd keeps its own record of rank orders). */
  subscribe(fn: (serviceRef: string, e: AccessEntry) => void): void {
    this.offered.push(fn);
  }

  constructor(private readonly path: string) {}

  /**
   * True when the last load found the journal unreadable: which apps other
   * servers run is unknown, so every shared app waits for its list from them
   * before letting invited people or co-managers in (accessSync start()).
   */
  wasLost(): boolean {
    return this.lost;
  }

  async load(): Promise<void> {
    this.lost = false;
    try {
      const raw = JSON.parse(await readFile(this.path, "utf8")) as Record<string, { entries?: unknown; peers?: unknown }>;
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("not an access journal");
      this.byApp.clear();
      for (const [ref, j] of Object.entries(raw ?? {})) {
        const entries: Record<string, AccessEntry> = {};
        if (j?.entries && typeof j.entries === "object") {
          for (const v of Object.values(j.entries as Record<string, unknown>)) {
            const e = parseEntry(v);
            if (e) entries[entryKey(e)] = e;
          }
        }
        const peers = Array.isArray(j?.peers) ? j.peers.filter((p): p is string => typeof p === "string") : [];
        this.byApp.set(ref, { entries, peers });
      }
    } catch (e) {
      this.byApp.clear();
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return;
      this.lost = true;
      await keepCorruptAside(
        this.path,
        e,
        "Apps shared with your other servers let invited people in again once this server has their list from them.",
      );
    }
  }

  /**
   * Keep an entry; returns whether it is new (or newer than the one it
   * supersedes). A join or withdraw already held under its key is kept as is.
   */
  async add(serviceRef: string, e: AccessEntry): Promise<boolean> {
    e = structuredClone(e);
    for (const fn of this.offered) {
      try {
        fn(serviceRef, structuredClone(e));
      } catch {
        /* a listener never stops an entry */
      }
    }
    const w = this.writes;
    if (w?.writes.mode === "rust") {
      // Rust verifies the entry's proof against the box's own people before it keeps it, and writes the file.
      return withFileLock(this.path, async () => {
        const { kept, peers } = await w.writes.journalAdd(serviceRef, e, w.facts(serviceRef));
        const app = this.app(serviceRef);
        app.peers = peers;
        if (kept) app.entries[entryKey(e)] = structuredClone(e);
        return kept;
      });
    }
    const pre = w ? this.text() : "";
    const kept = await this.tsAdd(serviceRef, e);
    if (w) w.writes.shadowJournalAdd(serviceRef, e, w.facts(serviceRef), pre, w.stateText(), kept);
    return kept;
  }

  private async tsAdd(serviceRef: string, e: AccessEntry): Promise<boolean> {
    return withFileLock(this.path, async (write) => {
      const app = this.byApp.get(serviceRef) ?? { entries: {}, peers: [] };
      const key = entryKey(e);
      const prev = app.entries[key];
      if (prev) {
        if (entryHash(prev) === entryHash(e)) return false;
        if (!supersedes(e, prev)) return false;
      } else if (Object.keys(app.entries).length >= JOURNAL_CAP) {
        return false;
      }
      await this.persistApp(serviceRef, { ...app, entries: { ...app.entries, [key]: e } }, write);
      return true;
    });
  }

  entries(serviceRef: string): AccessEntry[] {
    return structuredClone(Object.values(this.byApp.get(serviceRef)?.entries ?? {}));
  }

  /** The durable journal represents this exact entry or an authoritative newer value for its key. */
  containsOrSupersedes(serviceRef: string, entry: AccessEntry): boolean {
    const previous = this.byApp.get(serviceRef)?.entries[entryKey(entry)];
    return !!previous && (entryHash(previous) === entryHash(entry) || supersedes(previous, entry));
  }

  keys(serviceRef: string): string[] {
    return Object.keys(this.byApp.get(serviceRef)?.entries ?? {});
  }

  /** A short fingerprint of an app's entries: equal on two boxes ⇔ they hold the same entries. */
  digest(serviceRef: string): string {
    const lines = Object.entries(this.byApp.get(serviceRef)?.entries ?? {})
      .map(([k, e]) => `${k}=${entryHash(e)}`)
      .sort();
    return createHash("sha256").update(lines.join("\n")).digest("hex");
  }

  peers(serviceRef: string): string[] {
    return [...(this.byApp.get(serviceRef)?.peers ?? [])];
  }

  /** Remember the other servers running an app (union; capped). */
  async notePeers(serviceRef: string, fqdns: readonly string[]): Promise<void> {
    if (fqdns.length === 0) return;
    const w = this.writes;
    if (w?.writes.mode === "rust") {
      await withFileLock(this.path, async () => {
        this.app(serviceRef).peers = await w.writes.journalPeers(serviceRef, fqdns);
      });
      return;
    }
    await withFileLock(this.path, async (write) => {
      const app = this.byApp.get(serviceRef) ?? { entries: {}, peers: [] };
      const next = [...new Set([...app.peers, ...fqdns.map((f) => f.toLowerCase())])].slice(0, 64);
      if (next.length === app.peers.length) return;
      await this.persistApp(serviceRef, { ...app, peers: next }, write);
    });
  }

  apps(): string[] {
    return [...this.byApp.keys()];
  }

  /** Drop an app's entries but remember its peers (feat/marketplace: back to the lead server's list). */
  async reset(serviceRef: string): Promise<void> {
    await withFileLock(this.path, async (write) => {
      const app = this.byApp.get(serviceRef);
      if (!app || Object.keys(app.entries).length === 0) return;
      await this.persistApp(serviceRef, { ...app, entries: {} }, write);
    });
  }

  async forget(serviceRef: string): Promise<void> {
    const w = this.writes;
    if (w?.writes.mode === "rust") {
      await withFileLock(this.path, async () => {
        await w.writes.journalForget(serviceRef);
        this.byApp.delete(serviceRef);
      });
      return;
    }
    await withFileLock(this.path, async (write) => {
      if (this.byApp.has(serviceRef)) await this.persistApp(serviceRef, null, write);
    });
  }

  // ── Writes through the Rust access authority (release plan R4, accessWrites.ts) ─────────────────────────────

  private writes: { writes: AccessWrites; facts: (serviceRef: string) => AppFacts; stateText: () => string } | null = null;

  /** `rust`: Rust verifies, keeps and writes; this journal is the read copy. `shadow`: Rust is compared. */
  setWrites(w: { writes: AccessWrites; facts: (serviceRef: string) => AppFacts; stateText: () => string } | null): void {
    this.writes = w;
  }

  /** The file's text as this journal holds it. */
  private text(): string {
    const out: Record<string, AppJournal> = {};
    for (const [ref, j] of this.byApp) out[ref] = j;
    return JSON.stringify(out);
  }

  private app(serviceRef: string): AppJournal {
    let j = this.byApp.get(serviceRef);
    if (!j) {
      j = { entries: {}, peers: [] };
      this.byApp.set(serviceRef, j);
    }
    return j;
  }

  private async persistApp(ref: string, app: AppJournal | null, write: (snapshot: string) => Promise<void>): Promise<void> {
    const next = new Map(this.byApp);
    if (app) next.set(ref, structuredClone(app));
    else next.delete(ref);
    await write(JSON.stringify(Object.fromEntries(next)));
    this.byApp = next;
  }
}

function stableJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .sort()
    .filter((k) => o[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${stableJson(o[k])}`)
    .join(",")}}`;
}
