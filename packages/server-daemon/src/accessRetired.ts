/**
 * Access changes of an app this box no longer runs that no sibling has acknowledged yet (owner, 2026-12-16): an
 * uninstall finishes at once, and the exact command and keyd receipt are kept here until another server of the app
 * takes them. Only admin commands are kept, and each receiver verifies them itself.
 */
import { readFile } from "node:fs/promises";
import { entryKey, parseEntry, isOrderEntry, type AccessOrderEntry } from "./accessJournal.js";
import { keepCorruptAside, withFileLock } from "./durableFile.js";

export interface RetiredApp {
  /** The list epoch the app was in when it left: a receiver refuses another. */
  epoch: string;
  /** Servers known to have run it. */
  peers: string[];
  entries: AccessOrderEntry[];
}

type Shape = Record<string, RetiredApp>;

export class RetiredAccessOrders {
  constructor(private readonly path: string) {}

  private async load(): Promise<Shape> {
    let text: string;
    try {
      text = await readFile(this.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw e;
    }
    try {
      const out: Shape = {};
      for (const [ref, v] of Object.entries(JSON.parse(text) as Shape)) {
        const entries = v.entries.map(parseEntry).filter((e): e is AccessOrderEntry => !!e && isOrderEntry(e));
        if (entries.length) out[ref] = { epoch: String(v.epoch), peers: v.peers.filter((p) => typeof p === "string"), entries };
      }
      return out;
    } catch (e) {
      await keepCorruptAside(this.path, e, "Access changes of an uninstalled app that your other servers hadn't taken are lost.");
      return {};
    }
  }

  private change(f: (s: Shape) => void): Promise<void> {
    return withFileLock(this.path, async (write) => {
      const s = await this.load();
      f(s);
      await write(JSON.stringify(s));
    });
  }

  async list(): Promise<Array<[string, RetiredApp]>> {
    return Object.entries(await this.load());
  }

  /** The newest command per key is kept. Durable when this resolves. */
  add(ref: string, app: RetiredApp): Promise<void> {
    return this.change((s) => {
      const held = s[ref];
      const byKey = new Map((held?.entries ?? []).map((e) => [entryKey(e), e]));
      for (const e of app.entries) {
        const prev = byKey.get(entryKey(e));
        if (!prev || e.command.issuedAt > prev.command.issuedAt) byKey.set(entryKey(e), e);
      }
      s[ref] = { epoch: app.epoch, peers: [...new Set([...(held?.peers ?? []), ...app.peers])].slice(0, 64), entries: [...byKey.values()] };
    });
  }

  /** A sibling took `sent`: drop those still unchanged. */
  taken(ref: string, sent: AccessOrderEntry[]): Promise<void> {
    const done = new Set(sent.map((e) => `${entryKey(e)}@${e.command.issuedAt}`));
    return this.change((s) => {
      const held = s[ref];
      if (!held) return;
      held.entries = held.entries.filter((e) => !done.has(`${entryKey(e)}@${e.command.issuedAt}`));
      if (held.entries.length === 0) delete s[ref];
    });
  }
}
