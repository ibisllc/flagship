import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { Command } from "@flagship/protocol";
import { keepCorruptAside, readStateFile, writeFileDurable } from "./durableFile.js";

/**
 * The owner's server order as this box holds it (docs/server-order.md; q01-plan-v2 P29).
 *
 * The order is a `server.order` command v1 (pq-suites.md §29.5: account target, `order:lifecycle`, F, window D) whose
 * payload lists serverIds of the authorization state. It reaches the box from an app (`POST /api/commands`), `.com`'s
 * command lane, the heartbeat reply and siblings' gossip; every copy goes through the box command gate
 * (`commandRoute.ts`), which verifies it on the effective head and runs each operation once. The executor
 * (`adoptVerified`) keeps it when it is newer than the held one and than the floor.
 *
 * The held order survives restarts in `server-order.json`. An unreadable file is set aside and the floor is raised to
 * the moment it was found, so a lost file cannot bring back an older order (P29 fix: the order cannot reset after file
 * loss). Ranking maps each serverId to its STK through the head's server list.
 */
export interface ServerOrderHolder {
  /** Hydrate from disk (call once at boot). */
  load(): Promise<void>;
  /** The held order as `/pods` carries it, or null. */
  current(): { command: Command } | null;
  /** `issuedAt` of the held order (0 when none). */
  issuedAt(): number;
  /** Position of `stkHex` in the held order (0 = first), or null when unlisted. */
  rankOf(stkHex: string): number | null;
  /** The executor of `server.order`: adopts a verified command when it is newer. */
  adoptVerified(cmd: Command, source: string): Promise<boolean>;
}

export interface ServerOrderHolderOptions {
  path: string;
  /** serverId → STK Ed25519 public key hex, from the holder's head (null without one). */
  stkOf: (serverId: string) => string | null;
  onAdopt?: (order: Command) => void;
  onLog?: (m: string) => void;
  now?: () => number;
}

function orderOf(cmd: Command): string[] | null {
  const o = (cmd.payload as { order?: unknown }).order;
  return cmd.op === "server.order" && Array.isArray(o) && o.every((x) => typeof x === "string") ? (o as string[]) : null;
}

export function buildServerOrderHolder(opts: ServerOrderHolderOptions): ServerOrderHolder {
  const log = opts.onLog ?? (() => {});
  const now = opts.now ?? (() => Date.now());
  let held: Command | null = null;
  let floor = 0;

  const save = async () => {
    await mkdir(dirname(opts.path), { recursive: true, mode: 0o700 });
    await writeFileDurable(opts.path, `${JSON.stringify({ ...(held ? { command: held } : {}), floor })}\n`);
  };

  return {
    async load() {
      const r = await readStateFile(opts.path);
      if (r.kind === "missing") return;
      try {
        if (r.kind !== "ok") throw r.error;
        const f = JSON.parse(r.text) as { command?: Command; floor?: number };
        if (typeof f.floor !== "number") throw new Error("no floor");
        floor = f.floor;
        if (f.command && orderOf(f.command)) held = f.command;
      } catch (e) {
        floor = now();
        held = null;
        await keepCorruptAside(opts.path, e, "server orders issued before now are refused; reorder the servers again").catch(() => {});
        await save().catch(() => {});
      }
    },
    current: () => (held ? { command: held } : null),
    issuedAt: () => held?.issuedAt ?? 0,
    rankOf(stkHex) {
      const order = held ? orderOf(held) : null;
      if (!order) return null;
      const want = stkHex.toLowerCase();
      const i = order.findIndex((sid) => opts.stkOf(sid)?.toLowerCase() === want);
      return i < 0 ? null : i;
    },
    async adoptVerified(cmd, source) {
      const order = orderOf(cmd);
      if (!order) return false;
      if (cmd.issuedAt <= floor || (held && cmd.issuedAt <= held.issuedAt)) return false;
      held = cmd;
      floor = cmd.issuedAt;
      try {
        await save();
      } catch (e) {
        log(`[server-order] couldn't save the order (${(e as Error).message}); using it in memory`);
      }
      log(`[server-order] adopted the order of ${cmd.issuedAt} from ${source} (${order.length} servers)`);
      opts.onAdopt?.(cmd);
      return true;
    },
  };
}
