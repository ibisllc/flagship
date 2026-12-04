/**
 * Live sync's write fence before the sync service starts (docs/app-sync-and-failover.md §10): the boot restore starts
 * the installed apps before appSync/service.ts is built, so the apps the saved sync state tracks stay stopped until
 * the service's first look (which starts a crowned master's app at once, also when `.com` can't be reached).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** Why a held app doesn't start (the platform's log and its refusal). */
export const HELD_REASON = "live sync holds this app stopped on this server: it keeps a copy, or waits for flagshipserver.com to confirm it as the writer";

/**
 * Before the sync service starts (the boot restore runs first): the apps this server's saved sync state tracks with
 * the switch on. They stay stopped until the service's first look, which starts them once the crown says so.
 */
export function heldAtBoot(dataDir: string): Set<string> {
  try {
    const p = JSON.parse(readFileSync(join(dataDir, "data", "app-sync", "state.json"), "utf8")) as { states?: Record<string, { role?: unknown }> };
    return new Set(Object.entries(p.states ?? {}).filter(([, v]) => v && v.role !== "off").map(([k]) => k));
  } catch {
    return new Set();
  }
}
