// Helpers the 0.3 groups share: removing an app, approving an app's egress to a host, reading a box's
// daemon journal, and waiting on a condition.
import type { Account, Box } from "../../lib/fleet.js";
import { allowEgress, appRef, journalCommand, postJournal, uninstallApp } from "../../lib/appOrders.js";
import { assert, short, sleep } from "../../lib/harness.js";

export async function uninstall(acct: Account, box: Box, slug: string): Promise<void> {
  await uninstallApp(acct, box, appRef(acct, slug)).catch(() => undefined);
}

export { allowEgress };

/** The box's daemon journal lines (`server.journal-read`). */
export async function journal(acct: Account, box: Box, lines = 3000, unit = "flagship-daemon"): Promise<string[]> {
  const r = await postJournal(box, await journalCommand(acct, box, lines, unit));
  assert(r.status === 200, `journal ${r.status}: ${short(r.text)}`);
  return (r.json?.lines ?? r.json?.log ?? []) as string[];
}

/** Polls `fn` until it returns a value (not undefined) or the time runs out. */
export async function until<T>(what: string, ms: number, fn: () => Promise<T | undefined>, everyMs = 5_000): Promise<T> {
  const deadline = Date.now() + ms;
  let lastErr = "";
  while (Date.now() < deadline) {
    try {
      const v = await fn();
      if (v !== undefined) return v;
    } catch (e) {
      lastErr = (e as Error).message;
    }
    await sleep(everyMs);
  }
  throw new Error(`${what} not within ${Math.round(ms / 1000)} s${lastErr ? ` (last: ${short(lastErr, 120)})` : ""}`);
}
