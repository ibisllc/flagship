/**
 * Starts the box's auth-state holder and the `/boot` projection writer (q01-plan-v2 P05) when the box's config
 * carries the recipe's pin (`accountId`, `authGenesisHash`, optional `authHeadVersion`/`authHeadHash`). A box
 * without the pin runs as before; P06/P10/P33 make the recipe carry it.
 */
import type { AuthState } from "@flagship/protocol";
import { tpmAvailable } from "../bootPqTpm.js";
import { BoxAuthStateHolder, type AuthStateAlert, type AuthStatePin } from "./holder.js";
import { TpmUnlockCounter, UnlockProjectionWriter, type BootShareRef, type KeydProjector } from "./projection.js";
import { HttpAuthStateSource } from "./source.js";

export const AUTH_SYNC_INTERVAL_MS = 10 * 60_000;
export const RECOVERY_TICK_INTERVAL_MS = 60_000;

export interface StartAuthStateOptions {
  dataDir: string;
  pin: AuthStatePin;
  /** `https://<control apex>`. */
  controlOrigin: string;
  /** The box's read-token fetch (BoxReadToken.fetch): adds the bearer and renews it. */
  readFetch: (url: string, init?: RequestInit) => Promise<Response>;
  /** keyd, for the projection; null on a box without keyd (no projection then). */
  keyd: KeydProjector | null;
  /** The boot share from unlock v3 (P17); null until it exists. */
  bootShare: () => BootShareRef | null;
  note: (kind: string, detail: string, ok: boolean) => void;
  gym?: boolean;
  bootDir?: string;
}

export interface RunningAuthState {
  holder: BoxAuthStateHolder;
  writer: UnlockProjectionWriter | null;
  stop: () => void;
}

export async function startAuthState(o: StartAuthStateOptions): Promise<RunningAuthState> {
  const source = new HttpAuthStateSource({
    controlOrigin: o.controlOrigin.replace(/\/+$/, ""),
    authorization: async () => null,
    fetchImpl: ((url: string, init?: RequestInit) => o.readFetch(url, init ?? {})) as typeof fetch,
  });
  let writer: UnlockProjectionWriter | null = null;
  const holder: BoxAuthStateHolder = new BoxAuthStateHolder({
    dataDir: o.dataDir,
    pin: o.pin,
    source,
    ...(o.gym ? { gym: true } : {}),
    alert: (a: AuthStateAlert) => o.note(a.kind, a.detail, a.ok),
    onHead: (s: AuthState) => void writer?.refresh(s).catch((e: Error) => console.warn(`[unlock-authority] ${e.message}`)),
  });
  if (o.keyd) {
    const counter = (await tpmAvailable().catch(() => false)) ? new TpmUnlockCounter(o.bootDir ?? "/boot") : null;
    writer = new UnlockProjectionWriter({
      ...(o.bootDir ? { bootDir: o.bootDir } : {}),
      keyd: o.keyd,
      share: o.bootShare,
      chain: () => holder.chain(),
      pending: () => holder.pendingRecovery()?.hop ?? null,
      head: () => holder.head(),
      counter,
      log: (m) => console.warn(m),
    });
  }
  const status = await holder.load();
  if (status === "closed") o.note("server.state.corrupt", `The authorization state was set aside: ${holder.closedBecause()}. Owner orders wait until it is fetched again.`, false);
  const sync = () => void holder.sync().catch((e: Error) => console.warn(`[auth-state] sync failed: ${e.message}`));
  sync();
  const head = holder.head();
  if (head) void writer?.refresh(head).catch(() => undefined);
  const syncTimer = setInterval(sync, AUTH_SYNC_INTERVAL_MS);
  const tickTimer = setInterval(() => void holder.tick().catch(() => undefined), RECOVERY_TICK_INTERVAL_MS);
  syncTimer.unref?.();
  tickTimer.unref?.();
  return {
    holder,
    writer,
    stop: () => {
      clearInterval(syncTimer);
      clearInterval(tickTimer);
      writer?.stop();
    },
  };
}
