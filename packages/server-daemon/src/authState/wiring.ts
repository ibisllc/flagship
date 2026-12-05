/**
 * Starts the box's auth-state holder and the `/boot` projection writer (q01-plan-v2 P05) when the box's config
 * carries the recipe's pin (`accountId`, `authGenesisHash`, optional `authHeadVersion`/`authHeadHash`). A box
 * without the pin runs as before; P06/P10/P33 make the recipe carry it.
 */
import type { AuthState } from "@flagship/protocol";
import { tpmAvailable } from "../bootPqTpm.js";
import { BoxAuthStateHolder, type AuthStateAlert, type AuthStatePin } from "./holder.js";
import { BootShareCoordinator, bootShareCustody, httpDeposit, type KeydBootShare } from "./bootShare.js";
import { TpmUnlockCounter, UnlockProjectionWriter, type KeydProjector } from "./projection.js";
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
  /** keyd, for the projection, the boot share and the unlock wraps; null on a box without keyd (none of them then). */
  keyd: (KeydProjector & KeydBootShare) | null;
  /** POSTs to `.com` (the deposit is authenticated by its STK signature, not by this fetch). */
  postFetch?: (url: string, init: RequestInit) => Promise<Response>;
  note: (kind: string, detail: string, ok: boolean) => void;
  /** O-11: a committed boot-share rotation (unattended leases need re-depositing by the apps). */
  onShareRotated?: (shareGen: number) => void;
  gym?: boolean;
  bootDir?: string;
  /** The STK's hybrid public key (hex) for `/boot/flagship-stk-hybrid.pub`; null while keyd holds no ML-DSA key. */
  stkHybridPub?: () => string | null;
}

export interface RunningAuthState {
  holder: BoxAuthStateHolder;
  writer: UnlockProjectionWriter | null;
  shares: BootShareCoordinator | null;
  stop: () => void;
}

export async function startAuthState(o: StartAuthStateOptions): Promise<RunningAuthState> {
  const source = new HttpAuthStateSource({
    controlOrigin: o.controlOrigin.replace(/\/+$/, ""),
    authorization: async () => null,
    fetchImpl: ((url: string, init?: RequestInit) => o.readFetch(url, init ?? {})) as typeof fetch,
  });
  let writer: UnlockProjectionWriter | null = null;
  let shares: BootShareCoordinator | null = null;
  const onHead = (s: AuthState): void => {
    const run = shares ? shares.onHead(s) : writer?.refresh(s);
    void run?.catch((e: Error) => console.warn(`[unlock-authority] ${e.message}`));
  };
  const holder: BoxAuthStateHolder = new BoxAuthStateHolder({
    dataDir: o.dataDir,
    pin: o.pin,
    source,
    ...(o.gym ? { gym: true } : {}),
    alert: (a: AuthStateAlert) => o.note(a.kind, a.detail, a.ok),
    onHead,
  });
  if (o.keyd) {
    const tpm = await tpmAvailable().catch(() => false);
    const bootDir = o.bootDir ?? "/boot";
    const w = new UnlockProjectionWriter({
      ...(o.bootDir ? { bootDir: o.bootDir } : {}),
      keyd: o.keyd,
      chain: () => holder.chain(),
      pending: () => holder.pendingRecovery()?.hop ?? null,
      head: () => holder.head(),
      onDue: onHead,
      counter: tpm ? new TpmUnlockCounter(bootDir) : null,
      ...(o.stkHybridPub ? { stkHybridPub: o.stkHybridPub } : {}),
      log: (m) => console.warn(m),
    });
    writer = w;
    shares = new BootShareCoordinator({
      keyd: o.keyd,
      custody: bootShareCustody(bootDir, tpm),
      deposit: httpDeposit(o.controlOrigin, o.postFetch ?? fetch),
      chain: () => holder.chain(),
      pending: () => holder.pendingRecovery()?.hop ?? null,
      project: (h) => w.refresh(h),
      head: () => holder.head(),
      ...(o.onShareRotated ? { onRotated: o.onShareRotated } : {}),
      log: (m) => console.warn(m),
    });
  }
  const status = await holder.load();
  if (status === "closed") o.note("server.state.corrupt", `The authorization state was set aside: ${holder.closedBecause()}. Owner orders wait until it is fetched again.`, false);
  const sync = () => void holder.sync().catch((e: Error) => console.warn(`[auth-state] sync failed: ${e.message}`));
  sync();
  const head = holder.head();
  if (head) onHead(head);
  const syncTimer = setInterval(sync, AUTH_SYNC_INTERVAL_MS);
  const tickTimer = setInterval(() => void holder.tick().catch(() => undefined), RECOVERY_TICK_INTERVAL_MS);
  syncTimer.unref?.();
  tickTimer.unref?.();
  return {
    holder,
    writer,
    shares,
    stop: () => {
      clearInterval(syncTimer);
      clearInterval(tickTimer);
      writer?.stop();
      shares?.stop();
    },
  };
}
