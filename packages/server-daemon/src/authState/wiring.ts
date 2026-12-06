/**
 * Starts the box's auth-state holder and the `/boot` projection writer (q01-plan-v2 P05) when the box's config
 * carries the recipe's pin (`accountId`, `authGenesisHash`, optional `authHeadVersion`/`authHeadHash`). A box
 * without the pin runs as before; P06/P10/P33 make the recipe carry it.
 */
import type { AuthState } from "@flagship/protocol";
import { join } from "node:path";
import { systemTpmRunner, tpmAvailable } from "../bootPqTpm.js";
import { trustedNow } from "../trustedClock.js";
import { ELAPSED_FILE, ElapsedClock, tpmClockReader } from "./elapsedClock.js";
import { ReceiptKeyRing } from "./receiptKeys.js";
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
  /** Called with every head the box accepts, and once with the head it holds at start (the rescue first-seen record). */
  onAcceptedHead?: (s: AuthState) => void;
  /** O-11: a committed boot-share rotation (unattended leases need re-depositing by the apps). */
  onShareRotated?: (shareGen: number) => void;
  gym?: boolean;
  bootDir?: string;
  /** The STK's hybrid public key (hex) for `/boot/flagship-stk-hybrid.pub`; null while keyd holds no ML-DSA key. */
  stkHybridPub?: () => string | null;
  /** The box's checkout (`/opt/flagship`), for `release/head-receipt-keys.json`; null to read none. */
  repoPath?: string | null;
}

export interface RunningAuthState {
  holder: BoxAuthStateHolder;
  elapsed: ElapsedClock;
  receiptKeys: ReceiptKeyRing;
  writer: UnlockProjectionWriter | null;
  shares: BootShareCoordinator | null;
  stop: () => void;
}

export async function startAuthState(o: StartAuthStateOptions): Promise<RunningAuthState> {
  const source = new HttpAuthStateSource({
    controlOrigin: o.controlOrigin.replace(/\/+$/, ""),
    authorization: async () => null,
    fetchImpl: ((url: string, init?: RequestInit) => o.readFetch(url, init ?? {})) as typeof fetch,
    ...(o.postFetch ? { postImpl: o.postFetch as typeof fetch } : {}),
  });
  const tpm = await tpmAvailable().catch(() => false);
  // §26.7.4: the elapsed clock (CLOCK_BOOTTIME + accumulator, bounded by the TPM clock where present).
  const elapsed = new ElapsedClock({
    path: join(o.dataDir, ELAPSED_FILE),
    ...(tpm ? { readTpm: tpmClockReader(systemTpmRunner) } : {}),
    log: (m) => console.warn(m),
  });
  await elapsed.load();
  elapsed.start();
  const receiptKeys = new ReceiptKeyRing({
    repoPath: o.repoPath === undefined ? "/opt/flagship" : o.repoPath,
    fetchCerts: () => source.receiptKeyCerts(),
    now: trustedNow,
    log: (m) => console.warn(m),
  });
  await receiptKeys.load();
  let writer: UnlockProjectionWriter | null = null;
  let shares: BootShareCoordinator | null = null;
  const onHead = (s: AuthState): void => {
    try {
      o.onAcceptedHead?.(s);
    } catch (e) {
      console.warn(`[auth-state] head observer failed: ${(e as Error).message}`);
    }
    const run = shares ? shares.onHead(s) : writer?.refresh(s);
    void run?.catch((e: Error) => console.warn(`[unlock-authority] ${e.message}`));
  };
  const holder: BoxAuthStateHolder = new BoxAuthStateHolder({
    dataDir: o.dataDir,
    pin: o.pin,
    source,
    elapsed: () => elapsed.now(),
    receiptKeys: () => receiptKeys.keys(),
    ...(o.gym ? { gym: true } : {}),
    alert: (a: AuthStateAlert) => o.note(a.kind, a.detail, a.ok),
    onHead,
  });
  if (o.keyd) {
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
  const sync = () => void receiptKeys.refresh().then(() => holder.sync()).catch((e: Error) => console.warn(`[auth-state] sync failed: ${e.message}`));
  sync();
  const head = holder.head();
  if (head) onHead(head);
  const syncTimer = setInterval(sync, AUTH_SYNC_INTERVAL_MS);
  const tickTimer = setInterval(() => void holder.tick().catch(() => undefined), RECOVERY_TICK_INTERVAL_MS);
  syncTimer.unref?.();
  tickTimer.unref?.();
  return {
    holder,
    elapsed,
    receiptKeys,
    writer,
    shares,
    stop: () => {
      clearInterval(syncTimer);
      clearInterval(tickTimer);
      elapsed.stop();
      writer?.stop();
      shares?.stop();
    },
  };
}
