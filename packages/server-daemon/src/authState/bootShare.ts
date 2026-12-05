/**
 * The box's boot share and unlock wraps (pq-suites.md §30.1-§30.2; q01-plan-v2 P17), driven by the auth-state head.
 *
 * keyd decides everything (it verifies the chain, makes the wraps, opens a rotation when an unlock holder went away,
 * signs the deposit); this module only does what keyd's sandbox cannot: put `K_boot` on `/boot` through the custody
 * backend, POST the deposit to `.com`, and rewrite the projection. The order keeps the box unlockable at every step:
 *
 *   1. `unlock.wraps`; a rotation's new share is stored on `/boot` NEXT TO the current one.
 *   2. POST the deposit (the whole set; `.com` drops every other wrap of this server).
 *   3. `boot.share.commit`, then the projection names the new generation.
 *   4. Only once that projection is on `/boot` is the old share removed from `/boot`.
 *
 * A failure at 2 leaves the rotation open in keyd (the next run reuses it) and is retried; the projection is still
 * rewritten (it keeps a revoked credential off the unlock list) and names the current generation, whose share is
 * still on `/boot`.
 */
import { chmod, mkdir, readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import type { AuthState, RecoveryProposalHop } from "@flagship/protocol";
import { choosePcrs, sealToTpm, systemTpmRunner, type TpmRunner } from "../bootPqTpm.js";
import { readStateFile, writeFileDurable } from "../durableFile.js";
import type { BootShareGrant, BootShareStatus, UnlockWrapsResult } from "../keydCustodian.js";
import type { ProjectionOutcome } from "./projection.js";

/** Software custody (§30.1): `/boot/flagship-boot-share.key`, 0600. */
export const BOOT_SHARE_KEY_FILE = "flagship-boot-share.key";
/** TPM custody (§35): one sealed object per generation under this directory. */
export const BOOT_SHARE_TPM_DIR = "flagship-boot-share.tpm";
export const DEPOSIT_RETRY_MS = 5 * 60_000;

export interface KeydBootShare {
  bootShareStatus(): BootShareStatus | Promise<BootShareStatus>;
  unlockWraps(args: { chain: unknown[]; proposal?: unknown }): UnlockWrapsResult | Promise<UnlockWrapsResult>;
  commitBootShare(shareGen: number): { shareGen: number; shareId: string; retired: number } | Promise<{ shareGen: number; shareId: string; retired: number }>;
}

/**
 * Where `K_boot` lives on `/boot`. During a rotation two generations are held; the premount picks the one whose
 * generation the projection names (§30.5 step 7).
 */
export interface BootShareCustody {
  put(share: BootShareGrant): Promise<void>;
  /** Removes every generation other than `gen`. */
  keepOnly(gen: number): Promise<void>;
  generations(): Promise<number[]>;
}

interface ShareFile {
  v: 1;
  shares: Array<{ gen: number; key: string }>;
}

/** `/boot/flagship-boot-share.key`: `{v:1, shares:[{gen, key}]}`, sorted by generation, 0600. */
export class FileBootShareCustody implements BootShareCustody {
  constructor(private readonly bootDir: string = "/boot") {}

  private get path(): string {
    return join(this.bootDir, BOOT_SHARE_KEY_FILE);
  }

  private async read(): Promise<ShareFile> {
    const r = await readStateFile(this.path);
    if (r.kind !== "ok") return { v: 1, shares: [] };
    try {
      const f = JSON.parse(r.text) as ShareFile;
      if (f.v === 1 && Array.isArray(f.shares)) return { v: 1, shares: f.shares.filter((s) => Number.isSafeInteger(s.gen) && /^[0-9a-f]{128}$/.test(s.key)) };
    } catch {
      /* rewritten below */
    }
    return { v: 1, shares: [] };
  }

  private async write(f: ShareFile): Promise<void> {
    f.shares.sort((a, b) => a.gen - b.gen);
    await writeFileDurable(this.path, JSON.stringify(f), 0o600);
    await chmod(this.path, 0o600).catch(() => undefined);
  }

  async put(share: BootShareGrant): Promise<void> {
    const f = await this.read();
    f.shares = f.shares.filter((s) => s.gen !== share.shareGen);
    f.shares.push({ gen: share.shareGen, key: share.kBoot });
    await this.write(f);
  }

  async keepOnly(gen: number): Promise<void> {
    const f = await this.read();
    const kept = f.shares.filter((s) => s.gen === gen);
    if (kept.length === f.shares.length) return;
    await this.write({ v: 1, shares: kept });
  }

  async generations(): Promise<number[]> {
    return (await this.read()).shares.map((s) => s.gen).sort((a, b) => a - b);
  }
}

/** `/boot/flagship-boot-share.tpm/<gen>/`: each generation sealed under PolicyPCR (bootPqTpm.ts `sealToTpm`). */
export class TpmBootShareCustody implements BootShareCustody {
  constructor(
    private readonly bootDir: string = "/boot",
    private readonly runner: TpmRunner = systemTpmRunner,
  ) {}

  private get dir(): string {
    return join(this.bootDir, BOOT_SHARE_TPM_DIR);
  }

  async put(share: BootShareGrant): Promise<void> {
    const pcrs = await choosePcrs(this.runner);
    if (!pcrs) throw new Error("no measured PCRs to seal the boot share under");
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await sealToTpm(join(this.dir, String(share.shareGen)), share.kBoot, pcrs.selection, this.runner);
  }

  async keepOnly(gen: number): Promise<void> {
    for (const g of await this.generations()) if (g !== gen) await rm(join(this.dir, String(g)), { recursive: true, force: true });
  }

  async generations(): Promise<number[]> {
    const names = await readdir(this.dir).catch(() => [] as string[]);
    return names.filter((n) => /^[1-9]\d{0,15}$/.test(n)).map(Number).sort((a, b) => a - b);
  }
}

export type WrapsOutcome = "deposited" | "rotated" | "no-share" | "no-chain" | "refused" | "deposit-failed";

export interface BootShareCoordinatorOptions {
  keyd: KeydBootShare;
  custody: BootShareCustody;
  /** POSTs the signed deposit to `.com` (`/api/server/:serverId/unlock-wraps`); throws when it is not stored. */
  deposit: (d: UnlockWrapsResult["deposit"]) => Promise<void>;
  chain: () => unknown[] | null;
  pending: () => RecoveryProposalHop | null;
  /** The projection writer's refresh (projection.ts). */
  project: (head: AuthState) => Promise<ProjectionOutcome>;
  head: () => AuthState | null;
  /**
   * O-11 (pq-suites.md §30.7): a committed rotation invalidates every unattended lease. The box cannot re-sign a
   * lease (only an app holding `lease:<serverId>` can); this tells the apps a fresh lease is due.
   */
  onRotated?: (shareGen: number) => void;
  log?: (msg: string) => void;
  retryMs?: number;
}

export class BootShareCoordinator {
  private running: Promise<WrapsOutcome> | null = null;
  private retry: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;

  constructor(private readonly o: BootShareCoordinatorOptions) {}

  /** Runs on every new head (and on its own retry); one run at a time. */
  onHead(head: AuthState): Promise<WrapsOutcome> {
    const prev = this.running ?? Promise.resolve("deposited" as WrapsOutcome);
    const run = prev.then(
      () => this.once(head),
      () => this.once(head),
    );
    this.running = run;
    return run;
  }

  private async once(head: AuthState): Promise<WrapsOutcome> {
    if (this.stopped) return "refused";
    if (this.retry) clearTimeout(this.retry);
    this.retry = null;
    const status = await this.o.keyd.bootShareStatus();
    if (!status.provisioned) return "no-share";
    const chain = this.o.chain();
    if (!chain || chain.length === 0) return "no-chain";
    const pending = this.o.pending();
    let w: UnlockWrapsResult;
    try {
      w = await this.o.keyd.unlockWraps({ chain, ...(pending ? { proposal: pending } : {}) });
    } catch (e) {
      this.o.log?.(`[unlock-wraps] keyd refused: ${(e as Error).message}`);
      await this.o.project(head).catch(() => "refused" as const);
      return "refused";
    }
    if (w.newShare) await this.o.custody.put(w.newShare);
    try {
      await this.o.deposit(w.deposit);
    } catch (e) {
      this.o.log?.(`[unlock-wraps] the deposit was not stored: ${(e as Error).message}`);
      this.schedule();
      // The projection still moves: it is what keeps a revoked credential off the unlock list (§30.3), whatever the
      // share; it names the current generation, whose share is still on /boot.
      await this.o.project(head).catch(() => "refused" as const);
      return "deposit-failed";
    }
    if (!w.newShare) {
      await this.o.project(head);
      return "deposited";
    }
    const c = await this.o.keyd.commitBootShare(w.newShare.shareGen);
    const written = await this.o.project(this.o.head() ?? head);
    // The old share leaves /boot only once a projection names the new generation; until then the premount still
    // needs it (a refused projection is retried by the writer's own timer, then the next run drops it).
    if (written === "written") await this.o.custody.keepOnly(c.shareGen);
    else this.schedule();
    if (c.retired > 0) this.o.onRotated?.(c.shareGen);
    return "rotated";
  }

  private schedule(): void {
    if (this.stopped || this.retry) return;
    this.retry = setTimeout(() => {
      this.retry = null;
      const h = this.o.head();
      if (h) void this.onHead(h).catch(() => undefined);
    }, this.o.retryMs ?? DEPOSIT_RETRY_MS);
    this.retry.unref?.();
  }

  stop(): void {
    this.stopped = true;
    if (this.retry) clearTimeout(this.retry);
    this.retry = null;
  }
}

/** POSTs a deposit to `.com`, at the server keyd named in it. */
export function httpDeposit(controlOrigin: string, fetchImpl: (url: string, init: RequestInit) => Promise<Response> = fetch): (d: UnlockWrapsResult["deposit"]) => Promise<void> {
  const base = controlOrigin.replace(/\/+$/, "");
  return async (d) => {
    if (!/^[0-9a-f]{64}$/.test(d.body.serverId)) throw new Error("the deposit names no server");
    const r = await fetchImpl(`${base}/api/server/${d.body.serverId}/unlock-wraps`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(d) });
    if (!r.ok) {
      const t = await r.text().catch(() => "");
      throw new Error(`.com answered ${r.status}${t ? `: ${t.slice(0, 200)}` : ""}`);
    }
  };
}

/**
 * A TPM box: new generations go into the TPM; a share the install wrote to the software file (the installer seals
 * nothing, its PCRs are not the booted ones) stays readable until a rotation retires its generation.
 */
export class TpmFirstBootShareCustody implements BootShareCustody {
  constructor(
    private readonly tpm: BootShareCustody,
    private readonly file: BootShareCustody,
  ) {}

  put(share: BootShareGrant): Promise<void> {
    return this.tpm.put(share);
  }

  async keepOnly(gen: number): Promise<void> {
    await this.tpm.keepOnly(gen);
    await this.file.keepOnly(gen);
  }

  async generations(): Promise<number[]> {
    return [...new Set([...(await this.tpm.generations()), ...(await this.file.generations())])].sort((a, b) => a - b);
  }
}

/** Where the install leaves the LUKS passphrase for keyd when keyd is not running yet (on the encrypted root). */
export const DISK_PASSPHRASE_STAGE = "disk-passphrase.provision";

export async function stageDiskPassphrase(dataDir: string, passphrase: Uint8Array): Promise<void> {
  if (passphrase.length !== 64) throw new Error("the disk passphrase must be 64 bytes");
  await writeFileDurable(join(dataDir, DISK_PASSPHRASE_STAGE), Buffer.from(passphrase).toString("hex"), 0o600);
}

/**
 * The first start under keyd: hands keyd the staged passphrase with the boot ceremony's token, puts the first share on
 * `/boot`, and removes the staged copy (keyd keeps the only one from then on).
 */
export async function provisionStagedDisk(o: {
  dataDir: string;
  keyd: { provisionDisk(passphrase: Uint8Array, ceremonyToken: string): BootShareGrant };
  ceremonyToken: string;
  custody: BootShareCustody;
}): Promise<"provisioned" | "none"> {
  const path = join(o.dataDir, DISK_PASSPHRASE_STAGE);
  const r = await readStateFile(path);
  if (r.kind !== "ok") return "none";
  const text = r.text.trim();
  if (!/^[0-9a-f]{128}$/.test(text)) throw new Error("the staged disk passphrase is not 64 bytes of hex");
  const P = Buffer.from(text, "hex");
  try {
    const g = o.keyd.provisionDisk(P, o.ceremonyToken);
    await o.custody.put(g);
  } finally {
    P.fill(0);
  }
  await rm(path, { force: true });
  return "provisioned";
}

/** The box's custody backend for `K_boot` (§35): the TPM where one is present, else the 0600 file. */
export function bootShareCustody(bootDir: string, tpm: boolean): BootShareCustody {
  const file = new FileBootShareCustody(bootDir);
  return tpm ? new TpmFirstBootShareCustody(new TpmBootShareCustody(bootDir), file) : file;
}

/**
 * A keyslot change's rewrap (diskRekey.ts, after `disk.keyslot.stage`): the wraps under the staged passphrase are made
 * and stored at `.com` before the old keyslot is killed. Resolves only when they are stored, or when the box makes no
 * wraps at all (no coordinator, or no chain yet, so `.com` holds none of this box's); throws otherwise, and the old
 * keyslot stays.
 */
export async function rewrapForKeyslot(run: { shares: Pick<BootShareCoordinator, "onHead"> | null; holder: { head(): AuthState | null } } | null): Promise<void> {
  if (!run?.shares) return;
  const head = run.holder.head();
  if (!head) throw new Error("the box holds no verified authorization state to rewrap under; the old keyslot stays");
  const outcome = await run.shares.onHead(head);
  if (outcome === "deposited" || outcome === "rotated" || outcome === "no-chain") return;
  throw new Error(`the unlock wraps under the new disk key are not stored (${outcome}); the old keyslot stays`);
}
