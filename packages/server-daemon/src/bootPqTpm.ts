/**
 * The lease key's seed sealed to the box's TPM 2.0 (docs/architecture-v2/pq-suites.md §19.4).
 * DRAFT: the PCR set is not a reviewed policy (IMPLEMENTATION-PLAN.md §7, security N10).
 *
 * The seed (hex text) is a sealed data object under the owner hierarchy's ECC P-256 primary
 * (re-created from the TPM's seed each time, the template in `PRIMARY_ARGS`). The object has no
 * usable password: its only authorization is a PCR policy over the measured boot chain, so the
 * premount (unlockPremount.ts) and the Rust boot client (rust/crates/flagship-boot/src/tpm.rs)
 * can unseal it only on this TPM with the firmware, boot loader and (where GRUB measured them)
 * kernel and initrd it was sealed under. A copy of /boot is then useless on another machine or
 * a changed boot chain. Labels stay honest: TPM keys and the TPM's own crypto are classical; the
 * disk key's PQ protection is the hybrid seal to the lease key, which the TPM only gates.
 *
 * Software fallback: no TPM, no tools, or no measured PCR leaves the seed in a 0600 file on /boot
 * (custody `software`), as before.
 */
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export const PRIMARY_ARGS = ["-C", "o", "-g", "sha256", "-G", "ecc256:aes128cfb"] as const;
/** Firmware (0), option ROMs (2), boot loader and EFI images (4), Secure Boot state (7), GRUB commands (8) and the kernel and initrd GRUB loaded (9). */
export const CANDIDATE_PCRS = [0, 2, 4, 7, 8, 9] as const;

export interface TpmRunner {
  run(cmd: string, args: readonly string[], input?: string | Uint8Array): Promise<{ code: number; stdout: Buffer; stderr: string }>;
}

export const systemTpmRunner: TpmRunner = {
  run(cmd, args, input) {
    return new Promise((ok) => {
      const p = execFile(cmd, [...args], { encoding: "buffer", timeout: 30_000, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
        const code = err ? (typeof (err as { code?: unknown }).code === "number" ? ((err as { code: number }).code) : 127) : 0;
        ok({ code, stdout: Buffer.from(stdout ?? []), stderr: Buffer.from(stderr ?? []).toString("utf8") });
      });
      if (input !== undefined) p.stdin?.end(input);
    });
  },
};

const lastLine = (s: string) => s.trim().split("\n").pop() ?? "";

async function must(r: TpmRunner, cmd: string, args: readonly string[], input?: string | Uint8Array): Promise<Buffer> {
  const out = await r.run(cmd, args, input);
  if (out.code !== 0) throw new Error(`${cmd} failed: ${lastLine(out.stderr) || `exit ${out.code}`}`);
  return out.stdout;
}

/** True when a TPM 2.0 answers through tpm2-tools (the device, or `TPM2TOOLS_TCTI` for swtpm). */
export async function tpmAvailable(r: TpmRunner = systemTpmRunner, exists: (p: string) => boolean = existsSync): Promise<boolean> {
  if (!process.env.TPM2TOOLS_TCTI && !exists("/dev/tpmrm0")) return false;
  const out = await r.run("tpm2_getcap", ["properties-fixed"]);
  return out.code === 0 && out.stdout.toString("utf8").includes("TPM2_PT_FAMILY_INDICATOR");
}

/** Parses `tpm2_pcrread sha256:...` output into index → lowercase hex digest. */
export function parsePcrRead(text: string): Map<number, string> {
  const out = new Map<number, string>();
  for (const line of text.split("\n")) {
    const m = /^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]{64})\s*$/.exec(line);
    if (m) out.set(Number(m[1]), m[2]!.toLowerCase());
  }
  return out;
}

/**
 * The PCRs to seal under: the candidates that something measured (not all zero, not all ones).
 * Null when none is measured (no measured boot): then the TPM would protect nothing.
 */
export async function choosePcrs(r: TpmRunner = systemTpmRunner): Promise<{ selection: string; measured: number[] } | null> {
  const text = (await must(r, "tpm2_pcrread", [`sha256:${CANDIDATE_PCRS.join(",")}`])).toString("utf8");
  const vals = parsePcrRead(text);
  const measured = CANDIDATE_PCRS.filter((i) => {
    const v = vals.get(i);
    return v !== undefined && !/^0{64}$/.test(v) && !/^f{64}$/.test(v);
  });
  return measured.length > 0 ? { selection: `sha256:${measured.join(",")}`, measured: [...measured] } : null;
}

/**
 * Flush transient objects and sessions: without a resource manager (`/dev/tpm0`, swtpm's socket)
 * loaded objects stay in the TPM's few slots and the next createprimary fails.
 */
async function flush(r: TpmRunner): Promise<void> {
  await r.run("tpm2_flushcontext", ["-t"]).catch(() => undefined);
  await r.run("tpm2_flushcontext", ["-l"]).catch(() => undefined);
  await r.run("tpm2_flushcontext", ["-s"]).catch(() => undefined);
}

/** Seals `seedHex` (32 bytes, or a 64-byte boot share) under the current values of `selection` into `dir` (written whole, then renamed). */
export async function sealToTpm(dir: string, seedHex: string, selection: string, r: TpmRunner = systemTpmRunner): Promise<void> {
  if (!/^[0-9a-f]{64}(?:[0-9a-f]{64})?$/.test(seedHex) || !/^sha256:\d{1,2}(,\d{1,2})*$/.test(selection)) throw new Error("bad seal input");
  const work = await mkdtemp(join(tmpdir(), "flagship-tpm-seal-"));
  const staged = `${dir}.new`;
  try {
    const primary = join(work, "primary.ctx");
    const pcrBin = join(work, "pcr.bin");
    const policy = join(work, "policy.digest");
    await must(r, "tpm2_createprimary", [...PRIMARY_ARGS, "-c", primary]);
    await must(r, "tpm2_pcrread", ["-o", pcrBin, selection]);
    await must(r, "tpm2_createpolicy", ["--policy-pcr", "-l", selection, "-f", pcrBin, "-L", policy]);
    await rm(staged, { recursive: true, force: true });
    await mkdir(staged, { recursive: true, mode: 0o700 });
    await must(r, "tpm2_create", [
      "-C", primary, "-g", "sha256", "-L", policy, "-a", "fixedtpm|fixedparent|noda",
      "-i", "-", "-u", join(staged, "seal.pub"), "-r", join(staged, "seal.priv"),
    ], `${seedHex}\n`);
    await writeFile(join(staged, "pcrs"), `${selection}\n`, { mode: 0o600 });
    await writeFile(join(staged, "policy.digest"), `${(await readFile(policy)).toString("hex")}\n`, { mode: 0o600 });
    await rm(dir, { recursive: true, force: true });
    await mkdir(dirname(dir), { recursive: true });
    await rename(staged, dir);
  } finally {
    await flush(r);
    await rm(work, { recursive: true, force: true });
    await rm(staged, { recursive: true, force: true });
  }
}

/** Unseals the seed (hex, `bytes` long) from `dir`, or throws when the TPM refuses (a changed boot chain). */
export async function unsealFromTpm(dir: string, r: TpmRunner = systemTpmRunner, bytes: 32 | 64 = 32): Promise<string> {
  const selection = (await readFile(join(dir, "pcrs"), "utf8")).trim();
  if (!/^sha256:\d{1,2}(,\d{1,2})*$/.test(selection)) throw new Error("bad pcrs file");
  const work = await mkdtemp(join(tmpdir(), "flagship-tpm-unseal-"));
  try {
    const primary = join(work, "primary.ctx");
    const obj = join(work, "seal.ctx");
    await must(r, "tpm2_createprimary", [...PRIMARY_ARGS, "-c", primary]);
    await must(r, "tpm2_load", ["-C", primary, "-u", join(dir, "seal.pub"), "-r", join(dir, "seal.priv"), "-c", obj]);
    // The object's context is saved in `obj`; free the slots before unseal loads it again.
    await r.run("tpm2_flushcontext", ["-t"]).catch(() => undefined);
    const seed = (await must(r, "tpm2_unseal", ["-c", obj, "-p", `pcr:${selection}`])).toString("utf8").trim();
    if (seed.length !== bytes * 2 || !/^[0-9a-f]+$/.test(seed)) throw new Error(`the sealed seed is not ${bytes} bytes of hex`);
    return seed;
  } finally {
    await flush(r);
    await rm(work, { recursive: true, force: true });
  }
}

// ── the /boot projection counter (pq-suites.md §30.3, §35.2; q01-plan-v2 P05) ──────────────────────

/**
 * The NV index of the unlock-projection counter, fixed by P05: owner range (0x01000000–0x013FFFFF), counter type,
 * `TPMA_NV_COUNTER | TPMA_NV_AUTHREAD | TPMA_NV_OWNERWRITE`.
 */
export const UNLOCK_COUNTER_NV_INDEX = 0x01000f50;
export const UNLOCK_COUNTER_FILE = "flagship-unlock-authority.tpm";
/**
 * The counter's base, in the TPM (pq-suites.md §35.2): an ordinary 8-byte index written once and then write-locked
 * (`TPMA_NV_WRITEDEFINE`: the lock lasts until the index is undefined, which needs owner authorization). The base
 * cannot live on `/boot` alone: whoever can edit `/boot` could raise it and replay an older projection.
 */
export const UNLOCK_BASE_NV_INDEX = 0x01000f51;
const NV = `0x${UNLOCK_COUNTER_NV_INDEX.toString(16).padStart(8, "0")}`;
const NV_BASE = `0x${UNLOCK_BASE_NV_INDEX.toString(16).padStart(8, "0")}`;

/** What `/boot/flagship-unlock-authority.tpm` records: a hint naming the indices; the premount trusts only the TPM. */
export interface UnlockCounterFile {
  v: 1;
  index: string;
  baseIndex: string;
  /** A copy of the TPM's base, for diagnosis only. */
  base: string;
}

async function readNv8(index: string, r: TpmRunner): Promise<bigint | null> {
  const out = await r.run("tpm2_nvread", [index, "-C", index === NV ? NV : "o", "-s", "8"]);
  if (out.code !== 0) return null;
  if (out.stdout.length !== 8) throw new Error("tpm2_nvread returned a value of the wrong size");
  return out.stdout.readBigUInt64BE(0);
}

/** The counter's value, or null when the index is not defined. */
export async function readUnlockCounter(r: TpmRunner = systemTpmRunner): Promise<bigint | null> {
  return readNv8(NV, r);
}

/** The base, from the TPM, or null when its index is not defined. */
export async function readUnlockBase(r: TpmRunner = systemTpmRunner): Promise<bigint | null> {
  return readNv8(NV_BASE, r);
}

/**
 * Defines the counter, gives it its first increment (a counter cannot be read before that), and records that value as
 * the base in its own write-locked index; returns the base. A box whose counter exists without a base index (a write
 * cut short) records the counter's current value: no projection was ever checked against it.
 */
export async function defineUnlockCounter(r: TpmRunner = systemTpmRunner): Promise<bigint> {
  try {
    let base = await readUnlockCounter(r);
    if (base === null) {
      await must(r, "tpm2_nvdefine", [NV, "-C", "o", "-s", "8", "-a", "nt=counter|authread|ownerwrite"]);
      await must(r, "tpm2_nvincrement", [NV, "-C", "o"]);
      base = await readUnlockCounter(r);
      if (base === null) throw new Error("the new counter cannot be read");
    }
    const held = await readUnlockBase(r);
    if (held !== null) return held;
    await must(r, "tpm2_nvdefine", [NV_BASE, "-C", "o", "-s", "8", "-a", "ownerread|ownerwrite|writedefine"]);
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(base);
    await must(r, "tpm2_nvwrite", [NV_BASE, "-C", "o", "-i", "-"], b);
    await must(r, "tpm2_nvwritelock", [NV_BASE, "-C", "o"]);
    return base;
  } finally {
    await flush(r);
  }
}

/** Increments the counter until `counter − base ≥ version` (one step per call: TPM counters only go up by one). */
export async function raiseUnlockCounter(version: number, base: bigint, r: TpmRunner = systemTpmRunner): Promise<bigint> {
  try {
    let c = await readUnlockCounter(r);
    if (c === null) throw new Error("the unlock counter is not defined");
    for (let guard = 0; c - base < BigInt(version); guard++) {
      if (guard > 100_000) throw new Error("the unlock counter does not move");
      await must(r, "tpm2_nvincrement", [NV, "-C", "o"]);
      c += 1n;
    }
    return c;
  } finally {
    await flush(r);
  }
}

// ── the lease use slots (pq-suites.md §30.9 step 8, §35.2; Q01 P18) ──────────────────────────────────

/**
 * Four slots for the lease verifier's use counts, fixed with the unlock helpers (Go bootv3 tpmuse.go, Rust
 * `flagship_boot::v3::TpmUseStore`): slot i is a counter at `LEASE_USE_NV_BASE + 2i` (`nt=counter|authread|ownerwrite`)
 * and a 32-byte record at `+ 2i + 1` (`ownerread|ownerwrite`) that the premount fills with
 * `leaseId(16) ‖ base(8) ‖ expiresAt(8)` when a lease first takes the slot. Whoever lacks the TPM's owner
 * authorization can neither lower a counter nor rewrite a record, so a lease's cap holds; a TPM-less box counts in
 * `/boot/flagship-lease-uses/`, which whoever can write `/boot` can reset (pq-suites.md §30.9 step 9).
 */
export const LEASE_USE_SLOTS = 4;
export const LEASE_USE_NV_BASE = 0x01000f52;
export const LEASE_USE_FILE = "flagship-lease-uses.tpm";
const LEASE_RECORD_SIZE = 32;

const hex8 = (n: number): string => `0x${n.toString(16).padStart(8, "0")}`;

/** The slots' indices, as the hint on `/boot` lists them. */
export function leaseUseSlots(): { counter: string; record: string }[] {
  return Array.from({ length: LEASE_USE_SLOTS }, (_, i) => ({ counter: hex8(LEASE_USE_NV_BASE + 2 * i), record: hex8(LEASE_USE_NV_BASE + 2 * i + 1) }));
}

/**
 * Defines every slot that is missing: the counter with its first increment (a counter cannot be read before that)
 * and the record written as zeros (an ordinary index cannot be read before its first write). Slots already defined
 * are left alone, so a lease's count never moves back.
 */
export async function defineLeaseUseSlots(r: TpmRunner = systemTpmRunner): Promise<void> {
  try {
    for (const { counter, record } of leaseUseSlots()) {
      if ((await r.run("tpm2_nvread", [counter, "-C", counter, "-s", "8"])).code !== 0) {
        await must(r, "tpm2_nvdefine", [counter, "-C", "o", "-s", "8", "-a", "nt=counter|authread|ownerwrite"]);
        await must(r, "tpm2_nvincrement", [counter, "-C", "o"]);
      }
      if ((await r.run("tpm2_nvread", [record, "-C", "o", "-s", String(LEASE_RECORD_SIZE)])).code !== 0) {
        await must(r, "tpm2_nvdefine", [record, "-C", "o", "-s", String(LEASE_RECORD_SIZE), "-a", "ownerread|ownerwrite"]);
        await must(r, "tpm2_nvwrite", [record, "-C", "o", "-i", "-"], Buffer.alloc(LEASE_RECORD_SIZE));
      }
    }
  } finally {
    await flush(r);
  }
}
