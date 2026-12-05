/**
 * The box's elapsed clock (pq-suites.md §26.7.4; Q01 P05R): power-on time on one scale across restarts and reboots,
 * never going back, bounded by the TPM clock where present.
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ElapsedClock, TPM_BOUND_SLACK_MS, tpmClockReader, type TpmClockReading } from "../../src/authState/elapsedClock.js";

let dir: string;
let path: string;
let up: number;
let boot: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "elapsed-"));
  path = join(dir, "elapsed.json");
  up = 5_000;
  boot = "boot-a";
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const clock = (tpm?: () => Promise<TpmClockReading | null>) =>
  new ElapsedClock({ path, uptimeMs: () => up, bootId: () => boot, ...(tpm ? { readTpm: tpm } : {}) });

describe("elapsed clock", () => {
  it("counts uptime from zero on a new box and never goes back", async () => {
    const c = clock();
    await c.load();
    const a = c.now();
    up += 1_000;
    expect(c.now()).toBe(a + 1_000);
    up -= 500; // a clock source that steps back is ignored
    expect(c.now()).toBe(a + 1_000);
  });

  it("a daemon restart inside one boot continues exactly", async () => {
    const c1 = clock();
    await c1.load();
    up += 60_000;
    await c1.persist();
    const before = c1.now();
    up += 30_000;
    const c2 = clock();
    await c2.load();
    expect(c2.now()).toBe(before + 30_000);
  });

  it("a reboot continues from the last write; power-off time does not count", async () => {
    const c1 = clock();
    await c1.load();
    up += 3_600_000;
    await c1.persist();
    const saved = c1.now();
    boot = "boot-b";
    up = 10_000; // ten seconds into the new boot, however long the box was off
    const c2 = clock();
    await c2.load();
    expect(c2.now()).toBe(saved + 10_000);
  });

  it("the TPM clock bounds an accumulator moved forward on disk", async () => {
    let tpm = 1_000_000;
    const read = async () => ({ clockMs: tpm, safe: true });
    const c1 = clock(read);
    await c1.load();
    await c1.persist();
    const f = JSON.parse(await readFile(path, "utf8"));
    // Someone writes the disk: +10 days of elapsed time that never ran.
    await writeFile(path, JSON.stringify({ ...f, accumulatedMs: f.accumulatedMs + 10 * 86_400_000 }));
    tpm += 60_000;
    up += 60_000;
    const c2 = clock(read);
    await c2.load();
    expect(c2.now()).toBeLessThanOrEqual(c1.now() + 60_000 + TPM_BOUND_SLACK_MS);
  });

  it("a TPM reading that is unsafe or went back re-anchors instead of clamping", async () => {
    let r: TpmClockReading = { clockMs: 1_000_000, safe: true };
    const c1 = clock(async () => r);
    await c1.load();
    up += 120_000;
    await c1.persist();
    const saved = c1.now();
    r = { clockMs: 10, safe: true }; // TPM cleared
    const c2 = clock(async () => r);
    await c2.load();
    expect(c2.now()).toBe(saved);
  });

  it("reads tpm2_readclock's YAML", async () => {
    const out = "time: 13673142\nclock_info:\n  clock: 13673000\n  reset_count: 0\n  restart_count: 0\n  safe: yes\n";
    const read = tpmClockReader({ run: async () => ({ code: 0, stdout: Buffer.from(out), stderr: "" }) });
    expect(await read()).toEqual({ clockMs: 13673000, safe: true });
    const none = tpmClockReader({ run: async () => ({ code: 1, stdout: Buffer.alloc(0), stderr: "no tpm" }) });
    expect(await none()).toBeNull();
  });
});
