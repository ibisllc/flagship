/**
 * The `/boot` unlock projection writer (authState/projection.ts) with a real keyd service (keyd authority.ts) and a
 * TPM double: keyd decides and signs, the writer puts it on /boot, raises the floor and the counter, drops an expired
 * credential at its expiry, and leaves the file alone when keyd refuses (pq-suites §30.3, §35.2).
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { hybridSigKeygen, verifyUnlockProjection, type AuthHop } from "@flagship/protocol";
import { KeydService } from "@flagship/keyd";
import { BoxAuthStateHolder } from "../../src/authState/holder.js";
import { TpmUnlockCounter, UNLOCK_AUTHORITY_FILE, UNLOCK_FLOOR_FILE, UnlockProjectionWriter } from "../../src/authState/projection.js";
import type { TpmRunner } from "../../src/bootPqTpm.js";
import { Chain, FakeSource, newServer } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const SEED = new Uint8Array(32).fill(0x42);
const PQ = new Uint8Array(32).fill(0x33);
const TOKEN = new Uint8Array(32).fill(0x7a);
const STK = hybridSigKeygen(SEED, PQ).publicKey;

/** A TPM whose counters start at the highest value any counter reached (TPM 2.0): here 1000. */
class FakeTpm implements TpmRunner {
  counter: bigint | null = null;
  defined = false;
  async run(cmd: string, args: readonly string[]) {
    const ok = (stdout = Buffer.alloc(0)) => ({ code: 0, stdout, stderr: "" });
    if (cmd === "tpm2_flushcontext") return ok();
    if (cmd === "tpm2_nvdefine") {
      if (this.defined) return { code: 1, stdout: Buffer.alloc(0), stderr: "already defined" };
      this.defined = true;
      return ok();
    }
    if (cmd === "tpm2_nvincrement") {
      this.counter = this.counter === null ? 1000n : this.counter + 1n;
      return ok();
    }
    if (cmd === "tpm2_nvread") {
      if (this.counter === null) return { code: 1, stdout: Buffer.alloc(0), stderr: "not written" };
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(this.counter);
      return ok(b);
    }
    throw new Error(`unexpected ${cmd} ${args.join(" ")}`);
  }
}

let dir: string;
let boot: string;
let now: number;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "proj-"));
  boot = join(dir, "boot");
  now = T0 + HOUR;
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

function keyd(chain: Chain, provision = true): KeydService {
  const svc = new KeydService({ identitySeed: SEED, pqSeed: PQ, ceremony: { token: TOKEN, notAfter: now + 60_000 }, authorityPinPath: join(dir, "authority.json"), bootSharePath: join(dir, "boot-share.json"), now: () => now });
  svc.handle({ id: 1, op: "authority.pin", args: { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: Buffer.from(TOKEN).toString("hex") } });
  if (provision) svc.handle({ id: 3, op: "disk.provision", args: { passphrase: "11".repeat(64), ceremony: Buffer.from(TOKEN).toString("hex") } });
  return svc;
}
const projector = (svc: KeydService) => ({
  projectAuthority: (args: Record<string, unknown>) => svc.handle({ id: 2, op: "authority.project", args }).result as never,
});

async function readProjection() {
  return JSON.parse(await readFile(join(boot, UNLOCK_AUTHORITY_FILE), "utf8"));
}

describe("unlock projection writer", () => {
  it("writes keyd's projection, raises the floor and the TPM counter (counter − base = version)", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const tpm = new FakeTpm();
    const svc = keyd(c);
    let chain: AuthHop[] = [...c.hops];
    const w = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(svc), chain: () => chain, pending: () => null, counter: new TpmUnlockCounter(boot, tpm), now: () => now });
    const head = { body: c.head.body } as never;
    expect(await w.refresh(head)).toBe("written");
    expect(verifyUnlockProjection(await readProjection(), STK, 2).ok).toBe(true);
    expect((await readFile(join(boot, UNLOCK_FLOOR_FILE), "utf8")).trim()).toBe("2");
    const tpmFile = JSON.parse(await readFile(join(boot, "flagship-unlock-authority.tpm"), "utf8"));
    expect(tpmFile).toEqual({ v: 1, index: "0x01000f50", base: "1000" });
    expect(tpm.counter! - 1000n).toBe(2n);
    // A newer head: projection, floor and counter move up.
    c.change();
    chain = [...c.hops];
    expect(await w.refresh({ body: c.head.body } as never)).toBe("written");
    expect((await readProjection()).body.version).toBe(3);
    expect((await readFile(join(boot, UNLOCK_FLOOR_FILE), "utf8")).trim()).toBe("3");
    expect(tpm.counter! - 1000n).toBe(3n);
    // An older chain: keyd refuses, the files stay.
    chain = c.hops.slice(0, 2);
    expect(await w.refresh({ body: c.hops[1]!.body } as never)).toBe("refused");
    expect((await readProjection()).body.version).toBe(3);
    w.stop();
  });

  it("writes nothing before keyd holds the disk passphrase, or without the chain", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    const w1 = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(keyd(c, false)), chain: () => [...c.hops], pending: () => null, now: () => now });
    expect(await w1.refresh({ body: c.head.body } as never)).toBe("refused");
    w1.stop();
    const svc = keyd(c);
    const w2 = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(svc), chain: () => null, pending: () => null, now: () => now });
    expect(await w2.refresh({ body: c.head.body } as never)).toBe("no-chain");
    await expect(readFile(join(boot, UNLOCK_AUTHORITY_FILE))).rejects.toThrow();
  });

  it("drops a credential from the unlock list once it expires (the premount cannot see expiresAt)", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change({
      credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.member, ["unlock:*"], { expiresAt: T0 + 2 * HOUR })].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    const svc = keyd(c);
    const w = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(svc), chain: () => [...c.hops], pending: () => null, now: () => now });
    await w.refresh({ body: c.head.body } as never);
    expect((await readProjection()).body.unlockers.map((u: { id: string }) => u.id).sort()).toEqual([c.admin.id, c.member.id].sort());
    now = T0 + 3 * HOUR;
    await w.refresh({ body: c.head.body } as never);
    expect((await readProjection()).body.unlockers.map((u: { id: string }) => u.id)).toEqual([c.admin.id]);
    w.stop();
  });

  it("the holder's onHead drives it: a fetched chain lands on /boot", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const svc = keyd(c);
    let holder: BoxAuthStateHolder | null = null;
    const w = new UnlockProjectionWriter({
      bootDir: boot,
      keyd: projector(svc),
     
      chain: () => holder!.chain(),
      pending: () => holder!.pendingRecovery()?.hop ?? null,
      head: () => holder!.head(),
      now: () => now,
    });
    const done: Promise<unknown>[] = [];
    holder = new BoxAuthStateHolder({ dataDir: join(dir, "data"), pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: src, now: () => now, onHead: (s) => void done.push(w.refresh(s)) });
    await holder.load();
    await holder.sync();
    await Promise.all(done);
    expect((await readProjection()).body.version).toBe(2);
    w.stop();
  });
});
