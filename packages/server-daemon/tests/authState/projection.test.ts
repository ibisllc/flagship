/**
 * The `/boot` unlock projection writer (authState/projection.ts) with a real keyd service (keyd authority.ts) and a
 * TPM double: keyd decides and signs, the writer puts it on /boot, raises the floor and the counter, drops an expired
 * credential at its expiry, and leaves the file alone when keyd refuses (pq-suites §30.3, §35.2).
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { hybridSigKeygen, verifyUnlockProjection, type AuthHop } from "@flagship/protocol";
import { KeydService } from "@flagship/keyd";
import { BoxAuthStateHolder } from "../../src/authState/holder.js";
import { STK_HYBRID_PUB_FILE, TpmUnlockCounter, UNLOCK_AUTHORITY_FILE, UNLOCK_FLOOR_FILE, UnlockProjectionWriter } from "../../src/authState/projection.js";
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
  base: Buffer | null = null;
  baseDefined = false;
  baseLocked = false;
  /** The lease use slots (0x01000f52..59): counters and records by index. */
  slots = new Map<string, { counter?: bigint; record?: Buffer; attrs: string }>();
  async run(cmd: string, args: readonly string[], input?: string | Uint8Array) {
    const ok = (stdout = Buffer.alloc(0)) => ({ code: 0, stdout, stderr: "" });
    const no = (stderr: string) => ({ code: 1, stdout: Buffer.alloc(0), stderr });
    const isBase = args[0] === "0x01000f51";
    if (cmd === "tpm2_flushcontext") return ok();
    if (args[0] && Number(args[0]) >= 0x01000f52) {
      const s = this.slots.get(args[0]);
      if (cmd === "tpm2_nvdefine") {
        if (s) return no("already defined");
        this.slots.set(args[0], { attrs: args[args.indexOf("-a") + 1]! });
        return ok();
      }
      if (!s) return no("not defined");
      if (cmd === "tpm2_nvincrement") {
        s.counter = s.counter === undefined ? 1000n + BigInt(this.slots.size) : s.counter + 1n;
        return ok();
      }
      if (cmd === "tpm2_nvwrite") {
        s.record = Buffer.from(input as Uint8Array);
        return ok();
      }
      if (cmd === "tpm2_nvread") {
        if (s.counter !== undefined) {
          const b = Buffer.alloc(8);
          b.writeBigUInt64BE(s.counter);
          return ok(b);
        }
        return s.record ? ok(s.record) : no("not written");
      }
    }
    if (cmd === "tpm2_nvdefine") {
      if (isBase) {
        if (this.baseDefined) return no("already defined");
        this.baseDefined = true;
        return ok();
      }
      if (this.defined) return no("already defined");
      this.defined = true;
      return ok();
    }
    if (cmd === "tpm2_nvincrement") {
      this.counter = this.counter === null ? 1000n : this.counter + 1n;
      return ok();
    }
    if (cmd === "tpm2_nvwrite" && isBase) {
      if (!this.baseDefined || this.baseLocked) return no("write locked");
      this.base = Buffer.from(input as Uint8Array);
      return ok();
    }
    if (cmd === "tpm2_nvwritelock" && isBase) {
      this.baseLocked = true;
      return ok();
    }
    if (cmd === "tpm2_nvread") {
      if (isBase) return this.base ? ok(this.base) : no("not written");
      if (this.counter === null) return no("not written");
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
    expect(tpmFile).toEqual({ v: 1, index: "0x01000f50", baseIndex: "0x01000f51", base: "1000" });
    expect(tpm.baseLocked).toBe(true);
    expect(tpm.base!.readBigUInt64BE(0)).toBe(1000n);
    expect(tpm.counter! - 1000n).toBe(2n);
    // The lease use slots: four counters (readable) and four zeroed 32-byte records, then the hint.
    expect(JSON.parse(await readFile(join(boot, "flagship-lease-uses.tpm"), "utf8"))).toEqual({
      v: 1,
      slots: [0, 1, 2, 3].map((i) => ({ counter: `0x${(0x01000f52 + 2 * i).toString(16).padStart(8, "0")}`, record: `0x${(0x01000f53 + 2 * i).toString(16).padStart(8, "0")}` })),
    });
    expect([...tpm.slots.values()].filter((x) => x.counter !== undefined && x.attrs === "nt=counter|authread|ownerwrite")).toHaveLength(4);
    expect([...tpm.slots.values()].filter((x) => x.record?.equals(Buffer.alloc(32)) && x.attrs === "ownerread|ownerwrite")).toHaveLength(4);
    const counters = [...tpm.slots.values()].map((x) => x.counter);
    // A newer head: projection, floor and counter move up.
    c.change();
    chain = [...c.hops];
    expect(await w.refresh({ body: c.head.body } as never)).toBe("written");
    expect((await readProjection()).body.version).toBe(3);
    expect((await readFile(join(boot, UNLOCK_FLOOR_FILE), "utf8")).trim()).toBe("3");
    expect(tpm.counter! - 1000n).toBe(3n);
    expect([...tpm.slots.values()].map((x) => x.counter)).toEqual(counters);
    // An older chain: keyd refuses, the files stay.
    chain = c.hops.slice(0, 2);
    expect(await w.refresh({ body: c.hops[1]!.body } as never)).toBe("refused");
    expect((await readProjection()).body.version).toBe(3);
    w.stop();
  });

  it("writes the STK hybrid key the premount checks the projection under, and refuses a malformed one", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const hex = Buffer.from(STK).toString("hex");
    const w = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(keyd(c)), chain: () => [...c.hops], pending: () => null, stkHybridPub: () => hex, now: () => now });
    expect(await w.refresh({ body: c.head.body } as never)).toBe("written");
    const onBoot = (await readFile(join(boot, STK_HYBRID_PUB_FILE), "utf8")).trim();
    expect(onBoot).toBe(hex);
    expect(verifyUnlockProjection(await readProjection(), Uint8Array.from(Buffer.from(onBoot, "hex")), 2).ok).toBe(true);
    w.stop();
    const bad = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(keyd(c)), chain: () => [...c.hops], pending: () => null, stkHybridPub: () => "00", now: () => now });
    await expect(bad.refresh({ body: c.head.body } as never)).rejects.toThrow(/1984 bytes/);
    bad.stop();
  });

  it("takes the base from the TPM, not from the /boot hint (an edited hint cannot replay an old projection)", async () => {
    const c = new Chain(T0, newServer("home", { ed: SEED, mldsa: PQ }));
    c.change();
    const tpm = new FakeTpm();
    const svc = keyd(c);
    const w = new UnlockProjectionWriter({ bootDir: boot, keyd: projector(svc), chain: () => [...c.hops], pending: () => null, counter: new TpmUnlockCounter(boot, tpm), now: () => now });
    expect(await w.refresh({ body: c.head.body } as never)).toBe("written");
    await writeFile(join(boot, "flagship-unlock-authority.tpm"), JSON.stringify({ v: 1, index: "0x01000f50", baseIndex: "0x01000f51", base: "1002" }));
    c.change();
    expect(await w.refresh({ body: c.head.body } as never)).toBe("written");
    expect(tpm.counter! - 1000n).toBe(3n);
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
    const src = new FakeSource(c, () => now);
    src.hopsServed = [...c.entries];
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
    holder = new BoxAuthStateHolder({ dataDir: join(dir, "data"), pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: src, now: () => now, receiptKeys: () => c.authority.keys(now), onHead: (s) => void done.push(w.refresh(s)) });
    await holder.load();
    await holder.sync();
    await Promise.all(done);
    expect((await readProjection()).body.version).toBe(2);
    w.stop();
  });
});
