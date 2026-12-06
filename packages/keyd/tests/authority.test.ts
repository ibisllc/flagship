/**
 * keyd's `/boot` unlock projection (authority.ts; pq-suites.md §30.3, §32.3): pinned with the ceremony token, built
 * only from a chain keyd verifies from the pinned genesis, never below the head it projected, and a recovery-replace
 * only after keyd's own 72 h.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { applyRecoveryDelta, commandOpId, hybridSigKeygen, proposalHash, signCommand, stateHash, verifyAccessExecutionReceipt, verifyChain, verifyUnlockProjection } from "@flagship/protocol";
import { KeydService } from "../src/index.js";
import { Chain, newServer } from "../../server-daemon/tests/authState/fixture.js";
import { KEM_SEED, PQ_SEED, SEED } from "./helpers.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const TOKEN = new Uint8Array(32).fill(0x7a);
const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const P = new Uint8Array(64).fill(0x50);

function setup(now: { t: number }) {
  const dir = mkdtempSync(join(tmpdir(), "keyd-authority-"));
  const box = newServer("home", { ed: SEED, mldsa: PQ_SEED });
  const chain = new Chain(T0, box);
  const svc = () =>
    new KeydService({
      identitySeed: SEED,
      pqSeed: PQ_SEED,
      kemSeed: KEM_SEED,
      ceremony: { token: TOKEN, notAfter: now.t + 60_000 },
      authorityPinPath: join(dir, "authority.json"),
      receiptCaPin: chain.authority.caPin,
      bootSharePath: join(dir, "boot-share.json"),
      now: () => now.t,
    });
  const pin = (s: KeydService, extra: Record<string, unknown> = {}) =>
    s.handle({ id: 1, op: "authority.pin", args: { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: hex(TOKEN), ...extra } });
  const provision = (s: KeydService) => s.handle({ id: 3, op: "disk.provision", args: { passphrase: hex(P), ceremony: hex(TOKEN) } });
  const ready = (s: KeydService) => {
    pin(s);
    provision(s);
  };
  return { dir, box, chain, svc, pin, provision, ready, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const project = (s: KeydService, chain: unknown[], extra: Record<string, unknown> = {}) =>
  s.handle({ id: 2, op: "authority.project", args: { chain, ...extra } });

describe("keyd access execution", () => {
  it("records a fresh command once, returns its persisted receipt, and refuses a different command or stale head", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const service = x.svc();
      const { accountId, authority, admin, hops } = x.chain;
      const serverId = x.box.entry.serverId;
      const headHash = stateHash(x.chain.head.body);
      const opId = commandOpId(now.t);
      const command = signCommand({
        v: 1, op: "members.access-mode", accountId, serverId, signer: admin.id, authVersion: 1,
        stateHash: headHash, issuedAt: now.t, expiresAt: now.t + 60_000, nonce: "ab".repeat(16),
        payload: { opId, ref: "alice--notes", mode: "open" },
      }, admin.secret.subarray(0, 32), admin.secret.subarray(32));
      const proof = (issuedAt: number) => authority.receipt({ accountId, stateHash: headHash, version: 1, pending: "none", issuedAt });
      const args = { chain: hops, command, headReceipt: proof(now.t), receiptKey: authority.cert };
      const record = (s: KeydService, overrides: Record<string, unknown> = {}) => s.handle({ id: 1, op: "access.record", args: { ...args, ...overrides } }).result.receipt;
      expect(() => record(service)).toThrow(/no account is pinned/);
      x.pin(service);
      expect(() => record(service, { headReceipt: proof(now.t - 25 * HOUR) })).toThrow(/refused/);
      const receipt = record(service);
      const checked = verifyChain(hops, now.t);
      if (!checked.ok) throw new Error(checked.code);
      const context = { head: checked.state, records: Object.fromEntries(checked.state.records), serverId };
      const stk = { ed: x.box.entry.stkEd, mldsa: x.box.entry.stkMldsa };
      expect(verifyAccessExecutionReceipt(command, receipt, context, stk, authority.caPin, now.t + 90 * 24 * HOUR)).toEqual(command);
      now.t += 1;
      expect(record(x.svc())).toEqual(receipt);
      const { sig: _sig, ...unsigned } = command;
      const another = signCommand({ ...unsigned, nonce: "bc".repeat(16) }, admin.secret.subarray(0, 32), admin.secret.subarray(32));
      expect(() => record(x.svc(), { command: another })).toThrow(/already recorded/);
      writeFileSync(join(x.dir, "access-execution", `${opId}.json`), "invalid storage");
      expect(() => record(x.svc())).toThrow(/could not record/);
    } finally {
      x.cleanup();
    }
  });
});

describe("keyd authority projection", () => {
  it("pins only with the ceremony token, once, and signs a projection the premount verifies", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      expect(() => project(s, x.chain.hops)).toThrow(/no account is pinned/);
      expect(() => s.handle({ id: 1, op: "authority.pin", args: { accountId: x.chain.accountId, genesisHash: x.chain.genesisHash, ceremony: "00".repeat(32) } })).toThrow(/boot ceremony/);
      expect(x.pin(s).result).toEqual({ stored: true });
      expect(x.pin(s).result).toEqual({ stored: false, already: true });
      expect(() => x.pin(s, { genesisHash: "ab".repeat(32) })).toThrow(/already pinned/);
      x.chain.change();
      expect(() => project(s, x.chain.hops)).toThrow(/no-boot-share/);
      x.provision(s);
      const r = project(s, x.chain.hops).result as { projection: unknown; version: number };
      expect(r.version).toBe(2);
      const stk = hybridSigKeygen(SEED, PQ_SEED).publicKey;
      const v = verifyUnlockProjection(r.projection, stk, 2);
      expect(v.ok).toBe(true);
      if (!v.ok) return;
      expect(v.body.serverId).toBe(x.box.entry.serverId);
      expect(v.body.unlockers.map((u) => u.id).sort()).toEqual([x.chain.admin.id, x.chain.member.id].sort());
      expect(v.body.stateHash).toBe(stateHash(x.chain.head.body));
      const saved = JSON.parse(readFileSync(join(x.dir, "authority.json"), "utf8"));
      expect(saved.head).toEqual({ version: 2, stateHash: stateHash(x.chain.head.body) });
    } finally {
      x.cleanup();
    }
  });

  it("refuses a chain from another genesis, a chain ending below its head, and a fork from it", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      const other = new Chain(T0, x.box);
      expect(() => project(s, other.hops)).toThrow(/auth-state-chain/);
      x.chain.change();
      x.chain.change();
      project(s, x.chain.hops);
      expect(() => project(s, x.chain.hops.slice(0, 2))).toThrow(/auth-state-rollback/);
      // Survives a restart.
      const again = x.svc();
      expect(() => project(again, x.chain.hops.slice(0, 2))).toThrow(/auth-state-rollback/);
      const fork = new Chain(T0, x.box);
      expect(() => project(again, fork.hops)).toThrow(/auth-state-chain/);
    } finally {
      x.cleanup();
    }
  });

  it("refuses another hop at the version it projected (fork)", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      const sibling = x.chain.sibling();
      x.chain.change();
      project(s, x.chain.hops);
      expect(() => project(s, [x.chain.hops[0], sibling])).toThrow(/auth-state-fork/);
    } finally {
      x.cleanup();
    }
  });

  it("refuses a tampered hop and a box that is not in the account's server set", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      const bad = JSON.parse(JSON.stringify(x.chain.change()));
      bad.body.issuedAt += 1;
      expect(() => project(s, [x.chain.hops[0], bad])).toThrow(/bad-signature|mixed-credential/);
      // A chain whose server set no longer holds this box.
      const y = setup(now);
      try {
        const s2 = y.svc();
        y.ready(s2);
        y.chain.change({ servers: [] });
        expect(() => project(s2, y.chain.hops)).toThrow(/wrong-server/);
      } finally {
        y.cleanup();
      }
    } finally {
      x.cleanup();
    }
  });

  // R2 (§28.3, §32.3): a recovery is a delta beside the chain; .com adds an effect entry once it decided it effective.
  function effectOf(chain: Chain, p: ReturnType<Chain["recoveryProposal"]>, at: number) {
    const v = verifyChain(chain.hops, at);
    if (!v.ok) throw new Error(v.code);
    const s = applyRecoveryDelta(v.state, v.state, p);
    if (!s.ok) throw new Error(s.code);
    const ph = proposalHash(p);
    const cancelBy = p.body.issuedAt + 72 * HOUR;
    return {
      effect: s.state.stateHash,
      delta: p,
      decision: { v: 1, accountId: chain.accountId, proposalHash: ph, outcome: "effective", baseVersion: p.body.baseVersion, baseHash: p.body.baseHash, cancelBy, decidedAt: cancelBy + 1, cancelDigest: "none" },
    };
  }

  it("takes a recovery's effect only after its own 72 h, counted from its first sight of the proposal", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      project(s, x.chain.hops);
      const p = x.chain.recoveryProposal(now.t);
      // The daemon shows keyd the pending proposal: keyd's clock starts.
      project(s, x.chain.hops, { proposal: p });
      const withRecovery = [...x.chain.hops, effectOf(x.chain, p, now.t)];
      now.t += 72 * HOUR - 1;
      expect(() => project(s, withRecovery)).toThrow(/recovery-pending/);
      now.t += 1;
      const r = project(s, withRecovery).result as { projection: { body: { unlockers: { id: string }[] } } };
      expect(r.projection.body.unlockers.map((u) => u.id)).toEqual([x.chain.recovered.id]);
      // The applied effect stays applied: the same chain projects again once keyd has dropped its sighting.
      expect((project(s, withRecovery).result as { version: number }).version).toBe(2);
    } finally {
      x.cleanup();
    }
  });

  it("a recovery keyd first sees inside the chain starts its delay then, even though the call is refused", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      project(s, x.chain.hops);
      const p = x.chain.recoveryProposal(now.t);
      const withRecovery = [...x.chain.hops, effectOf(x.chain, p, now.t)];
      expect(() => project(s, withRecovery)).toThrow(/recovery-pending/);
      const saved = JSON.parse(readFileSync(join(x.dir, "authority.json"), "utf8"));
      expect(saved.proposal).toEqual({ hash: proposalHash(p), firstSeenAt: now.t });
      now.t += 72 * HOUR;
      expect((project(s, withRecovery).result as { version: number }).version).toBe(2);
    } finally {
      x.cleanup();
    }
  });

  it("refuses a chain that goes past an effect it cannot verify (a malformed decision)", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.ready(s);
      const p = x.chain.recoveryProposal(now.t);
      project(s, x.chain.hops, { proposal: p });
      now.t += 72 * HOUR;
      const e = effectOf(x.chain, p, now.t);
      expect(() => project(s, [...x.chain.hops, { ...e, decision: { ...e.decision, outcome: "cancelled" } }])).toThrow(/bad-encoding|equivocation/);
    } finally {
      x.cleanup();
    }
  });
});

// ── the Rust backend answers the same (rust/crates/flagship-keyd/src/authority.rs) ──

import { spawn } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { KeydClient } from "../src/index.js";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const RUST_BIN = process.env.FLAGSHIP_KEYD_RUST_BIN ?? join(ROOT, "rust/target/debug/flagship-keyd");

describe.skipIf(!existsSync(RUST_BIN))("keyd authority projection: Rust backend", () => {
  it("pins, projects a projection the premount verifies, refuses a rollback, and writes the same pin file as TS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rkeyd-authority-"));
    const key = (name: string, b: Uint8Array) => writeFileSync(join(dir, `${name}.key`), hex(b) + "\n", { mode: 0o400 });
    key("identity", SEED);
    key("identity-mldsa", PQ_SEED);
    key("identity-kem", KEM_SEED);
    const sock = join(dir, "k.sock");
    const proc = spawn(RUST_BIN, ["serve"], {
      env: { PATH: process.env.PATH ?? "", FLAGSHIP_KEYD_STATE: dir, FLAGSHIP_KEYD_SOCKET: sock, FLAGSHIP_KEYD_RATE_LIMITS: JSON.stringify({ "*": { perSecond: 100000, burst: 100000 } }) },
      stdio: ["ignore", "pipe", "pipe"],
    });
    try {
      await new Promise<void>((resolve, reject) => {
        let out = "";
        proc.stdout!.on("data", (d) => {
          out += String(d);
          if (out.includes("flagship-keyd serving")) resolve();
        });
        proc.once("exit", (c) => reject(new Error(`rust keyd exited ${c}`)));
      });
      const c = new KeydClient({ socketPath: sock, component: "authority-test" });
      await c.connect();
      const token = readFileSync(join(dir, "provision-ceremony.token"), "utf8").trim();
      const box = newServer("home", { ed: SEED, mldsa: PQ_SEED });
      const chain = new Chain(T0, box);
      chain.change();
      chain.change();
      await expect(c.call("authority.project", { chain: chain.hops })).rejects.toMatchObject({ code: "forbidden", message: "no account is pinned for this box" });
      expect(await c.call("authority.pin", { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: token })).toEqual({ stored: true });
      await expect(c.call("authority.project", { chain: chain.hops })).rejects.toMatchObject({ code: "forbidden", message: "no-boot-share" });
      expect(await c.call("disk.provision", { passphrase: hex(P), ceremony: token })).toMatchObject({ stored: true, shareGen: 1 });
      const r = (await c.call("authority.project", { chain: chain.hops })) as { projection: unknown; version: number };
      expect(r.version).toBe(3);
      const v = verifyUnlockProjection(r.projection, hybridSigKeygen(SEED, PQ_SEED).publicKey, 3);
      expect(v.ok).toBe(true);
      await expect(c.call("authority.project", { chain: chain.hops.slice(0, 2) })).rejects.toMatchObject({ code: "forbidden", message: "auth-state-rollback" });
      // TS on the same chain writes the same pin file.
      const tsDir = mkdtempSync(join(tmpdir(), "keyd-authority-ts-"));
      try {
        const now = Date.now();
        const ts = new KeydService({ identitySeed: SEED, pqSeed: PQ_SEED, kemSeed: KEM_SEED, ceremony: { token: TOKEN, notAfter: now + 60_000 }, authorityPinPath: join(tsDir, "authority.json"), bootSharePath: join(tsDir, "boot-share.json"), now: () => now });
        ts.handle({ id: 1, op: "authority.pin", args: { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: hex(TOKEN) } });
        ts.handle({ id: 3, op: "disk.provision", args: { passphrase: hex(P), ceremony: hex(TOKEN) } });
        const tr = ts.handle({ id: 2, op: "authority.project", args: { chain: chain.hops } }).result as { projection: { body: Record<string, unknown> } };
        expect(readFileSync(join(dir, "authority.json"), "utf8")).toBe(readFileSync(join(tsDir, "authority.json"), "utf8"));
        // Each side made its own random K_boot: compare everything but the share id.
        const strip = (b: Record<string, unknown>) => ({ ...b, issuedAt: 0, shareId: "" });
        expect(strip((r.projection as { body: Record<string, unknown> }).body)).toEqual(strip(tr.projection.body));
      } finally {
        rmSync(tsDir, { recursive: true, force: true });
      }
      c.close?.();
    } finally {
      proc.kill("SIGTERM");
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
