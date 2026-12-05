/**
 * keyd's `/boot` unlock projection (authority.ts; pq-suites.md §30.3, §32.3): pinned with the ceremony token, built
 * only from a chain keyd verifies from the pinned genesis, never below the head it projected, and a recovery-replace
 * only after keyd's own 72 h.
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { hybridSigKeygen, stateHash, verifyUnlockProjection } from "@flagship/protocol";
import { KeydService } from "../src/index.js";
import { Chain, newServer } from "../../server-daemon/tests/authState/fixture.js";
import { KEM_SEED, PQ_SEED, SEED } from "./helpers.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const TOKEN = new Uint8Array(32).fill(0x7a);
const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const SHARE = { shareGen: 1, shareId: "5a".repeat(16) };
const R_SKEW = 600_000 + 300_000;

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
      now: () => now.t,
    });
  const pin = (s: KeydService, extra: Record<string, unknown> = {}) =>
    s.handle({ id: 1, op: "authority.pin", args: { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: hex(TOKEN), ...extra } });
  return { dir, box, chain, svc, pin, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

const project = (s: KeydService, chain: unknown[], extra: Record<string, unknown> = {}) =>
  s.handle({ id: 2, op: "authority.project", args: { chain, ...SHARE, ...extra } });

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
      x.pin(s);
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
      x.pin(s);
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
      x.pin(s);
      const bad = JSON.parse(JSON.stringify(x.chain.change()));
      bad.body.issuedAt += 1;
      expect(() => project(s, [x.chain.hops[0], bad])).toThrow(/bad-signature|mixed-credential/);
      // A chain whose server set no longer holds this box.
      const y = setup(now);
      try {
        const s2 = y.svc();
        y.pin(s2);
        y.chain.change({ servers: [newServer("work").entry] });
        expect(() => project(s2, y.chain.hops)).toThrow(/wrong-server/);
      } finally {
        y.cleanup();
      }
    } finally {
      x.cleanup();
    }
  });

  it("takes a recovery-replace only after its own 72 h, counted from its first sight of the proposal", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.pin(s);
      project(s, x.chain.hops);
      const p = x.chain.recoveryProposal(now.t);
      // The daemon shows keyd the pending proposal: keyd's clock starts.
      project(s, x.chain.hops, { proposal: p });
      const withRecovery = [...x.chain.hops, p];
      // The box's rule: max(firstSeen + 72 h, issuedAt + 72 h + R + SKEW).
      now.t += 72 * HOUR + R_SKEW - 1;
      expect(() => project(s, withRecovery)).toThrow(/recovery-pending/);
      now.t += 1;
      const r = project(s, withRecovery).result as { projection: { body: { unlockers: { id: string }[] } } };
      expect(r.projection.body.unlockers.map((u) => u.id)).toEqual([x.chain.member.id]);
    } finally {
      x.cleanup();
    }
  });

  it("a recovery keyd first sees inside the chain starts its delay then, even though the call is refused", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.pin(s);
      project(s, x.chain.hops);
      const p = x.chain.recoveryProposal(now.t);
      const withRecovery = [...x.chain.hops, p];
      expect(() => project(s, withRecovery)).toThrow(/recovery-pending/);
      now.t += 72 * HOUR + R_SKEW;
      expect((project(s, withRecovery).result as { version: number }).version).toBe(2);
    } finally {
      x.cleanup();
    }
  });

  it("a proposal after a different, unapplied one within 30 days waits the 7-day retry delay (keyd never sees cancels)", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const s = x.svc();
      x.pin(s);
      project(s, x.chain.hops);
      const first = x.chain.recoveryProposal(now.t);
      project(s, x.chain.hops, { proposal: first });
      now.t += HOUR;
      const retry = x.chain.recoveryProposal(now.t);
      project(s, x.chain.hops, { proposal: retry });
      const saved = JSON.parse(readFileSync(join(x.dir, "authority.json"), "utf8"));
      expect(saved.proposal).toMatchObject({ hash: stateHash(retry.body), retry: true });
      now.t += 72 * HOUR + R_SKEW;
      expect(() => project(s, [...x.chain.hops, retry])).toThrow(/recovery-pending/);
      now.t += 7 * 24 * HOUR - 72 * HOUR;
      expect((project(s, [...x.chain.hops, retry]).result as { version: number }).version).toBe(2);
    } finally {
      x.cleanup();
    }
  });

  it("a chain through a recovery at or below the recipe's head needs no wait (the recipe vouches for it)", () => {
    const now = { t: T0 + HOUR };
    const x = setup(now);
    try {
      const p = x.chain.recoveryProposal(now.t);
      const s = x.svc();
      x.pin(s, { headVersion: 2, headHash: stateHash(p.body) });
      expect((project(s, [...x.chain.hops, p]).result as { version: number }).version).toBe(2);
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
      await expect(c.call("authority.project", { chain: chain.hops, ...SHARE })).rejects.toMatchObject({ code: "forbidden", message: "no account is pinned for this box" });
      expect(await c.call("authority.pin", { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: token })).toEqual({ stored: true });
      const r = (await c.call("authority.project", { chain: chain.hops, ...SHARE })) as { projection: unknown; version: number };
      expect(r.version).toBe(3);
      const v = verifyUnlockProjection(r.projection, hybridSigKeygen(SEED, PQ_SEED).publicKey, 3);
      expect(v.ok).toBe(true);
      await expect(c.call("authority.project", { chain: chain.hops.slice(0, 2), ...SHARE })).rejects.toMatchObject({ code: "forbidden", message: "auth-state-rollback" });
      // TS on the same chain writes the same pin file.
      const tsDir = mkdtempSync(join(tmpdir(), "keyd-authority-ts-"));
      try {
        const now = Date.now();
        const ts = new KeydService({ identitySeed: SEED, pqSeed: PQ_SEED, kemSeed: KEM_SEED, ceremony: { token: TOKEN, notAfter: now + 60_000 }, authorityPinPath: join(tsDir, "authority.json"), now: () => now });
        ts.handle({ id: 1, op: "authority.pin", args: { accountId: chain.accountId, genesisHash: chain.genesisHash, ceremony: hex(TOKEN) } });
        const tr = ts.handle({ id: 2, op: "authority.project", args: { chain: chain.hops, ...SHARE } }).result as { projection: { body: Record<string, unknown> } };
        expect(readFileSync(join(dir, "authority.json"), "utf8")).toBe(readFileSync(join(tsDir, "authority.json"), "utf8"));
        const strip = (b: Record<string, unknown>) => ({ ...b, issuedAt: 0 });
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
