/**
 * The box's auth-state holder (pq-suites.md §28.3-§28.7, §32.3; q01-plan-v2 P05, AT-10, AT-11, OT-7).
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { proposalHash, stateHash } from "@flagship/protocol";
import { BoxAuthStateHolder, type AuthStateAlert } from "../../src/authState/holder.js";
import { AUTH_FLOOR_FILE, AUTH_STATE_FILE, chooseLoad } from "../../src/authState/store.js";
import { onCorruptState } from "../../src/durableFile.js";
import { Chain, FakeSource } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

let dir: string;
let now: number;
let alerts: AuthStateAlert[];

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "auth-state-"));
  now = T0 + DAY;
  alerts = [];
  onCorruptState(() => {});
});
afterEach(async () => {
  onCorruptState(null);
  await rm(dir, { recursive: true, force: true });
});

function holder(chain: Chain, source: FakeSource, pin: { headVersion?: number; headHash?: string } = {}): BoxAuthStateHolder {
  return new BoxAuthStateHolder({
    dataDir: dir,
    pin: { accountId: chain.accountId, genesisHash: chain.genesisHash, ...pin },
    source,
    now: () => now,
    alert: (a) => alerts.push(a),
  });
}

describe("auth-state holder: fetch, verify, persist", () => {
  it("replays the chain from the pinned genesis and persists the head and its floor", async () => {
    const c = new Chain(T0);
    c.change();
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    expect(await h.load()).toBe("none");
    expect(await h.sync()).toBe(true);
    expect(h.status()).toBe("ok");
    expect(h.head()!.body.version).toBe(3);
    const floor = JSON.parse(await readFile(join(dir, AUTH_FLOOR_FILE), "utf8"));
    expect(floor).toMatchObject({ v: 1, version: 3, stateHash: stateHash(c.head.body) });
    const file = JSON.parse(await readFile(join(dir, AUTH_STATE_FILE), "utf8"));
    expect(file.known.map((k: [number, string]) => k[0])).toEqual([1, 2]);
  });

  it("refuses a chain whose genesis is not the one the recipe pinned", async () => {
    const c = new Chain(T0);
    const other = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...other.hops];
    const h = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: src, now: () => now });
    await h.load();
    await h.sync();
    expect(h.head()).toBeNull();
    expect(h.status()).toBe("none");
  });

  it("stays behind-recipe until the recipe's head is reached, and checks its hash", async () => {
    const c = new Chain(T0);
    c.change();
    const pinned = c.change();
    const src = new FakeSource();
    src.hopsServed = c.hops.slice(0, 2);
    const h = holder(c, src, { headVersion: 3, headHash: stateHash(pinned.body) });
    await h.load();
    await h.sync();
    expect(h.status()).toBe("behind-recipe");
    expect(h.reachedRecipeHead()).toBe(false);
    src.hopsServed = [...c.hops];
    await h.sync();
    expect(h.status()).toBe("ok");
    expect(h.reachedRecipeHead()).toBe(true);
  });

  it("derives the device book and the server set from the head, dropping expired credentials", async () => {
    const c = new Chain(T0);
    c.change({
      credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.member, ["unlock:*"], { expiresAt: T0 + 2 * DAY })].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    expect(h.deviceBook().map((d) => d.id).sort()).toEqual([c.admin.id, c.member.id].sort());
    expect(h.serverSet().map((s) => s.serverId)).toEqual([c.server.entry.serverId]);
    now = T0 + 3 * DAY;
    expect(h.deviceBook().map((d) => d.id)).toEqual([c.admin.id]);
  });
});

describe("auth-state holder: rollback and fork (AT-11)", () => {
  it("keeps its head across a restart and refuses an older head offered afterwards", async () => {
    const c = new Chain(T0);
    c.change();
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h1 = holder(c, src);
    await h1.load();
    await h1.sync();
    // A restarted box, with .com now serving only the first two hops (withholding the newest).
    const src2 = new FakeSource();
    src2.hopsServed = c.hops.slice(0, 2);
    const h2 = holder(c, src2);
    expect(await h2.load()).toBe("ok");
    await h2.sync();
    expect(h2.head()!.body.version).toBe(3);
  });

  it("a head file rolled back below its floor loads closed, and only a chain reaching the floor reopens it", async () => {
    const c = new Chain(T0);
    c.change();
    const src = new FakeSource();
    src.hopsServed = c.hops.slice(0, 1);
    const h1 = holder(c, src);
    await h1.load();
    await h1.sync();
    const oldHead = await readFile(join(dir, AUTH_STATE_FILE), "utf8");
    src.hopsServed = [...c.hops];
    await h1.sync();
    expect(h1.head()!.body.version).toBe(2);
    // Someone restores the older head file; the floor still says 2.
    await writeFile(join(dir, AUTH_STATE_FILE), oldHead);
    const src2 = new FakeSource();
    src2.hopsServed = c.hops.slice(0, 1);
    const h2 = holder(c, src2);
    expect(await h2.load()).toBe("closed");
    expect(h2.commandState()).toBeNull();
    await h2.sync();
    expect(h2.status()).toBe("closed");
    src2.hopsServed = [...c.hops];
    await h2.sync();
    expect(h2.status()).toBe("ok");
    expect(h2.head()!.body.version).toBe(2);
  });

  it("a corrupt head file fails closed and is set aside", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h1 = holder(c, src);
    await h1.load();
    await h1.sync();
    await writeFile(join(dir, AUTH_STATE_FILE), "{ not json");
    const reports: string[] = [];
    onCorruptState((r) => reports.push(r.path));
    const h2 = holder(c, src);
    expect(await h2.load()).toBe("closed");
    expect(reports).toEqual([join(dir, AUTH_STATE_FILE)]);
    expect(h2.commandState()).toBeNull();
    await h2.sync();
    expect(h2.status()).toBe("ok");
  });

  it("refuses and alerts a different hash at an accepted version (fork)", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    const fork = c.sibling();
    c.change();
    expect((await h.offerHops([c.head])).ok).toBe(true);
    const r = await h.offerHops([fork]);
    expect(r).toMatchObject({ ok: false, code: "auth-state-fork" });
    expect(alerts.map((a) => a.kind)).toContain("auth-state.fork");
    expect(h.head()!.stateHash).toBe(stateHash(c.head.body));
  });

  it("alerts when .com's head names another hash at the accepted version", async () => {
    const c = new Chain(T0);
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    src.headOverride = { version: 2, stateHash: "ab".repeat(32) };
    await h.sync();
    expect(alerts.map((a) => a.kind)).toEqual(["auth-state.fork"]);
  });

  it("the load rule: head above the floor wins; disagreement at one version or a head below the floor is closed", () => {
    const fake = (version: number, stateHash: string) => ({ kind: "ok" as const, value: { file: { version, stateHash } as never, state: {} as never } });
    const floor = (version: number, stateHash: string) => ({ kind: "ok" as const, value: { v: 1 as const, version, stateHash, acceptedAt: 0 } });
    expect(chooseLoad(fake(3, "a"), floor(2, "b")).result.kind).toBe("head");
    expect(chooseLoad(fake(3, "a"), floor(3, "a")).result.kind).toBe("head");
    expect(chooseLoad(fake(3, "a"), floor(3, "b")).result.kind).toBe("closed");
    expect(chooseLoad(fake(2, "a"), floor(3, "b")).result.kind).toBe("closed");
    expect(chooseLoad({ kind: "missing" }, floor(3, "b")).result.kind).toBe("closed");
    expect(chooseLoad({ kind: "bad", error: 1 }, { kind: "bad", error: 1 }).result).toMatchObject({ kind: "closed", floor: null });
    expect(chooseLoad({ kind: "missing" }, { kind: "missing" }).result.kind).toBe("none");
    expect(chooseLoad(fake(3, "a"), { kind: "bad", error: 1 })).toMatchObject({ result: { kind: "head" }, asideFloor: true, rewriteFloor: true });
  });
});

describe("auth-state holder: head receipts and the 24-hour rule (§26.7, OT-7)", () => {
  function clocked(chain: Chain, source: FakeSource, el: { t: number }) {
    return new BoxAuthStateHolder({
      dataDir: dir,
      pin: { accountId: chain.accountId, genesisHash: chain.genesisHash },
      source,
      now: () => now,
      elapsed: () => el.t,
      alert: (a) => alerts.push(a),
    });
  }

  it("routine work runs on the last state; a sensitive check needs a receipt younger than 24 h of elapsed time", async () => {
    const c = new Chain(T0);
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const el = { t: 1_000 };
    const h = clocked(c, src, el);
    await h.load();
    await h.sync();
    expect(h.freshness()).toBe("auth-state-stale");
    expect(await h.offerReceipt(c.receipt(now - 60_000))).toBe("fresh");
    // The box goes offline: no new receipt for a day of running time.
    el.t += DAY;
    expect(h.freshness()).toBe("auth-state-stale");
    const st = h.commandState()!;
    // A credential's own signature never makes the head fresh (R2: no admin-command-as-checkpoint).
    expect(st.freshness({ signer: c.admin.id, issuedAt: now - HOUR } as never)).toBe("auth-state-stale");
  });

  it("receipts do not survive a restart (§26.7.4)", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h1 = clocked(c, src, { t: 0 });
    await h1.load();
    await h1.sync();
    expect(await h1.offerReceipt(c.receipt(now - 60_000))).toBe("fresh");
    const h2 = clocked(c, new FakeSource(), { t: 0 });
    await h2.load();
    expect(h2.freshness()).toBe("auth-state-stale");
  });

  it("a receipt naming a newer state makes the box fetch it", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = clocked(c, src, { t: 0 });
    await h.load();
    await h.sync();
    c.change();
    src.hopsServed = [...c.hops];
    expect(await h.offerReceipt(c.receipt(now - 60_000))).toBe("fresh");
    expect(h.head()!.body.version).toBe(2);
  });

  it("refuses a receipt for another account", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = clocked(c, src, { t: 0 });
    await h.load();
    await h.sync();
    expect(await h.offerReceipt({ ...c.receipt(now), accountId: "00".repeat(16) })).toBe("bad-encoding");
  });
});

describe("auth-state holder: recovery-replace (§32.3 R2, interim until P05R)", () => {
  async function withProposal() {
    const c = new Chain(T0);
    c.setFactorsB();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    const p = c.recoveryProposal(now);
    return { c, src, h, p };
  }

  it("records a proposal at first sight, keeps it across a restart, and never applies it on its own clock", async () => {
    const { c, src, h, p } = await withProposal();
    const ph = proposalHash(p);
    expect(await h.offerProposal(p)).toMatchObject({ ok: true, pending: ph });
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-pending");
    now += 80 * HOUR;
    await h.tick();
    await h.sync();
    expect(h.head()!.body.version).toBe(3);
    const h2 = holder(c, src);
    await h2.load();
    expect(h2.pendingRecovery()?.proposalHash).toBe(ph);
  });

  it("refuses a hop touching the person being recovered while it waits; other admins keep working", async () => {
    const { c, h, p } = await withProposal();
    await h.offerProposal(p);
    const revokesA = c.pendingChange({ credentials: c.head.body.credentials.filter((x) => x.id !== c.admin.id) }, c.softAdmin);
    expect(await h.offerHops([revokesA])).toMatchObject({ ok: false, code: "recovery-pending" });
    const leavesA = c.pendingChange({ credentials: c.head.body.credentials.filter((x) => x.id !== c.member.id) }, c.softAdmin);
    expect((await h.offerHops([leavesA])).ok).toBe(true);
  });

  it("a second proposal is refused while one is pending", async () => {
    const { c, h, p } = await withProposal();
    await h.offerProposal(p);
    expect(await h.offerProposal(c.recoveryProposal(now + 1))).toMatchObject({ ok: false, code: "recovery-pending" });
  });

  it("takes a cancel only with .com's cancelled decision, after checking the canceller's signatures itself", async () => {
    const { c, h, p } = await withProposal();
    await h.offerProposal(p);
    const ph = proposalHash(p);
    const { cancel } = c.cancelByB(p, now);
    const decision = { v: 1, accountId: c.accountId, proposalHash: ph, outcome: "cancelled", baseVersion: p.body.baseVersion, baseHash: p.body.baseHash, cancelBy: p.body.issuedAt + 72 * HOUR, decidedAt: now, cancelDigest: "ab".repeat(32) };
    const forged = { ...(cancel as Record<string, unknown>), issuedAt: now + 1 };
    expect(await h.offerRelayedCancel({ cancel: forged, decision })).toMatchObject({ ok: false });
    expect(await h.offerRelayedCancel({ cancel, decision: { ...decision, outcome: "effective", cancelDigest: "none" } })).toMatchObject({ ok: false });
    expect(await h.offerRelayedCancel({ cancel, decision })).toEqual({ ok: true });
    expect(h.pendingRecovery()).toBeNull();
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-cancelled");
  });

  it("stops its walk at an effect entry (the box's own wait and the decision are P05R's)", async () => {
    const { c, src, h, p } = await withProposal();
    await h.offerProposal(p);
    c.change();
    src.hopsServed = [...c.hops.slice(0, 3), { effect: "ab".repeat(32), delta: p, decision: {} }, c.hops[3]!];
    await h.sync();
    expect(h.head()!.body.version).toBe(3);
  });
});
