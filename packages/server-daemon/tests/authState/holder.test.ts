/**
 * The box's auth-state holder (pq-suites.md §28.3-§28.7, §32.3; q01-plan-v2 P05, AT-10, AT-11, OT-7).
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { proposalHash, stateHash, type AuthHop } from "@flagship/protocol";
import { BoxAuthStateHolder, EQUIVOCATION_FILE, RECOVERY_HISTORY_FILE, RECOVERY_PENDING_FILE, UNREADABLE_PROOF_ACK_ID, type AuthStateAlert } from "../../src/authState/holder.js";
import { AUTH_FLOOR_FILE, AUTH_STATE_FILE, chooseLoad } from "../../src/authState/store.js";
import { onCorruptState } from "../../src/durableFile.js";
import { Chain, FakeSource, ReceiptAuthority } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

let dir: string;
let now: number;
let alerts: AuthStateAlert[];
let el: { t: number };
let signedTime: boolean;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "auth-state-"));
  now = T0 + DAY;
  alerts = [];
  el = { t: 1_000 };
  signedTime = true;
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
    trustedNow: () => (signedTime ? now : null),
    elapsed: () => el.t,
    receiptKeys: () => chain.authority.keys(now),
    alert: (a) => alerts.push(a),
  });
}

const src = (c: Chain, entries: unknown[] = c.entries) => {
  const s = new FakeSource(c, () => now);
  s.hopsServed = [...entries];
  return s;
};

describe("auth-state holder: fetch, verify, persist", () => {
  it("replays the chain from the pinned genesis and persists the head and its floor", async () => {
    const c = new Chain(T0);
    c.change();
    c.change();
    const h = holder(c, src(c));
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
    const h = holder(c, src(other));
    await h.load();
    await h.sync();
    expect(h.head()).toBeNull();
    expect(h.status()).toBe("none");
  });

  it("stays behind-recipe until the recipe's head is reached, and checks its hash", async () => {
    const c = new Chain(T0);
    c.change();
    const pinned = c.change();
    const s = src(c, c.entries.slice(0, 2));
    const h = holder(c, s, { headVersion: 3, headHash: stateHash(pinned.body) });
    await h.load();
    await h.sync();
    expect(h.status()).toBe("behind-recipe");
    expect(h.reachedRecipeHead()).toBe(false);
    s.hopsServed = [...c.entries];
    await h.sync();
    expect(h.status()).toBe("ok");
    expect(h.reachedRecipeHead()).toBe(true);
  });

  it("derives the device book and the server set from the head, dropping expired credentials", async () => {
    const c = new Chain(T0);
    c.change({
      credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.member, ["unlock:*"], { expiresAt: T0 + 2 * DAY })].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    expect(h.deviceBook().map((d) => d.id).sort()).toEqual([c.admin.id, c.member.id].sort());
    expect(h.serverSet().map((s) => s.serverId)).toEqual([c.server.entry.serverId]);
    now = T0 + 3 * DAY;
    expect(h.deviceBook().map((d) => d.id)).toEqual([c.admin.id]);
  });
});

describe("auth-state holder: adoption only through receipts (§28.5 R2)", () => {
  it("without a receipt the box stays at genesis; a verified receipt covering the chain adopts it", async () => {
    const c = new Chain(T0);
    c.change();
    c.change();
    const s = src(c);
    s.withReceipt = false;
    const h = holder(c, s);
    await h.load();
    await h.sync();
    expect(h.head()!.body.version).toBe(1);
    expect(await h.offerReceipt(c.receipt(now - 60_000))).toBe("fresh");
    expect(h.head()!.body.version).toBe(3);
  });

  it("the recipe's pinned head covers the chain up to it (the install path, no receipt keys yet)", async () => {
    const c = new Chain(T0);
    const pinned = c.change();
    c.change();
    const s = src(c);
    s.withReceipt = false;
    const h = holder(c, s, { headVersion: 2, headHash: stateHash(pinned.body) });
    await h.load();
    await h.sync();
    expect(h.head()!.body.version).toBe(2);
    expect(h.reachedRecipeHead()).toBe(true);
  });

  it("hops pushed over the LAN wait unconfirmed until a receipt names them", async () => {
    const c = new Chain(T0);
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    const next = c.change();
    expect(await h.offerHops([next])).toMatchObject({ ok: true, moved: false, unconfirmed: 1 });
    expect(h.head()!.body.version).toBe(1);
    s.withReceipt = false; // the receipt arrives another way (the doorbell)
    expect(await h.offerReceipt(c.receipt(now))).toBe("fresh");
    expect(h.head()!.body.version).toBe(2);
  });

  it("refuses a receipt signed by a key the CA did not certify", async () => {
    const c = new Chain(T0);
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    const rogue = new ReceiptAuthority(T0 - DAY, T0 + 10 * DAY);
    expect(await h.offerReceipt(rogue.receipt(c.receiptFields(now)))).toBe("receipt-bad");
  });

  it("a receipt naming another hash on the served chain is a fork: refused and alerted", async () => {
    const c = new Chain(T0);
    c.change();
    const s = src(c);
    s.withReceipt = false;
    const h = holder(c, s);
    await h.load();
    await h.sync();
    const fork = c.sibling();
    await h.offerReceipt(c.authority.receipt({ accountId: c.accountId, version: 2, stateHash: stateHash(fork.body), pending: "none", issuedAt: now }));
    expect(h.head()!.body.version).toBe(1);
    expect(alerts.map((a) => a.kind)).toContain("auth-state.fork");
  });
});

describe("auth-state holder: rollback and fork (AT-11)", () => {
  it("keeps its head across a restart and refuses an older head offered afterwards", async () => {
    const c = new Chain(T0);
    c.change();
    c.change();
    const h1 = holder(c, src(c));
    await h1.load();
    await h1.sync();
    // A restarted box, with .com now serving only the first two hops (withholding the newest).
    const h2 = holder(c, src(c, c.entries.slice(0, 2)));
    expect(await h2.load()).toBe("ok");
    await h2.sync();
    expect(h2.head()!.body.version).toBe(3);
  });

  it("a head file rolled back below its floor loads closed, and only a chain reaching the floor reopens it", async () => {
    const c = new Chain(T0);
    c.change();
    const s = src(c, c.entries.slice(0, 1));
    const h1 = holder(c, s);
    await h1.load();
    await h1.sync();
    const oldHead = await readFile(join(dir, AUTH_STATE_FILE), "utf8");
    s.hopsServed = [...c.entries];
    await h1.sync();
    expect(h1.head()!.body.version).toBe(2);
    // Someone restores the older head file; the floor still says 2.
    await writeFile(join(dir, AUTH_STATE_FILE), oldHead);
    const s2 = src(c, c.entries.slice(0, 1));
    const h2 = holder(c, s2);
    expect(await h2.load()).toBe("closed");
    expect(h2.commandState()).toBeNull();
    await h2.sync();
    expect(h2.status()).toBe("closed");
    s2.hopsServed = [...c.entries];
    await h2.sync();
    expect(h2.status()).toBe("ok");
    expect(h2.head()!.body.version).toBe(2);
  });

  it("a corrupt head file fails closed and is set aside", async () => {
    const c = new Chain(T0);
    const s = src(c);
    const h1 = holder(c, s);
    await h1.load();
    await h1.sync();
    await writeFile(join(dir, AUTH_STATE_FILE), "{ not json");
    const reports: string[] = [];
    onCorruptState((r) => reports.push(r.path));
    const h2 = holder(c, s);
    expect(await h2.load()).toBe("closed");
    expect(reports).toEqual([join(dir, AUTH_STATE_FILE)]);
    expect(h2.commandState()).toBeNull();
    await h2.sync();
    expect(h2.status()).toBe("ok");
  });

  it("refuses and alerts a chain with another hash at an accepted version (fork)", async () => {
    const c = new Chain(T0);
    const fork = c.sibling();
    c.change();
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    // The chain file is lost; on restart .com serves a forked chain (with a receipt for it).
    await rm(join(dir, "auth-chain.json"), { force: true });
    const h2 = holder(c, src(c, [c.entries[0], fork]));
    await h2.load();
    await h2.sync();
    expect(alerts.map((a) => a.kind)).toContain("auth-state.fork");
    expect(h2.head()!.stateHash).toBe(stateHash(c.head.body));
    expect(h2.chain()).toBeNull();
  });

  it("alerts when .com's head names another hash at the accepted version", async () => {
    const c = new Chain(T0);
    c.change();
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    s.headOverride = { version: 2, stateHash: "ab".repeat(32) };
    s.withReceipt = false;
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
  it("routine work runs on the last state; a sensitive check needs a receipt younger than 24 h of elapsed time", async () => {
    const c = new Chain(T0);
    c.change();
    const s = src(c);
    s.withReceipt = false;
    const h = holder(c, s, { headVersion: 2, headHash: stateHash(c.head.body) });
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

  it("without the signed time nothing is fresh (§26.7.4)", async () => {
    const c = new Chain(T0);
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    expect(h.freshness()).toBe("fresh");
    signedTime = false;
    expect(h.freshness()).toBe("auth-state-stale");
  });

  it("receipts do not survive a restart (§26.7.4)", async () => {
    const c = new Chain(T0);
    const h1 = holder(c, src(c));
    await h1.load();
    await h1.sync();
    expect(h1.freshness()).toBe("fresh");
    const s2 = src(c);
    s2.withReceipt = false;
    const h2 = holder(c, s2);
    await h2.load();
    expect(h2.freshness()).toBe("auth-state-stale");
  });

  it("a receipt naming a newer state makes the box fetch it", async () => {
    const c = new Chain(T0);
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    c.change();
    s.hopsServed = [...c.entries];
    expect(await h.offerReceipt(c.receipt(now - 60_000))).toBe("fresh");
    expect(h.head()!.body.version).toBe(2);
  });

  it("refuses a receipt for another account", async () => {
    const c = new Chain(T0);
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    expect(await h.offerReceipt(c.authority.receipt({ ...c.receiptFields(now), accountId: "00".repeat(16) }))).toBe("bad-encoding");
  });

  it("the command gate's hooks: a receipt beside a command is verified and kept", async () => {
    const c = new Chain(T0);
    const s = src(c);
    s.withReceipt = false;
    const h = holder(c, s);
    await h.load();
    await h.sync();
    const hooks = h.commandGateHooks();
    expect(await hooks.acceptReceipt!(c.receipt(now))).toBe("fresh");
    expect(hooks.state()!.freshness({} as never)).toBe("fresh");
    expect(h.newestReceipt()).toEqual(c.receipt.length >= 0 ? expect.objectContaining({ version: 1 }) : null);
  });
});

describe("auth-state holder: cross-check and equivocation proofs (§26.7.2)", () => {
  it("two receipts naming different states at one version: proof kept, alerted, sent, F refused, survives a restart", async () => {
    const c = new Chain(T0);
    c.change();
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    expect(h.freshness()).toBe("fresh");
    const fork = c.sibling();
    const other = c.authority.receipt({ accountId: c.accountId, version: 2, stateHash: stateHash(fork.body), pending: "none", issuedAt: now + 1_000 });
    await h.offerReceipt(other);
    expect(h.freshness()).toBe("equivocation");
    expect(h.commandState()!.freshness({} as never)).toBe("equivocation");
    expect(alerts.map((a) => a.kind)).toContain("auth-state.equivocation");
    await new Promise((r) => setTimeout(r, 0));
    expect(s.posted).toHaveLength(1);
    expect(JSON.parse(await readFile(join(dir, EQUIVOCATION_FILE), "utf8"))).toHaveLength(1);
    const h2 = holder(c, s);
    await h2.load();
    await h2.sync();
    expect(h2.freshness()).toBe("equivocation");
  });

  it("a proof shown by a sibling counts only if it verifies", async () => {
    const c = new Chain(T0);
    c.change();
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    const a = c.receipt(now);
    const b = c.authority.receipt({ accountId: c.accountId, version: 2, stateHash: "cd".repeat(32), pending: "none", issuedAt: now });
    expect(await h.offerEquivocationProof({ v: 1, accountId: c.accountId, reason: "same-version", a, b: a })).toBe(false);
    expect(await h.offerEquivocationProof({ v: 1, accountId: c.accountId, reason: "same-version", a, b })).toBe(true);
    expect(h.freshness()).toBe("equivocation");
  });
});

describe("auth-state holder: an admin's equivocation acknowledgement (§26.7.2 R2, server.equivocation-ack)", () => {
  async function withProof() {
    const c = new Chain(T0);
    c.change();
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    const fork = c.sibling();
    await h.offerReceipt(c.authority.receipt({ accountId: c.accountId, version: 2, stateHash: stateHash(fork.body), pending: "none", issuedAt: now + 1_000 }));
    const id = (JSON.parse(await readFile(join(dir, EQUIVOCATION_FILE), "utf8")) as Array<{ id: string }>)[0]!.id;
    return { c, h, id, head: { headVersion: 2, headHash: stateHash(c.head.body) } };
  }
  const ack = (payload: Record<string, unknown>) => ({ signer: "ab".repeat(16), payload });

  it("clears the named proof only on the head the admin re-verified; freshness returns; Activity says so", async () => {
    const { h, id, head } = await withProof();
    expect(h.freshness()).toBe("equivocation");
    await expect(h.acknowledgeEquivocation(ack({ proofId: id, headVersion: 1, headHash: head.headHash }))).rejects.toThrow("equivocation-ack-head-mismatch");
    await expect(h.acknowledgeEquivocation(ack({ proofId: "ee".repeat(32), ...head }))).rejects.toThrow("equivocation-ack-unknown-proof");
    expect(h.freshness()).toBe("equivocation");
    expect(await h.commandGateHooks().acknowledgeEquivocation!(ack({ proofId: id, ...head }) as never)).toEqual({ cleared: id, remaining: 0 });
    expect(h.freshness()).toBe("fresh");
    expect(JSON.parse(await readFile(join(dir, EQUIVOCATION_FILE), "utf8"))).toEqual([]);
    expect(alerts.at(-1)).toMatchObject({ kind: "auth-state.equivocation-ack", ok: true });
  });

  it("clears the marker an unreadable proof file left with the all-zero proof id", async () => {
    const c = new Chain(T0);
    await writeFile(join(dir, EQUIVOCATION_FILE), "{not json");
    const h = holder(c, src(c));
    await h.load();
    await h.sync();
    expect(h.freshness()).toBe("equivocation");
    const headHash = stateHash(c.head.body);
    expect(await h.acknowledgeEquivocation(ack({ proofId: UNREADABLE_PROOF_ACK_ID, headVersion: 1, headHash }))).toEqual({ cleared: UNREADABLE_PROOF_ACK_ID, remaining: 0 });
    expect(h.freshness()).toBe("fresh");
  });
});

describe("auth-state holder: recovery-replace (§32.3 R2)", () => {
  async function withProposal() {
    const c = new Chain(T0);
    c.setFactorsB();
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    const p = c.recoveryProposal(now);
    return { c, s, h, p };
  }

  const pendingRecord = (p: ReturnType<Chain["recoveryProposal"]>) => ({
    proposalHash: proposalHash(p),
    baseVersion: p.body.baseVersion,
    baseHash: p.body.baseHash,
    state: "pending",
    cancelBy: p.body.issuedAt + 72 * HOUR,
    hop: p,
  });

  it("records a proposal at first sight from .com's chain answer, keeps it across a restart, never applies it on its own clock", async () => {
    const { c, s, h, p } = await withProposal();
    const ph = proposalHash(p);
    s.recovery = pendingRecord(p);
    await h.sync();
    expect(h.pendingRecovery()?.proposalHash).toBe(ph);
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-pending");
    now += 80 * HOUR;
    el.t += 80 * HOUR;
    await h.tick();
    await h.sync();
    expect(h.head()!.body.version).toBe(c.head.body.version);
    const h2 = holder(c, s);
    await h2.load();
    expect(h2.pendingRecovery()?.proposalHash).toBe(ph);
    const hist = (await readFile(join(dir, RECOVERY_HISTORY_FILE), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    expect(hist.map((x) => x.event)).toEqual(["seen"]);
  });

  it("a late proposal's base must be a state on the box's own chain (P02R)", async () => {
    const { c, h } = await withProposal();
    const other = new Chain(T0);
    other.setFactorsB();
    expect((await h.offerProposal(other.recoveryProposal(now))).ok).toBe(false);
    void c;
  });

  it("a hop touching the person being recovered waits while the recovery is pending; other admins keep working", async () => {
    const { c, s, h, p } = await withProposal();
    await h.offerProposal(p);
    const leavesA = c.change({ credentials: c.head.body.credentials.filter((x) => x.id !== c.member.id) }, undefined, c.softAdmin);
    const revokesA = c.change({ credentials: c.head.body.credentials.filter((x) => x.id !== c.admin.id) }, undefined, c.softAdmin);
    s.hopsServed = [...c.entries];
    const before = h.head()!.body.version;
    await h.sync();
    expect(h.head()!.body.version).toBe(before + 1);
    expect(h.head()!.stateHash).toBe(stateHash(leavesA.body));
    void revokesA;
  });

  it("a second proposal is refused while one is pending", async () => {
    const { c, h, p } = await withProposal();
    await h.offerProposal(p);
    expect(await h.offerProposal(c.recoveryProposal(now + 1))).toMatchObject({ ok: false, code: "recovery-pending" });
  });

  it("takes a cancel only with .com's signed cancelled decision, after checking the canceller's signatures itself", async () => {
    const { c, h, p } = await withProposal();
    await h.offerProposal(p);
    const ph = proposalHash(p);
    const { cancel } = c.cancelByB(p, now);
    const fields = { accountId: c.accountId, proposalHash: ph, outcome: "cancelled" as const, baseVersion: p.body.baseVersion, baseHash: p.body.baseHash, cancelBy: p.body.issuedAt + 72 * HOUR, decidedAt: now, cancelDigest: "ab".repeat(32) };
    const decision = c.authority.decision(fields);
    const forged = { ...(cancel as Record<string, unknown>), issuedAt: now + 1 };
    expect(await h.offerRelayedCancel({ cancel: forged, decision })).toMatchObject({ ok: false });
    expect(await h.offerRelayedCancel({ cancel, decision: { v: 1, ...fields } })).toMatchObject({ ok: false, code: "receipt-bad" });
    expect(await h.offerRelayedCancel({ cancel, decision })).toEqual({ ok: true });
    expect(h.pendingRecovery()).toBeNull();
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-cancelled");
    expect((await h.offerProposal(p)).ok).toBe(false);
  });

  it("an effect takes effect only with the signed decision, a covering receipt AND the box's own wait on both clocks", async () => {
    const { c, s, h, p } = await withProposal();
    s.recovery = pendingRecord(p);
    await h.sync();
    const v0 = h.head()!.body.version;
    // .com decides at cancelBy; the box was powered off for most of the window: 73 h of wall time, 10 h running.
    now += 73 * HOUR;
    el.t += 10 * HOUR;
    c.effect(p, c.authority.decision(c.effectiveDecision(p, now)));
    s.hopsServed = [...c.entries];
    s.recovery = { ...pendingRecord(p), state: "effective" };
    await h.sync();
    expect(h.head()!.body.version).toBe(v0);
    expect(await h.tick()).toBe(false);
    // The box's own running time reaches 72 h.
    el.t += 63 * HOUR;
    s.withReceipt = true;
    await h.offerReceipt(c.receipt(now));
    expect(await h.tick()).toBe(h.head()!.body.version === v0 + 1 ? false : true);
    expect(h.head()!.body.version).toBe(v0 + 1);
    expect(h.head()!.body.credentials.some((x) => x.id === c.recovered.id)).toBe(true);
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-effective");
    const hist = (await readFile(join(dir, RECOVERY_HISTORY_FILE), "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    expect(hist.map((x) => x.event)).toEqual(["seen", "effective"]);
    expect(JSON.parse(await readFile(join(dir, RECOVERY_PENDING_FILE), "utf8")).state).toBe("effective");
  });

  it("an unsigned decision never makes an effect effective", async () => {
    const { c, s, h, p } = await withProposal();
    s.recovery = pendingRecord(p);
    await h.sync();
    const v0 = h.head()!.body.version;
    now += 73 * HOUR;
    el.t += 73 * HOUR;
    c.effect(p, { v: 1, ...c.effectiveDecision(p, now) });
    s.hopsServed = [...c.entries];
    await h.sync();
    await h.tick();
    expect(h.head()!.body.version).toBe(v0);
  });

  it("an offline box that never saw the proposal starts its own wait late, then catches up past the effect", async () => {
    const c = new Chain(T0);
    c.setFactorsB();
    const s = src(c);
    const h = holder(c, s);
    await h.load();
    await h.sync();
    const v0 = h.head()!.body.version;
    const p = c.recoveryProposal(now);
    now += 73 * HOUR;
    c.effect(p, c.authority.decision(c.effectiveDecision(p, now)));
    now += HOUR;
    const after = c.change({ credentials: [...c.head.body.credentials.filter((x) => x.id !== c.member.id)] }, now, c.recovered);
    s.hopsServed = [...c.entries];
    // The box comes back online: it sees the effect for the first time and stays on the effective ancestor.
    await h.sync();
    expect(h.head()!.body.version).toBe(v0);
    expect(h.pendingRecovery()?.proposalHash).toBe(proposalHash(p));
    now += 73 * HOUR;
    el.t += 73 * HOUR;
    await h.offerReceipt(c.receipt(now));
    await h.tick();
    expect(h.head()!.body.version).toBe(v0 + 2);
    expect(h.head()!.stateHash).toBe(stateHash((after as AuthHop).body));
    expect(h.chain()!.length).toBe(v0 + 2);
  });
});
