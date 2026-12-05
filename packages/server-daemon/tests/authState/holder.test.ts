/**
 * The box's auth-state holder (pq-suites.md §28.3-§28.7, §32.3; q01-plan-v2 P05, AT-10, AT-11, OT-7).
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { signCommand, stateHash, type AuthHop } from "@flagship/protocol";
import { BoxAuthStateHolder, type AuthStateAlert } from "../../src/authState/holder.js";
import { AUTH_FLOOR_FILE, AUTH_STATE_FILE, chooseLoad } from "../../src/authState/store.js";
import { onCorruptState } from "../../src/durableFile.js";
import { Chain, FakeSource, type Cred } from "./fixture.js";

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
      credentials: [c.entry(c.admin, ["admin", "checkpoint", "unlock:*"]), c.entry(c.member, ["unlock:*"], { expiresAt: T0 + 2 * DAY })].sort((a, b) => (a.id < b.id ? -1 : 1)),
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

describe("auth-state holder: checkpoints and the 24-hour rule (OT-7)", () => {
  it("routine work runs on the last state; a sensitive check needs a checkpoint newer than 24 h", async () => {
    const c = new Chain(T0);
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    src.checkpointsServed = [c.checkpoint(now - HOUR)];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    expect(h.freshness()).toBe("fresh");
    // The box goes offline: no new checkpoint for a day.
    now += DAY;
    expect(h.freshness()).toBe("auth-state-stale");
    expect(h.commandState()).not.toBeNull();
    const st = h.commandState()!;
    expect(st.freshness({ signer: c.member.id, issuedAt: now } as never)).toBe("auth-state-stale");
    // An admin-signed command is its own checkpoint.
    expect(st.freshness({ signer: c.admin.id, issuedAt: now - HOUR } as never)).toBe("fresh");
  });

  it("checkpoints survive a restart", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    src.checkpointsServed = [c.checkpoint(now - HOUR)];
    const h1 = holder(c, src);
    await h1.load();
    await h1.sync();
    const h2 = holder(c, new FakeSource());
    await h2.load();
    expect(h2.freshness()).toBe("fresh");
  });

  it("a checkpoint naming a newer state makes the box fetch it", async () => {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    c.change();
    src.hopsServed = [...c.hops];
    src.headOverride = { version: 1, stateHash: c.genesisHash };
    src.checkpointsServed = [c.checkpoint(now - HOUR)];
    await h.sync();
    expect(h.head()!.body.version).toBe(2);
    expect(h.freshness()).toBe("fresh");
  });

  it("refuses a checkpoint signed by a credential without admin or checkpoint", async () => {
    const c = new Chain(T0);
    c.change();
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    const { signCheckpoint } = await import("@flagship/protocol");
    const bad = signCheckpoint({ accountId: c.accountId, version: 2, stateHash: stateHash(c.head.body), issuedAt: now }, c.member.id, c.member.ckpt!.secret);
    expect(await h.offerCheckpoint(bad)).toBe("permission-denied");
    expect(h.freshness()).not.toBe("fresh");
  });
});

describe("auth-state holder: recovery-replace (§32.3, O-12)", () => {
  const R_SKEW = 600_000 + 300_000;

  function cancelCmd(c: Chain, by: Cred, proposal: AuthHop, issuedAt: number) {
    const base = c.head;
    return signCommand(
      {
        v: 1,
        op: "recovery.cancel",
        accountId: c.accountId,
        serverId: "*",
        signer: by.id,
        authVersion: base.body.version,
        stateHash: stateHash(base.body),
        payload: { proposalHash: stateHash(proposal.body) },
        nonce: randomBytes(16).toString("hex"),
        issuedAt,
        expiresAt: issuedAt + 600_000,
      },
      by.secret.subarray(0, 32),
      by.secret.subarray(32),
    );
  }

  async function withProposal() {
    const c = new Chain(T0);
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    const p = c.recoveryProposal(now);
    return { c, src, h, p };
  }

  it("applies a proposal only once .com serves it as head and the box's own wait has passed", async () => {
    const { c, src, h, p } = await withProposal();
    expect(await h.offerHops([p])).toMatchObject({ ok: true, pending: stateHash(p.body) });
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-pending");
    // effectAt = max(firstSeen + 72 h, cancelBy + R + SKEW) with cancelBy = issuedAt + 72 h.
    now += 72 * HOUR + R_SKEW;
    // .com has not applied it: the box keeps waiting, whatever its own clock says.
    await h.sync();
    expect(h.head()!.body.version).toBe(1);
    // .com now serves it as head; a restart in between keeps the record.
    src.hopsServed = [...c.hops, p];
    const h2 = holder(c, src);
    await h2.load();
    expect(h2.pendingRecovery()?.proposalHash).toBe(stateHash(p.body));
    await h2.sync();
    expect(h2.head()!.body.transition).toBe("recovery-replace");
    expect(h2.head()!.body.credentials.map((x) => x.id)).toEqual([c.member.id]);
  });

  it("does not apply it before its own wait even when .com already serves it", async () => {
    const { c, src, h, p } = await withProposal();
    await h.offerHops([p]);
    src.hopsServed = [...c.hops, p];
    now += 72 * HOUR;
    await h.sync();
    expect(h.head()!.body.version).toBe(1);
    now += R_SKEW;
    await h.sync();
    expect(h.head()!.body.version).toBe(2);
  });

  it("takes a cancel only as relayed by .com, checks it itself, and refuses an unqualified signer", async () => {
    const { c, h, p } = await withProposal();
    await h.offerHops([p]);
    expect(await h.offerRelayedCancel(cancelCmd(c, c.member, p, now))).toMatchObject({ ok: false, code: "signer-unknown" });
    const forged = cancelCmd(c, c.admin, p, now);
    forged.issuedAt += 1;
    expect(await h.offerRelayedCancel(forged)).toMatchObject({ ok: false });
    expect(await h.offerRelayedCancel(cancelCmd(c, c.admin, p, now + 73 * HOUR))).toMatchObject({ ok: false, code: "recovery-effective" });
    expect(await h.offerRelayedCancel(cancelCmd(c, c.admin, p, now))).toEqual({ ok: true });
    expect(h.pendingRecovery()).toBeNull();
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-cancelled");
  });

  it("a software admin cannot cancel (O-12), and its change is refused while a recovery is pending", async () => {
    const c = new Chain(T0);
    c.change({
      credentials: [c.entry(c.admin, ["admin", "checkpoint", "unlock:*"]), c.entry(c.softAdmin, ["admin", "checkpoint", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    const src = new FakeSource();
    src.hopsServed = [...c.hops];
    const h = holder(c, src);
    await h.load();
    await h.sync();
    const p = c.recoveryProposal(now);
    await h.offerHops([p]);
    expect(await h.offerRelayedCancel(cancelCmd(c, c.softAdmin, p, now))).toMatchObject({ ok: false, code: "permission-denied" });
    const bySoft = c.pendingChange({ credentials: c.head.body.credentials }, c.softAdmin);
    expect(await h.offerHops([bySoft])).toMatchObject({ ok: false, code: "recovery-pending" });
    expect(h.head()!.body.version).toBe(2);
    // A qualified admin's change voids it.
    const byAdmin = c.pendingChange({ credentials: c.head.body.credentials }, c.admin);
    expect((await h.offerHops([byAdmin])).ok).toBe(true);
    expect(h.pendingRecovery()).toBeNull();
    expect(alerts.map((a) => a.kind)).toContain("auth-state.recovery-void");
  });

  it("a second proposal is refused while one is pending; a retry within 30 days cannot be cancelled and freezes the state", async () => {
    const { c, h, p } = await withProposal();
    await h.offerHops([p]);
    expect(await h.offerHops([c.recoveryProposal(now + 1)])).toMatchObject({ ok: false, code: "recovery-pending" });
    await h.offerRelayedCancel(cancelCmd(c, c.admin, p, now));
    now += HOUR;
    const retry = c.recoveryProposal(now);
    expect(await h.offerHops([retry])).toMatchObject({ ok: true, pending: stateHash(retry.body) });
    expect(h.pendingRecovery()?.retry).toBe(true);
    expect(await h.offerRelayedCancel(cancelCmd(c, c.admin, retry, now))).toMatchObject({ ok: false, code: "recovery-not-cancellable" });
    const byAdmin = c.pendingChange({ credentials: c.head.body.credentials }, c.admin);
    expect(await h.offerHops([byAdmin])).toMatchObject({ ok: false, code: "recovery-pending" });
  });
});
