import { describe, expect, it, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryAlertInbox } from "../src/alertInbox.js";
import type { ReissuanceAlert } from "../src/phoneAlerts.js";
import { ed, signRePairInitiate, type Keypair } from "@flagship/protocol";
import { RePairWatcher, verifyRePairSwap, type RePairPendingRow } from "../src/postRecovery/rePairWatcher.js";
import { BoxReadToken } from "../src/boxReadToken.js";
import { AccountGoneGate } from "../src/accountGone.js";
import {
  InMemoryJournalStore,
  type ReissuerDeps,
} from "../src/postRecovery/stableIdReissuer.js";
import type { ServicePlatform } from "../src/servicePlatform.js";
import type { MemberRecord } from "../src/membership.js";

const USERNAME = "alice";
const OLD_HEX = "11".repeat(32);
const NEW_HEX = "22".repeat(32);
const PROBE = "33".repeat(32);
/** `.com` after a completed re-pair: the row is gone and the account's IRK is the new key. */
const DONE = { pending: null, accountIrkPub: NEW_HEX };
type ComAnswer = { pending: RePairPendingRow | null; accountIrkPub?: string | null };

function mkResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeFetchSequence(payloads: Array<ComAnswer | Error>): {
  fetchImpl: typeof fetch;
  callCount: () => number;
  urls: string[];
} {
  let idx = 0;
  const urls: string[] = [];
  const fetchImpl = (async (input: string | URL | Request) => {
    urls.push(typeof input === "string" ? input : input.toString());
    const next = payloads[idx];
    if (idx < payloads.length - 1) idx++;
    if (next instanceof Error) throw next;
    return mkResponse(next ?? { pending: null });
  }) as unknown as typeof fetch;
  return { fetchImpl, callCount: () => idx + 1, urls };
}

function makeWatcher(opts: {
  payloads: Array<ComAnswer | Error>;
  onSwapped?: () => void;
  reissuerEnabled?: boolean;
  paired?: { count: number };
  statePath?: string;
}) {
  const fetched = makeFetchSequence(opts.payloads);
  const paired = opts.paired ?? { count: 0 };
  let now = 1_000_000;
  const statePath = opts.statePath ?? join(
    mkdtempSync(join(tmpdir(), "repair-watcher-")),
    "repair-watcher.json",
  );
  const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
    username: USERNAME,
    currentIrkPubHex: OLD_HEX,
    comBaseUrl: "https://flagshipserver.com",
    readToken: { fetch: fetched.fetchImpl },
    statePath,
    now: () => now,
    pollIntervalMs: 60_000,
    clearPairedSessions: async () => {
      const n = paired.count;
      paired.count = 0;
      return n;
    },
    reissuerDeps: null,
    onIrkSwapped: opts.onSwapped,
  });
  return {
    watcher,
    advance: (ms: number) => { now += ms; },
    paired,
    fetched,
    statePath,
  };
}

describe("RePairWatcher", () => {
  it("returns 'none' on first poll with no pending row", async () => {
    const { watcher } = makeWatcher({ payloads: [{ pending: null }] });
    const r = await watcher.pollOnce();
    expect(r).toBe("none");
    expect(watcher.state.lastSeen).toBeNull();
  });

  it("detects an initiation transition", async () => {
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX,
      oldIrkPub: OLD_HEX,
      initiatedAt: 1_000,
      completesAt: 1_000 + 24 * 60 * 60_000,
      objectedAt: null,
    };
    const { watcher } = makeWatcher({
      payloads: [{ pending: null }, { pending }],
    });
    expect(await watcher.pollOnce()).toBe("none");
    expect(await watcher.pollOnce()).toBe("initiated");
    expect(watcher.state.lastSeen).toEqual(pending);
  });

  it("detects an objection", async () => {
    const initial: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1_000, completesAt: 86_400_000, objectedAt: null,
    };
    const objected: RePairPendingRow = { ...initial, objectedAt: 2_000 };
    const { watcher } = makeWatcher({
      payloads: [{ pending: initial }, { pending: objected }],
    });
    expect(await watcher.pollOnce()).toBe("initiated");
    expect(await watcher.pollOnce()).toBe("objected");
  });

  it("fires onIrkSwapped + clears paired sessions on completion", async () => {
    let swapEvent: unknown = null;
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1_000, completesAt: 86_400_000, objectedAt: null,
    };
    const { watcher, paired } = makeWatcher({
      payloads: [{ pending }, DONE],
      paired: { count: 3 },
      onSwapped: (e) => { swapEvent = e; },
    });
    expect(await watcher.pollOnce()).toBe("initiated");
    expect(await watcher.pollOnce()).toBe("completed");
    expect(watcher.currentIrkPubHex).toBe(NEW_HEX);
    expect(paired.count).toBe(0);
    expect((swapEvent as Record<string, unknown>).pairedSessionsCleared).toBe(3);
    expect((swapEvent as Record<string, unknown>).newIrkPubHex).toBe(NEW_HEX);
    expect((swapEvent as Record<string, unknown>).oldIrkPubHex).toBe(OLD_HEX);
  });

  it("does NOT re-fire when the same swap target is already on disk", async () => {
    const dir = mkdtempSync(join(tmpdir(), "repair-watcher-"));
    const statePath = join(dir, "repair-watcher.json");
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1_000, completesAt: 86_400_000, objectedAt: null,
    };
    const first = makeWatcher({
      payloads: [{ pending }, DONE],
      statePath,
    });
    expect(await first.watcher.pollOnce()).toBe("initiated");
    expect(await first.watcher.pollOnce()).toBe("completed");

    // Restart simulation: a new watcher hydrates from the same file
    // and re-observes a null pending row. The transition detector
    // should treat the already-swapped target as a no-op.
    const second = makeWatcher({
      payloads: [{ pending: null }],
      statePath,
    });
    await second.watcher.load();
    expect(await second.watcher.pollOnce()).toBe("none");
    expect(second.watcher.currentIrkPubHex).toBe(NEW_HEX);
  });

  it("treats fetch errors as transient", async () => {
    const { watcher } = makeWatcher({
      payloads: [new Error("network unreachable"), { pending: null }],
    });
    expect(await watcher.pollOnce()).toBe("none");
    expect(watcher.state.lastError).toMatch(/network unreachable/);
    expect(await watcher.pollOnce()).toBe("none");
    expect(watcher.state.lastError).toBeNull();
  });

  it("treats objected-then-cleared as a no-op (no swap fires)", async () => {
    let swapFired = 0;
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1_000, completesAt: 86_400_000, objectedAt: 2_000,
    };
    const { watcher, paired } = makeWatcher({
      payloads: [{ pending }, { pending: null }],
      paired: { count: 7 },
      onSwapped: () => { swapFired++; },
    });
    // First poll: prior null → observed has objectedAt → categorized
    // as `initiated` since the prior was null (we don't distinguish
    // "initiated but already objected"). The subsequent transition
    // is what matters.
    await watcher.pollOnce();
    // Second poll: prior had objectedAt set → pending: null → no swap.
    expect(await watcher.pollOnce()).toBe("none");
    expect(swapFired).toBe(0);
    expect(paired.count).toBe(7);
  });

  it("hits the correct URL with URL-encoded username", async () => {
    const odd = "alice@home";
    const { fetchImpl, urls } = makeFetchSequence([{ pending: null }]);
    const dir = mkdtempSync(join(tmpdir(), "repair-watcher-"));
    const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: odd,
      currentIrkPubHex: OLD_HEX,
      comBaseUrl: "https://flagshipserver.com/",
      readToken: { fetch: fetchImpl },
      statePath: join(dir, "repair-watcher.json"),
      now: () => 0,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => 0,
      reissuerDeps: null,
    });
    await watcher.pollOnce();
    expect(urls[0]).toBe("https://flagshipserver.com/api/users/alice%40home/re-pair");
  });

  it("propagates the new IRK hex after restart via load()", async () => {
    const dir = mkdtempSync(join(tmpdir(), "repair-watcher-"));
    const statePath = join(dir, "repair-watcher.json");
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1, completesAt: 2, objectedAt: null,
    };
    const first = makeWatcher({
      payloads: [{ pending }, DONE],
      statePath,
    });
    await first.watcher.pollOnce();
    await first.watcher.pollOnce();

    const reborn = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: USERNAME,
      currentIrkPubHex: PROBE,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: makeFetchSequence([{ pending: null }]).fetchImpl },
      statePath,
      now: () => 999,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => 0,
      reissuerDeps: null,
    });
    expect(reborn.currentIrkPubHex).toBe(PROBE);
    await reborn.load();
    expect(reborn.currentIrkPubHex).toBe(NEW_HEX);
  });
});

/**
 * Minimal ServicePlatform fake — enough for reissueStableIds to walk its
 * .list() output, mutate members.internalAdd/internalRemoveByHex, and
 * produce a non-zero rewrittenCount we can assert on. Real platform
 * machinery (DataProvisioner, AppRunner, dataLayer) is overkill for
 * the alert-emission path under test here.
 */
function fakePlatform(
  apps: Array<{
    serviceId: string;
    slug: string;
    initialMembers: Array<{ irkPubHex: string; role: string }>;
  }>,
): ServicePlatform {
  const installed = apps.map((cfg) => {
    const store = new Map(cfg.initialMembers.map((m) => [
      m.irkPubHex.toLowerCase(),
      { irkPubHex: m.irkPubHex.toLowerCase(), role: m.role, addedAt: 0, addedBy: "x" } as MemberRecord,
    ]));
    const members = {
      list: () => Array.from(store.values()),
      internalAdd: (irk: Uint8Array, role: string) => {
        const hex = Array.from(irk).map((b) => b.toString(16).padStart(2, "0")).join("");
        const existed = store.has(hex);
        store.set(hex, { irkPubHex: hex, role, addedAt: 0, addedBy: "x" } as MemberRecord);
        return existed ? "updated" : "added";
      },
      internalRemoveByHex: (hex: string) => store.delete(hex.toLowerCase()),
    };
    return {
      serviceId: cfg.serviceId,
      slug: cfg.slug,
      membership: { members },
    };
  });
  return { list: () => installed } as unknown as ServicePlatform;
}

describe("RePairWatcher → AlertInbox emission (J.4)", () => {
  it("emits one membership-reissued alert per app with non-zero rewrites", async () => {
    const platform = fakePlatform([
      {
        serviceId: "alice-app1",
        slug: "app1",
        initialMembers: [{ irkPubHex: OLD_HEX, role: "owner" }],
      },
      {
        serviceId: "alice-app2",
        slug: "app2",
        initialMembers: [{ irkPubHex: OLD_HEX, role: "viewer" }],
      },
      // Third app has no row for the old IRK — should NOT emit.
      {
        serviceId: "alice-app3",
        slug: "app3",
        initialMembers: [{ irkPubHex: PROBE, role: "viewer" }],
      },
    ]);
    const reissuerDeps: ReissuerDeps = {
      servicePlatform: platform,
      swk: new Uint8Array(32).fill(7),
      journal: new InMemoryJournalStore(),
    };
    const inbox = new InMemoryAlertInbox();
    const dir = mkdtempSync(join(tmpdir(), "repair-alerts-"));
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1, completesAt: 2, objectedAt: null,
    };
    const { fetchImpl } = makeFetchSequence([{ pending }, DONE]);
    const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: USERNAME,
      currentIrkPubHex: OLD_HEX,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: fetchImpl },
      statePath: join(dir, "watcher.json"),
      now: () => 1_000,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => 0,
      reissuerDeps,
      alertInbox: inbox,
    });
    expect(await watcher.pollOnce()).toBe("initiated");
    expect(await watcher.pollOnce()).toBe("completed");

    const events = inbox.list();
    expect(events).toHaveLength(2);
    const apps = events.map((e) => (e.alert as ReissuanceAlert).serviceId).sort();
    expect(apps).toEqual(["alice-app1", "alice-app2"]);
    const first = events[0]!.alert as ReissuanceAlert;
    expect(first.kind).toBe("membership-reissued");
    expect(first.rewrittenCount).toBe(1);
    expect(first.oldIrkPrefix).toHaveLength(12);
    expect(first.newIrkPrefix).toHaveLength(12);
    expect(first.oldIrkPrefix).not.toBe(first.newIrkPrefix);
  });

  it("dedupes a second swap to the same target", async () => {
    const platform = fakePlatform([
      { serviceId: "alice-app1", slug: "app1", initialMembers: [{ irkPubHex: OLD_HEX, role: "owner" }] },
    ]);
    const inbox = new InMemoryAlertInbox();
    const dir = mkdtempSync(join(tmpdir(), "repair-alerts-"));
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1, completesAt: 2, objectedAt: null,
    };
    const { fetchImpl } = makeFetchSequence([
      { pending }, DONE,
    ]);
    const reissuerDeps: ReissuerDeps = {
      servicePlatform: platform,
      swk: new Uint8Array(32).fill(7),
      journal: new InMemoryJournalStore(),
    };
    const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: USERNAME,
      currentIrkPubHex: OLD_HEX,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: fetchImpl },
      statePath: join(dir, "watcher.json"),
      now: () => 1_000,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => 0,
      reissuerDeps,
      alertInbox: inbox,
    });
    await watcher.pollOnce();
    await watcher.pollOnce();
    expect(inbox.size()).toBe(1);
    // A second emission to the same newIrkPrefix should be deduped.
    inbox.emit({
      kind: "membership-reissued",
      serviceId: "alice-app1",
      slug: "app1",
      rewrittenCount: 1,
      oldIrkPrefix: (inbox.list()[0]!.alert as ReissuanceAlert).oldIrkPrefix,
      newIrkPrefix: (inbox.list()[0]!.alert as ReissuanceAlert).newIrkPrefix,
      completedAt: 0,
      undoWindowExpiresAt: 0,
    });
    expect(inbox.size()).toBe(1);
  });
});

describe("RePairWatcher integration with paired sessions + reissuer", () => {
  beforeEach(() => {/* no shared state */});

  it("snapshot() reflects the latest swap + reissue", async () => {
    const platform = fakePlatform([
      { serviceId: "alice-app1", slug: "app1", initialMembers: [{ irkPubHex: OLD_HEX, role: "owner" }] },
    ]);
    const reissuerDeps: ReissuerDeps = {
      servicePlatform: platform,
      swk: new Uint8Array(32).fill(7),
      journal: new InMemoryJournalStore(),
    };
    const inbox = new InMemoryAlertInbox();
    const dir = mkdtempSync(join(tmpdir(), "repair-snap-"));
    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1, completesAt: 2, objectedAt: null,
    };
    const { fetchImpl } = makeFetchSequence([{ pending }, DONE]);
    const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: USERNAME,
      currentIrkPubHex: OLD_HEX,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: fetchImpl },
      statePath: join(dir, "watcher.json"),
      now: () => 1_000,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => 0,
      reissuerDeps,
      alertInbox: inbox,
    });
    // Before any poll: snapshot returns the starting IRK + null reissue.
    let snap = watcher.snapshot();
    expect(snap.currentIrkPubHex).toBe(OLD_HEX);
    expect(snap.lastReissue).toBeNull();
    expect(snap.state.lastSwapTo).toBeNull();

    await watcher.pollOnce();
    await watcher.pollOnce();

    snap = watcher.snapshot();
    expect(snap.currentIrkPubHex).toBe(NEW_HEX);
    expect(snap.state.lastSwapTo).toBe(NEW_HEX);
    expect(snap.lastReissue).not.toBeNull();
    expect(snap.lastReissue!.totalRewritten).toBe(1);
  });

  it("end-to-end: a real paired-session store + a no-op reissuer", async () => {
    const { FilePairedSessionStore } = await import("../src/pairedSessionStore.js");
    const dir = mkdtempSync(join(tmpdir(), "repair-int-"));
    const store = new FilePairedSessionStore(join(dir, "paired.json"));
    await store.add("tok-aaaaaaaaaaaaaaaa", "browser-1");
    await store.add("tok-bbbbbbbbbbbbbbbb", "browser-2");

    const pending: RePairPendingRow = {
      newIrkPub: NEW_HEX, oldIrkPub: OLD_HEX,
      initiatedAt: 1, completesAt: 2, objectedAt: null,
    };
    const fetched = makeFetchSequence([{ pending }, DONE]);
    const watcher = new RePairWatcher({
      rotationAppliedSince: async () => true,
      username: USERNAME,
      currentIrkPubHex: OLD_HEX,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: fetched.fetchImpl },
      statePath: join(dir, "watcher.json"),
      now: () => 5,
      pollIntervalMs: 60_000,
      clearPairedSessions: () => store.removeAll(),
      reissuerDeps: null,
    });

    expect(store.list()).toHaveLength(2);
    await watcher.pollOnce();
    expect(await watcher.pollOnce()).toBe("completed");
    expect(store.list()).toHaveLength(0);
    expect(watcher.currentIrkPubHex).toBe(NEW_HEX);
  });
});


describe("RePairWatcher does not take .com's word for a completed re-pair", () => {
  const key = (): Keypair => {
    const privateKey = new Uint8Array(32);
    crypto.getRandomValues(privateKey);
    return { privateKey, publicKey: ed.getPublicKey(privateKey) };
  };
  const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const INITIATED = 5_000_000;
  const done = (k: Keypair): ComAnswer => ({ pending: null, accountIrkPub: hexOf(k.publicKey) });

  function row(oldK: Keypair, newK: Keypair, opts: { forgeOldWith?: Keypair; noOld?: boolean; issuedAt?: number } = {}): RePairPendingRow {
    const issuedAt = opts.issuedAt ?? INITIATED;
    const claim = { username: USERNAME, newIrkPub: newK.publicKey, oldIrkPub: oldK.publicKey, issuedAt };
    return {
      newIrkPub: hexOf(newK.publicKey),
      oldIrkPub: hexOf(oldK.publicKey),
      initiatedAt: INITIATED,
      completesAt: INITIATED + 86_400_000,
      objectedAt: null,
      proof: {
        issuedAt,
        newIrkSignature: hexOf(signRePairInitiate(claim, newK)),
        ...(opts.noOld ? {} : { oldIrkSignature: hexOf(signRePairInitiate(claim, opts.forgeOldWith ?? oldK)) }),
      },
    };
  }

  function watcherFor(oldHex: string, payloads: ComAnswer[], rotation?: { at: number | null }) {
    const paired = { count: 4 };
    let swapped = 0;
    const watcher = new RePairWatcher({
      username: USERNAME,
      currentIrkPubHex: oldHex,
      comBaseUrl: "https://flagshipserver.com",
      readToken: { fetch: makeFetchSequence(payloads).fetchImpl },
      statePath: join(mkdtempSync(join(tmpdir(), "repair-watcher-")), "repair-watcher.json"),
      now: () => INITIATED + 3 * 86_400_000,
      pollIntervalMs: 60_000,
      clearPairedSessions: async () => {
        const n = paired.count;
        paired.count = 0;
        return n;
      },
      reissuerDeps: null,
      onIrkSwapped: () => { swapped++; },
      ...(rotation ? { rotationAppliedSince: async (since: number) => rotation.at !== null && rotation.at >= since } : {}),
    });
    return { watcher, paired, swapped: () => swapped };
  }

  it("a swap with no proof and no verified rotation changes nothing", async () => {
    const o = key(), n = key();
    const { proof: _p, ...bare } = row(o, n);
    const w = watcherFor(hexOf(o.publicKey), [{ pending: bare }, done(n)]);
    expect(await w.watcher.pollOnce()).toBe("initiated");
    expect(await w.watcher.pollOnce()).toBe("unverified");
    expect(w.watcher.currentIrkPubHex).toBe(hexOf(o.publicKey));
    expect(w.paired.count).toBe(4);
    expect(w.swapped()).toBe(0);
    expect(w.watcher.state.unverified?.row.newIrkPub).toBe(hexOf(n.publicKey));
    expect(w.watcher.state.lastError).toMatch(/could not be verified/);
  });

  it("applies a swap whose proof chains from the IRK the box trusts", async () => {
    const o = key(), n = key();
    const r = row(o, n);
    const w = watcherFor(hexOf(o.publicKey), [{ pending: r }, done(n)]);
    await w.watcher.pollOnce();
    expect(await w.watcher.pollOnce()).toBe("completed");
    expect(w.watcher.currentIrkPubHex).toBe(hexOf(n.publicKey));
    expect(w.paired.count).toBe(0);
    expect(w.swapped()).toBe(1);
  });

  it("refuses a proof whose old signature is not by the box's IRK, and one that names another old key", async () => {
    const o = key(), n = key(), attacker = key();
    const forged = row(o, n, { forgeOldWith: attacker });
    const a = watcherFor(hexOf(o.publicKey), [{ pending: forged }, done(n)]);
    await a.watcher.pollOnce();
    expect(await a.watcher.pollOnce()).toBe("unverified");
    expect(a.swapped()).toBe(0);

    const other = key();
    const b = watcherFor(hexOf(other.publicKey), [{ pending: row(o, n) }, done(n)]);
    await b.watcher.pollOnce();
    expect(await b.watcher.pollOnce()).toBe("unverified");
    expect(b.watcher.currentIrkPubHex).toBe(hexOf(other.publicKey));
  });

  it("a recovery with no old signature needs a rotation the box verified since it began", async () => {
    const o = key(), n = key();
    const credential = row(o, n, { noOld: true });
    const none = watcherFor(hexOf(o.publicKey), [{ pending: credential }, done(n)], { at: null });
    await none.watcher.pollOnce();
    expect(await none.watcher.pollOnce()).toBe("unverified");

    const stale = watcherFor(hexOf(o.publicKey), [{ pending: credential }, done(n)], { at: INITIATED - 3_600_000 });
    await stale.watcher.pollOnce();
    expect(await stale.watcher.pollOnce()).toBe("unverified");

    const fresh = watcherFor(hexOf(o.publicKey), [{ pending: credential }, done(n)], { at: INITIATED + 60_000 });
    await fresh.watcher.pollOnce();
    expect(await fresh.watcher.pollOnce()).toBe("completed");
    expect(fresh.watcher.currentIrkPubHex).toBe(hexOf(n.publicKey));
  });

  it("applies a held swap once the rotation reaches the box", async () => {
    const o = key(), n = key();
    const rotation: { at: number | null } = { at: null };
    const w = watcherFor(hexOf(o.publicKey), [{ pending: row(o, n, { noOld: true }) }, done(n), done(n)], rotation);
    await w.watcher.pollOnce();
    expect(await w.watcher.pollOnce()).toBe("unverified");
    rotation.at = INITIATED + 120_000;
    expect(await w.watcher.pollOnce()).toBe("completed");
    expect(w.watcher.state.unverified).toBeNull();
    expect(w.swapped()).toBe(1);
  });

  it("a row that vanished while the account kept its old key is not a completion, even with a valid proof", async () => {
    const o = key(), n = key();
    const w = watcherFor(hexOf(o.publicKey), [{ pending: row(o, n) }, { pending: null, accountIrkPub: hexOf(o.publicKey) }]);
    expect(await w.watcher.pollOnce()).toBe("initiated");
    expect(await w.watcher.pollOnce()).toBe("ended");
    expect(w.watcher.currentIrkPubHex).toBe(hexOf(o.publicKey));
    expect(w.paired.count).toBe(4);
    expect(w.swapped()).toBe(0);
    expect(w.watcher.state.unverified ?? null).toBeNull();
    expect(w.watcher.state.lastSwapTo).toBeNull();
  });

  it("an expired row swept by .com (410) leaves the box unchanged, also when .com names no key", async () => {
    const o = key(), n = key();
    const expired = { ...row(o, n), completesAt: INITIATED + 1_000 };
    const swept = watcherFor(hexOf(o.publicKey), [
      { pending: expired, accountIrkPub: hexOf(o.publicKey) },
      { pending: expired, accountIrkPub: hexOf(o.publicKey) },
      { pending: null, accountIrkPub: hexOf(o.publicKey) },
    ]);
    expect(await swept.watcher.pollOnce()).toBe("initiated");
    expect(await swept.watcher.pollOnce()).toBe("none");
    expect(await swept.watcher.pollOnce()).toBe("ended");
    expect(swept.swapped()).toBe(0);
    expect(swept.watcher.currentIrkPubHex).toBe(hexOf(o.publicKey));

    const silent = watcherFor(hexOf(o.publicKey), [{ pending: expired }, { pending: null }]);
    await silent.watcher.pollOnce();
    expect(await silent.watcher.pollOnce()).toBe("ended");
    expect(silent.swapped()).toBe(0);
    expect(silent.paired.count).toBe(4);
  });

  it("a held swap is not applied later if .com's account key is not the new key", async () => {
    const o = key(), n = key();
    const rotation: { at: number | null } = { at: null };
    const w = watcherFor(
      hexOf(o.publicKey),
      [{ pending: row(o, n, { noOld: true }) }, done(n), { pending: null, accountIrkPub: hexOf(o.publicKey) }],
      rotation,
    );
    await w.watcher.pollOnce();
    expect(await w.watcher.pollOnce()).toBe("unverified");
    rotation.at = INITIATED + 120_000;
    expect(await w.watcher.pollOnce()).toBe("none");
    expect(w.swapped()).toBe(0);
    expect(w.watcher.currentIrkPubHex).toBe(hexOf(o.publicKey));
  });

  it("verifyRePairSwap: an old signature from a different issuedAt does not verify", async () => {
    const o = key(), n = key();
    const r = row(o, n);
    r.proof = { ...r.proof!, issuedAt: INITIATED + 1 };
    expect(await verifyRePairSwap({ row: r, username: USERNAME, currentIrkPubHex: hexOf(o.publicKey) })).toBeNull();
    expect(await verifyRePairSwap({ row: row(o, n), username: "someone-else", currentIrkPubHex: hexOf(o.publicKey) })).toBeNull();
    expect(await verifyRePairSwap({ row: row(o, n), username: USERNAME, currentIrkPubHex: hexOf(o.publicKey) })).toBe("proof");
  });
});

describe("RePairWatcher reads with the box's read token (security report F3)", () => {
  const key = (): Keypair => {
    const privateKey = ed.utils.randomPrivateKey();
    return { privateKey, publicKey: ed.getPublicKey(privateKey) };
  };
  const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");
  const STK = key();
  const FQDN = "home.alice.flagship.services";
  const BASE = "https://flagshipserver.com";

  function provenRow(o: Keypair, n: Keypair): RePairPendingRow {
    const claim = { username: USERNAME, newIrkPub: n.publicKey, oldIrkPub: o.publicKey, issuedAt: 5_000 };
    return {
      newIrkPub: hexOf(n.publicKey), oldIrkPub: hexOf(o.publicKey), initiatedAt: 5_000, completesAt: 6_000, objectedAt: null,
      proof: { issuedAt: 5_000, newIrkSignature: hexOf(signRePairInitiate(claim, n)), oldIrkSignature: hexOf(signRePairInitiate(claim, o)) },
    };
  }

  /** A `.com` that mints the box a token and answers the re-pair GET only with it. */
  function com(answers: Array<ComAnswer | "unauthorized">) {
    const seen: Array<{ url: string; auth: string | null }> = [];
    let i = 0;
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get("authorization");
      seen.push({ url, auth });
      if (url.endsWith("/read-token")) {
        const body = JSON.parse(String(init?.body)) as { box: { serverDomain: string } };
        expect(body.box.serverDomain).toBe(FQDN);
        return new Response(JSON.stringify({ token: "box-token", expiresAt: Date.now() + 86_400_000 }), { status: 200 });
      }
      const next = answers[Math.min(i++, answers.length - 1)]!;
      if (next === "unauthorized" || auth !== "Bearer box-token") {
        return new Response(JSON.stringify({ error: "an account read token is required" }), { status: 401 });
      }
      return new Response(JSON.stringify(next), { status: 200 });
    }) as unknown as typeof fetch;
    return { fetchImpl, seen };
  }

  function watcher(currentIrkPubHex: string, fetchImpl: typeof fetch, swaps: { n: number }) {
    return new RePairWatcher({
      username: USERNAME,
      currentIrkPubHex,
      comBaseUrl: BASE,
      readToken: new BoxReadToken({
        comBaseUrl: BASE,
        username: USERNAME,
        serverFqdn: FQDN,
        boxPublicKey: () => STK.publicKey,
        signAsBox: (m) => ed.sign(m, STK.privateKey),
        fetchImpl,
        gate: new AccountGoneGate(),
      }),
      statePath: join(mkdtempSync(join(tmpdir(), "repair-watcher-")), "repair-watcher.json"),
      now: () => 10_000,
      clearPairedSessions: async () => 0,
      reissuerDeps: null,
      onIrkSwapped: () => { swaps.n++; },
    });
  }

  it("sends the box's STK-minted token on the GET and applies a proven swap", async () => {
    const o = key(), n = key();
    const { fetchImpl, seen } = com([{ pending: provenRow(o, n) }, { pending: null, accountIrkPub: hexOf(n.publicKey) }]);
    const swaps = { n: 0 };
    const w = watcher(hexOf(o.publicKey), fetchImpl, swaps);
    expect(await w.pollOnce()).toBe("initiated");
    expect(await w.pollOnce()).toBe("completed");
    expect(w.currentIrkPubHex).toBe(hexOf(n.publicKey));
    const gets = seen.filter((s) => s.url.endsWith(`/api/users/${USERNAME}/re-pair`));
    expect(gets).toHaveLength(2);
    for (const g of gets) expect(g.auth).toBe("Bearer box-token");
    expect(swaps.n).toBe(1);
  });

  it("fails safe while .com refuses the read: nothing applied, the last row kept, applied once the read works", async () => {
    const o = key(), n = key();
    const { fetchImpl } = com([{ pending: provenRow(o, n) }, "unauthorized", "unauthorized", { pending: null, accountIrkPub: hexOf(n.publicKey) }]);
    const swaps = { n: 0 };
    const w = watcher(hexOf(o.publicKey), fetchImpl, swaps);
    expect(await w.pollOnce()).toBe("initiated");
    expect(await w.pollOnce()).toBe("none");
    expect(w.state.lastError).toMatch(/401/);
    expect(w.state.lastSeen?.newIrkPub).toBe(hexOf(n.publicKey));
    expect(w.currentIrkPubHex).toBe(hexOf(o.publicKey));
    expect(swaps.n).toBe(0);
    expect(await w.pollOnce()).toBe("completed");
    expect(w.currentIrkPubHex).toBe(hexOf(n.publicKey));
  });

  it("a box that is never let in never swaps", async () => {
    const o = key();
    const { fetchImpl } = com(["unauthorized"]);
    const swaps = { n: 0 };
    const w = watcher(hexOf(o.publicKey), fetchImpl, swaps);
    for (let k = 0; k < 3; k++) expect(await w.pollOnce()).toBe("none");
    expect(w.state.lastSeen).toBeNull();
    expect(w.state.unverified ?? null).toBeNull();
    expect(swaps.n).toBe(0);
  });
});
