import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { clusterHolders, ed, type PlanTier } from "@flagship/protocol";
import { buildClusterHolder, CLUSTER_FRAME_HEADER, CLUSTER_FRAME_PATH, type ClusterHolder } from "../../src/clusterBackup/holder.js";
import { buildClusterSource, CLUSTER_EVERY_RELAY_MS } from "../../src/clusterBackup/source.js";
import { buildClusterBackupHttp } from "../../src/clusterBackup/http.js";
import type { SavedBundle } from "../../src/serverArchive/service.js";

const DAY = 86_400_000;
const dirs: string[] = [];
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
});
async function tmp(): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), "cluster-"));
  dirs.push(d);
  return d;
}

const servers = ["a.harry.flagship.services", "b.harry.flagship.services", "c.harry.flagship.services", "d.harry.flagship.services"];
const keys = new Map(servers.map((s) => {
  const sk = randomBytes(32);
  return [s, { sk, pub: Buffer.from(ed.getPublicKey(sk)).toString("hex") }];
}));

function bundle(bytes: number, archiveId = randomBytes(16).toString("hex"), createdAt = 1000): SavedBundle {
  const data = randomBytes(bytes);
  return { archiveId, createdAt, bytes, sha256: createHash("sha256").update(data).digest("hex"), read: async (o, l) => data.subarray(o, o + l) };
}

interface World {
  holders: Map<string, ClusterHolder>;
  live: Set<string>;
  t: { now: number };
  notes: string[];
}

async function world(): Promise<World> {
  const live = new Set(servers);
  const t = { now: 10 * DAY };
  const notes: string[] = [];
  const holders = new Map<string, ClusterHolder>();
  for (const s of servers) {
    holders.set(
      s,
      buildClusterHolder({
        dir: await tmp(),
        self: s,
        siblingKey: (d) => (live.has(d) ? keys.get(d)?.pub ?? null : null),
        freeBytes: async () => 100 * 1024 ** 3,
        diskBytes: async () => 200 * 1024 ** 3,
        note: (k) => void notes.push(`${s}:${k}`),
        now: () => t.now,
      }),
    );
  }
  return { holders, live, t, notes };
}

function source(
  w: World,
  self: string,
  b: () => SavedBundle | null,
  opts: {
    enabled?: () => boolean;
    plan?: () => PlanTier | "unknown";
    refreshPlan?: () => Promise<unknown>;
    clusterServers?: () => number | "unlimited" | null;
    clusterServersRunning?: () => number | "unlimited" | null;
    orgBox?: boolean;
  } = {},
) {
  return buildClusterSource({
    ...(opts.clusterServers ? { clusterServers: opts.clusterServers } : {}),
    ...(opts.clusterServersRunning ? { clusterServersRunning: opts.clusterServersRunning } : {}),
    ...(opts.orgBox ? { orgBox: true } : {}),
    statePath: join(dirs[0]!, `${self}-source.json`),
    self,
    enabled: opts.enabled ?? (() => true),
    plan: opts.plan ?? (() => "maker"),
    refreshPlan: opts.refreshPlan,
    servers: () => servers.filter((s) => w.live.has(s)),
    newestBundle: async () => b(),
    signAsBox: (m) => ed.sign(m, keys.get(self)!.sk),
    relayFetch: async (url, init) => {
      const host = new URL(url).host;
      const h = w.holders.get(host);
      if (!h || !w.live.has(host)) throw new Error("unreachable");
      const headers = Object.fromEntries(Object.entries(init.headers as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
      const r = await h.handle({ method: "POST", path: CLUSTER_FRAME_PATH, headers, body: Buffer.from(init.body as Buffer) });
      return new Response(r!.body as string, { status: r!.status });
    },
    endpointFetch: null,
    note: (k) => void w.notes.push(`${self}:${k}`),
    now: () => w.t.now,
  });
}

describe("cluster backup", () => {
  it("sends the newest backup to the placed sibling, never to itself, and it can be read back", async () => {
    const w = await world();
    const b = bundle(20 * 1024 * 1024 + 17);
    const src = source(w, servers[0]!, () => b);
    expect(await src.tick()).toBe("ok");
    const holder = clusterHolders(servers[0]!, servers)[0]!;
    expect(holder).not.toBe(servers[0]);
    expect((await src.status()).holder).toBe(holder);
    const held = await w.holders.get(holder)!.list();
    expect(held.map((c) => [c.source, c.archiveId, c.bytes])).toEqual([[servers[0], b.archiveId, b.bytes]]);
    for (const s of servers.filter((x) => x !== holder)) expect(await w.holders.get(s)!.list()).toEqual([]);
    // Read back through the owner route, as an app restoring it would.
    const http = buildClusterBackupHttp({ holder: w.holders.get(holder)!, gate: { check: () => null } });
    const parts: Buffer[] = [];
    for (let off = 0; off < b.bytes; ) {
      const r = await http({ method: "GET", path: `/api/screens/cluster-backup/held/${servers[0]}/${b.archiveId}/bundle?offset=${off}`, headers: {}, body: Buffer.alloc(0) });
      expect(r!.status).toBe(200);
      parts.push(r!.body as Buffer);
      off += (r!.body as Buffer).length;
    }
    expect(createHash("sha256").update(Buffer.concat(parts)).digest("hex")).toBe(b.sha256);
    // Nothing new: no resend.
    expect(await src.tick()).toBe("ok");
  });

  it("refuses a frame not signed by a live server of the account", async () => {
    const w = await world();
    const holder = w.holders.get(servers[1]!)!;
    const r = await holder.handle({ method: "POST", path: CLUSTER_FRAME_PATH, headers: { [CLUSTER_FRAME_HEADER]: Buffer.from(JSON.stringify({ op: "status", from: "evil.example", to: servers[1], archiveId: "", offset: 0, issuedAt: w.t.now, signature: "00".repeat(64) })).toString("base64url") }, body: Buffer.alloc(0) });
    expect(r!.status).toBe(403);
    w.live.delete(servers[0]!);
    const src = source(w, servers[0]!, () => bundle(10));
    // A server off the account's list takes no part.
    expect(await src.tick()).toBe("outside-plan");
  });

  it("moves the copy when the holder goes away, and releases the old one when it is back", async () => {
    const w = await world();
    let b = bundle(1000);
    const src = source(w, servers[0]!, () => b);
    await src.tick();
    const first = (await src.status()).holder!;
    w.live.delete(first);
    b = bundle(1200, undefined, 2000);
    w.t.now += CLUSTER_EVERY_RELAY_MS;
    expect(await src.tick()).toBe("ok");
    const second = (await src.status()).holder!;
    expect(second).not.toBe(first);
    expect(second).not.toBe(servers[0]);
    expect(w.notes).toContain(`${servers[0]}:server.cluster.moved`);
    expect((await w.holders.get(second)!.list())[0]!.archiveId).toBe(b.archiveId);
    // The first holder still keeps the older copy (a dead server's copy must outlive it) until released.
    expect((await w.holders.get(first)!.list()).length).toBe(1);
    w.live.add(first);
    // Back in the list, placement prefers it again; the second is released.
    w.t.now += CLUSTER_EVERY_RELAY_MS;
    await src.tick();
    expect((await src.status()).holder).toBe(first);
    expect(await w.holders.get(second)!.list()).toEqual([]);
  });

  it("waits for Pro, and Pro covers the first three servers only", async () => {
    const w = await world();
    let tier: PlanTier | "unknown" = "free";
    const s0 = source(w, servers[0]!, () => bundle(10), { plan: () => tier });
    expect(await s0.tick()).toBe("needs-pro");
    tier = "hobby";
    expect(await s0.tick()).toBe("ok");
    const s3 = source(w, servers[3]!, () => bundle(10), { plan: () => "hobby" });
    expect(await s3.tick()).toBe("outside-plan");
    // Plan unknown keeps the last verified answer.
    tier = "unknown";
    expect(await s0.tick()).toBe("ok");
  });

  it("an org's box reads only the org's signed rights, never the personal plan (Business: every server)", async () => {
    const w = await world();
    let org: number | "unlimited" | null = null;
    const s3 = source(w, servers[3]!, () => bundle(10), { plan: () => "maker", orgBox: true, clusterServers: () => org });
    // The personal Pro Max plan doesn't count on an org box; unknown org rights wait.
    expect(await s3.tick()).toBe("needs-pro");
    org = "unlimited";
    expect(await s3.tick()).toBe("ok");
  });

  it("offline (owner, 2026-12-04): sending to the holder it has keeps going on the running rights; a new holder needs fresh ones", async () => {
    const w = await world();
    let fresh: number | "unlimited" | null = "unlimited";
    let running: number | "unlimited" | null = "unlimited";
    let cur = bundle(10);
    const s0 = source(w, servers[0]!, () => cur, { plan: () => "unknown", clusterServers: () => fresh, clusterServersRunning: () => running });
    expect(await s0.tick()).toBe("ok");
    const first = (await s0.status()).holder!;
    fresh = null;
    cur = bundle(11);
    w.t.now += 8 * DAY;
    expect(await s0.tick()).toBe("ok");
    expect((await s0.status()).sentArchiveId).toBe(cur.archiveId);
    // The holder goes away: moving to another one is a new peer and waits for a fresh document.
    w.live.delete(first);
    w.t.now += 8 * DAY;
    await s0.tick();
    expect((await s0.status()).holder).toBe(first);
    fresh = "unlimited";
    await s0.tick();
    expect((await s0.status()).holder).not.toBe(first);
    // Past runningUntil (no fresh, no running): nothing more is sent, the copies stay with their holder.
    fresh = null;
    running = null;
    expect(await s0.tick()).toBe("needs-pro");
  });

  it("rechecks the signed rights right before a send", async () => {
    const w = await world();
    let fresh: number | "unlimited" | null = "unlimited";
    const s0 = source(w, servers[0]!, () => {
      // The document runs out while the newest bundle is read.
      fresh = 0;
      return bundle(12);
    }, { plan: () => "unknown", clusterServers: () => fresh });
    expect(await s0.tick()).toBe("needs-pro");
    expect((await s0.status()).sentArchiveId).toBeNull();
  });

  it("refreshes a stale Free plan before attempting a cluster backup", async () => {
    const w = await world();
    let tier: PlanTier = "free";
    const s = source(w, servers[0]!, () => bundle(10), {
      plan: () => tier,
      refreshPlan: async () => { tier = "maker"; },
    });
    expect(await s.tick()).toBe("ok");
  });

  it("drops a copy whose source hasn't reached it for 90 days, and warns a source with no good copy", async () => {
    const w = await world();
    const src = source(w, servers[0]!, () => bundle(10));
    await src.tick();
    const holder = (await src.status()).holder!;
    w.t.now += 91 * DAY;
    expect(await w.holders.get(holder)!.sweep()).toBe(1);
    // A source whose holder is unreachable warns once after 15 days on the relay.
    const w2 = await world();
    const src2 = source(w2, servers[1]!, () => bundle(10));
    for (const s of servers) if (s !== servers[1]) w2.live.delete(s);
    w2.live.add(clusterHolders(servers[1]!, servers)[0]!);
    w2.holders.clear();
    expect(await src2.tick()).toBe("failing");
    w2.t.now += 16 * DAY;
    await src2.tick();
    expect(w2.notes.filter((n) => n.endsWith("server.cluster.stale")).length).toBe(1);
  });
});
