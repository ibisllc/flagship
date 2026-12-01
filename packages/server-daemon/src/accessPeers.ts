/**
 * Where an app's other servers are, for one list per app
 * (docs/service-access-gating.md, "One list per app").
 *
 * The account's servers and their liveness come from `.com`'s `/pods` (the
 * box's read token), their positions from the server order the box holds and
 * verified itself. Which of them run an app the box asks them directly (an
 * authenticated pull with this box's digest: 404 means the app isn't there),
 * so nothing about apps or members is asked of `.com`. The app's leader is the
 * first live server in the order that runs it (this box included); a server
 * that stops answering drops out at the next refresh, so the next one leads.
 */
import type { AccessPeers } from "./accessSync.js";
import type { ViewMember } from "./gossip/siblingView.js";

export interface PodView {
  serverDomain: string;
  identityPubKey: string;
  liveness?: string;
  revokedAt?: number | null;
}

export interface PodsPeersOptions {
  selfFqdn: string;
  /** The account's servers (`/pods` `pods`), or null when `.com` can't be reached. */
  fetchPods: () => Promise<PodView[] | null>;
  /** Position of a server (by STK) in the held server order, or null when unlisted. */
  rankOf: (stkHex: string) => number | null;
  /** The apps installed on this box. */
  apps: () => string[];
  /** Whether `peer` runs `serviceRef` (and answers right now). */
  probe: (peer: string, serviceRef: string) => Promise<boolean>;
  log?: (m: string) => void;
}

/** One other server and the apps it answered for at the last refresh. */
export interface PeerRunner {
  domain: string;
  stkHex: string;
  /** App refs (serviceIds) this server runs. */
  apps: string[];
}

export interface PodsPeers extends AccessPeers {
  /** The first live server in the owner's order, this one included. */
  firstLive(): string | null;
  /** The other live servers and which of this box's apps each runs, as of the last refresh. */
  peerRunners(): PeerRunner[];
  /** This box and the app's other live servers, in server order (feat/marketplace: the list picker). */
  inOrder(serviceRef: string): string[];
  servers(): string[];
  /** This box and every other live server of the account, in server order (cluster backup). */
  allInOrder(): string[];
  /** A live, unrevoked server's box key as `/pods` lists it (lowercase hex), null when it isn't one. */
  keyOf(domain: string): string | null;
  /** Ask every other live server which of `refs` it runs (apps not on this box too: a restore's preview). */
  probeAll(refs: readonly string[]): Promise<Map<string, string[]>>;
  /** Whether this box would lead an app the given servers run (it comes first in the server order). */
  wouldLead(runners: readonly string[]): boolean;
  /** Re-read the servers and ask each which of this box's apps it runs. */
  refresh(): Promise<void>;
  start(everyMs?: number): void;
  stop(): void;
}

/**
 * The other servers as gossip election members. Birth dates are unknown here, so
 * every member is compared at 0 and the server order decides (mergeSiblings).
 */
export function peerSiblings(
  runners: PeerRunner[],
  labelOf: (serviceRef: string) => string | undefined,
  rankOf: (stkHex: string) => number | null,
): ViewMember[] {
  return runners.map((r) => ({
    id: r.domain,
    domain: r.domain,
    stkHex: r.stkHex,
    birthDate: 0,
    orderRank: rankOf(r.stkHex),
    liveness: "live" as const,
    services: r.apps.map(labelOf).filter((x): x is string => !!x),
  }));
}

export function buildPodsPeers(opts: PodsPeersOptions): PodsPeers {
  const self = opts.selfFqdn.toLowerCase();
  let pods: PodView[] = [];
  /** serviceRef → other servers that run it, in server order */
  let runners = new Map<string, string[]>();
  let timer: ReturnType<typeof setInterval> | null = null;

  const rankOfDomain = (domain: string): number => {
    const p = domain === self ? pods.find((x) => x.serverDomain.toLowerCase() === self) : pods.find((x) => x.serverDomain.toLowerCase() === domain);
    const r = p ? opts.rankOf(p.identityPubKey.toLowerCase()) : null;
    return r ?? Number.MAX_SAFE_INTEGER;
  };
  const byOrder = (a: string, b: string) => rankOfDomain(a) - rankOfDomain(b) || a.localeCompare(b);

  async function refresh(): Promise<void> {
    const got = await opts.fetchPods().catch(() => null);
    if (got) pods = got.filter((p) => !p.revokedAt);
    const others = pods
      .map((p) => p.serverDomain.toLowerCase())
      .filter((d) => d !== self && pods.find((p) => p.serverDomain.toLowerCase() === d)?.liveness !== "never");
    const next = new Map<string, string[]>();
    for (const ref of opts.apps()) {
      const answers = await Promise.all(others.map(async (d) => ((await opts.probe(d, ref).catch(() => false)) ? d : null)));
      next.set(ref, answers.filter((d): d is string => d !== null).sort(byOrder));
    }
    runners = next;
  }

  return {
    leaderFor(ref) {
      const list = [self, ...(runners.get(ref) ?? [])].sort(byOrder);
      return list[0] ?? null;
    },
    firstLive() {
      const live = pods.filter((p) => p.serverDomain.toLowerCase() !== self && p.liveness !== "never").map((p) => p.serverDomain.toLowerCase());
      return [self, ...live].sort(byOrder)[0] ?? null;
    },
    peerRunners() {
      const byDomain = new Map<string, PeerRunner>();
      for (const [ref, domains] of runners) {
        for (const d of domains) {
          const pod = pods.find((p) => p.serverDomain.toLowerCase() === d);
          if (!pod) continue;
          const r = byDomain.get(d) ?? { domain: d, stkHex: pod.identityPubKey.toLowerCase(), apps: [] };
          r.apps.push(ref);
          byDomain.set(d, r);
        }
      }
      return [...byDomain.values()];
    },
    runners(ref) {
      return [...(runners.get(ref) ?? [])];
    },
    inOrder(ref) {
      return [self, ...(runners.get(ref) ?? [])].sort(byOrder);
    },
    servers() {
      return pods
        .map((p) => p.serverDomain.toLowerCase())
        .filter((d) => d !== self && pods.find((p) => p.serverDomain.toLowerCase() === d)?.liveness !== "never");
    },
    allInOrder() {
      return [self, ...this.servers()].sort(byOrder);
    },
    keyOf(domain) {
      const d = domain.toLowerCase();
      const p = pods.find((x) => x.serverDomain.toLowerCase() === d);
      return p && p.liveness !== "never" && /^[0-9a-f]{64}$/i.test(p.identityPubKey) ? p.identityPubKey.toLowerCase() : null;
    },
    async probeAll(refs) {
      const others = pods
        .map((p) => p.serverDomain.toLowerCase())
        .filter((d) => d !== self && pods.find((p) => p.serverDomain.toLowerCase() === d)?.liveness !== "never");
      const out = new Map<string, string[]>();
      for (const ref of refs) {
        const answers = await Promise.all(others.map(async (d) => ((await opts.probe(d, ref).catch(() => false)) ? d : null)));
        const ds = answers.filter((d): d is string => d !== null).sort(byOrder);
        if (ds.length > 0) out.set(ref, ds);
      }
      return out;
    },
    wouldLead(runnersOfApp) {
      return [self, ...runnersOfApp].sort(byOrder)[0] === self;
    },
    refresh,
    start(everyMs = 30_000) {
      if (timer) return;
      void refresh().catch(() => {});
      timer = setInterval(() => void refresh().catch((e) => opts.log?.(`[access-peers] ${String(e)}`)), everyMs);
      if (typeof timer.unref === "function") timer.unref();
    },
    stop() {
      if (timer) clearInterval(timer);
      timer = null;
    },
  };
}
