/**
 * #21 — phone-signed pod inventory + daemon cert reconciliation.
 *
 * Replaces the originally-planned external CT-log monitoring with a
 * direct phone-signed API. Daemons report their cert state at every
 * tunnel HELLO (via POST /api/daemon-status); webapp/phone fetch a
 * consolidated inventory (via GET /api/users/:u/pods) and reconcile.
 *
 * Threat model: any subdomain registered under .com that isn't backed
 * by a daemon currently reporting is a "ghost pod" — flag in the UI.
 * Any pod whose reported cert SHA256 differs from what the user
 * expected is a cert-change alarm. Both are local-to-the-user
 * derivations; no external CT log subscription required.
 *
 *   GET  /api/users/<username>/pods
 *     Returns { pods: [...] }. Public read of routing/server state +
 *     the joined daemon_status row. Per the no-KYC tenet: contains
 *     only pubkeys + canonical domains, never identities.
 *
 *   POST /api/daemon-status
 *     Daemon-identity-signed. Updates the daemon_status row for
 *     this server.
 */

import type { BoxProxyAlert, BoxProxyLaneStorage, RightsPolicyStorage } from "@flagship/storage";
import { proxyAlertsByServer } from "./boxProxyLane.js";
import {
  canonicalDaemonStatusReport,
  strictInForce,
  verifyDaemonStatusReportFast,
  verifyBoxTrustStatusReportFast,
  type BoxTrustStatusReport,
  type DaemonStatusReport,
} from "@flagship/protocol";
import { sha256 } from "@noble/hashes/sha256";
import type {
  DaemonStatusStorage,
  DemoUsersStorage,
  ServerHealthStorage,
  ServerStorage,
  RoutingStorage,
  AuthCodeStorage,
  ProvisionStatusStorage,
  SecretMailboxStorage,
  SecretMailboxPurpose,
  ServerOrderStorage,
  TierStorage,
  UsernameStorage,
  PqTrustStorage,
} from "@flagship/storage";
import { HEX64, HEX128, bytesToHex, hexToBytes } from "./hex.js";
import { healthForPods, type BoxHealthReport } from "./serverHealth.js";
import { readServerOrder, type ServerOrderWire } from "./serverOrder.js";
import { parseBoxLevel, updateRequiredFor, type UpdateRequiredView } from "./boxUpdateRequired.js";
import { gateBoxMessage, installationPolicy, verifiedStoredStkBinding } from "./pqKeyBindings.js";
import { effectiveTierOf } from "./meter.js";
import { activeRightsPolicy } from "./rightsPolicy.js";
import {
  forbidden,
  malformed,
  ok,
  type HandlerResponseWithHeaders,
} from "./types.js";

export interface PodInventoryDeps {
  /** The box's newest verified head receipt on the heartbeat (`consumeBoxHeadReceipt`, bound by the route). */
  headReceipt?: (reg: { serverDomain: string; username: string }, receipt: unknown) => Promise<unknown>;
  /** keyd's disk-keyslot report on the heartbeat (luksKeys.ts `handleDiskKeyslotReport`, bound by the route). */
  diskKeyslot?: (reg: { serverDomain: string; username: string }, report: unknown) => Promise<unknown>;
  /** The feature-rights policy: its active revision rides back on the heartbeat as a hint to fetch fresh rights. */
  rights?: RightsPolicyStorage;
  /** The outbound proxy's fallback lane: `proxyAlert` per server (docs/outbound-proxy.md "Failure handling"). */
  boxProxyLane?: BoxProxyLaneStorage;
  daemonStatus: DaemonStatusStorage;
  /** Latest box-signed health report per server (serverHealth.ts). */
  serverHealth?: ServerHealthStorage;
  servers: ServerStorage;
  routing: RoutingStorage;
  /** #56 — outstanding (active, unexpired) install orders, surfaced in the
   *  same UNAUTHENTICATED list so a just-created, not-yet-registered server
   *  no longer rides the fragile biometric-IRK `outstanding-orders` path. */
  authCodes?: AuthCodeStorage;
  /** Latest provisioning phase per order (joined by serial). Each lookup is
   *  individually guarded so a `provision_status` failure can never empty or
   *  500 the authoritative list. */
  provisionStatus?: ProvisionStatusStorage;
  /** The phone-as-unlock-endpoint mailbox. Used ONLY to derive the cheap,
   *  unauthenticated `pendingRequests` digest (the typed list of approvals a
   *  box has live) so a locked/awaiting box isn't misclassified "never came
   *  online" — the Box Request Inbox detection tier. */
  secretMailbox?: SecretMailboxStorage;
  /**
   * Account-deletion / name-reclaim (migration 0058) — when wired,
   * `handlePostDaemonStatus` coarsely bumps `usernames.last_active` for the
   * owning account after a VERIFIED heartbeat (a live box is the strongest
   * "account in use" signal for the reclaim tool). Coarse: only when the
   * stored value is older than ~1 day, so the 5-minutely heartbeat doesn't
   * hot-write the row. Optional + best-effort: a bump failure never blocks the
   * heartbeat. NOT consulted on the unauthenticated GET /pods read (that's any
   * knower-of-a-username and must not keep a name "active").
   */
  usernames?: UsernameStorage;
  /** The owner's server order (docs/server-order.md): relayed on `/pods` and
   *  in the daemon-status reply; the apps and boxes verify it themselves. */
  serverOrders?: ServerOrderStorage;
  /** What the box would find if it polled `.com` now (boxDoorbell.ts); rides the
   *  heartbeat reply so the box can skip polls that would come back empty. A
   *  failure to compute it leaves it out of the reply and the box polls as it
   *  always did. */
  doorbell?: (server: { serverDomain: string; username: string; identityPubKeyHex: string }) => Promise<unknown>;
  /** The box's serving records (docs/architecture-v2/serving-wiring.md §1): `{regGen, policy?, leases[],
   *  delegations[]}`, verified by the box itself. A failure leaves it out of the reply. */
  serving?: (server: { serverDomain: string; username: string; identityPubKeyHex: string }) => Promise<unknown>;
  /** Architecture v2: the installation policy and the STK's hybrid binding, so the report goes
   *  through the critical-signature gate (pqKeyBindings.ts). Absent: classical check only. */
  pqTrust?: PqTrustStorage;
  /** Demo accounts get no `updateRequired`: Flagship updates their boxes itself (boxUpdateRequired.ts). Absent:
   *  every account is treated as real. */
  demoUsers?: DemoUsersStorage;
  /** The account's plan, returned in the daemon-status reply so a box can
   *  refuse Pro-only owner orders (docs/outbound-proxy.md "Pro only"). */
  tiers?: TierStorage;
  now?: () => number;
}

/** Coarse last_active bump cadence: at most once per day. */
const LAST_ACTIVE_BUMP_MIN_INTERVAL_MS = 24 * 60 * 60 * 1000;

/**
 * How long a real daemon heartbeat remains fresh. The daemon posts at ~5 min
 * cadence; 3× that tolerates 2 missed beats before declaring unreachable.
 * A box bridged from provision-status (static timestamp, never refreshed) is
 * NOT subject to this window — see `bridgedLastReported` below.
 */
export const FRESHNESS_WINDOW_MS = 15 * 60 * 1000;

/**
 * Classify a pod's liveness based on its daemon-status heartbeat.
 *
 *   "live"        — real heartbeat received within FRESHNESS_WINDOW_MS.
 *   "unreachable" — had a real heartbeat but it's now stale.
 *   "never"       — registered but never sent a real heartbeat (including
 *                   boxes whose only `lastReported` came from the provision-
 *                   status bridge — a one-time static timestamp that would
 *                   wrongly flip to "unreachable" after 15 min otherwise).
 */
function computeLiveness(
  realLastReported: number | null,
  now: number,
): { liveness: "live" | "unreachable" | "never"; lastSeenMsAgo: number | null } {
  if (realLastReported === null) {
    return { liveness: "never", lastSeenMsAgo: null };
  }
  const age = now - realLastReported;
  if (age < FRESHNESS_WINDOW_MS) {
    return { liveness: "live", lastSeenMsAgo: age };
  }
  return { liveness: "unreachable", lastSeenMsAgo: age };
}

/**
 * Deterministic opaque reference for an install order, safe for the
 * UNAUTHENTICATED `/pods` list. The auth-code `serial` is a capability
 * (anyone who knows username+serial can POST fake provision phases to
 * `/api/order/<serial>/status` + `/api/install-events/<serial>`), so the
 * raw serial must never ride an unauthenticated response. A client that
 * minted the order knows the real serial and computes the same ref locally
 * to reconcile; deep-progress polling keeps using the LOCALLY-stored serial.
 */
export function orderRefForSerial(serial: string): string {
  return bytesToHex(
    sha256(new TextEncoder().encode(`flagship/order-ref/v1|${serial}`)),
  );
}

/**
 * One un-answered box→owner approval request, for the cheap UNAUTHENTICATED
 * `/pods` digest that drives the Box Request Inbox (docs/box-request-inbox.md).
 * This is the detection tier only: `type` is the secret-request purpose; the
 * full signed request + deviceInfo is fetched over the authenticated
 * `/api/secret-requests` path when the owner taps to satisfy it.
 */
export interface PendingRequestSummary {
  /** requestNonceHex — the box's reply is keyed by (serverDomain, this). */
  id: string;
  /** Secret-request purpose: "unlock-key" | "entitlement" | …future types. */
  type: SecretMailboxPurpose;
  /** issuedAt from the signed SecretRequest (ms). */
  issuedAt: number;
  /** Row TTL (ms). */
  expiresAt: number;
}

/** A still-in-flight install order, shaped for the merged `/pods` list. */
export interface PendingPodEntry {
  /** `hex(sha256("flagship/order-ref/v1|" + serial))` — opaque order ref.
   *  NEVER the raw auth-code serial (that's a provision-status write
   *  capability and this list is unauthenticated). */
  orderRef: string;
  serverName: string;
  /** `<serverName>.<username>.flagship.services` — the reserved FQDN, identical
   *  whether or not the box has registered yet. */
  fqdn: string;
  /** Latest reported provisioning phase, or null on any lookup failure / when
   *  no provision-status storage is wired. */
  phase: string | null;
  createdAt: number;
  state: "pending";
}

/** A registered, online pod, shaped for the merged `/pods` list. */
export interface OnlinePodEntry {
  serverDomain: string;
  identityPubKey: string;
  registeredAt: number;
  revokedAt: number | null;
  /** Why it was revoked. Clients list a revoked server (with Un-revoke) only
   *  for lost / stolen / decommissioned; any other reason means it's gone. */
  revocationReason: string | null;
  routingTarget: string | null;
  lastReported: number | null;
  /** Server-side liveness classification from the daemon-status heartbeat
   *  cadence (multi-pod work); set alongside `lastReported` in the builder. */
  liveness: "live" | "unreachable" | "never";
  lastSeenMsAgo: number | null;
  currentCert: { sha256: string | null; validUntil: number | null; issuer: string | null } | null;
  signedStatus: { report: unknown; signatureHex: string } | null;
  /**
   * PER-BOX relay-trust verdict — the box's separately-signed
   * `flagship/box-trust-status/v1` envelope, relayed verbatim so a client
   * re-verifies it under the locally-derived STK. Null when the box reports no
   * trust status (old daemon / never evaluated). Clients aggregate warnings by
   * `report.failingCertHash` ACROSS all a user's pods: one sliver line + one
   * biometric override per DISTINCT faulty authority, not one per box.
   */
  trustStatus: { report: unknown; signatureHex: string } | null;
  appsServed: string[];
  /**
   * The service slugs this box currently LEADS (Phase 6 Part 3) — sourced from the
   * UNSIGNED `leadsServices` the daemon-status heartbeat carries inside the relayed
   * report. Additive + tolerant of absence: an empty array when the box doesn't
   * report leads (old daemon / no gossip / no CGK). Clients badge "lead" from this.
   */
  leadsServices: string[];
  /**
   * `issuedAt` of the server order the box last reported ranking by (its
   * acknowledgement, docs/server-order.md). UNSIGNED and advisory like
   * `leadsServices`; absent when the box never reported one.
   */
  orderIssuedAt?: number;
  /**
   * The box was created to restore a backup and is waiting for it (or
   * restoring it): Home says "Waiting for its backup". UNSIGNED and advisory
   * like `leadsServices`; absent once the backup is in.
   */
  awaitingBackup?: AwaitingBackupView;
  /**
   * The box's UMK migration (pq-suites.md §33.3-§33.4, P27): its journal's step and the disk's exposure. UNSIGNED and
   * advisory like `leadsServices` (the box's journal is the truth; this is the apps' progress view and the `exposed`
   * label); absent when the box runs none.
   */
  umkMigration?: UmkMigrationView;
  /** The box says its outbound proxy fails (`failing`: it keeps trying; `fallback`: it went direct, as the owner
   *  allowed). UNSIGNED; absent while the proxy works or none is set. */
  proxyAlert?: { state: "failing" | "fallback"; code: string; since: number };
  /** Latest box-signed health report (memory, OOM kills, daemon restarts,
   *  tunnel, disk), or absent when the box never sent one. */
  health?: BoxHealthReport & { receivedAt: number };
  /** The box runs a release this `.com` no longer fully serves (a 0.2 box under 0.3): the apps tell the owner to
   *  update it (boxUpdateRequired.ts). Absent when it needs none, for demo accounts and before a heartbeat. */
  updateRequired?: UpdateRequiredView;
  pendingRequests: PendingRequestSummary[];
  state: "online";
}

export interface AwaitingBackupView {
  archiveId: string;
  state: "waiting" | "restoring";
}

export interface UmkMigrationView {
  migrationId: string;
  toEpoch: number;
  step: string;
  compromise: boolean;
  reencrypt: "requested" | "declined" | "not-needed";
  exposure: "exposed" | "rekeying" | "clear";
  /** keyd's keyslot generation the journal last recorded. */
  keyslotGen: number;
  /** Kept archives whose `account` wrap is not yet rewrapped. */
  archivesPending: number;
}

const MIGRATION_STEP_NAMES = new Set([
  "staged", "delivered", "state-advanced", "slot-staged", "slot-verified", "backup-sealed", "backup-verified",
  "wraps-committed", "old-slot-retired", "reencrypt-running", "done",
]);

/** The heartbeat's `umkMigration`, or null when absent or malformed. */
export function parseUmkMigrationView(v: unknown): UmkMigrationView | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (typeof o.migrationId !== "string" || !/^[0-9a-f]{32}$/.test(o.migrationId)) return null;
  if (!Number.isSafeInteger(o.toEpoch) || (o.toEpoch as number) < 2 || typeof o.step !== "string" || !MIGRATION_STEP_NAMES.has(o.step)) return null;
  if (typeof o.compromise !== "boolean" || !["requested", "declined", "not-needed"].includes(o.reencrypt as string)) return null;
  if (!["exposed", "rekeying", "clear"].includes(o.exposure as string)) return null;
  if (!Number.isSafeInteger(o.keyslotGen) || (o.keyslotGen as number) < 1 || !Number.isSafeInteger(o.archivesPending) || (o.archivesPending as number) < 0) return null;
  return {
    migrationId: o.migrationId, toEpoch: o.toEpoch as number, step: o.step, compromise: o.compromise,
    reencrypt: o.reencrypt as UmkMigrationView["reencrypt"], exposure: o.exposure as UmkMigrationView["exposure"],
    keyslotGen: o.keyslotGen as number, archivesPending: o.archivesPending as number,
  };
}

/** The heartbeat's `awaitingBackup`, or null when absent or malformed. */
export function parseAwaitingBackup(v: unknown): AwaitingBackupView | null {
  if (typeof v !== "object" || v === null) return null;
  const { archiveId, state } = v as { archiveId?: unknown; state?: unknown };
  if (typeof archiveId !== "string" || !/^[0-9a-f]{32}$/.test(archiveId)) return null;
  if (state !== "waiting" && state !== "restoring") return null;
  return { archiveId, state };
}

/** The full pod-inventory projection (the `/pods` payload, sans HTTP wrapper). */
export interface PodInventory {
  username: string;
  pods: OnlinePodEntry[];
  pending: PendingPodEntry[];
  /** The owner's signed server order, or null when none (docs/server-order.md). */
  serverOrder: ServerOrderWire | null;
  /** The account's key epoch (account master-key rotation); present when the usernames store is wired. */
  keyEpoch?: number;
  fetchedAt: number;
}

/**
 * Build the consolidated pod inventory for a user. This is the SINGLE source
 * of the `/pods` payload — both `handleGetUserPods` (the unauthenticated GET)
 * and `handleUserStream` (the long-poll) call it, so they never drift. Cheap
 * to re-call in a loop: a handful of indexed storage reads, no external I/O.
 */
const UNREVOKABLE_REASONS: ReadonlySet<string> = new Set(["lost", "stolen", "decommissioned"]);

export async function buildPodInventory(
  deps: PodInventoryDeps,
  username: string,
  opts: { light?: boolean } = {},
): Promise<PodInventory> {
  // `light` is for change detection only (the held /stream): it leaves out what
  // the stream cursor does not look at (routing, health, the parsed signed
  // report), so each check is one round trip and almost no parsing.
  const light = opts.light === true;
  // Every read that does not depend on another starts together, so the storage
  // layer can send them as one round trip (a D1 call costs the Free plan's 10 ms
  // CPU budget about half a millisecond). Guarded ones keep their own catch.
  const now = (deps.now ?? (() => Date.now()))();
  const mailboxP: Promise<Awaited<ReturnType<SecretMailboxStorage["listPendingForUser"]>> | null> =
    deps.secretMailbox
      ? deps.secretMailbox.listPendingForUser(username, now).catch(() => null)
      : Promise.resolve(null);
  const outstandingP: Promise<Awaited<ReturnType<AuthCodeStorage["listOutstandingByUsername"]>> | null> =
    deps.authCodes
      ? deps.authCodes.listOutstandingByUsername(username, now).catch(() => null)
      : Promise.resolve(null);
  const serverOrderP: Promise<ServerOrderWire | null> = deps.serverOrders
    ? readServerOrder(deps.serverOrders, username).catch(() => null)
    : Promise.resolve(null);
  const demoP: Promise<boolean> =
    deps.demoUsers && !light
      ? deps.demoUsers.get(username).then((d) => d !== undefined, () => false)
      : Promise.resolve(false);
  const proxyAlertsP: Promise<Map<string, BoxProxyAlert>> =
    deps.boxProxyLane && !light ? proxyAlertsByServer(deps.boxProxyLane, username) : Promise.resolve(new Map());
  const keyEpochP: Promise<number | null> = deps.usernames
    ? deps.usernames.get(username).then((u) => u?.keyEpoch ?? 0, () => null)
    : Promise.resolve(null);
  const [allServers, statuses, pendingReqs, outstanding, serverOrder, demo, proxyAlerts, keyEpoch] = await Promise.all([
    deps.servers.listForUser(username),
    deps.daemonStatus.listForUser(username),
    mailboxP,
    outstandingP,
    serverOrderP,
    demoP,
    proxyAlertsP,
    keyEpochP,
  ]);
  // A revoked server stays listed only while the owner can un-revoke it
  // (lost / stolen / decommissioned). A deleted one (released by its owner,
  // moved, deleted with the account) is gone for good, so it isn't listed.
  const servers = allServers.filter(
    (s) => !s.revokedAt || UNREVOKABLE_REASONS.has(s.revocationReason ?? ""),
  );
  const statusByDomain = new Map<string, (typeof statuses)[number]>();
  for (const s of statuses) {
    statusByDomain.set(s.serverDomain.toLowerCase(), s);
  }

  // Cheap, non-biometric digest of "what is each box asking its owner to
  // approve right now?" — the detection tier of the Box Request Inbox
  // (docs/box-request-inbox.md). A locked/awaiting box can't reach its daemon
  // BFF (disk sealed) and won't POST a daemon-status heartbeat, so without this
  // it falls through to "never came online" past the grace window — and the
  // phone's only other signal (the IRK-signed mailbox read) is biometric and
  // can't poll. Reading the mailbox here needs no auth: listPendingForUser
  // returns ONLY un-consumed, un-expired, un-answered REQUEST lanes (deposit
  // lanes are answered-by-construction and never surface), so this set is
  // exactly the inbox. Guarded so a failure never drops or fails the list.
  const pendingByDomain = new Map<string, PendingRequestSummary[]>();
  for (const r of pendingReqs ?? []) {
    const key = r.serverDomain.toLowerCase();
    const list = pendingByDomain.get(key) ?? [];
    list.push({
      id: r.requestNonceHex,
      type: r.purpose,
      issuedAt: r.requestIssuedAt,
      expiresAt: r.expiresAt,
    });
    pendingByDomain.set(key, list);
  }

  const phasesP = (async (): Promise<Map<string, string | null>> => {
    const phases = new Map<string, string | null>();
    const provisionStatus = deps.provisionStatus;
    if (!outstanding || !provisionStatus) return phases;
    await Promise.all(
      outstanding.map(async (c) => {
        try {
          phases.set(c.serial, (await provisionStatus.getProvisionStatus(c.serial))?.phase ?? null);
        } catch {
          phases.set(c.serial, null);
        }
      }),
    );
    return phases;
  })();

  const podsP: Promise<OnlinePodEntry[]> = Promise.all(
    servers.map(async (s): Promise<OnlinePodEntry> => {
      const status = statusByDomain.get(s.serverDomain.toLowerCase());
      // Routing, health and (without a heartbeat) the provision-status bridge
      // are independent reads: start them together.
      const routingP = light ? Promise.resolve(null) : deps.routing.get(s.serverDomain);
      const healthP: Promise<(BoxHealthReport & { receivedAt: number }) | undefined> = deps.serverHealth && !light
        ? healthForPods(deps.serverHealth, s.serverDomain).catch(() => undefined)
        : Promise.resolve(undefined);
      const bridgeP: Promise<number | null> =
        !status && deps.authCodes && deps.provisionStatus
          ? (async () => {
              try {
                const code = await deps.authCodes!.latestByServerDomain(s.serverDomain);
                if (code) {
                  const ps = await deps.provisionStatus!.getProvisionStatus(code.serial);
                  if (ps?.phase === "live") return ps.updatedAt ?? now;
                }
              } catch {
                /* enrichment failure must never drop the server */
              }
              return null;
            })()
          : Promise.resolve(null);
      const [routing, health, bridged] = await Promise.all([routingP, healthP, bridgeP]);
      const pendingRequests = pendingByDomain.get(s.serverDomain.toLowerCase()) ?? [];
      let appsServed: string[] = [];
      if (status?.servicesServedJson) {
        try {
          const parsed = JSON.parse(status.servicesServedJson);
          if (Array.isArray(parsed)) {
            appsServed = parsed.filter((x): x is string => typeof x === "string");
          }
        } catch {
          /* corrupt row — treat as empty */
        }
      }
      // #56 liveness bridge — a genuinely-live, serving box does NOT populate
      // daemon_status (the daemon never POSTs the daemon-status report), so a
      // registered server whose install order reached phase "live" would
      // otherwise be wrongly shown as "never came online" (lastReported null).
      // When there's no daemon_status row, fall back to the provision-status
      // signal: join domain → latest auth-code serial (used-inclusive, since a
      // registered server's code is `used`) → provision_status(serial).phase;
      // if "live", treat the box as having come online by setting lastReported
      // to the provision-status updatedAt. Every lookup is guarded so a failure
      // NEVER drops a server or fails the list. Only runs when daemon_status is
      // absent — adds up to 2 extra queries per daemon_status-less server
      // (fine for small N; remove once daemons POST real heartbeats).
      // `realLastReported` is the heartbeat timestamp from an actual STK-signed
      // daemon-status POST — the only value that should be subject to the
      // FRESHNESS_WINDOW liveness check. The provision-status bridge below sets
      // `lastReported` for wire compat but is flagged separately so the liveness
      // classifier can treat bridged boxes as "never" (awaiting first heartbeat)
      // rather than wrongly flipping them to "unreachable" after 15 min.
      let lastReported = status?.lastReported ?? null;
      let realLastReported: number | null = status?.lastReported ?? null;
      if (bridged !== null) lastReported = bridged;
      // Cert-fingerprint pinning (A′ phase 4a) — relay the VERBATIM
      // STK-signed report + signature so a client that derived the box STK
      // locally re-verifies the fingerprint end-to-end (a rogue .com can
      // drop it but not forge it). Parse is guarded: a corrupt row degrades
      // to null, never fails the list.
      let signedStatus: { report: unknown; signatureHex: string } | null = null;
      // Phase 6 Part 3 — the per-pod "services I lead" set, relayed from the UNSIGNED
      // `leadsServices` the daemon stashed inside the report JSON. Parsed alongside
      // signedStatus; absent/corrupt → empty (additive, never fails the list).
      let leadsServices: string[] = [];
      let orderIssuedAt: number | undefined;
      let awaitingBackup: AwaitingBackupView | null = null;
      let umkMigration: UmkMigrationView | null = null;
      // PER-BOX relay-trust verdict — the separately-signed box-trust-status
      // sibling the daemon stashed inside the report JSON. Relayed verbatim as
      // `trustStatus` ({ report, signatureHex }) so a client re-verifies the
      // box's own verdict under the locally-derived STK; a client then
      // aggregates warnings by `failingCertHash` ACROSS all a user's pods (one
      // sliver line + one override per DISTINCT faulty authority, not per box).
      let trustStatus: { report: unknown; signatureHex: string } | null = null;
      let storedReport: Record<string, unknown> | null = null;
      if (!light && status?.reportJson && status.signatureHex) {
        try {
          const parsedReport = JSON.parse(status.reportJson) as unknown;
          if (parsedReport && typeof parsedReport === "object" && !Array.isArray(parsedReport)) {
            storedReport = parsedReport as Record<string, unknown>;
          }
          signedStatus = {
            report: parsedReport,
            signatureHex: status.signatureHex,
          };
          const ls = (parsedReport as { leadsServices?: unknown })?.leadsServices;
          if (Array.isArray(ls)) {
            leadsServices = ls.filter((x): x is string => typeof x === "string");
          }
          const oi = (parsedReport as { orderIssuedAt?: unknown })?.orderIssuedAt;
          if (typeof oi === "number" && Number.isSafeInteger(oi) && oi >= 0) orderIssuedAt = oi;
          awaitingBackup = parseAwaitingBackup((parsedReport as { awaitingBackup?: unknown })?.awaitingBackup);
          umkMigration = parseUmkMigrationView((parsedReport as { umkMigration?: unknown })?.umkMigration);
          const rawTs = (
            parsedReport as {
              trustStatus?: { report?: unknown; signatureHex?: unknown };
            }
          )?.trustStatus;
          if (
            rawTs &&
            typeof rawTs === "object" &&
            rawTs.report &&
            typeof rawTs.signatureHex === "string"
          ) {
            trustStatus = {
              report: rawTs.report,
              signatureHex: rawTs.signatureHex,
            };
          }
        } catch {
          signedStatus = null;
          trustStatus = null;
        }
      }
      const { liveness, lastSeenMsAgo } = computeLiveness(realLastReported, now);
      const updateRequired = updateRequiredFor({
        storedReport,
        certValidUntil: status?.certValidUntil ?? null,
        revoked: Boolean(s.revokedAt),
        demo,
      });
      return {
        ...(health ? { health } : {}),
        serverDomain: s.serverDomain,
        identityPubKey: s.identityPubKeyHex,
        registeredAt: s.registeredAt,
        revokedAt: s.revokedAt ?? null,
        revocationReason: s.revokedAt ? (s.revocationReason ?? null) : null,
        routingTarget: routing?.currentTargetHex ?? null,
        lastReported,
        // Computed server-side from daemon-status heartbeat cadence (~5 min).
        // Distinguishes a real heartbeat (subject to FRESHNESS_WINDOW_MS) from a
        // provision-bridge timestamp (classified "never" regardless of age).
        liveness,
        lastSeenMsAgo,
        currentCert: status
          ? {
              sha256: status.certSha256,
              validUntil: status.certValidUntil,
              issuer: status.certIssuer,
            }
          : null,
        signedStatus,
        trustStatus,
        appsServed,
        leadsServices,
        ...(orderIssuedAt !== undefined ? { orderIssuedAt } : {}),
        ...(awaitingBackup ? { awaitingBackup } : {}),
        ...(umkMigration ? { umkMigration } : {}),
        ...(updateRequired ? { updateRequired } : {}),
        ...(() => {
          const a = proxyAlerts.get(s.serverDomain.toLowerCase());
          return a ? { proxyAlert: { state: a.state, code: a.code, since: a.since } } : {};
        })(),
        // The Box Request Inbox digest for this pod (docs/box-request-inbox.md):
        // the typed list of approvals this box is currently asking its owner
        // for. The generic client inbox is the flatMap of this across pods.
        // Every surface (webapp + iOS + Android) reads `pendingRequests`; the
        // old compat booleans (`awaitingUnlock` / `awaitingEntitlement`, a
        // `some(r.type === …)` projection of this) were dropped once all
        // surfaces cut over — a new request type is now one more entry here,
        // no boolean to add.
        pendingRequests,
        // #56 — registered servers are always online; lets the unified client
        // reconciler key on `state` without a second authenticated fetch.
        state: "online" as const,
      };
    }),
  );

  const [pods, phasesBySerial] = await Promise.all([podsP, phasesP]);

  // Deterministic oldest-first order so /pods is stable across fetches.
  // The storage listForUser has no guaranteed order (D1 query lacks ORDER BY);
  // sort here rather than changing the storage layer so this stays within scope.
  pods.sort((a, b) => a.registeredAt - b.registeredAt);

  // #56 — outstanding install orders, merged into the same unauthenticated
  // list. The per-order phase enrichment is individually try/catch-guarded:
  // a provision_status failure yields `phase: null` and NEVER drops the order
  // or fails the whole list (this list is the phone's authoritative reconciler
  // source — it must not be silently emptied by an enrichment hiccup).
  const pending: PendingPodEntry[] = (outstanding ?? []).map((c) => ({
    orderRef: orderRefForSerial(c.serial),
    serverName: c.serverName,
    fqdn: c.serverDomain,
    phase: phasesBySerial.get(c.serial) ?? null,
    createdAt: c.recordedAt,
    state: "pending" as const,
  }));
  // Newest first — the phone surfaces the freshest in-flight install on top.
  pending.sort((a, b) => b.createdAt - a.createdAt);

  return { username, pods, pending, serverOrder, ...(keyEpoch !== null ? { keyEpoch } : {}), fetchedAt: now };
}

export async function handleGetUserPods(
  deps: PodInventoryDeps,
  username: string,
): Promise<HandlerResponseWithHeaders> {
  return ok(await buildPodInventory(deps, username));
}

interface DaemonStatusBody {
  request?: {
    serverDomain?: string;
    certSha256?: string | null;
    certValidUntil?: number | null;
    certIssuer?: string | null;
    appsServed?: string[];
    nonce?: string;
    issuedAt?: number;
  };
  signature?: string;
  /** Architecture v2: `{ suite: "hybrid-ed25519-mldsa65/v1", signature }`, the STK's hybrid
   *  signature over the same canonical bytes. Present means it must verify. */
  pqSignature?: unknown;
  /**
   * UNSIGNED advisory field (Phase 6 Part 3) — the service slugs this box currently
   * LEADS. NOT part of the canonical daemon-status bytes (the pinned vector + native
   * mirrors stay byte-identical), so it can't be verified; `.com` stores it inside
   * the relayed reportJson and surfaces it on /pods as `leadsServices` for display.
   * Tolerant of absence: an old daemon omits it ⇒ no leads relayed.
   */
  leadsServices?: string[];
  /** UNSIGNED advisory: the slugs of every app this box runs (led or not). */
  runsServices?: string[];
  /** UNSIGNED advisory: `issuedAt` of the server order the box ranks by. */
  orderIssuedAt?: number;
  /** UNSIGNED advisory: the box waits for (or is restoring) its backup. */
  awaitingBackup?: unknown;
  /** UNSIGNED advisory: the box's UMK migration step and disk exposure (§33.3-§33.4). */
  umkMigration?: unknown;
  /** UNSIGNED: the box's compatibility level (protocol `BOX_LEVEL`); a 0.2 box sends none (boxUpdateRequired.ts). */
  boxLevel?: unknown;
  /**
   * SIBLING signed envelope — the box's PER-BOX relay-trust verdict
   * (`flagship/box-trust-status/v1`). Signed independently of the daemon-status
   * report with the SAME STK. `.com` verifies + stashes it verbatim inside the
   * relayed reportJson and surfaces it on /pods as `trustStatus` so a client
   * re-verifies the box's own "this server appears unauthorized" verdict under
   * the locally-derived STK. Tolerant of absence: an old daemon omits it.
   */
  trustStatus?: { report: BoxTrustStatusReport; signatureHex: string };
  /** SIBLING signed report: keyd's `flagship/disk-keyslot/v1` (pq-suites.md §31.2 R2), verified by `deps.diskKeyslot`. */
  diskKeyslot?: unknown;
  /** UNSIGNED by the box: the newest head receipt it verified (§26.7.2), signed by `.com`'s receipt key. */
  headReceipt?: unknown;
}

/**
 * Daemon reports its cert state. The signature is over the canonical
 * daemon-status bytes (@flagship/protocol `canonicalDaemonStatusReport`),
 * using the pod's identity (STK) pubkey registered at /api/server/register.
 *
 * Cert-fingerprint pinning (A′ phase 4a): besides the parsed fields, the
 * VERBATIM signed tuple + signature are persisted so /pods can relay the
 * raw report for client-side re-verification under the locally-derived STK
 * — .com relays the fingerprint but cannot forge it.
 */
export async function handlePostDaemonStatus(
  deps: PodInventoryDeps,
  body: DaemonStatusBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const r = body?.request;
  if (
    !r ||
    typeof r.serverDomain !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof r.nonce !== "string" ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed body");
  }
  if (r.certSha256 !== null && r.certSha256 !== undefined &&
      (typeof r.certSha256 !== "string" || !HEX64.test(r.certSha256))) {
    return malformed("certSha256 must be 32-byte hex");
  }
  if (r.certValidUntil !== null && r.certValidUntil !== undefined &&
      typeof r.certValidUntil !== "number") {
    return malformed("certValidUntil must be a number");
  }
  if (r.certIssuer !== null && r.certIssuer !== undefined &&
      typeof r.certIssuer !== "string") {
    return malformed("certIssuer must be a string");
  }
  if (r.appsServed !== undefined &&
      (!Array.isArray(r.appsServed) ||
        r.appsServed.some((x) => typeof x !== "string"))) {
    return malformed("appsServed must be a string array");
  }
  // Phase 6 Part 3 — the UNSIGNED advisory "services I lead" set. Tolerant: an
  // absent/malformed value is dropped (treated as no leads), never rejecting the
  // heartbeat (an old daemon never sends it; the field is not signed).
  const leadsServices: string[] =
    Array.isArray(body.leadsServices)
      ? body.leadsServices.filter((x): x is string => typeof x === "string")
      : [];
  const runsServices: string[] | null = Array.isArray(body.runsServices)
    ? body.runsServices.filter((x): x is string => typeof x === "string")
    : null;
  const orderIssuedAt =
    typeof body.orderIssuedAt === "number" && Number.isSafeInteger(body.orderIssuedAt) && body.orderIssuedAt >= 0
      ? body.orderIssuedAt
      : undefined;
  const awaitingBackup = parseAwaitingBackup(body.awaitingBackup);
  const umkMigration = parseUmkMigrationView(body.umkMigration);
  const boxLevel = parseBoxLevel(body.boxLevel);
  // Read together so they leave as one D1 batch.
  const [server, pq] = await Promise.all([
    deps.servers.get(r.serverDomain),
    deps.pqTrust ? deps.pqTrust.forServer(r.serverDomain) : Promise.resolve(null),
  ]);
  if (!server) return forbidden("unknown serverDomain");
  if (server.revokedAt) return forbidden("server revoked");

  // The exact signed tuple, normalized only in the ways the canonical bytes
  // already erase (absent optional → null encodes identically to null).
  // This object — not a re-derivation — is what gets stored and relayed.
  const report: DaemonStatusReport = {
    serverDomain: r.serverDomain,
    certSha256: r.certSha256 ?? null,
    certValidUntil: r.certValidUntil ?? null,
    certIssuer: r.certIssuer ?? null,
    appsServed: r.appsServed ?? [],
    nonce: r.nonce,
    issuedAt: r.issuedAt,
  };

  // Verify against the registered identity key. We use the pubkey straight
  // from the servers table; the daemon's HELLO flow is what guarantees that
  // pubkey actually corresponds to the running pod.
  const sig = hexToBytes(body.signature);
  const stkPub = hexToBytes(server.identityPubKeyHex);
  if (!(await verifyDaemonStatusReportFast(report, sig, stkPub))) {
    return forbidden("invalid signature");
  }
  // The critical-signature gate: a hybrid signature the box sent must verify under its bound
  // ML-DSA key, and a strict installation refuses a report without one.
  if (pq) {
    const policy = installationPolicy(pq.policy, r.serverDomain);
    if (body.pqSignature !== undefined || strictInForce(policy)) {
      const refused = gateBoxMessage({
        message: canonicalDaemonStatusReport(report),
        purpose: "flagship/daemon-status/v1",
        classicalSignatureHex: body.signature,
        pqSignature: body.pqSignature,
        stkPubHex: server.identityPubKeyHex,
        binding: verifiedStoredStkBinding(pq.stkBinding, r.serverDomain, server.identityPubKeyHex, (deps.now ?? Date.now)()),
        policy,
      });
      if (refused) return forbidden(`signature refused: ${refused}`);
    }
  }

  // keyd's keyslot report (§31.2 R2): its own hybrid signature, checked under the STK the account's head lists; a bad
  // one is dropped, never the heartbeat.
  if (deps.diskKeyslot && body.diskKeyslot !== undefined) {
    await deps.diskKeyslot({ serverDomain: r.serverDomain, username: server.username }, body.diskKeyslot).catch(() => false);
  }

  // The box's newest head receipt (§26.7.2): cross-checked against `.com`'s own head; a conflict becomes a proof in the
  // transparency inbox. Never refuses the heartbeat.
  if (deps.headReceipt && body.headReceipt !== undefined) {
    await deps.headReceipt({ serverDomain: r.serverDomain, username: server.username }, body.headReceipt).catch(() => false);
  }

  // SIBLING box-trust-status envelope — verify its OWN signature against the
  // same registered STK (defense-in-depth so a corrupt/forged block never gets
  // stored) and stash it verbatim for relay. Its serverDomain must match this
  // box. A bad/mismatched block is simply dropped: the heartbeat still lands
  // (never reject the whole report over the advisory trust sibling). The client
  // re-verifies again against the locally-derived STK — `.com` is not trusted.
  let trustStatusForStore:
    | { report: BoxTrustStatusReport; signatureHex: string }
    | null = null;
  const ts = body?.trustStatus;
  if (
    ts &&
    typeof ts === "object" &&
    ts.report &&
    typeof ts.report === "object" &&
    typeof ts.signatureHex === "string" &&
    HEX128.test(ts.signatureHex) &&
    ts.report.serverDomain === report.serverDomain &&
    (await verifyBoxTrustStatusReportFast(ts.report, hexToBytes(ts.signatureHex), stkPub))
  ) {
    trustStatusForStore = { report: ts.report, signatureHex: ts.signatureHex };
  }

  // Store the verbatim signed report PLUS the unsigned `leadsServices` sibling and
  // the signed `trustStatus` sibling. The `report` object's canonical-bytes (what
  // clients re-verify) IGNORE extra keys, so appending siblings to the relayed JSON
  // is signature-safe and needs no migration (they ride the existing reportJson
  // column). Only attach each when present so the verbatim tuple is unchanged for
  // boxes that don't report them.
  const reportForStore = {
    ...report,
    ...(leadsServices.length > 0 ? { leadsServices } : {}),
    ...(runsServices ? { runsServices } : {}),
    ...(orderIssuedAt !== undefined ? { orderIssuedAt } : {}),
    ...(awaitingBackup ? { awaitingBackup } : {}),
    ...(umkMigration ? { umkMigration } : {}),
    ...(boxLevel !== null ? { boxLevel } : {}),
    ...(trustStatusForStore ? { trustStatus: trustStatusForStore } : {}),
  };
  await deps.daemonStatus.put({
    serverDomain: r.serverDomain.toLowerCase(),
    certSha256: report.certSha256,
    certValidUntil: report.certValidUntil,
    certIssuer: report.certIssuer,
    servicesServedJson: JSON.stringify(report.appsServed),
    lastReported: (deps.now ?? (() => Date.now()))(),
    reportJson: JSON.stringify(reportForStore),
    signatureHex: body.signature,
  });

  // Coarse "account in use" bump for the reclaim tool (migration 0058). A
  // verified heartbeat from a live box is the strongest signal the account is
  // alive. Best-effort + rate-limited to ≤ once/day so the 5-minutely
  // heartbeat doesn't hot-write the row; never blocks the heartbeat.
  if (deps.usernames) {
    try {
      const nowMs = (deps.now ?? (() => Date.now()))();
      const owner = await deps.usernames.get(server.username);
      if (
        owner &&
        (owner.lastActive === undefined ||
          nowMs - owner.lastActive >= LAST_ACTIVE_BUMP_MIN_INTERVAL_MS)
      ) {
        await deps.usernames.touchLastActive(server.username, nowMs);
      }
    } catch {
      // swallow — the heartbeat already landed.
    }
  }

  // The owner's server order rides back to the box (docs/server-order.md); the
  // box re-verifies it under its pinned authority before using it.
  const [serverOrder, doorbell, serving, tier, rightsRevision] = await Promise.all([
    deps.serverOrders
      ? readServerOrder(deps.serverOrders, server.username).catch(() => null)
      : Promise.resolve(null),
    deps.doorbell ? deps.doorbell(server).catch(() => undefined) : Promise.resolve(undefined),
    deps.serving ? deps.serving(server).catch(() => undefined) : Promise.resolve(undefined),
    deps.tiers
      ? effectiveTierOf(deps.tiers, server.username, (deps.now ?? (() => Date.now()))()).catch(() => null)
      : Promise.resolve(null),
    deps.rights
      ? activeRightsPolicy(deps.rights, (deps.now ?? (() => Date.now()))()).then((a) => (a.ok ? a.active.revision : null)).catch(() => null)
      : Promise.resolve(null),
  ]);
  // `tier` and `rightsRevision` are hints only: the box fetches its signed rights when they differ from what it holds.
  return ok({ ok: true, serverOrder, ...(doorbell ? { doorbell } : {}), ...(serving ? { serving } : {}), ...(tier ? { tier } : {}), ...(rightsRevision ? { rightsRevision } : {}) });
}
