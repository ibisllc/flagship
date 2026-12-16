/**
 * Per-service access gating on the box (docs/service-access-gating.md).
 *
 * Each installed service has an `access.mode ∈ {open, restricted}` (default
 * `open` — no behavior change for existing services). A `restricted` service
 * serves only visitors who present an AID-signed visit proof whose stable AID
 * (`deriveAccountId(UMK)`) is in the service's allow-list. The allow-list is
 * populated when a friend REDEEMS a capability invite against the box:
 *
 *   friend → box  POST /api/service-invites/redeem { secretHash, visitorAID, aidSig, redeemedAt }
 *     1. box verifies the friend's AID signature over the redeem,
 *     2. box calls `.com` POST /api/service-invites/redeem (first-bind /
 *        same-AID-idempotent / reject-different-AID — `.com` is the authority
 *        on the binding), and on success
 *     3. box adds boundAID to the local allow-list for the returned serviceRef.
 *
 * The mode + allow-list persist in one atomically-replaced JSON file (the
 * front-page.json pattern). The owner sets the mode with an
 * IRK-signed `set-service-access-mode` envelope over the box's OWN pinned pipe
 * (the `/api/power` shape — NOT the dead PSK orders surface); flagshipserver.com
 * is never in that path.
 *
 * Enforcement is exposed two ways: `decide(serviceRef, req)` for the serve path
 * to consult (a restricted service with no/invalid/foreign proof is denied),
 * and a pre-handler (`enforcementHandler`) that fronts the per-service reverse
 * proxy. The household-key bundle decrypt is a box-side helper, available only
 * when the household key has been provisioned to the box.
 */

import { randomBytes } from "node:crypto";
import { readFile, rename } from "node:fs/promises";
import {
  openInviteBundle,
  serviceInviteSecretHash,
  signServiceInviteListQuery,
  verifyCreateServiceInvite,
  verifyRedeemServiceInvite,
  verifyRemoveServiceAllow,
  verifyServiceVisitProof,
  verifySetServiceAccessMode,
  type CreateServiceInvite,
  type InviteBundle,
  type Keypair,
  type RemoveServiceAllow,
  type ServiceAccessMode,
  type ServiceInviteListQuery,
  type ServiceVisitProof,
  type SetServiceAccessMode,
  APP_MEMBER_ROLES,
  parseServiceAccessModeV2,
  parseServiceAllowRemoveV2,
  parseRestoredAccessApprove,
  verifyRestoredAccessApprove,
  verifyRevokeServiceInvite,
  verifyServiceAccessModeV2,
  verifyServiceAllowRemoveV2,
  parseServerShareGrant,
  parseSignedShareMemberRollover,
  parseSignedAppAidRollover,
  verifyAppAidRolloverSignatures,
  type AppAidRollover,
  parseServerShareLeave,
  parseServerShareRevoke,
  verifyServerShareGrant,
  verifyServerShareLeave,
  verifyServerShareRevoke,
  type AdminGrantView,
  type Command,
  type AppMemberRoleTarget,
  type RevokeServiceInvite,
  type ShareMemberRollover,
  type SignedRollover,
} from "@flagship/protocol";
import { authorizeSensitiveOrder } from "./adminAuthorityLocal.js";
import { CommandEffectError, type CommandExecution } from "./commandRoute.js";
import { rolloverChainOk } from "./shares/shareStore.js";
import type { HttpRequest, HttpResponse } from "./runtime.js";
import type { Principal, PrincipalResolver } from "./accessPrincipals.js";
import { entryHash, type AccessEntry, type AccessOrderEntry } from "./accessJournal.js";
import type { AccessWrites } from "./accessWrites.js";
import { serialFileWriter } from "./serialFileWriter.js";
import {ACCESS_ORDERS_ROW, readRecordedOrders, recordedOrdersJson, replicationOrderForMutation, retainRecordedOrder, releaseRecordedOrder, type RecordedAccessOrders} from "./accessOrderRecovery.js";
import { keepCorruptAside } from "./durableFile.js";
import type { RestoredAccessDrafts } from "./restoredAccessDrafts.js";

const H = { "content-type": "application/json" };

/** Header a restricted-service visitor presents the AID-signed proof under. */
export const VISIT_PROOF_HEADER = "x-flagship-visit";

interface ServiceAccessEntry {
  mode: ServiceAccessMode;
  /** Lower-hex bound AIDs allowed to reach a restricted service. */
  allow: string[];
  /**
   * Grants: inviteId → the AIDs that joined through that invite (a personal
   * invite holds one, a group link many). One person can hold several grants
   * (a personal invite and group links all bind the same per-author contact
   * AID); revoking one grant leaves the others. The AIDs also live in `allow`.
   * Binds recorded before personal invites were tracked here have no grant.
   */
  groups: Record<string, string[]>;
  /** Owner-set roles (docs/service-access-gating.md, "Open mode + members"). */
  roles: MemberRoles;
}

/**
 * Roles the owner set with signed `flagship/app-member-role/v1` orders, on
 * Flagship's three ordered ranks (only the box owner is `owner`). Every
 * redemption of an invite is its own grant: its role is its own (`grants`),
 * else the invite's (`invites`), else the app's default. A member's role is
 * the highest of their live grants and of any role set on them directly
 * (`aids`, for members who joined before grants were tracked).
 */
export interface MemberRoles {
  /** member AID → role */
  aids: Record<string, string>;
  /** inviteId → role, for everyone who joins through that invite */
  invites: Record<string, string>;
  /** `<inviteId>/<aid>` → role of one person's join (every redemption is its own grant) */
  grants: Record<string, string>;
  /** order target → the issuedAt of the last order applied to it (replay guard) */
  seq: Record<string, number>;
  /**
   * inviteId → who signed its create, as the box itself verified it: `admin`
   * (the admin root; on a box with no admin root, the owner key) or `member`
   * (the account's membership key on an admin-pinned box). A member invite's
   * joins are capped at Member unless an admin-signed role order raised them.
   * Invites bound before this was recorded have no entry (uncapped).
   */
  tiers: Record<string, string>;
  /**
   * inviteId → the key that signed its create, as the box verified it (the
   * admin root, an admin device's key or a non-admin device's key). Sticky:
   * set before anyone is bound and never replaced. A non-admin creator's links
   * let new people in only while that device is manager-class in the app, and
   * only that device (or an admin) may withdraw them.
   */
  creators: Record<string, string>;
  /**
   * Admin overrides of the account's own people (docs/service-access-gating.md
   * "Account members"): `device:<pub>` or `share:<shareId>` → `member`,
   * `manager`, `master` or `refused`. An override replaces the default
   * (admin device master, other devices and co-managers manager).
   */
  ranks: Record<string, string>;
  /**
   * Order target → `<signatureHex>:<statement>` of the admin's verified `flagship/app-rank/v1` that last set it: what keyd
   * needs before it signs `master` for that person (a rank an admin ordered is the only proof of it).
   */
  evidence: Record<string, string>;
  /**
   * inviteId → `<issuedAt>:<signature>` of a withdraw this box holds, verified
   * when a join through that invite arrives (an admin's, or the creator's):
   * a withdrawn link lets nobody new in, whichever server they join on.
   */
  withdrawn: Record<string, string>;
  /**
   * shareId → what this box verified about a co-manager who invited people to
   * the app (docs/service-access-gating.md "Co-manager invites"): the owner's
   * newest share grant (its key, level and label) or that the share ended,
   * from a `share` journal entry. The app's other servers, which don't hold
   * the share, check a co-manager's invites against it.
   */
  coManagers: Record<string, CoManagerRecord>;
  /**
   * `<inviteId>/<aid>` → `<at>:<entryHash>` of every redemption this box let in
   * through a capped invite (security report F4). The cap counts these, not the
   * people still on the list: removing someone frees no slot for anyone else on
   * that invite. When more redemptions than the cap reach the app's servers,
   * each keeps the same first N by (`at`, entry hash), so their lists agree.
   */
  redeemed: Record<string, string>;
  /**
   * old app id → the id it moved to, after its holder changed their account key (identityRollover.ts, an
   * `aid-rollover` entry). Every later change naming an old id applies to the id it moved to, so the order in which a
   * rollover and the joins it moves arrive doesn't matter. Absent while empty.
   */
  rolled?: Record<string, string>;
}

/** A co-manager as an app's journal knows them (the box that holds the share uses its share store). */
export interface CoManagerRecord {
  pub: string;
  level: "view" | "manage";
  label: string;
  /** The server the share is for. */
  serverDomain: string;
  /** The grant's issuedAt. */
  issuedAt: number;
  ended: boolean;
  /** Keys the member held before `pub`, oldest first (they changed their account key; identityRollover.ts). */
  former?: string[];
}

/**
 * Who signed an invite's create (docs/service-access-gating.md "Account
 * members"): an admin, a non-admin device of the account (`member`), or a
 * co-manager's per-share member key (`co-manager`). The last two let people
 * in at Member only, and only while their creator may still invite there.
 */
export type InviteTier = "admin" | "member" | "co-manager";

/** A tier whose joins are capped at Member (and sticky once seen). */
export function cappedTier(t: string | undefined | null): boolean {
  return t === "member" || t === "co-manager";
}

/** Why a co-manager can't invite to an app now (the box's reason; clients word it). */
export type CoManagerInviteRefusal = "not-shared" | "view-only" | "demoted" | "refused" | "catching-up";

/** An admin override of an account device or co-manager in one app. */
export type AccountRank = MemberRole | "refused";

/** The ranks an owner can give, lowest first (their wire names; the one place on the box). */
export const MEMBER_ROLE_LADDER = APP_MEMBER_ROLES;
export type MemberRole = (typeof MEMBER_ROLE_LADDER)[number];

/**
 * A rank: older role names map onto it (viewer → member, editor → manager,
 * admin → master), a stored or legacy `owner` reads as master (there is no
 * owner rank in apps), anything else is null.
 */
export function ladderRole(role: string | null | undefined): MemberRole | null {
  switch (role) {
    case "member":
    case "viewer":
      return "member";
    case "manager":
    case "editor":
      return "manager";
    case "master":
    case "admin":
    case "owner":
      return "master";
    default:
      return null;
  }
}

function higher(a: MemberRole | null, b: MemberRole | null): MemberRole | null {
  if (a === null) return b;
  if (b === null) return a;
  return MEMBER_ROLE_LADDER.indexOf(a) >= MEMBER_ROLE_LADDER.indexOf(b) ? a : b;
}

function emptyRoles(): MemberRoles {
  return { aids: {}, invites: {}, grants: {}, seq: {}, tiers: {}, creators: {}, ranks: {}, evidence: {}, withdrawn: {}, coManagers: {}, redeemed: {} };
}

function readCoManagers(v: unknown, into: Record<string, CoManagerRecord>): void {
  if (!v || typeof v !== "object") return;
  for (const [id, r] of Object.entries(v as Record<string, unknown>)) {
    if (!/^[0-9a-f]{32}$/.test(id) || !r || typeof r !== "object") continue;
    const o = r as Record<string, unknown>;
    if (typeof o.pub !== "string" || !/^[0-9a-f]{64}$/.test(o.pub)) continue;
    if (o.level !== "view" && o.level !== "manage") continue;
    if (typeof o.serverDomain !== "string" || typeof o.issuedAt !== "number") continue;
    into[id] = {
      pub: o.pub,
      level: o.level,
      label: typeof o.label === "string" ? o.label : "",
      serverDomain: o.serverDomain,
      issuedAt: o.issuedAt,
      ended: o.ended === true,
      ...(Array.isArray(o.former) && o.former.length > 0
        ? { former: o.former.filter((k): k is string => typeof k === "string").map((k) => k.toLowerCase()) }
        : {}),
    };
  }
}

function readRoles(v: unknown): MemberRoles {
  const out = emptyRoles();
  if (!v || typeof v !== "object") return out;
  const r = v as Record<string, unknown>;
  const strMap = (m: unknown, into: Record<string, string>) => {
    if (!m || typeof m !== "object") return;
    for (const [k, x] of Object.entries(m)) if (typeof x === "string") into[k] = x;
  };
  strMap(r.aids, out.aids);
  strMap(r.invites, out.invites);
  strMap(r.grants, out.grants);
  strMap(r.tiers, out.tiers);
  strMap(r.creators, out.creators);
  strMap(r.ranks, out.ranks);
  strMap(r.evidence, out.evidence);
  strMap(r.withdrawn, out.withdrawn);
  strMap(r.redeemed, out.redeemed);
  readCoManagers(r.coManagers, out.coManagers);
  if (r.rolled && typeof r.rolled === "object") {
    const rolled: Record<string, string> = {};
    for (const [k, x] of Object.entries(r.rolled)) if (/^[0-9a-f]{64}$/.test(k) && typeof x === "string" && /^[0-9a-f]{64}$/.test(x)) rolled[k] = x;
    if (Object.keys(rolled).length > 0) out.rolled = rolled;
  }
  for (const [k, v] of Object.entries(out.creators)) if (!/^[0-9a-f]{64}$/.test(v)) delete out.creators[k];
  for (const [k, v] of Object.entries(out.evidence)) if (!/^[0-9a-f]{128}:flagship\/app-rank\/v1\|/.test(v) || v.length > 4400) delete out.evidence[k];
  for (const [k, v] of Object.entries(out.withdrawn)) if (!/^\d+:([0-9a-f]{128}|cmd)$/.test(v)) delete out.withdrawn[k];
  for (const [k, v] of Object.entries(out.redeemed)) if (!/^[^/]+\/[0-9a-f]{64}$/.test(k) || !/^\d+:[0-9a-f]{64}$/.test(v)) delete out.redeemed[k];
  for (const [k, v] of Object.entries(out.ranks)) {
    if (!/^(device:[0-9a-f]{64}|share:[0-9a-f]{32})$/.test(k) || accountRank(v) === null) delete out.ranks[k];
  }
  if (r.seq && typeof r.seq === "object") {
    for (const [k, x] of Object.entries(r.seq)) if (typeof x === "number") out.seq[k] = x;
  }
  return out;
}

function copyRoles(r: MemberRoles): MemberRoles {
  return {
    aids: { ...r.aids },
    invites: { ...r.invites },
    grants: { ...r.grants },
    seq: { ...r.seq },
    tiers: { ...r.tiers },
    creators: { ...r.creators },
    ranks: { ...r.ranks },
    evidence: { ...r.evidence },
    withdrawn: { ...r.withdrawn },
    redeemed: { ...r.redeemed },
    coManagers: Object.fromEntries(Object.entries(r.coManagers).map(([k, v]) => [k, { ...v }])),
    ...(r.rolled && Object.keys(r.rolled).length > 0 ? { rolled: { ...r.rolled } } : {}),
  };
}

/** The id an app id moved to (followed to its last move), or the id itself. */
function rolledTo(roles: MemberRoles, aid: string): string {
  let a = aid;
  for (let i = 0; i < 16 && roles.rolled?.[a]; i++) a = roles.rolled[a]!;
  return a;
}

function accountRank(v: string | undefined): AccountRank | null {
  if (v === "refused") return "refused";
  return v === "member" || v === "manager" || v === "master" ? v : null;
}

/** A rank at least Manager: the account people who may invite (at Member) and withdraw their own. */
export function isManagerClass(rank: MemberRole | null): boolean {
  return rank === "manager" || rank === "master";
}

type PersistShape = Record<string, Omit<ServiceAccessEntry, "roles"> & { roles?: MemberRoles; orders?: Record<string, AccessOrderEntry[]> }>;

/** Allow-list size cap per service (M5) — bounds a runaway/abusive group link. */
export const ALLOW_LIST_CAP = 5000;

/**
 * The row that holds the mode of every app without a row of its own. Written
 * only after the state file was lost: from then on an app nobody has set
 * stays members-only (a service ref is never `*`).
 */
const DEFAULT_ROW = "*";

/**
 * Persisted per-service access state — mode, allow-list, grants, ranks. Default
 * mode is `open`, so a service with no row behaves exactly as before this
 * feature, unless the state file was ever lost (see {@link DEFAULT_ROW}). Who
 * a signing key is (an account device, a co-manager) comes from the
 * {@link PrincipalResolver}; the account's people get default ranks the admin
 * can override per app (docs/service-access-gating.md "Account members").
 */
export class ServiceAccessStore {
  private byService = new Map<string, ServiceAccessEntry>();
  private recordedOrders: RecordedAccessOrders = new Map();
  private committedSnapshot = "{}";
  private readonly statePath: string;
  private readonly legacyPath: string | null;
  /** The mode of an app with no row: `restricted` once the state file was lost. */
  private defaultMode: ServiceAccessMode = "open";
  /**
   * M4: set when `load` found the state file present but unreadable. Every app
   * is then members-only (and stays so across restarts) until an admin opens
   * it again; the file is kept aside and the owner told. Distinguished from a
   * genuinely-empty store.
   */
  private loadFailedClosed = false;
  private loadErrorMessage: string | null = null;
  private readonly onCorrupt?: (info: { error: string }) => void;

  private readonly ownerAidHex: string | null;
  private principals: PrincipalResolver | null;
  private readonly catchingUp = new Set<string>();
  private readonly persist: () => Promise<void>;

  constructor(
    statePath = "/var/flagship/data/flagship-access/service-access.json",
    opts: {
      onCorrupt?: (info: { error: string }) => void;
      /**
       * The owner's stable AID. With no resolver it is the owner (an admin
       * device, master); with one, the resolver decides (a legacy device).
       */
      ownerAidHex?: string;
      /** Who a key is on this box (account devices, co-managers). */
      principals?: PrincipalResolver;
      /**
       * Where older boxes kept the state (outside the data folder Migrate
       * carries). Read once when `statePath` doesn't exist yet, then moved.
       */
      legacyPath?: string;
      /**
       * This box's FQDN: a co-manager of this server is checked against the
       * share store (the principals), never against a journal record of it.
       */
      serverDomain?: string;
    } = {},
  ) {
    this.statePath = statePath;
    // Changes land concurrently (requests, peers' hand-overs, the revocation
    // poller); a torn file would leave every app members-only on the next boot.
    this.persist = serialFileWriter(statePath, () => this.snapshot(), 0o600, text => {this.committedSnapshot = text;});
    this.legacyPath = opts.legacyPath ?? null;
    this.onCorrupt = opts.onCorrupt;
    this.ownerAidHex = opts.ownerAidHex?.toLowerCase() ?? null;
    this.principals = opts.principals ?? null;
    this.selfDomain = opts.serverDomain?.toLowerCase() ?? null;
  }

  private readonly selfDomain: string | null;

  /** Wire (or replace) who-is-who on this box. */
  setPrincipals(p: PrincipalResolver): void {
    this.principals = p;
  }

  /** Whether the owner can be let through a restricted gate on this box. */
  knowsOwner(): boolean {
    return this.ownerAidHex !== null || (this.principals?.devices().length ?? 0) > 0;
  }

  /** Whether `aidHex` is the owner's stable AID (false when none is pinned). */
  isOwner(aidHex: string): boolean {
    return this.ownerAidHex !== null && aidHex.toLowerCase() === this.ownerAidHex;
  }

  /** Who a key is on this box: an account device, a co-manager, or null. */
  principal(pubHex: string): Principal | null {
    const pub = pubHex.toLowerCase();
    const p = this.principals?.classify(pub) ?? null;
    if (p) return p;
    if (!this.principals && this.ownerAidHex !== null && pub === this.ownerAidHex) {
      return { kind: "device", pub, deviceId: null, tier: "admin", legacy: true };
    }
    return null;
  }

  /** Refresh the device book (bounded like {@link ensureKnown}). */
  async refreshAccountPeople(): Promise<void> {
    // The empty key is never a device, so this asks for a (throttled) refresh.
    await this.principals?.ensure("").catch(() => {});
  }

  /** Learn about an unknown key before deciding (refreshes the device book; bounded). */
  async ensureKnown(pubHex: string): Promise<void> {
    if (this.principal(pubHex)) return;
    await this.principals?.ensure(pubHex.toLowerCase()).catch(() => {});
  }

  /** The account devices in the book and the co-managers (for the members list). */
  accountPeople(): Principal[] {
    if (!this.principals) return [];
    return [...this.principals.devices(), ...this.principals.coManagers()];
  }

  /** The id an app knows this person by: every device of the owning account is the one owner. */
  appIdentityKey(pubHex: string): string {
    const p = this.principal(pubHex);
    if (p?.kind === "device") return this.principals?.ownerAidHex() ?? this.ownerAidHex ?? p.pub;
    return pubHex.toLowerCase();
  }

  async load(): Promise<void> {
    let raw: PersistShape;
    let fromLegacy = false;
    let readPath = this.statePath;
    try {
      raw = parseAccessState(await readFile(this.statePath, "utf8"));
    } catch (e) {
      const code = (e as NodeJS.ErrnoException)?.code;
      let legacy: PersistShape | null = null;
      if (code === "ENOENT" && this.legacyPath) {
        readPath = this.legacyPath;
        try {
          legacy = parseAccessState(await readFile(this.legacyPath, "utf8"));
        } catch (le) {
          if ((le as NodeJS.ErrnoException)?.code !== "ENOENT") e = le;
        }
      }
      if (legacy) {
        raw = legacy;
        fromLegacy = true;
      } else {
        this.byService.clear();
        this.recordedOrders.clear();
        this.committedSnapshot = "{}";
        this.defaultMode = "open";
        const c = (e as NodeJS.ErrnoException)?.code;
        // A genuinely-absent file (first boot, no restricted service yet) is
        // the normal empty case. A present-but-unreadable one is the M4 case:
        // which apps were members-only is lost, so every app is members-only
        // (allow-lists empty) until an admin opens it again. The default is
        // written back at once so a restart can't fall open either.
        this.loadFailedClosed = c !== "ENOENT";
        this.loadErrorMessage = this.loadFailedClosed ? String((e as Error)?.message ?? e) : null;
        if (this.loadFailedClosed) {
          await keepCorruptAside(
            readPath,
            e,
            "Every app on this server is members-only until you open it again; people you invited need inviting again.",
          );
          this.defaultMode = "restricted";
          await this.persist().catch((we: Error) =>
            console.error(`[service-access] couldn't write the members-only default: ${we.message}`),
          );
          this.onCorrupt?.({ error: this.loadErrorMessage ?? "corrupt state" });
        }
        return;
      }
    }
    this.loadFailedClosed = false;
    this.loadErrorMessage = null;
    this.fromRaw(raw);
    if (fromLegacy && this.legacyPath) {
      // Into the data folder Migrate carries; the old file is set aside.
      await this.persist();
      await rename(this.legacyPath, `${this.legacyPath}.moved`).catch(() => {});
    }
  }

  /** The rows of a parsed state file (load, and the Rust authority's answers). */
  private fromRaw(raw: PersistShape): void {
    this.byService.clear();
    this.recordedOrders = readRecordedOrders(raw[ACCESS_ORDERS_ROW]?.orders);
    this.defaultMode = raw[DEFAULT_ROW]?.mode === "restricted" ? "restricted" : "open";
    for (const [ref, e] of Object.entries(raw)) {
      if (ref === DEFAULT_ROW || ref === ACCESS_ORDERS_ROW) continue;
      if (!e || (e.mode !== "open" && e.mode !== "restricted")) continue;
      const allow = Array.isArray(e.allow)
        ? e.allow.filter((x): x is string => typeof x === "string").map((x) => x.toLowerCase())
        : [];
      const groups: Record<string, string[]> = {};
      if (e.groups && typeof e.groups === "object") {
        for (const [gid, members] of Object.entries(e.groups)) {
          if (Array.isArray(members)) {
            groups[gid] = [...new Set(members.filter((x): x is string => typeof x === "string").map((x) => x.toLowerCase()))];
          }
        }
      }
      this.byService.set(ref, { mode: e.mode, allow: [...new Set(allow)], groups, roles: readRoles(e.roles) });
    }
    this.committedSnapshot = this.snapshot();
  }

  /** Only the last completed durable replacement, never the current mutable read copy. */
  recordedAccessOrders(): Array<{serviceRef: string; entry: AccessOrderEntry}> {
    const snapshot = JSON.parse(this.committedSnapshot) as PersistShape;
    return [...readRecordedOrders(snapshot[ACCESS_ORDERS_ROW]?.orders)].flatMap(([serviceRef, entries]) =>
      [...entries.values()].map(entry => ({serviceRef, entry})),
    );
  }

  private retainOrder(ref: string, entry?: AccessOrderEntry): void {
    if (entry) retainRecordedOrder(this.recordedOrders, ref, entry);
  }

  /** Call only after the exact entry or a newer authoritative entry is durably in the journal. */
  async acknowledgeRecordedOrder(serviceRef: string, entry: AccessOrderEntry): Promise<boolean> {
    return this.write("ackRecordedOrder", {serviceRef, entry}, async () => {
      const released = releaseRecordedOrder(this.recordedOrders, serviceRef, entry);
      await this.persist();
      return released;
    });
  }

  /** M4 — true iff the last load found the state file unreadable (every app went members-only). */
  failedClosed(): boolean {
    return this.loadFailedClosed;
  }

  /** M4 — the load error message when `failedClosed()`, else null. */
  loadError(): string | null {
    return this.loadErrorMessage;
  }

  mode(serviceRef: string): ServiceAccessMode {
    return this.byService.get(serviceRef)?.mode ?? this.defaultMode;
  }

  /**
   * Whether `visitorAidHex` is let into `serviceRef`: an account device or a
   * co-manager unless an admin refused them there; anyone else only while on
   * the app's allow-list.
   */
  isAllowed(serviceRef: string, visitorAidHex: string): boolean {
    const key = visitorAidHex.toLowerCase();
    const p = this.principal(key);
    if (p) return this.accountRank(serviceRef, p) !== null;
    if (this.catchingUp.has(serviceRef)) return false;
    const e = this.byService.get(serviceRef);
    if (!e) return false; // only relevant when restricted; no row ⇒ no allow-list
    return e.allow.includes(key);
  }

  /** The admin override set on an account device or co-manager in an app (null: none). */
  rankOverride(serviceRef: string, p: Principal): AccountRank | null {
    return accountRank(this.byService.get(serviceRef)?.roles.ranks[rankKey(p)]);
  }

  /**
   * The evidence keyd needs before it signs `master` for this principal: the owner's grant for an
   * admin device that holds master by default. Null otherwise (an admin's order made it master, or
   * no grant is in the book): the box then asserts no more than manager.
   */
  masterEvidence(serviceRef: string, p: Principal): { statement: string; signatureHex: string } | null {
    // An admin's order made it master: that order, signed by the admin root, is the proof.
    if (this.rankOverride(serviceRef, p) === "master") return this.storedEvidence(serviceRef, rankKey(p));
    if (p.kind !== "device" || p.tier !== "admin" || this.rankOverride(serviceRef, p)) return null;
    return this.principals?.grantStatementFor?.(p.pub) ?? null;
  }

  /** The admin's order that made an invited person (by their app AID) master, as keyd checks it; null when none. */
  masterEvidenceForAid(serviceRef: string, aidHex: string): { statement: string; signatureHex: string } | null {
    return this.storedEvidence(serviceRef, `aid:${aidHex.toLowerCase()}`);
  }

  private storedEvidence(serviceRef: string, targetKey: string): { statement: string; signatureHex: string } | null {
    const v = this.byService.get(serviceRef)?.roles.evidence[targetKey];
    if (!v) return null;
    const i = v.indexOf(":");
    return i === 128 ? { signatureHex: v.slice(0, 128), statement: v.slice(129) } : null;
  }

  /** An account device's or co-manager's rank in an app: the override, else the default; null when refused. */
  accountRank(serviceRef: string, p: Principal): MemberRole | null {
    const set = this.rankOverride(serviceRef, p);
    if (set === "refused") return null;
    if (p.kind === "co-manager" && this.catchingUp.has(serviceRef)) return null;
    if (set) return set;
    return p.kind === "device" && p.tier === "admin" ? "master" : "manager";
  }

  /**
   * Anyone's rank in an app: account people by {@link accountRank}, invited
   * people by their grants ({@link roleOf}, else the app's default); null when
   * they aren't let in.
   */
  effectiveRank(serviceRef: string, pubHex: string, defaultRole: string): MemberRole | null {
    const p = this.principal(pubHex);
    if (p) return this.accountRank(serviceRef, p);
    if (!this.isAllowed(serviceRef, pubHex)) return null;
    return this.roleOf(serviceRef, pubHex, defaultRole) ?? "member";
  }

  allowList(serviceRef: string): string[] {
    return [...(this.byService.get(serviceRef)?.allow ?? [])];
  }

  private entry(serviceRef: string): ServiceAccessEntry {
    let e = this.byService.get(serviceRef);
    if (!e) {
      e = { mode: this.defaultMode, allow: [], groups: {}, roles: emptyRoles() };
      this.byService.set(serviceRef, e);
    }
    return e;
  }

  /** A service's mode, allow-list and roles, to copy it to another server; null when it has none. */
  exportEntry(
    serviceRef: string,
  ): { mode: ServiceAccessMode; allow: string[]; groups: Record<string, string[]>; roles: MemberRoles } | null {
    const e = this.byService.get(serviceRef);
    if (!e) {
      return this.defaultMode === "open" ? null : { mode: this.defaultMode, allow: [], groups: {}, roles: emptyRoles() };
    }
    return {
      mode: e.mode,
      allow: [...e.allow],
      groups: Object.fromEntries(Object.entries(e.groups).map(([k, v]) => [k, [...v]])),
      roles: copyRoles(e.roles),
    };
  }

  /** Take a copied service's mode and allow-list (appCopy/), replacing whatever this box had. */
  private async ts_importEntry(
    serviceRef: string,
    e: {
      mode: ServiceAccessMode;
      allow: readonly string[];
      groups: Readonly<Record<string, readonly string[]>>;
      roles?: MemberRoles;
    },
  ): Promise<void> {
    const hex = (a: string) => /^[0-9a-f]{64}$/.test(a);
    const allow = [...new Set(e.allow.map((a) => a.toLowerCase()).filter(hex))].slice(0, ALLOW_LIST_CAP);
    const groups: Record<string, string[]> = {};
    for (const [id, aids] of Object.entries(e.groups)) {
      const kept = aids.map((a) => a.toLowerCase()).filter((a) => allow.includes(a));
      if (kept.length > 0) groups[id] = kept;
    }
    const roles = readRoles(e.roles);
    for (const aid of Object.keys(roles.aids)) if (!allow.includes(aid)) delete roles.aids[aid];
    for (const key of Object.keys(roles.grants)) {
      const [id, aid] = key.split("/");
      if (!groups[id!]?.includes(aid!)) delete roles.grants[key];
    }
    this.byService.set(serviceRef, { mode: e.mode === "restricted" ? "restricted" : "open", allow, groups, roles });
    await this.persist();
  }

  /**
   * Drop an app's list but keep its mode (feat/marketplace: a server going back
   * to one list takes the lead server's list from its journal; the mode stays
   * until an order from that journal changes it, so a members-only app never
   * opens up in between).
   */
  async resetList(serviceRef: string): Promise<void> {
    const e = this.byService.get(serviceRef);
    if (!e) return;
    this.byService.set(serviceRef, { mode: e.mode, allow: [], groups: {}, roles: emptyRoles() });
    await this.persist();
  }

  /** Drop everything about an app (its uninstall): a reinstall under the same id starts clean. */
  private async ts_forget(serviceRef: string): Promise<boolean> {
    if (!this.byService.delete(serviceRef)) return false;
    await this.persist();
    return true;
  }

  private async ts_setMode(serviceRef: string, mode: ServiceAccessMode): Promise<void> {
    this.entry(serviceRef).mode = mode;
    await this.persist();
  }

  /**
   * Apply a verified mode order, latest order wins: one no newer than the last
   * applied for this app is refused (`stale`).
   */
  private async ts_applyModeOrder(serviceRef: string, mode: ServiceAccessMode, issuedAt: number, replication?: AccessOrderEntry): Promise<"ok" | "stale"> {
    const e = this.entry(serviceRef);
    const last = e.roles.seq.mode;
    if (last !== undefined && issuedAt <= last) return "stale";
    this.retainOrder(serviceRef, replication);
    e.roles.seq.mode = issuedAt;
    e.mode = mode;
    await this.persist();
    return "ok";
  }

  /** Apply a verified removal order (latest order wins per person); true when someone was removed. */
  private async ts_applyRemoveOrder(serviceRef: string, aidHex: string, issuedAt: number, replication?: AccessOrderEntry): Promise<"removed" | "absent" | "stale"> {
    const e = this.entry(serviceRef);
    const aid = rolledTo(e.roles, aidHex.toLowerCase());
    const key = `remove:${aid}`;
    const last = e.roles.seq[key];
    if (last !== undefined && issuedAt <= last) return "stale";
    this.retainOrder(serviceRef, replication);
    e.roles.seq[key] = issuedAt;
    const { removed } = this.dropAllowedMember(e, aid);
    await this.persist();
    return removed ? "removed" : "absent";
  }

  /**
   * Add an AID to a service's allow-list (idempotent). When `inviteId` is given
   * the AID is ALSO recorded under that group so a group-revoke can prune the
   * whole set. Returns whether the AID was newly added. Rejects (false) once the
   * list hits {@link ALLOW_LIST_CAP} unless the AID is already present.
   */
  private async ts_addAllowed(serviceRef: string, visitorAidHex: string, inviteId?: string): Promise<boolean> {
    const e = this.entry(serviceRef);
    const aid = rolledTo(e.roles, visitorAidHex.toLowerCase());
    const already = e.allow.includes(aid);
    if (!already && e.allow.length >= ALLOW_LIST_CAP) {
      console.error(`[service-access] ${serviceRef} allow-list at cap (${ALLOW_LIST_CAP}); refusing add`);
      return false;
    }
    let changed = false;
    if (!already) {
      e.allow.push(aid);
      changed = true;
    }
    if (inviteId) {
      const g = (e.groups[inviteId] ??= []);
      if (!g.includes(aid)) {
        g.push(aid);
        changed = true;
      }
    }
    if (changed) await this.persist();
    return !already;
  }

  /**
   * Let `aid` in through a capped invite as one redemption (`at`, `hash` of its
   * join entry), or say why not (security report F4). The check and the add
   * are one step. People bound before the ledger existed count first and are
   * never displaced. When the invite is full, a redemption that sorts before
   * the last one let in takes its place (that person loses this grant), so
   * every server keeps the same first `cap`; anything later is refused, and
   * stays refused when someone is removed.
   */
  private async ts_admitRedemption(
    serviceRef: string,
    inviteId: string,
    aidHex: string,
    at: number,
    hash: string,
    cap: number,
  ): Promise<"admitted" | "full" | "list-full"> {
    const e = this.entry(serviceRef);
    const aid = rolledTo(e.roles, aidHex.toLowerCase());
    const key = `${inviteId}/${aid}`;
    const mine = `${at}:${hash.toLowerCase()}`;
    if (!e.allow.includes(aid) && e.allow.length >= ALLOW_LIST_CAP) return "list-full";
    if (!(key in e.roles.redeemed)) {
      const prefix = `${inviteId}/`;
      const ledger = Object.entries(e.roles.redeemed)
        .filter(([k]) => k.startsWith(prefix))
        .map(([k, v]) => ({ aid: k.slice(prefix.length), ...splitRedemption(v) }));
      const legacy = (e.groups[inviteId] ?? []).filter((x) => !(`${prefix}${x}` in e.roles.redeemed)).length;
      if (ledger.length + legacy >= cap) {
        const worst = ledger.reduce<(typeof ledger)[number] | null>((w, x) => (w === null || laterRedemption(x, w) ? x : w), null);
        if (worst === null || !laterRedemption(worst, { at, hash: hash.toLowerCase() })) return "full";
        delete e.roles.redeemed[`${prefix}${worst.aid}`];
        this.dropGrant(e, inviteId, worst.aid);
      }
      e.roles.redeemed[key] = mine;
    }
    await this.ts_addAllowed(serviceRef, aid, inviteId);
    await this.persist();
    return e.allow.includes(aid) ? "admitted" : "list-full";
  }

  /** Drop one person's grant through one invite; someone left with no grant stops being a member. */
  private dropGrant(e: ServiceAccessEntry, inviteId: string, aid: string): void {
    const g = e.groups[inviteId];
    if (g) {
      e.groups[inviteId] = g.filter((x) => x !== aid);
      if (e.groups[inviteId]!.length === 0) delete e.groups[inviteId];
    }
    delete e.roles.grants[`${inviteId}/${aid}`];
    if (this.grantsOf(e, aid).length > 0) return;
    e.allow = e.allow.filter((x) => x !== aid);
    delete e.roles.aids[aid];
  }

  /** Remove an AID from a service's allow-list (idempotent). Also drops it from any group. */
  private async ts_removeAllowed(serviceRef: string, visitorAidHex: string): Promise<boolean> {
    const e = this.byService.get(serviceRef);
    if (!e) return false;
    const aid = rolledTo(e.roles, visitorAidHex.toLowerCase());
    const { removed, hadRole } = this.dropAllowedMember(e, aid);
    if (removed || hadRole) await this.persist();
    return removed;
  }

  private dropAllowedMember(e: ServiceAccessEntry, aid: string): { removed: boolean; hadRole: boolean } {
    const before = e.allow.length;
    e.allow = e.allow.filter((x) => x !== aid);
    for (const gid of Object.keys(e.groups)) {
      e.groups[gid] = (e.groups[gid] ?? []).filter((x) => x !== aid);
      if (e.groups[gid]!.length === 0) delete e.groups[gid];
    }
    // A removed member keeps no role: on an open app they are an anonymous
    // visitor again, on a members-only one they are kept out.
    const hadRole = aid in e.roles.aids;
    delete e.roles.aids[aid];
    for (const key of Object.keys(e.roles.grants)) if (key.endsWith(`/${aid}`)) delete e.roles.grants[key];
    return { removed: e.allow.length !== before, hadRole };
  }

  /**
   * Move a member's app id to the one their new account key gives (a verified `aid-rollover`): their place on the
   * list, every grant and redemption, their own role and every order naming them follow; the old id is remembered as
   * moved, so a join or order naming it later applies to the new one and the old id signs nobody in again.
   * `unchanged` when this move is already known, `stale` when the old id already moved elsewhere.
   */
  private async ts_rollAid(serviceRef: string, oldHex: string, newHex: string): Promise<"applied" | "unchanged" | "stale"> {
    const e = this.entry(serviceRef);
    const o = oldHex.toLowerCase();
    const n = newHex.toLowerCase();
    const prev = e.roles.rolled?.[o];
    if (prev !== undefined) return prev === n ? "unchanged" : "stale";
    if (o === n || rolledTo(e.roles, n) !== n) return "stale";
    const swap = (a: string) => (a === o ? n : a);
    const dedupe = (l: string[]) => [...new Set(l.map(swap))];
    e.allow = dedupe(e.allow);
    for (const id of Object.keys(e.groups)) e.groups[id] = dedupe(e.groups[id]!);
    const moveKey = (m: Record<string, string> | Record<string, number>, from: string, to: string) => {
      if (!(from in m)) return;
      if (!(to in m)) (m as Record<string, unknown>)[to] = (m as Record<string, unknown>)[from];
      delete (m as Record<string, unknown>)[from];
    };
    moveKey(e.roles.aids, o, n);
    for (const [k] of Object.entries(e.roles.grants)) if (k.endsWith(`/${o}`)) moveKey(e.roles.grants, k, `${k.slice(0, -o.length)}${n}`);
    for (const [k] of Object.entries(e.roles.redeemed)) if (k.endsWith(`/${o}`)) moveKey(e.roles.redeemed, k, `${k.slice(0, -o.length)}${n}`);
    for (const m of [e.roles.seq, e.roles.evidence] as Record<string, unknown>[]) {
      for (const k of Object.keys(m)) {
        if (k === `remove:${o}` || k === `aid:${o}` || k.endsWith(`/${o}`)) moveKey(m as Record<string, string>, k, `${k.slice(0, -o.length)}${n}`);
      }
    }
    const rolled = { ...(e.roles.rolled ?? {}) };
    for (const [k, v] of Object.entries(rolled)) if (v === o) rolled[k] = n;
    rolled[o] = n;
    e.roles.rolled = rolled;
    await this.persist();
    return "applied";
  }

  /** Whether `aidHex` is an app id that moved to another (its holder changed their account key). */
  hasRolled(serviceRef: string, aidHex: string): boolean {
    return this.byService.get(serviceRef)?.roles.rolled?.[aidHex.toLowerCase()] !== undefined;
  }

  /**
   * Group-prune: revoke EVERY AID bound via `inviteId` across a service (v2 group
   * revoke). Removes them from the allow-list + drops the group. Returns the count
   * pruned. `serviceRef` is optional — when omitted, prunes the group from every
   * service that carries it (the box revocation poller doesn't always know which).
   */
  private async ts_revokeGroup(inviteId: string, serviceRef?: string): Promise<number> {
    let pruned = 0;
    let changed = false;
    const refs = serviceRef ? [serviceRef] : [...this.byService.keys()];
    for (const ref of refs) {
      const e = this.byService.get(ref);
      if (!e) continue;
      const members = e.groups[inviteId];
      if (!members || members.length === 0) continue;
      delete e.groups[inviteId];
      delete e.roles.invites[inviteId];
      delete e.roles.tiers[inviteId];
      delete e.roles.creators[inviteId];
      for (const key of Object.keys(e.roles.grants)) if (key.startsWith(`${inviteId}/`)) delete e.roles.grants[key];
      // Revoking one grant leaves a person's others: only someone left with
      // no grant at all stops being a member.
      for (const aid of members) {
        if (this.grantsOf(e, aid).length > 0) continue;
        const before = e.allow.length;
        e.allow = e.allow.filter((x) => x !== aid);
        if (e.allow.length !== before) pruned++;
        delete e.roles.aids[aid];
      }
      changed = true;
    }
    if (changed) await this.persist();
    return pruned;
  }

  /** Keep a withdraw of an invite (even one not seen here yet), first one wins. */
  private async ts_noteWithdrawn(serviceRef: string, inviteId: string, issuedAt: number, signatureHex: string, replication?: AccessOrderEntry): Promise<void> {
    const e = this.entry(serviceRef);
    this.retainOrder(serviceRef, replication);
    const held = e.roles.withdrawn[inviteId];
    // A verified command replaces a tombstone this box could not check (a revoke `.com` only reported).
    if (held && !(signatureHex === WITHDRAWN_BY_COMMAND && !held.endsWith(`:${WITHDRAWN_BY_COMMAND}`))) {
      if (replication) await this.persist();
      return;
    }
    e.roles.withdrawn[inviteId] = `${issuedAt}:${signatureHex.toLowerCase()}`;
    await this.persist();
  }

  /** A withdraw this box holds for an invite (unverified: the caller checks the signature). */
  withdrawn(serviceRef: string, inviteId: string): { issuedAt: number; signature: string } | null {
    const v = this.byService.get(serviceRef)?.roles.withdrawn[inviteId];
    const m = v ? /^(\d+):([0-9a-f]{128}|cmd)$/.exec(v) : null;
    return m ? { issuedAt: Number(m[1]), signature: m[2]! } : null;
  }

  /** How many people joined through an invite here. */
  boundThrough(serviceRef: string, inviteId: string): number {
    return this.byService.get(serviceRef)?.groups[inviteId]?.length ?? 0;
  }

  /** Whether an admin removed `aid` from the app after `at` (so an older join stays out). */
  removedAfter(serviceRef: string, aidHex: string, at: number): boolean {
    const last = this.byService.get(serviceRef)?.roles.seq[`remove:${aidHex.toLowerCase()}`];
    return last !== undefined && last >= at;
  }

  /**
   * While an app catches up with its other servers (docs/service-access-
   * gating.md "One list per app"), only the owning account's own devices get
   * in: invited people and co-managers wait, so nobody another server already
   * removed slips through on this one's older list.
   */
  setCatchingUp(serviceRef: string, on: boolean): void {
    if (on) this.catchingUp.add(serviceRef);
    else this.catchingUp.delete(serviceRef);
  }

  isCatchingUp(serviceRef: string): boolean {
    return this.catchingUp.has(serviceRef);
  }

  /** Every app's allow-list, serviceRef → member ids (a rename notes them: renamedMembers.ts). */
  allowLists(): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    for (const ref of this.byService.keys()) {
      if (ref === DEFAULT_ROW) continue;
      const ids = this.allowList(ref);
      if (ids.length) out[ref] = ids;
    }
    return out;
  }

  /** The apps on this box that know an invite (it was redeemed or accepted here). */
  servicesWithInvite(inviteId: string): string[] {
    return [...this.byService.entries()]
      .filter(([, e]) => inviteId in e.groups || inviteId in e.roles.creators || inviteId in e.roles.tiers)
      .map(([ref]) => ref);
  }

  private grantsOf(e: ServiceAccessEntry, aid: string): string[] {
    return Object.entries(e.groups)
      .filter(([, members]) => members.includes(aid))
      .map(([id]) => id);
  }

  /** The invites a member joined through (their grants), oldest first. */
  grants(serviceRef: string, aidHex: string): string[] {
    const e = this.byService.get(serviceRef);
    return e ? this.grantsOf(e, aidHex.toLowerCase()) : [];
  }

  /**
   * Record who signed an invite's create, BEFORE anyone is bound through it.
   * `member` is sticky: an invite once seen as a member invite is never
   * treated as an admin one, so a replayed or substituted create can only
   * lower a rank.
   */
  private async ts_setInviteTier(serviceRef: string, inviteId: string, tier: InviteTier): Promise<void> {
    const e = this.entry(serviceRef);
    const was = e.roles.tiers[inviteId];
    if (was === tier || cappedTier(was)) return;
    e.roles.tiers[inviteId] = tier;
    await this.persist();
  }

  /** Who signed an invite's create, as the box verified it (null: recorded before tiers). */
  inviteTier(serviceRef: string, inviteId: string): InviteTier | null {
    const t = this.byService.get(serviceRef)?.roles.tiers[inviteId];
    return t === "admin" || t === "member" || t === "co-manager" ? t : null;
  }

  /** Record the key that signed an invite's create (first one wins). */
  private async ts_setInviteCreator(serviceRef: string, inviteId: string, pubHex: string): Promise<void> {
    const e = this.entry(serviceRef);
    if (e.roles.creators[inviteId]) return;
    e.roles.creators[inviteId] = pubHex.toLowerCase();
    await this.persist();
  }

  /** The key that signed an invite's create here (null: unknown or recorded before creators). */
  inviteCreator(serviceRef: string, inviteId: string): string | null {
    return this.byService.get(serviceRef)?.roles.creators[inviteId] ?? null;
  }

  /**
   * The rank a join gets when no admin-signed role order set one: the app's
   * default, except a member invite, which only ever lets people in at Member
   * (the default may be `master`, and old `admin` maps to master too).
   */
  private unsetRank(e: ServiceAccessEntry | undefined, inviteId: string, defaultRole: string): MemberRole {
    // A join whose rank no admin set: an invite an admin's key made takes the app's default (the
    // admin issued it under that default); any other is a Member. The manifest (`default_role`,
    // written by the app's author or an AI) never raises anyone an admin did not invite
    // (AGENTS.md "Three ranks, and only admins change them").
    if (e?.roles.tiers[inviteId] === "admin") return ladderRole(defaultRole) ?? "member";
    return "member";
  }

  /** The role an invite gives (unset: the app's default; a member invite: Member). */
  inviteRole(serviceRef: string, inviteId: string, defaultRole: string): MemberRole {
    const e = this.byService.get(serviceRef);
    const set = ladderRole(e?.roles.invites[inviteId]);
    return set ?? this.unsetRank(e, inviteId, defaultRole);
  }

  /** The role of one person's join through an invite: its own, else the invite's. */
  grantRole(serviceRef: string, inviteId: string, aidHex: string, defaultRole: string): MemberRole {
    const own = ladderRole(this.byService.get(serviceRef)?.roles.grants[`${inviteId}/${aidHex.toLowerCase()}`]);
    return own ?? this.inviteRole(serviceRef, inviteId, defaultRole);
  }

  /**
   * An invited person's role: an admin order on them (`aid:`) replaces
   * everything; otherwise the highest of their grants' roles; null when the
   * admin set none of those (the app's default then applies, through the
   * legacy membership store first).
   */
  roleOf(serviceRef: string, aidHex: string, defaultRole: string): MemberRole | null {
    const e = this.byService.get(serviceRef);
    if (!e) return null;
    const aid = aidHex.toLowerCase();
    const direct = ladderRole(e.roles.aids[aid]);
    if (direct !== null) return direct;
    let best: MemberRole | null = null;
    let anySet = false;
    for (const id of this.grantsOf(e, aid)) {
      const set = ladderRole(e.roles.grants[`${id}/${aid}`]) ?? ladderRole(e.roles.invites[id]);
      // A member invite's join counts as set (at Member), so the app's
      // default never stands in for it.
      // An admin's invite counts as set too: its unset rank is the app's default (unsetRank).
      if (set !== null || cappedTier(e.roles.tiers[id]) || e.roles.tiers[id] === "admin") anySet = true;
      best = higher(best, set ?? this.unsetRank(e, id, defaultRole));
    }
    return anySet ? best : null;
  }

  /** The roles the owner set on a service (a copy). */
  roles(serviceRef: string): MemberRoles {
    return copyRoles(this.byService.get(serviceRef)?.roles ?? emptyRoles());
  }

  /**
   * Remove a member only when they hold no grant any more (the revocation
   * poller's fallback for binds the grant map didn't capture).
   */
  private async ts_removeIfUngranted(serviceRef: string, aidHex: string): Promise<boolean> {
    const e = this.byService.get(serviceRef);
    if (!e || this.grantsOf(e, rolledTo(e.roles, aidHex.toLowerCase())).length > 0) return false;
    return this.removeAllowed(serviceRef, aidHex);
  }

  /**
   * Apply a verified role order. `targetKey` is the order's target string; an
   * order no newer than the last one applied to that target is refused, so a
   * captured order can't be replayed or undo a later one.
   */
  private async ts_setRole(
    serviceRef: string,
    target: AppMemberRoleTarget,
    targetKey: string,
    role: MemberRole,
    issuedAt: number,
    evidence?: string,
    replication?: AccessOrderEntry,
  ): Promise<"ok" | "stale"> {
    const e = this.entry(serviceRef);
    const last = e.roles.seq[targetKey];
    if (last !== undefined && issuedAt <= last) return "stale";
    this.retainOrder(serviceRef, replication);
    e.roles.seq[targetKey] = issuedAt;
    if (evidence && role === "master") e.roles.evidence[targetKey] = evidence;
    else delete e.roles.evidence[targetKey];
    if (target.kind === "aid") e.roles.aids[target.aid] = role;
    else if (target.kind === "invite") e.roles.invites[target.inviteId] = role;
    else e.roles.grants[`${target.inviteId}/${target.aid}`] = role;
    await this.persist();
    return "ok";
  }

  /**
   * Keep what a verified `share` journal entry says about a co-manager of the
   * app: the newer grant replaces an older one; an end is final.
   */
  private async ts_noteCoManager(serviceRef: string, shareId: string, rec: CoManagerRecord): Promise<"applied" | "unchanged" | "stale"> {
    const e = this.entry(serviceRef);
    const prev = e.roles.coManagers[shareId];
    if (prev) {
      if (prev.ended) return rec.ended ? "unchanged" : "stale";
      // A key the member moved to (they changed their account key) follows the one before it.
      const moved = prev.pub !== rec.pub;
      if (moved && !(rec.former ?? []).includes(prev.pub)) return "stale";
      if (!moved && !rec.ended && rec.issuedAt <= prev.issuedAt) return rec.issuedAt === prev.issuedAt ? "unchanged" : "stale";
      if (moved && rec.issuedAt < prev.issuedAt) return "stale";
    }
    const { former, ...rest } = rec;
    e.roles.coManagers[shareId] = {
      ...rest,
      pub: rec.pub.toLowerCase(),
      serverDomain: rec.serverDomain.toLowerCase(),
      ...(former && former.length > 0 ? { former: former.map((k) => k.toLowerCase()) } : {}),
    };
    await this.persist();
    return "applied";
  }

  /** The journal's record of the co-manager holding `pubHex` in an app, or null. */
  coManagerRecord(serviceRef: string, pubHex: string): (CoManagerRecord & { shareId: string }) | null {
    const pub = pubHex.toLowerCase();
    const all = this.byService.get(serviceRef)?.roles.coManagers ?? {};
    for (const [shareId, r] of Object.entries(all)) if (r.pub === pub) return { ...r, shareId };
    return null;
  }

  /**
   * The co-managers an app knows of that may sign its invites' creates: this
   * server's own (the share store) and, from the journal, other servers'
   * whose share hasn't ended.
   */
  coManagerKeys(serviceRef: string): { pub: string; shareId: string; label: string }[] {
    const out = new Map<string, { pub: string; shareId: string; label: string }>();
    for (const p of this.principals?.coManagers() ?? []) out.set(p.pub, { pub: p.pub, shareId: p.shareId, label: p.label });
    for (const [shareId, r] of Object.entries(this.byService.get(serviceRef)?.roles.coManagers ?? {})) {
      if (r.ended || r.serverDomain === this.selfDomain || out.has(r.pub)) continue;
      out.set(r.pub, { pub: r.pub, shareId, label: r.label });
    }
    return [...out.values()];
  }

  /**
   * Whether the co-manager behind `pubHex` may invite people to an app right
   * now (at Member), or why not: their share must still stand at "Can manage"
   * and no admin order may have demoted them below Manager or refused them
   * there (docs/service-access-gating.md "Co-manager invites"). The box
   * holding the share asks its share store; the app's other servers the
   * journal's record of it.
   */
  coManagerInviteStanding(
    serviceRef: string,
    pubHex: string,
  ): { ok: true; shareId: string; label: string } | { ok: false; why: CoManagerInviteRefusal } {
    const pub = pubHex.toLowerCase();
    const p = this.principal(pub);
    let shareId: string;
    let level: "view" | "manage";
    let label: string;
    if (p?.kind === "co-manager") {
      ({ shareId, level, label } = p);
    } else if (p) {
      return { ok: false, why: "not-shared" };
    } else {
      const rec = this.coManagerRecord(serviceRef, pub);
      if (!rec || rec.ended || rec.serverDomain === this.selfDomain) return { ok: false, why: "not-shared" };
      ({ shareId, level, label } = rec);
    }
    if (level !== "manage") return { ok: false, why: "view-only" };
    if (this.catchingUp.has(serviceRef)) return { ok: false, why: "catching-up" };
    const set = accountRank(this.byService.get(serviceRef)?.roles.ranks[`share:${shareId}`]);
    if (set === "refused") return { ok: false, why: "refused" };
    if (set === "member") return { ok: false, why: "demoted" };
    return { ok: true, shareId, label };
  }

  /** Apply a verified override of an account device (`device:<pub>`) or co-manager (`share:<id>`). */
  private async ts_setAccountRank(serviceRef: string, targetKey: string, rank: AccountRank, issuedAt: number, evidence?: string, replication?: AccessOrderEntry): Promise<"ok" | "stale"> {
    const e = this.entry(serviceRef);
    const last = e.roles.seq[targetKey];
    if (last !== undefined && issuedAt <= last) return "stale";
    this.retainOrder(serviceRef, replication);
    e.roles.seq[targetKey] = issuedAt;
    e.roles.ranks[targetKey] = rank;
    if (evidence && rank === "master") e.roles.evidence[targetKey] = evidence;
    else delete e.roles.evidence[targetKey];
    await this.persist();
    return "ok";
  }


  // ── Writes (release plan R4): through the Rust access authority when it is wired (accessWrites.ts) ──────────

  private writes: AccessWrites | null = null;

  /** Route every change through the Rust authority (`rust`: it writes; `shadow`: it is compared). */
  setWrites(w: AccessWrites | null): void {
    this.writes = w;
  }

  /** The state file's text as this store holds it. */
  snapshotText(): string {
    return this.snapshot();
  }

  /** Take the Rust authority's state as the read copy (it wrote the file). */
  adoptState(state: unknown): void {
    if (!state || typeof state !== "object" || Array.isArray(state)) return;
    this.fromRaw(state as PersistShape);
  }

  private async write<T>(method: string, args: Record<string, unknown>, ts: (replication?: AccessOrderEntry) => Promise<T>): Promise<T> {
    const replication = replicationOrderForMutation(method, args) ?? undefined;
    const w = this.writes;
    if (!w) return ts(replication);
    if (w.mode === "rust") return (await w.storeMutate(method, {...args, ...(replication ? {replication} : {})}, this)) as T;
    const pre = this.snapshot();
    const r = await ts(replication);
    w.shadowStore(method, args, pre, r === undefined ? null : r, this.snapshot());
    return r;
  }

  async forget(serviceRef: string): Promise<boolean> {
    return this.write("forget", { serviceRef }, () => this.ts_forget(serviceRef)) as Promise<boolean>;
  }

  async setMode(serviceRef: string, mode: ServiceAccessMode): Promise<void> {
    return this.write("setMode", { serviceRef, mode }, () => this.ts_setMode(serviceRef, mode)) as Promise<void>;
  }

  async applyModeOrder(serviceRef: string, mode: ServiceAccessMode, issuedAt: number, replication?: AccessOrderEntry): Promise<"ok" | "stale"> {
    return this.write("applyModeOrder", { serviceRef, mode, issuedAt, replication }, order => this.ts_applyModeOrder(serviceRef, mode, issuedAt, order)) as Promise<"ok" | "stale">;
  }

  async applyRemoveOrder(serviceRef: string, aidHex: string, issuedAt: number, replication?: AccessOrderEntry): Promise<"removed" | "absent" | "stale"> {
    return this.write("applyRemoveOrder", { serviceRef, aid: aidHex, issuedAt, replication }, order => this.ts_applyRemoveOrder(serviceRef, aidHex, issuedAt, order)) as Promise<"removed" | "absent" | "stale">;
  }

  async addAllowed(serviceRef: string, visitorAidHex: string, inviteId?: string): Promise<boolean> {
    return this.write("addAllowed", { serviceRef, aid: visitorAidHex, inviteId }, () => this.ts_addAllowed(serviceRef, visitorAidHex, inviteId)) as Promise<boolean>;
  }

  async admitRedemption(serviceRef: string, inviteId: string, aidHex: string, at: number, hash: string, cap: number): Promise<"admitted" | "full" | "list-full"> {
    return this.write("admitRedemption", { serviceRef, inviteId, aid: aidHex, at, hash, cap }, () =>
      this.ts_admitRedemption(serviceRef, inviteId, aidHex, at, hash, cap),
    ) as Promise<"admitted" | "full" | "list-full">;
  }

  async removeAllowed(serviceRef: string, visitorAidHex: string): Promise<boolean> {
    return this.write("removeAllowed", { serviceRef, aid: visitorAidHex }, () => this.ts_removeAllowed(serviceRef, visitorAidHex)) as Promise<boolean>;
  }

  async revokeGroup(inviteId: string, serviceRef?: string): Promise<number> {
    return this.write("revokeGroup", { inviteId, serviceRef }, () => this.ts_revokeGroup(inviteId, serviceRef)) as Promise<number>;
  }

  async noteWithdrawn(serviceRef: string, inviteId: string, issuedAt: number, signatureHex: string, replication?: AccessOrderEntry): Promise<void> {
    return this.write("noteWithdrawn", { serviceRef, inviteId, issuedAt, signature: signatureHex, replication }, order => this.ts_noteWithdrawn(serviceRef, inviteId, issuedAt, signatureHex, order)) as Promise<void>;
  }

  async setInviteTier(serviceRef: string, inviteId: string, tier: InviteTier): Promise<void> {
    return this.write("setInviteTier", { serviceRef, inviteId, tier }, () => this.ts_setInviteTier(serviceRef, inviteId, tier)) as Promise<void>;
  }

  async setInviteCreator(serviceRef: string, inviteId: string, pubHex: string): Promise<void> {
    return this.write("setInviteCreator", { serviceRef, inviteId, pub: pubHex }, () => this.ts_setInviteCreator(serviceRef, inviteId, pubHex)) as Promise<void>;
  }

  async removeIfUngranted(serviceRef: string, aidHex: string): Promise<boolean> {
    return this.write("removeIfUngranted", { serviceRef, aid: aidHex }, () => this.ts_removeIfUngranted(serviceRef, aidHex)) as Promise<boolean>;
  }

  async rollAid(serviceRef: string, oldHex: string, newHex: string): Promise<"applied" | "unchanged" | "stale"> {
    return this.write("rollAid", { serviceRef, old: oldHex, new: newHex }, () => this.ts_rollAid(serviceRef, oldHex, newHex)) as Promise<"applied" | "unchanged" | "stale">;
  }

  async noteCoManager(serviceRef: string, shareId: string, rec: CoManagerRecord): Promise<"applied" | "unchanged" | "stale"> {
    return this.write("noteCoManager", { serviceRef, shareId, rec }, () => this.ts_noteCoManager(serviceRef, shareId, rec)) as Promise<"applied" | "unchanged" | "stale">;
  }

  async setAccountRank(serviceRef: string, targetKey: string, rank: AccountRank, issuedAt: number, evidence?: string, replication?: AccessOrderEntry): Promise<"ok" | "stale"> {
    return this.write("setAccountRank", { serviceRef, targetKey, rank, issuedAt, evidence, replication }, order => this.ts_setAccountRank(serviceRef, targetKey, rank, issuedAt, evidence, order)) as Promise<"ok" | "stale">;
  }

  async setRole(
    serviceRef: string,
    target: AppMemberRoleTarget,
    targetKey: string,
    role: MemberRole,
    issuedAt: number,
    evidence?: string,
    replication?: AccessOrderEntry,
  ): Promise<"ok" | "stale"> {
    return this.write("setRole", { serviceRef, target, targetKey, role, issuedAt, evidence, replication }, order =>
      this.ts_setRole(serviceRef, target, targetKey, role, issuedAt, evidence, order),
    ) as Promise<"ok" | "stale">;
  }

  async importEntry(
    serviceRef: string,
    e: { mode: ServiceAccessMode; allow: readonly string[]; groups: Readonly<Record<string, readonly string[]>>; roles?: MemberRoles },
  ): Promise<void> {
    await this.write("importEntry", { serviceRef, entry: e }, () => this.ts_importEntry(serviceRef, e));
  }

  private snapshot(): string {
    const out: PersistShape = {};
    if (this.defaultMode !== "open") out[DEFAULT_ROW] = { mode: this.defaultMode, allow: [], groups: {} };
    for (const [ref, e] of this.byService) {
      out[ref] = { mode: e.mode, allow: e.allow, groups: e.groups, roles: e.roles };
    }
    if (this.recordedOrders.size) out[ACCESS_ORDERS_ROW] = {mode: "open", allow: [], groups: {}, orders: recordedOrdersJson(this.recordedOrders)};
    return JSON.stringify(out);
  }
}

function splitRedemption(v: string): { at: number; hash: string } {
  const i = v.indexOf(":");
  return { at: Number(v.slice(0, i)), hash: v.slice(i + 1) };
}

/** Whether redemption `a` sorts after `b`: by time, then entry hash. */
function laterRedemption(a: { at: number; hash: string }, b: { at: number; hash: string }): boolean {
  return a.at !== b.at ? a.at > b.at : a.hash > b.hash;
}

/** The state file's rows; anything but a JSON object is unreadable. */
function parseAccessState(text: string): PersistShape {
  const v = JSON.parse(text) as unknown;
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an access-state object");
  readRecordedOrders((v as PersistShape)[ACCESS_ORDERS_ROW]?.orders);
  return v as PersistShape;
}

/** The override key of an account person. */
export function rankKey(p: Principal): string {
  return p.kind === "device" ? `device:${p.pub}` : `share:${p.shareId}`;
}

/**
 * Cookie a browser carries the box-issued session under. Mirrors the existing
 * `Flagship-App-Session` bearer cookie (`serviceAccessGate.ts`, #84): the box
 * mints an OPAQUE random token (NOT a self-validating MAC — there is no new MAC
 * scheme) and looks it up server-side. A browser cannot set the AID-signed
 * `x-flagship-visit` header, so once a friend has redeemed (over their app/web)
 * the box hands them this cookie to reach the restricted service's WEBSITE.
 */
export const SESSION_COOKIE = "Flagship-App-Session";

/** Default browser-session lifetime — short-lived; re-issued via establish-session / a fresh redeem. */
const DEFAULT_SESSION_TTL_MS = 12 * 60 * 60_000;

interface SessionEntry {
  /** `<creator>-<slug>` this session is scoped to. A token reaches ONLY its service. */
  serviceRef: string;
  /** Lower-hex bound AID — re-checked against the allow-list on every request (so a revoke kills the cookie). */
  aid: string;
  /** Epoch-ms expiry. */
  expiresAt: number;
  /**
   * Phone-held opaque handle for the QR-login flow (docs "Web-experience
   * gating"). The PHONE authorizes a SEPARATE browser's session and holds THIS
   * id; it queries status + closes by it. Absent for sessions the friend's own
   * browser established (redeem / establish-session — no phone correlation).
   */
  secretId?: string;
  /** Browser UA recorded when the knock page was served — shown in "Open secured sessions". */
  browserAgent?: string;
  /** Session start (epoch-ms) — defaults to issue time. */
  startedAt?: number;
  /** Phone-initiated close: kills the browser cookie regardless of expiry. */
  closed?: boolean;
}

/** A phone-facing view of a session, addressed by its secretId. */
export interface SessionView {
  serviceRef: string;
  aid: string;
  browserAgent: string;
  startedAt: number;
  expiresAt: number;
  closed: boolean;
}

type SessionPersistShape = Record<string, SessionEntry>;

/**
 * Box-local browser-session store: an opaque token → { serviceRef, AID, expiry }.
 * Same atomically-replaced mode-0600 JSON file as `ServiceAccessStore`; reloaded
 * on boot so an in-flight browser session survives a daemon restart. Expired
 * rows are pruned lazily on lookup + eagerly on issue.
 */
export class ServiceSessionStore {
  private byToken = new Map<string, SessionEntry>();
  /** secretId → cookie token (the phone addresses a session by its secretId). */
  private bySecretId = new Map<string, string>();
  private readonly statePath: string;
  private readonly persist: () => Promise<void>;

  constructor(statePath = "/var/flagship/service-sessions.json") {
    this.statePath = statePath;
    this.persist = serialFileWriter(statePath, () => this.snapshot());
  }

  async load(): Promise<void> {
    try {
      const raw = JSON.parse(await readFile(this.statePath, "utf8")) as SessionPersistShape;
      this.byToken.clear();
      this.bySecretId.clear();
      for (const [tok, e] of Object.entries(raw ?? {})) {
        if (
          !e ||
          typeof e.serviceRef !== "string" ||
          typeof e.aid !== "string" ||
          typeof e.expiresAt !== "number"
        ) {
          continue;
        }
        const entry: SessionEntry = {
          serviceRef: e.serviceRef,
          aid: e.aid.toLowerCase(),
          expiresAt: e.expiresAt,
        };
        if (typeof e.secretId === "string" && e.secretId.length > 0) entry.secretId = e.secretId;
        if (typeof e.browserAgent === "string") entry.browserAgent = e.browserAgent;
        if (typeof e.startedAt === "number") entry.startedAt = e.startedAt;
        if (e.closed === true) entry.closed = true;
        this.byToken.set(tok, entry);
        if (entry.secretId) this.bySecretId.set(entry.secretId, tok);
      }
    } catch (e) {
      // No session is the closed side: everyone signs in again.
      this.byToken.clear();
      this.bySecretId.clear();
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") {
        await keepCorruptAside(this.statePath, e, "Everyone signed in to an app on this server has to sign in again.");
      }
    }
  }

  /**
   * Mint + persist a session token for an AID scoped to a service. Returns the
   * opaque cookie token. `extra` carries the QR-login fields — a `secretId`
   * (the phone's handle for the session) + the recorded `browserAgent`.
   */
  async issue(
    serviceRef: string,
    aidHex: string,
    now: number,
    ttlMs: number,
    extra?: { secretId?: string; browserAgent?: string; startedAt?: number },
  ): Promise<string> {
    this.pruneExpired(now);
    const token = bytesToHex(randomBytes(32));
    const entry: SessionEntry = {
      serviceRef,
      aid: aidHex.toLowerCase(),
      expiresAt: now + ttlMs,
      startedAt: extra?.startedAt ?? now,
    };
    if (extra?.secretId) entry.secretId = extra.secretId;
    if (extra?.browserAgent !== undefined) entry.browserAgent = extra.browserAgent;
    this.byToken.set(token, entry);
    if (entry.secretId) this.bySecretId.set(entry.secretId, token);
    await this.persist();
    return token;
  }

  /** Look up a live session for a cookie token, or null if absent/expired/closed. Does NOT check the allow-list. */
  lookup(token: string, now: number): { serviceRef: string; aid: string } | null {
    const e = this.byToken.get(token);
    if (!e) return null;
    if (e.closed || e.expiresAt <= now) {
      if (e.expiresAt <= now) this.drop(token);
      return null;
    }
    return { serviceRef: e.serviceRef, aid: e.aid };
  }

  /** A phone-facing view of the session a secretId addresses, or null if unknown. */
  lookupBySecretId(secretId: string): SessionView | null {
    const token = this.bySecretId.get(secretId);
    if (!token) return null;
    const e = this.byToken.get(token);
    if (!e) return null;
    return {
      serviceRef: e.serviceRef,
      aid: e.aid,
      browserAgent: e.browserAgent ?? "",
      startedAt: e.startedAt ?? 0,
      expiresAt: e.expiresAt,
      closed: e.closed === true,
    };
  }

  /** Phone-initiated close — kills the browser cookie. Idempotent; returns whether a session was closed. */
  async closeBySecretId(secretId: string): Promise<boolean> {
    const token = this.bySecretId.get(secretId);
    if (!token) return false;
    this.drop(token);
    await this.persist();
    return true;
  }

  /** Sign-out from the browser itself: kills the session its cookie names. Idempotent. */
  async closeByToken(token: string): Promise<boolean> {
    if (!this.byToken.has(token)) return false;
    this.drop(token);
    await this.persist();
    return true;
  }

  /** An uninstalled app's browser sessions end with it (N11). */
  async closeAllForService(serviceRef: string): Promise<number> {
    let n = 0;
    for (const [tok, e] of [...this.byToken]) {
      if (e.serviceRef === serviceRef) {
        this.drop(tok);
        n++;
      }
    }
    if (n > 0) await this.persist();
    return n;
  }

  /** A device removed from the account: every app sign-in its key made on this box ends. */
  async closeAllForAid(aidHex: string): Promise<number> {
    const aid = aidHex.toLowerCase();
    let n = 0;
    for (const [tok, e] of [...this.byToken]) {
      if (e.aid === aid) {
        this.drop(tok);
        n++;
      }
    }
    if (n > 0) await this.persist();
    return n;
  }

  private drop(token: string): void {
    const e = this.byToken.get(token);
    this.byToken.delete(token);
    if (e?.secretId) this.bySecretId.delete(e.secretId);
  }

  private pruneExpired(now: number): void {
    for (const [tok, e] of this.byToken) {
      if (e.expiresAt <= now) this.drop(tok);
    }
  }

  private snapshot(): string {
    const out: SessionPersistShape = {};
    for (const [tok, e] of this.byToken) out[tok] = e;
    return JSON.stringify(out);
  }
}

export type AccessDecision =
  | { allow: true; reason: "open" | "allow-listed" | "cookie" }
  | { allow: false; reason: "no-proof" | "bad-proof" | "not-allowed" | "stale-proof" };

/** The tombstone "signature" of a withdrawal that arrived as a verified command. */
const WITHDRAWN_BY_COMMAND = "cmd";

export interface ServiceAccessHttpOptions {
  /** The box fqdn — the `serverId` the owner/visitor envelopes are bound to. */
  serverId: string;
  ownerIrkPub: Uint8Array;
  /**
   * The owner's STABLE AID pubkey (config-pinned `ownerAidPubHex`). v2
   * box-as-authority: the box verifies the `.com`-relayed signed create against
   * THIS (or the owner IRK, for the transition) before allow-listing — so a
   * rogue `.com` can't fabricate a binding by forging the owner's authority.
   * Optional: absent ⇒ the box verifies the create against the owner IRK only.
   */
  ownerAidPub?: Uint8Array;
  /**
   * The pinned admin master root. On an admin-pinned account `.com` accepts an
   * invite create only from the admin root, so the box must accept that
   * signature too or no invite of such an account could ever be redeemed.
   */
  adminRootPub?: Uint8Array;
  /**
   * The admin devices' grants from the device book: a device with an
   * admin-root-signed `admin` grant may sign admin-only orders too.
   */
  adminGrants?: () => readonly AdminGrantView[];
  /**
   * Called with every signed change this box accepted from a device or a
   * redeemer (docs/service-access-gating.md "One list per app"), so it can be
   * handed to the app's other servers. Box-internal changes aren't reported.
   */
  onEntry?: (serviceRef: string, entry: AccessEntry) => void;
  /**
   * Checks a `members.*` command another of the account's servers ran against the account history at the state it
   * names (the box's holder, `verifyRelayedBoxCommand`); null when it does not verify. Absent: such entries are refused.
   */
  verifyCommand?: (command: unknown, receipt: unknown) => Command | null;
  recordExecution?: (command: Command) => AccessOrderEntry["receipt"];
  onOrderEntry?: (serviceRef: string, entry: AccessOrderEntry) => Promise<void>;
  /** A command withdrawal took effect here: tell `.com` so the link stops redeeming. */
  onWithdrawn?: (serviceRef: string, inviteId: string) => void | Promise<void>;
  /** `.com`'s word on a rollover key (the box's CA chain and trusted clock); absent: app id rollovers are refused. */
  verifyRolloverAttestation?: (s: SignedRollover<AppAidRollover>) => { ok: true } | { ok: false; reason: string };
  /** Someone new joined an app through an invite redeemed on this box (an Activity entry for the owner). */
  onJoined?: (serviceRef: string) => void;
  /** Permissions a restore held back (N09): approved here, with an admin's signature over the draft. */
  drafts?: RestoredAccessDrafts | null;
  store: ServiceAccessStore;
  /** Resolve `serviceRef` (`<creator>-<slug>`) → installed? Guards set-mode (422 if not). */
  serviceInstalled: (serviceRef: string) => boolean;
  /** Base URL of the control plane the box redeems against. */
  controlPlaneBaseUrl: string;
  /**
   * MANUAL-finalize create fetch (v2 box-as-authority, any-device finalize). The
   * author no longer carries the signed create in a per-device cache — at
   * `POST /api/service-access/accept` the box FETCHES the owner's signed create
   * from `.com` by the acceptance's inviteId, STK-signing the query (it holds no
   * owner key). These three are what that fetch needs. When ANY is absent the
   * accept path falls back to accepting a client-supplied `{create, createSig}`
   * in the body (back-compat / no-AID transition), so it never hard-breaks.
   * Unused while that finalize is refused (security report F4); kept for an
   * author-signed finalize.
   */
  username?: string;
  /** The box's own FQDN — the server record `.com` resolves the STK against. */
  serverDomain?: string;
  /** The box's STK keypair — signs the by-inviteId create fetch. */
  stk?: Keypair;
  /** Injectable fetch (defaults to global). */
  fetchImpl?: typeof fetch;
  /**
   * Per-endpoint rate limit (M5): max requests per IP+endpoint per window.
   * Default 30/min. Applies to redeem / establish-session / accept (the knock
   * surface is rate-limited in serviceAccessWeb).
   */
  rateLimitPerMin?: number;
  /**
   * Household key provisioned to the box over its pinned pipe (UMK-derived;
   * flagshipserver.com never holds it). When present, the box can decrypt the
   * invite bundle (`{name, photo?}`) it stores as ciphertext. Optional — when
   * absent, `decryptBundle` returns null (the feature degrades, like SWK).
   */
  householdKey?: Uint8Array;
  /**
   * Browser-session store for the `Flagship-App-Session` cookie seam. When
   * present, a successful redeem (and `POST /api/service-access/establish-session`)
   * issues a cookie, and `decide` accepts it as well as the signed header — so a
   * friend who redeemed can reach the restricted service's WEBSITE in a plain
   * browser. Optional: absent ⇒ header-only enforcement (no behavior change).
   */
  sessions?: ServiceSessionStore;
  now?: () => number;
  /** Replay window for owner + visit + redeem envelopes. Default 5 min. */
  maxAgeMs?: number;
  /** Browser-session lifetime. Default 12h. */
  sessionTtlMs?: number;
}

/**
 * The serve-path decision: is this request allowed to reach `serviceRef`?
 * `open` ⇒ always; `restricted` ⇒ the request MUST carry EITHER a fresh
 * AID-signed visit proof (header `x-flagship-visit`, for app/web clients that
 * can sign) OR a live box-issued `Flagship-App-Session` cookie (for a plain
 * BROWSER, which cannot set the header). Either path must resolve to an AID
 * that is STILL in the service's allow-list (so a `.com` revoke kills both).
 */
export function decideServiceAccess(
  opts: Pick<ServiceAccessHttpOptions, "serverId" | "store"> & {
    sessions?: ServiceSessionStore;
    now?: () => number;
    maxAgeMs?: number;
  },
  serviceRef: string,
  req: HttpRequest,
): AccessDecision {
  if (opts.store.mode(serviceRef) === "open") return { allow: true, reason: "open" };
  const now = (opts.now ?? (() => Date.now()))();
  const maxAgeMs = opts.maxAgeMs ?? 5 * 60_000;

  const header = req.headers[VISIT_PROOF_HEADER];
  if (typeof header !== "string" || header.length === 0) {
    // No signed header — try a browser session cookie before denying.
    if (opts.sessions) {
      const token = readSessionCookie(req.headers.cookie);
      if (token) {
        const sess = opts.sessions.lookup(token, now);
        if (sess && sess.serviceRef === serviceRef && opts.store.isAllowed(serviceRef, sess.aid)) {
          return { allow: true, reason: "cookie" };
        }
      }
    }
    return { allow: false, reason: "no-proof" };
  }
  let parsed: { proof: ServiceVisitProof; sig: Uint8Array } | null;
  try {
    parsed = parseVisitHeader(header);
  } catch {
    parsed = null;
  }
  if (!parsed) return { allow: false, reason: "bad-proof" };
  const { proof, sig } = parsed;
  if (proof.serverId !== opts.serverId || proof.serviceRef !== serviceRef) {
    return { allow: false, reason: "bad-proof" };
  }
  if (Math.abs(now - proof.issuedAt) > maxAgeMs) return { allow: false, reason: "stale-proof" };
  if (!verifyServiceVisitProof(proof, sig, proof.visitorAID)) {
    return { allow: false, reason: "bad-proof" };
  }
  if (!opts.store.isAllowed(serviceRef, bytesToHex(proof.visitorAID))) {
    return { allow: false, reason: "not-allowed" };
  }
  return { allow: true, reason: "allow-listed" };
}

export interface ServiceAccessHttp {
  /** Pre-handler chain entry: serves `/api/service-access` + `/api/service-invites/redeem`. */
  handle: (req: HttpRequest) => Promise<HttpResponse | null>;
  /** Serve-path guard the per-service proxy calls before forwarding. */
  decide: (serviceRef: string, req: HttpRequest) => AccessDecision;
  /**
   * Decrypt an invite's `{name, photo?}` bundle with the provisioned household
   * key, or null when no household key is provisioned / the ciphertext is bad.
   */
  decryptBundle: (encryptedBundleHex: string, inviteId: string) => InviteBundle | null;
  store: ServiceAccessStore;
  /** Which apps a signed invite revoke may prune here (the revocation poller uses it too). */
  verifyWithdraw: (r: RevokeServiceInvite, sig: Uint8Array) => string[];
  /**
   * Verify and apply an entry another of the account's servers handed over
   * (no freshness window: latest order wins per target). `rank` entries are
   * the members module's (`skipped` here).
   */
  applyEntry: (serviceRef: string, entry: AccessEntry) => Promise<EntryResult>;
  /** The effects of the admin's `members.access-mode` and `members.remove` commands (box command gate executors). */
  executeMode: (cmd: Command) => Promise<CommandExecution>;
  executeRemove: (cmd: Command) => Promise<CommandExecution>;
  executeWithdraw: (cmd: Command) => Promise<CommandExecution>;
  /** The browser-session store, when the cookie seam is enabled (else undefined). */
  sessions?: ServiceSessionStore;
}

/** Header a client presents the establish-session nonce-challenge answer under. */
export const ESTABLISH_NONCE_HEADER = "x-flagship-establish-nonce";

/**
 * In-memory single-use nonce store for the establish-session challenge (M3). A
 * captured 5-min visit proof shouldn't mint a 12h transferable cookie, so
 * establish-session is a two-step handshake: the client first GETs a fresh
 * short-lived nonce bound to its connection, then presents the SAME nonce inside
 * the signed proof body — the nonce is consumed on use (no replay), and the
 * cookie is additionally pinned to a client fingerprint (UA) so a lifted cookie
 * doesn't travel.
 */
class EstablishNonceStore {
  private nonces = new Map<string, number>(); // nonce → expiresAt
  constructor(private readonly ttlMs = 2 * 60_000) {}
  mint(now: number): string {
    this.prune(now);
    const nonce = bytesToHex(randomBytes(16));
    this.nonces.set(nonce, now + this.ttlMs);
    return nonce;
  }
  /** Consume a nonce (single-use). Returns true iff it was live. */
  consume(nonce: string, now: number): boolean {
    const exp = this.nonces.get(nonce);
    if (exp === undefined) return false;
    this.nonces.delete(nonce);
    return exp > now;
  }
  private prune(now: number): void {
    for (const [n, exp] of this.nonces) if (exp <= now) this.nonces.delete(n);
  }
}

/** Simple fixed-window per-key rate limiter (M5). */
class RateLimiter {
  private hits = new Map<string, { count: number; resetAt: number }>();
  constructor(private readonly maxPerWindow: number, private readonly windowMs = 60_000) {}
  /** Returns true iff this call is allowed (under the limit). */
  allow(key: string, now: number): boolean {
    const e = this.hits.get(key);
    if (!e || e.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowMs });
      this.prune(now);
      return true;
    }
    if (e.count >= this.maxPerWindow) return false;
    e.count++;
    return true;
  }
  private prune(now: number): void {
    if (this.hits.size < 4096) return;
    for (const [k, e] of this.hits) if (e.resetAt <= now) this.hits.delete(k);
  }
}

/** Best-effort client key for rate-limiting / cookie-pinning (no real IP on the box loopback). */
function clientKey(req: HttpRequest): string {
  const fwd = req.headers["x-forwarded-for"];
  const ip = typeof fwd === "string" ? fwd.split(",")[0]!.trim() : "";
  return ip || req.headers["user-agent"] || "anon";
}

export function buildServiceAccessHttp(opts: ServiceAccessHttpOptions): ServiceAccessHttp {
  const now = opts.now ?? (() => Date.now());
  const maxAgeMs = opts.maxAgeMs ?? 5 * 60_000;
  const sessionTtlMs = opts.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const establishNonces = new EstablishNonceStore();
  const rateLimiter = new RateLimiter(opts.rateLimitPerMin ?? 30);
  /** The join running per invite (`<serviceRef>\n<inviteId>`): bindJoin's check and add are one step. */
  const inviteLocks = new Map<string, Promise<void>>();

  const pinnedRoot = opts.adminRootPub && opts.adminRootPub.length === 32 ? opts.adminRootPub : undefined;
  /** An admin-only order: the admin root (or an admin device) on a pinned box, the owner key otherwise. */
  function adminSigned<T>(order: T, sig: Uint8Array, verify: (o: T, s: Uint8Array, pub: Uint8Array) => boolean): boolean {
    return authorizeSensitiveOrder({
      order,
      signature: sig,
      verify,
      ownerIrkPub: opts.ownerIrkPub,
      ...(pinnedRoot ? { adminRootPub: pinnedRoot } : {}),
      username: opts.username ?? "",
      activeGrants: opts.adminGrants?.() ?? [],
      now: now(),
    });
  }
  const withdrawAdminSigned = (r: RevokeServiceInvite, sig: Uint8Array) =>
    adminSigned(r, sig, verifyRevokeServiceInvite) ||
    // A box with no admin root: the owner's AID is the owner's key too.
    (!pinnedRoot && !!opts.ownerAidPub && verifyRevokeServiceInvite(r, sig, opts.ownerAidPub));
  const withdraw = buildInviteWithdrawVerifier({ store: opts.store, adminSigned: withdrawAdminSigned });

  const decide = (serviceRef: string, req: HttpRequest): AccessDecision =>
    decideServiceAccess(
      { serverId: opts.serverId, store: opts.store, sessions: opts.sessions, now, maxAgeMs },
      serviceRef,
      req,
    );

  const decryptBundle = (encryptedBundleHex: string, inviteId: string): InviteBundle | null => {
    if (!opts.householdKey) return null;
    try {
      return openInviteBundle(encryptedBundleHex, opts.householdKey, inviteId);
    } catch {
      return null;
    }
  };

  async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    // Mode and removal are the admin's `members.access-mode` and `members.remove` commands (`POST /api/commands`);
    // their effects are `executeMode` and `executeRemove` below (Q01 P30).
    if (req.path === "/api/service-access/restored" && req.method === "POST") {
      return handleApproveRestored(req);
    }
    // Withdraw an invite: an admin's revoke, or the creating device's own
    // while it is still manager-class in that app. Prunes who joined through it.
    if (req.path === "/api/service-access/invite-withdraw" && req.method === "POST") {
      if (!rateLimiter.allow(`withdraw:${clientKey(req)}`, now())) return bad(429, "rate limited");
      return handleWithdraw(req);
    }
    // M3 — establish-session nonce challenge: a client GETs a fresh single-use
    // nonce, then echoes it inside the signed proof body on the POST below.
    if (req.path === "/api/service-access/establish-session/nonce" && req.method === "GET") {
      return jsonResponse(200, { nonce: establishNonces.mint(now()) });
    }
    // Friend's app/web establishes a browser cookie from an AID-signed proof.
    if (req.path === "/api/service-access/establish-session" && req.method === "POST") {
      if (!rateLimiter.allow(`establish:${clientKey(req)}`, now())) return bad(429, "rate limited");
      return handleEstablishSession(req);
    }
    // MANUAL-approve: the AUTHOR submits the friend's AID-signed acceptance + the
    // owner's signed create; the box verifies both, then binds the contact AID.
    if (req.path === "/api/service-access/accept" && req.method === "POST") {
      if (!rateLimiter.allow(`accept:${clientKey(req)}`, now())) return bad(429, "rate limited");
      return handleAccept(req);
    }
    // Access-state read: GET /api/service-access/<serviceRef>. Unauthenticated
    // (the mode is already behaviorally observable; only the AID COUNT, never
    // the AIDs themselves, is exposed) so every client renders the true toggle
    // without a signature on a plain refresh.
    if (req.path.startsWith("/api/service-access/") && req.method === "GET") {
      const serviceRef = decodeURIComponent(req.path.slice("/api/service-access/".length));
      if (serviceRef.length === 0 || serviceRef.includes("/")) return bad(404, "not found");
      return jsonResponse(200, {
        serviceRef,
        mode: opts.store.mode(serviceRef),
        allowCount: opts.store.allowList(serviceRef).length,
      });
    }
    if (req.path === "/api/service-invites/redeem" && req.method === "POST") {
      if (!rateLimiter.allow(`redeem:${clientKey(req)}`, now())) return bad(429, "rate limited");
      return handleRedeem(req);
    }
    // A member changed their account key: their id for one app moves to the one the new key gives.
    if (req.path === "/api/service-access/aid-rollover" && req.method === "POST") {
      if (!rateLimiter.allow(`rollover:${clientKey(req)}`, now())) return bad(429, "rate limited");
      return handleAidRollover(req);
    }
    return null;
  }

  /** This box's account zone (`<account>.<apex>`): the zone every app id a visitor signs for here is derived under. */
  function ownZone(): string {
    return opts.serverId.toLowerCase().replace(/\.$/, "").split(".").slice(1).join(".");
  }

  /** The three signatures and, unless `fromJournal`, nothing else: what both the route and a sibling's entry need. */
  function checkAidRollover(signed: SignedRollover<AppAidRollover>): { ok: true } | { ok: false; status: number; code: string } {
    const r = signed.rollover;
    if (r.accountZone !== ownZone()) return { ok: false, status: 403, code: "other-account" };
    if (!opts.serviceInstalled(r.appRef)) return { ok: false, status: 404, code: "no-such-app" };
    const sigs = verifyAppAidRolloverSignatures(signed);
    if (!sigs.ok) return { ok: false, status: 403, code: sigs.reason };
    return { ok: true };
  }

  /**
   * POST /api/service-access/aid-rollover `{ rollover }` — a member's app id moves to the one their new account key
   * gives (identityRollover.ts): signed by the old id, the new id and a rollover key `.com` attested for a device
   * current after the change. The same move again answers `applied: false`; a second move from the same old id is
   * refused (the first one in wins). The old id's browser sessions end, and the app's other servers follow from its
   * journal.
   */
  async function handleAidRollover(req: HttpRequest): Promise<HttpResponse> {
    let body: Record<string, unknown> | null = null;
    try {
      body = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
    } catch {
      body = null;
    }
    const signed = parseSignedAppAidRollover(body?.rollover);
    if (!signed) return jsonResponse(400, { error: "malformed rollover", code: "malformed" });
    const r = signed.rollover;
    const c = checkAidRollover(signed);
    if (!c.ok) return jsonResponse(c.status, { error: "this rollover can't be taken here", code: c.code });
    const att = opts.verifyRolloverAttestation?.(signed) ?? { ok: false as const, reason: "no-authorized-ca-keys" };
    if (!att.ok) {
      const status = att.reason === "no-authorized-ca-keys" || att.reason === "pin-unconfigured" ? 503 : 403;
      return jsonResponse(status, { error: "the rollover key isn't vouched for", code: att.reason });
    }
    const known = opts.store.allowList(r.appRef).includes(r.oldAidPubHex) || opts.store.hasRolled(r.appRef, r.oldAidPubHex);
    if (!known) return jsonResponse(404, { error: "that id isn't a member of this app", code: "not-a-member" });
    const result = await opts.store.rollAid(r.appRef, r.oldAidPubHex, r.newAidPubHex);
    if (result === "stale") return jsonResponse(409, { error: "this id already moved to another", code: "already-moved" });
    if (result === "applied") {
      await opts.sessions?.closeAllForAid(r.oldAidPubHex).catch(() => 0);
      opts.onEntry?.(r.appRef, { kind: "aid-rollover", rollover: signed as unknown as Record<string, unknown> });
    }
    return jsonResponse(200, { ok: true, applied: result === "applied" });
  }

  /**
   * POST /api/service-access/establish-session — a friend who already redeemed
   * (their AID is allow-listed) presents the SAME AID-signed `ServiceVisitProof`
   * the `x-flagship-visit` header carries (base64 body); the box mints a browser
   * cookie so a plain browser can then reach the restricted service. 400 on an
   * unparseable proof; 403 on a serverId/stale/signature failure; 401 if the AID
   * is not allow-listed for that restricted service; 404 when sessions are off.
   */
  async function handleEstablishSession(req: HttpRequest): Promise<HttpResponse> {
    if (!opts.sessions) return bad(404, "sessions not enabled");
    // M3 — single-use nonce challenge: the client must first GET a nonce and
    // present it here, so a captured visit proof can't be replayed into a fresh
    // long-lived cookie. The nonce is consumed (no replay) before any minting.
    const nonce = req.headers[ESTABLISH_NONCE_HEADER];
    if (typeof nonce !== "string" || !establishNonces.consume(nonce, now())) {
      return bad(403, "missing or stale establish nonce");
    }
    let parsed: { proof: ServiceVisitProof; sig: Uint8Array } | null;
    try {
      parsed = parseVisitHeader(req.body.toString("utf8"));
    } catch {
      parsed = null;
    }
    if (!parsed) return bad(400, "malformed visit proof");
    const { proof, sig } = parsed;
    if (proof.serverId !== opts.serverId) return bad(403, "serverId mismatch");
    if (Math.abs(now() - proof.issuedAt) > maxAgeMs) return bad(403, "stale request");
    if (!verifyServiceVisitProof(proof, sig, proof.visitorAID)) return bad(403, "invalid signature");
    const aidHex = bytesToHex(proof.visitorAID);
    await opts.store.ensureKnown(aidHex);
    if (opts.store.isCatchingUp(proof.serviceRef) && opts.store.principal(aidHex)?.kind !== "device") {
      return bad(503, "this server is catching up with the app's other servers: try again in a moment");
    }
    // A cookie is only issued to someone the service lets in (an account
    // device or co-manager not refused there, or an allow-listed AID): it
    // passes a restricted gate and, on any service, names the member to the
    // app (`appMemberSession.ts`).
    if (!opts.store.isAllowed(proof.serviceRef, aidHex)) {
      return bad(401, "not allow-listed for this service");
    }
    // Pin the cookie to the requesting client (UA) so a lifted token doesn't
    // travel to a different agent (M3 client-bind; re-checked in `decide`).
    const token = await opts.sessions.issue(proof.serviceRef, aidHex, now(), sessionTtlMs, {
      browserAgent: req.headers["user-agent"] ?? "",
    });
    return {
      status: 200,
      headers: { ...H, "set-cookie": sessionSetCookie(token, sessionTtlMs) },
      body: JSON.stringify({ established: true, serviceRef: proof.serviceRef, expiresInMs: sessionTtlMs }),
    };
  }

  async function executeMode(cmd: Command): Promise<CommandExecution> {
    const p = cmd.payload as { ref: string; mode: "open" | "members" };
    if (!opts.serviceInstalled(p.ref)) throw new CommandEffectError("no-such-app", "unknown service");
    const receipt = opts.recordExecution?.(cmd);
    // The proof is stored with the change, so a box that dies before journaling it still hands it on.
    const entry: AccessOrderEntry = { kind: "mode", command: cmd, ...(receipt ? { receipt } : {}) };
    if ((await opts.store.applyModeOrder(p.ref, p.mode === "members" ? "restricted" : "open", cmd.issuedAt, receipt ? entry : undefined)) === "stale") {
      throw new CommandEffectError("stale", "a newer change was already made: sign it again");
    }
    if (opts.onOrderEntry) await opts.onOrderEntry(p.ref, entry);
    else opts.onEntry?.(p.ref, entry);
    return { outcome: { ref: p.ref, mode: opts.store.mode(p.ref) } };
  }

  async function executeRemove(cmd: Command): Promise<CommandExecution> {
    const p = cmd.payload as { ref: string; target: string };
    const receipt = opts.recordExecution?.(cmd);
    const entry: AccessOrderEntry = { kind: "remove", command: cmd, ...(receipt ? { receipt } : {}) };
    const r = await opts.store.applyRemoveOrder(p.ref, p.target, cmd.issuedAt, receipt ? entry : undefined);
    if (r === "stale") throw new CommandEffectError("stale", "a newer change was already made: sign it again");
    if (opts.onOrderEntry) await opts.onOrderEntry(p.ref, entry);
    else opts.onEntry?.(p.ref, entry);
    // Idempotent: a no-op prune (AID already absent) still succeeds. The next request from that AID is denied
    // regardless (decide re-checks the list).
    return { outcome: { ref: p.ref, removed: r === "removed" } };
  }

  /** The effect of an admin's `members.invite-withdraw`: prune who joined, keep a tombstone, hand the order on. */
  async function executeWithdraw(cmd: Command): Promise<CommandExecution> {
    const p = cmd.payload as { ref: string; inviteId: string };
    if (!opts.serviceInstalled(p.ref)) throw new CommandEffectError("no-such-app", "unknown service");
    const receipt = opts.recordExecution?.(cmd);
    const entry: AccessOrderEntry = { kind: "withdraw-order", command: cmd, ...(receipt ? { receipt } : {}) };
    const pruned = await opts.store.revokeGroup(p.inviteId, p.ref);
    await opts.store.noteWithdrawn(p.ref, p.inviteId, cmd.issuedAt, WITHDRAWN_BY_COMMAND, receipt ? entry : undefined);
    if (opts.onOrderEntry) await opts.onOrderEntry(p.ref, entry);
    else opts.onEntry?.(p.ref, entry);
    await opts.onWithdrawn?.(p.ref, p.inviteId);
    return { outcome: { ref: p.ref, pruned } };
  }

  async function handleApproveRestored(req: HttpRequest): Promise<HttpResponse> {
    if (!opts.drafts) return bad(404, "nothing restored is waiting");
    const env = parseEnvelope(req);
    if (!env) return bad(400, "malformed body");
    let sig: Uint8Array;
    try {
      sig = hexToBytes(env.signature);
    } catch {
      return bad(400, "invalid signature hex");
    }
    const order = parseRestoredAccessApprove(env.request);
    if (!order) return bad(400, "malformed approval");
    if (Math.abs(now() - order.issuedAt) > ADMIN_ORDER_MAX_SKEW_MS) return bad(403, "stale request");
    if (!adminSigned(order, sig, verifyRestoredAccessApprove)) return bad(403, "only an admin device can approve restored permissions");
    const draft = opts.drafts.get(order.serviceRef);
    if (!draft) return bad(404, "nothing restored is waiting for this app");
    // The signature is over the digest the admin was shown: a replaced draft needs a new approval.
    if (draft.info.sha256 !== order.draftSha256) return bad(409, "the restored permissions changed: review them and approve again");
    if (!opts.serviceInstalled(order.serviceRef)) return bad(422, "unknown service");
    await opts.store.importEntry(order.serviceRef, draft.entry as Parameters<typeof opts.store.importEntry>[1]);
    await opts.drafts.remove(order.serviceRef);
    return jsonResponse(200, { ok: true, serviceRef: order.serviceRef, people: draft.info.people });
  }

  async function handleWithdraw(req: HttpRequest): Promise<HttpResponse> {
    let body: { revoke?: { inviteId?: unknown; issuedAt?: unknown }; signature?: unknown };
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return bad(400, "invalid json");
    }
    const r = body.revoke;
    if (
      !r ||
      typeof r.inviteId !== "string" ||
      !/^[A-Za-z0-9._-]{1,128}$/.test(r.inviteId) ||
      typeof r.issuedAt !== "number" ||
      typeof body.signature !== "string" ||
      !/^[0-9a-f]{128}$/i.test(body.signature)
    ) {
      return bad(400, "malformed withdraw");
    }
    if (Math.abs(now() - r.issuedAt) > ADMIN_ORDER_MAX_SKEW_MS) return bad(403, "stale request");
    const revoke: RevokeServiceInvite = { inviteId: r.inviteId, issuedAt: r.issuedAt };
    const known = opts.store.servicesWithInvite(revoke.inviteId);
    if (known.length === 0) return jsonResponse(200, { ok: true, pruned: 0 });
    const signature = body.signature.toLowerCase();
    const refs = withdraw(revoke, hexToBytes(signature));
    if (refs.length === 0) {
      return bad(403, "only an admin, or the device that sent this invite while it may still invite here, can withdraw it");
    }
    let pruned = 0;
    for (const ref of refs) {
      pruned += await opts.store.revokeGroup(revoke.inviteId, ref);
      await opts.store.noteWithdrawn(ref, revoke.inviteId, revoke.issuedAt, signature);
      opts.onEntry?.(ref, { kind: "withdraw", revoke, signature });
    }
    return jsonResponse(200, { ok: true, pruned });
  }

  async function handleRedeem(req: HttpRequest): Promise<HttpResponse> {
    let body: {
      secret?: unknown;
      secretHash?: unknown;
      visitorAID?: unknown;
      aidSig?: unknown;
      redeemedAt?: unknown;
    };
    try {
      body = JSON.parse(req.body.toString("utf8"));
    } catch {
      return bad(400, "invalid json");
    }
    // The box accepts EITHER the raw 32-byte secret (then hashes it) or the
    // hash directly. The friend's AID sig is over { secretHash, visitorAID,
    // redeemedAt } regardless.
    let secretHash: string;
    if (typeof body.secret === "string" && /^[0-9a-f]{64}$/i.test(body.secret)) {
      secretHash = serviceInviteSecretHash(hexToBytes(body.secret));
    } else if (typeof body.secretHash === "string" && /^[0-9a-f]{64}$/i.test(body.secretHash)) {
      secretHash = body.secretHash.toLowerCase();
    } else {
      return bad(400, "secret or secretHash required");
    }
    if (
      typeof body.visitorAID !== "string" ||
      !/^[0-9a-f]{64}$/i.test(body.visitorAID) ||
      typeof body.aidSig !== "string" ||
      !/^[0-9a-f]{128}$/i.test(body.aidSig) ||
      typeof body.redeemedAt !== "number"
    ) {
      return bad(400, "malformed redeem body");
    }
    if (Math.abs(now() - body.redeemedAt) > maxAgeMs) return bad(403, "stale request");

    const visitorAID = body.visitorAID.toLowerCase();
    // Verify the friend controls visitorAID BEFORE calling .com (so the box is
    // not a confused deputy binding a victim's AID to a held secret).
    const proofOk = verifyServiceVisitRedeem(secretHash, visitorAID, body.redeemedAt, body.aidSig);
    if (!proofOk) return bad(403, "invalid AID signature");

    // Delegate the first-bind arbitration to `.com`, which returns the owner's
    // SIGNED create so the box verifies the owner's authority ITSELF (it does NOT
    // trust `.com`'s serviceRef/boundAID alone — box-as-authority, v2 Phase 1).
    let comRes: Response;
    try {
      comRes = await fetchImpl(`${opts.controlPlaneBaseUrl}/api/service-invites/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ secretHash, visitorAID, aidSig: body.aidSig, redeemedAt: body.redeemedAt }),
      } as RequestInit);
    } catch {
      return bad(502, "control plane unreachable");
    }
    if (comRes.status === 404) return bad(404, "unknown invite");
    if (comRes.status === 409) return bad(409, "already bound to another account");
    if (comRes.status === 403) return bad(403, "invite revoked");
    if (comRes.status === 410) return bad(410, "invite expired or full");
    if (!comRes.ok) return bad(502, "redeem rejected upstream");

    let comBody: {
      pending?: unknown;
      approvalMode?: unknown;
      serviceRef?: unknown;
      boundAID?: unknown;
      firstBind?: unknown;
      create?: unknown;
      createSig?: unknown;
      creatorPubHex?: unknown;
    };
    try {
      comBody = (await comRes.json()) as typeof comBody;
    } catch {
      return bad(502, "bad upstream response");
    }

    // Verify the owner's signed create (box-as-authority): a rogue `.com` cannot
    // forge the owner's AID/IRK signature, so it cannot fabricate a binding for a
    // service the owner never invited to. The create's secretHash MUST match the
    // redeemed secret (else `.com` could substitute a DIFFERENT real create).
    const verified = await verifyComCreate(comBody.create, comBody.createSig, secretHash, comBody.creatorPubHex);
    if (!verified) return bad(403, "owner create signature did not verify");
    if (!opts.serviceInstalled(verified.serviceRef)) {
      return bad(409, "invite is not for a service hosted on this box");
    }

    // MANUAL-approve: `.com` returns {pending} with NO bind. The box does NOT
    // allow-list here — the author finalizes via POST /api/service-access/accept.
    if (comBody.pending === true || comBody.approvalMode === "manual") {
      return jsonResponse(200, {
        pending: true,
        approvalMode: "manual",
        serviceRef: verified.serviceRef,
      });
    }

    if (typeof comBody.boundAID !== "string" || !/^[0-9a-f]{64}$/i.test(comBody.boundAID)) {
      return bad(502, "incomplete upstream response");
    }
    // `.com` must say it bound THIS visitor (security report F4 d: an older
    // `.com` named the invite's first binder, and the box then handed a later
    // redeemer a session as that person). Anything else binds nobody.
    if (comBody.boundAID.toLowerCase() !== visitorAID) return bad(502, "upstream bound another account");
    // An id that moved (its holder changed their account key) joins nothing new: a removed device still holds it.
    if (opts.store.hasRolled(verified.serviceRef, visitorAID)) return bad(403, "this id moved to a new one: open the invite again");
    if (verified.expiresAt !== undefined && body.redeemedAt > verified.expiresAt) return bad(410, "invite expired");
    const join: AccessEntry = {
      kind: "join",
      create: comBody.create as Record<string, unknown>,
      createSig: String(comBody.createSig).toLowerCase(),
      redeem: { secretHash, visitorAID, redeemedAt: body.redeemedAt, aidSig: body.aidSig.toLowerCase() },
    };
    // Every invite binds under its inviteId so a revoke can prune the set; a
    // capped one counts this redemption on this box too (bindJoin).
    const wasIn = opts.store.grants(verified.serviceRef, visitorAID).includes(verified.inviteId);
    const bound = await bindJoin(verified, visitorAID, { at: body.redeemedAt, hash: entryHash(join) });
    if (bound) return bound;
    opts.onEntry?.(verified.serviceRef, join);
    // The owner hears of a new person on the server they joined through (the
    // app's other servers take the join quietly, so one join is one entry).
    if (!wasIn) {
      try {
        opts.onJoined?.(verified.serviceRef);
      } catch {
        /* a notice never stops a join */
      }
    }
    // Hand the redeemer a browser cookie bound to their own AID + this service.
    const boundAID = visitorAID;
    const responseHeaders: Record<string, string> = { ...H };
    if (opts.sessions) {
      const token = await opts.sessions.issue(verified.serviceRef, boundAID, now(), sessionTtlMs, {
        browserAgent: req.headers["user-agent"] ?? "",
      });
      responseHeaders["set-cookie"] = sessionSetCookie(token, sessionTtlMs);
    }
    return {
      status: 200,
      headers: responseHeaders,
      body: JSON.stringify({
        redeemed: true,
        approvalMode: "auto",
        firstBind: comBody.firstBind === true,
        serviceRef: verified.serviceRef,
        boundAID,
        tier: verified.tier,
      }),
    };
  }

  /**
   * POST /api/service-access/accept — the MANUAL-approve finalize, refused on
   * every request (security report F4 e): it took the friend's acceptance from
   * anyone, so a link holder could add any number of keys, past the invite's
   * cap, expiry and use. A finalize signed by the invite's author is future
   * work (docs/service-access-gating.md "Manual approval").
   */
  async function handleAccept(_req: HttpRequest): Promise<HttpResponse> {
    return {
      status: 410,
      headers: H,
      body: JSON.stringify({ error: "manual approval is unavailable", code: "manual-approval-unavailable" }),
    };
  }

  /**
   * Verify the `.com`-relayed signed create ITSELF and say who signed it
   * (docs/service-access-gating.md "Account members"): the admin root or an
   * admin device makes an ADMIN invite; a non-admin device of the account (its
   * key in the device book) a MEMBER invite, whose joins are capped at Member.
   * On a box with no admin root the owner's AID or IRK, or any device, is the
   * owner's authority (admin). The AID and IRK create nothing on a pinned box.
   * `.com`'s `creatorPubHex` is only a hint for which key to try first. When
   * `expectSecretHash` is given the create's secretHash must match the redeemed
   * secret. Returns the validated create fields, or null on any failure.
   */
  async function verifyComCreate(
    rawCreate: unknown,
    rawSig: unknown,
    expectSecretHash: string | undefined,
    creatorHint: unknown,
  ): Promise<{
    inviteId: string;
    serviceRef: string;
    secretHash: string;
    maxRedemptions?: number;
    expiresAt?: number;
    tier: InviteTier;
    creatorPub: string;
  } | null> {
    if (!rawCreate || typeof rawCreate !== "object") return null;
    if (typeof rawSig !== "string" || !/^[0-9a-f]{128}$/i.test(rawSig)) return null;
    const c = rawCreate as Record<string, unknown>;
    if (
      typeof c.inviteId !== "string" ||
      typeof c.authorAID !== "string" ||
      !/^[0-9a-f]{64}$/i.test(c.authorAID) ||
      typeof c.serviceRef !== "string" ||
      typeof c.secretHash !== "string" ||
      !/^[0-9a-f]{64}$/i.test(c.secretHash) ||
      typeof c.encryptedBundle !== "string" ||
      typeof c.issuedAt !== "number"
    ) {
      return null;
    }
    if (expectSecretHash !== undefined && c.secretHash.toLowerCase() !== expectSecretHash) {
      return null;
    }
    const create: CreateServiceInvite = {
      inviteId: c.inviteId,
      authorAID: hexToBytes(c.authorAID),
      serviceRef: c.serviceRef,
      secretHash: c.secretHash,
      encryptedBundle: c.encryptedBundle,
      issuedAt: c.issuedAt,
      ...(typeof c.maxRedemptions === "number" ? { maxRedemptions: c.maxRedemptions } : {}),
      ...(typeof c.expiresAt === "number" ? { expiresAt: c.expiresAt } : {}),
    };
    let sig: Uint8Array;
    try {
      sig = hexToBytes(rawSig);
    } catch {
      return null;
    }
    const hint = typeof creatorHint === "string" && /^[0-9a-f]{64}$/i.test(creatorHint) ? creatorHint.toLowerCase() : null;
    if (hint) await opts.store.ensureKnown(hint);
    const candidates: { pub: string; tier: InviteTier }[] = [];
    if (pinnedRoot) candidates.push({ pub: bytesToHex(pinnedRoot), tier: "admin" });
    for (const p of opts.store.accountPeople()) {
      if (p.kind !== "device" || p.legacy) continue;
      candidates.push({ pub: p.pub, tier: pinnedRoot && p.tier === "member" ? "member" : "admin" });
    }
    if (!pinnedRoot) {
      if (opts.ownerAidPub) candidates.push({ pub: bytesToHex(opts.ownerAidPub), tier: "admin" });
      candidates.push({ pub: bytesToHex(opts.ownerIrkPub), tier: "admin" });
    }
    // A co-manager's per-share member key (this server's shares, and other
    // servers' from the app's journal): Member only (docs "Co-manager invites").
    for (const k of opts.store.coManagerKeys(c.serviceRef)) candidates.push({ pub: k.pub, tier: "co-manager" });
    if (hint) candidates.sort((a, b) => (a.pub === hint ? -1 : b.pub === hint ? 1 : 0));
    const hit = candidates.find((k) => verifyCreateServiceInvite(create, sig, hexToBytes(k.pub)));
    if (!hit) return null;
    return {
      inviteId: create.inviteId,
      serviceRef: create.serviceRef,
      secretHash: create.secretHash.toLowerCase(),
      ...(create.maxRedemptions !== undefined ? { maxRedemptions: create.maxRedemptions } : {}),
      ...(create.expiresAt !== undefined ? { expiresAt: create.expiresAt } : {}),
      tier: hit.tier,
      creatorPub: hit.pub,
    };
  }

  /**
   * Let `aid` in through a verified create, or say why not: the invite was
   * withdrawn (a tombstone that verifies), its creator may no longer invite
   * here, or the list is full. The tier and creator land before the bind, so a
   * join is never briefly uncapped. Null when bound.
   */
  async function bindJoin(
    v: { serviceRef: string; inviteId: string; tier: InviteTier; creatorPub: string; maxRedemptions?: number },
    aid: string,
    redemption: { at: number; hash: string },
  ): Promise<HttpResponse | null> {
    // One join per invite at a time, so two can't both pass the cap (F4 b).
    const lockKey = `${v.serviceRef}\n${v.inviteId}`;
    const prev = inviteLocks.get(lockKey) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => (release = r));
    const tail = prev.then(() => mine);
    inviteLocks.set(lockKey, tail);
    await prev;
    try {
      if (withdrawnHere(v.serviceRef, v.inviteId, v.creatorPub)) return bad(403, "invite revoked");
      const refused = creatorRefusal(v);
      if (refused) return refused;
      await opts.store.setInviteTier(v.serviceRef, v.inviteId, v.tier);
      await opts.store.setInviteCreator(v.serviceRef, v.inviteId, v.creatorPub);
      // Every invite is a grant (a personal one holds one person), so revoking it
      // or giving it a role reaches exactly the people who joined through it.
      // A personal invite admits one redemption, a group link its cap (0: no cap).
      const cap = v.maxRedemptions === undefined ? 1 : v.maxRedemptions;
      if (cap > 0) {
        const r = await opts.store.admitRedemption(v.serviceRef, v.inviteId, aid, redemption.at, redemption.hash, cap);
        if (r === "full") return bad(409, "invite is full");
        if (r === "list-full") return bad(409, "service allow-list is full");
        return null;
      }
      const added = await opts.store.addAllowed(v.serviceRef, aid, v.inviteId);
      if (!added && !opts.store.isAllowed(v.serviceRef, aid)) return bad(409, "service allow-list is full");
      return null;
    } finally {
      release();
      if (inviteLocks.get(lockKey) === tail) inviteLocks.delete(lockKey);
    }
  }


  /** Whether a withdraw this box holds for the invite verifies (an admin's, or its creator's). */
  function withdrawnHere(serviceRef: string, inviteId: string, creatorPub: string): boolean {
    const t = opts.store.withdrawn(serviceRef, inviteId);
    if (!t) return false;
    // A command withdrawal was verified (command and authority) before it was stored.
    if (t.signature === WITHDRAWN_BY_COMMAND) return true;
    const r: RevokeServiceInvite = { inviteId, issuedAt: t.issuedAt };
    let sig: Uint8Array;
    try {
      sig = hexToBytes(t.signature);
    } catch {
      return false;
    }
    if (withdrawAdminSigned(r, sig)) return true;
    try {
      return verifyRevokeServiceInvite(r, sig, hexToBytes(creatorPub));
    } catch {
      return false;
    }
  }

  /**
   * A `share` entry: the owner's grant verified under the admin-only key, and
   * its end (the owner's revoke under that key, or the co-manager's leave
   * under the grant's member key) when there is one.
   */
  function verifiedShare(e: Extract<AccessEntry, { kind: "share" }>): { shareId: string; rec: CoManagerRecord } | null {
    const g = parseServerShareGrant(e.grant);
    if (!g) return null;
    let sig: Uint8Array;
    try {
      sig = hexToBytes(e.signature);
    } catch {
      return null;
    }
    if (!adminSigned(g, sig, verifyServerShareGrant)) return null;
    // The member key may have moved since the key the grant names (the member changed their account key).
    const rolls = (e.rollovers ?? []).map((x) => parseSignedShareMemberRollover(x));
    if (rolls.some((x) => x === null)) return null;
    const chain = rolls as SignedRollover<ShareMemberRollover>[];
    if (!rolloverChainOk(chain, g.serverDomain, g.shareId, g.memberPubHex)) return null;
    const key = chain.length ? chain[chain.length - 1]!.rollover.newMemberPubHex : g.memberPubHex;
    let ended = false;
    if (e.end) {
      let endSig: Uint8Array;
      try {
        endSig = hexToBytes(e.end.signature);
      } catch {
        return null;
      }
      if (e.end.kind === "revoke") {
        const r = parseServerShareRevoke(e.end.revoke);
        if (!r || r.shareId !== g.shareId || r.serverDomain !== g.serverDomain) return null;
        if (!adminSigned(r, endSig, verifyServerShareRevoke)) return null;
      } else {
        const l = parseServerShareLeave(e.end.leave);
        if (!l || l.shareId !== g.shareId || l.serverDomain !== g.serverDomain || l.memberPubHex !== key) return null;
        if (!verifyServerShareLeave(l, endSig, hexToBytes(key))) return null;
      }
      ended = true;
    }
    return {
      shareId: g.shareId,
      rec: {
        pub: key,
        level: g.level,
        label: g.label,
        serverDomain: g.serverDomain,
        issuedAt: g.issuedAt,
        ended,
        ...(chain.length ? { former: [g.memberPubHex, ...chain.slice(0, -1).map((x) => x.rollover.newMemberPubHex)] } : {}),
      },
    };
  }

  async function applyEntry(serviceRef: string, e: AccessEntry): Promise<EntryResult> {
    switch (e.kind) {
      case "rank":
        return "skipped";
      case "share": {
        const v = verifiedShare(e);
        if (!v || !opts.serviceInstalled(serviceRef)) return "refused";
        return opts.store.noteCoManager(serviceRef, v.shareId, v.rec);
      }
      case "mode": {
        const c = opts.verifyCommand?.(e.command, e.receipt);
        if (!c || c.op !== "members.access-mode" || c.payload.ref !== serviceRef || !opts.serviceInstalled(serviceRef)) return "refused";
        return (await opts.store.applyModeOrder(serviceRef, c.payload.mode === "members" ? "restricted" : "open", c.issuedAt)) === "ok" ? "applied" : "stale";
      }
      case "remove": {
        const c = opts.verifyCommand?.(e.command, e.receipt);
        if (!c || c.op !== "members.remove" || c.payload.ref !== serviceRef) return "refused";
        const r = await opts.store.applyRemoveOrder(serviceRef, c.payload.target as string, c.issuedAt);
        return r === "stale" ? "stale" : r === "removed" ? "applied" : "unchanged";
      }
      case "withdraw-order": {
        const c = opts.verifyCommand?.(e.command, e.receipt);
        if (!c || c.op !== "members.invite-withdraw" || c.payload.ref !== serviceRef) return "refused";
        const inviteId = c.payload.inviteId as string;
        // Kept even for an invite not seen here: a later join through it is refused.
        await opts.store.noteWithdrawn(serviceRef, inviteId, c.issuedAt, WITHDRAWN_BY_COMMAND);
        return (await opts.store.revokeGroup(inviteId, serviceRef)) > 0 ? "applied" : "unchanged";
      }
      case "withdraw": {
        const r: RevokeServiceInvite = { inviteId: e.revoke.inviteId, issuedAt: e.revoke.issuedAt };
        const sig = hexToBytes(e.signature);
        const refs = withdraw(r, sig).filter((x) => x === serviceRef);
        // A withdraw for an invite not seen here yet is kept: a later join
        // through it is refused once its creator is known (withdrawnHere).
        await opts.store.noteWithdrawn(serviceRef, r.inviteId, r.issuedAt, e.signature.toLowerCase());
        if (refs.length === 0) return "unchanged";
        return (await opts.store.revokeGroup(r.inviteId, serviceRef)) > 0 ? "applied" : "unchanged";
      }
      case "join": {
        const d = e.redeem;
        const aid = d.visitorAID.toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(aid) || !/^[0-9a-f]{64}$/i.test(d.secretHash)) return "refused";
        if (!verifyServiceVisitRedeem(d.secretHash.toLowerCase(), aid, d.redeemedAt, d.aidSig)) return "refused";
        const v = await peerCreate(e.create, e.createSig, d.secretHash.toLowerCase());
        if (!v || v.serviceRef !== serviceRef || !opts.serviceInstalled(serviceRef)) return "refused";
        return joinFromPeer(v, aid, d.redeemedAt, entryHash(e));
      }
      case "accept":
        // A manual-approve acceptance carried no author proof (security report
        // F4 e): no server lets one in any more, whichever server took it.
        return "refused";
      case "aid-rollover": {
        // `.com`'s word on the rollover key was checked when the entry arrived (memberRollover.ts).
        const signed = parseSignedAppAidRollover(e.rollover);
        if (!signed || signed.rollover.appRef !== serviceRef || !checkAidRollover(signed).ok) return "refused";
        const r = await opts.store.rollAid(serviceRef, signed.rollover.oldAidPubHex, signed.rollover.newAidPubHex);
        if (r === "applied") await opts.sessions?.closeAllForAid(signed.rollover.oldAidPubHex).catch(() => 0);
        return r;
      }
    }
  }

  /**
   * A create handed over with a join: when its signer isn't in this box's
   * device book yet (a device added since the last refresh), refresh once.
   */
  async function peerCreate(create: unknown, sig: unknown, secretHash: string | undefined) {
    const v = await verifyComCreate(create, sig, secretHash, undefined);
    if (v) return v;
    await opts.store.refreshAccountPeople();
    return verifyComCreate(create, sig, secretHash, undefined);
  }

  /**
   * A join another server accepted (`.com` arbitrated it there): this box
   * re-checks the create, the expiry, a later removal of the person, a
   * withdraw it holds, the creator and the cap. The cap is decided the same
   * way on every server (the first N redemptions by time, then entry hash), so
   * a refused join stays refused when a slot is freed by a removal.
   */
  async function joinFromPeer(
    v: { serviceRef: string; inviteId: string; tier: InviteTier; creatorPub: string; maxRedemptions?: number; expiresAt?: number },
    aid: string,
    at: number,
    hash: string,
  ): Promise<EntryResult> {
    const already = opts.store.grants(v.serviceRef, aid).includes(v.inviteId);
    if (already) return "unchanged";
    if (v.expiresAt !== undefined && at > v.expiresAt) return "refused";
    if (opts.store.removedAfter(v.serviceRef, aid, at)) return "stale";
    return (await bindJoin(v, aid, { at, hash })) ? "refused" : "applied";
  }

  /**
   * A non-admin device's links let new people in only while that device is
   * still manager-class in the app (a demoted or refused device's open links
   * stop working; whoever already joined stays). Null when the join may go on.
   */
  function creatorRefusal(v: { serviceRef: string; inviteId: string; tier: InviteTier; creatorPub: string }): HttpResponse | null {
    if (v.tier === "admin") return null;
    const recorded = opts.store.inviteCreator(v.serviceRef, v.inviteId) ?? v.creatorPub;
    if (v.tier === "co-manager") {
      if (opts.store.coManagerInviteStanding(v.serviceRef, recorded).ok) return null;
      return bad(403, "the person who sent this invite can no longer invite people to this app: ask for a new link");
    }
    const p = opts.store.principal(recorded);
    if (p && isManagerClass(opts.store.accountRank(v.serviceRef, p))) return null;
    return bad(403, "the device that sent this invite can no longer invite people to this app: ask for a new link");
  }

  return { handle, decide, decryptBundle, store: opts.store, sessions: opts.sessions, verifyWithdraw: withdraw, applyEntry, executeMode, executeRemove, executeWithdraw };

  // Local: verify the AID sig over the redeem tuple (mirrors .com's check; the
  // box does it first so it never relays a forged binding request upstream).
  function verifyServiceVisitRedeem(
    secretHash: string,
    visitorAID: string,
    redeemedAt: number,
    aidSigHex: string,
  ): boolean {
    try {
      // Re-verify the friend's AID sig over the SAME RedeemServiceInvite shape
      // `.com` will check, so the box never relays a forged binding upstream.
      return verifyRedeemServiceInvite(
        { secretHash, visitorAID: hexToBytes(visitorAID), redeemedAt },
        hexToBytes(aidSigHex),
        hexToBytes(visitorAID),
      );
    } catch {
      return false;
    }
  }
}

/** What applying a handed-over entry did. */
export type EntryResult = "applied" | "unchanged" | "stale" | "refused" | "skipped";

/** How old an admin-only order (or a withdraw) may be when it reaches the box. */
export const ADMIN_ORDER_MAX_SKEW_MS = 10 * 60_000;

/**
 * Which of this box's apps a signed invite revoke may prune
 * (docs/service-access-gating.md "Account members"): every app that knows the
 * invite when an admin signed it; otherwise only the apps where the invite's
 * recorded creator signed it and is still manager-class there (a device
 * demoted below manager, or refused, withdraws nobody). Empty when nothing may
 * be pruned.
 */
export function buildInviteWithdrawVerifier(opts: {
  store: Pick<
    ServiceAccessStore,
    "servicesWithInvite" | "inviteCreator" | "inviteTier" | "principal" | "accountRank" | "coManagerInviteStanding"
  >;
  adminSigned: (r: RevokeServiceInvite, sig: Uint8Array) => boolean;
}): (r: RevokeServiceInvite, sig: Uint8Array) => string[] {
  return (r, sig) => {
    const refs = opts.store.servicesWithInvite(r.inviteId);
    if (refs.length === 0) return [];
    if (opts.adminSigned(r, sig)) return refs;
    return refs.filter((ref) => {
      const tier = opts.store.inviteTier(ref, r.inviteId);
      if (tier !== "member" && tier !== "co-manager") return false;
      const creator = opts.store.inviteCreator(ref, r.inviteId);
      if (!creator) return false;
      let ok = false;
      try {
        ok = verifyRevokeServiceInvite(r, sig, hexToBytes(creator));
      } catch {
        ok = false;
      }
      if (!ok) return false;
      if (tier === "co-manager") return opts.store.coManagerInviteStanding(ref, creator).ok;
      const p = opts.store.principal(creator);
      return p !== null && isManagerClass(opts.store.accountRank(ref, p));
    });
  };
}

export interface RevocationPollerOptions {
  controlPlaneBaseUrl: string;
  /** The account username (the `.com` path segment). */
  username: string;
  /** The owner's STABLE AID (hex) — the authorAID the invites are scoped to. */
  authorAidHex: string;
  /** The box's own FQDN — `.com` resolves the STK against this server record. */
  serverDomain: string;
  /** The box's STK keypair — the box holds NO owner key, so it STK-signs the poll. */
  stk: Keypair;
  store: ServiceAccessStore;
  /**
   * Which of this box's apps a signed revoke may prune
   * ({@link buildInviteWithdrawVerifier}). A row without a signed revoke, or
   * one this returns nothing for, prunes nobody.
   */
  verifyRevoke: (r: RevokeServiceInvite, sig: Uint8Array) => string[];
  fetchImpl?: typeof fetch;
  now?: () => number;
  /** Poll cadence (ms) — reuses the daemon-status heartbeat cadence. Default 5 min. */
  intervalMs?: number;
  /** Fired each time `.com` answered a poll (N07: the box has just heard the current revocations). */
  onAnswered?: (at: number) => void;
}

export interface RevocationPoller {
  /** Poll `.com` once + self-prune. Returns the number of AIDs pruned. */
  pollOnce(): Promise<number>;
  /** Start the heartbeat-cadence poll loop. */
  start(): void;
  /** Stop the loop. */
  stop(): void;
}

/**
 * v2 box-as-authority revocation convergence: the box POLLS `.com`'s
 * `revoked-since` on a heartbeat cadence and self-prunes the revoked AIDs (a
 * group revoke prunes the whole inviteId set), so a `.com` revoke is SUFFICIENT
 * and multi-box self-heals. The instant owner-prune (`allow-remove`) stays as the
 * PRIMARY path; this is the convergence backstop. The box authenticates with its
 * STK (it holds no owner key); `.com` verifies the STK against the registered
 * server record + that the server belongs to this username.
 */
export function buildRevocationPoller(opts: RevocationPollerOptions): RevocationPoller {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? (() => Date.now());
  const intervalMs = opts.intervalMs ?? 5 * 60_000;
  let cursor = 0;
  let timer: ReturnType<typeof setInterval> | null = null;

  async function pollOnce(): Promise<number> {
    const query: ServiceInviteListQuery = {
      username: opts.username,
      authorAID: opts.authorAidHex.toLowerCase(),
      scope: "revoked-since",
      cursor,
      issuedAt: now(),
    };
    const sig = bytesToHex(signServiceInviteListQuery(query, opts.stk));
    const params = new URLSearchParams({
      authorAID: query.authorAID,
      scope: "revoked-since",
      cursor: String(cursor),
      issuedAt: String(query.issuedAt),
      sig,
      serverDomain: opts.serverDomain,
    });
    let res: Response;
    try {
      res = await fetchImpl(
        `${opts.controlPlaneBaseUrl}/api/users/${encodeURIComponent(opts.username)}/service-invites/revoked-since?${params.toString()}`,
        { method: "GET" } as RequestInit,
      );
    } catch {
      return 0; // best-effort; the instant owner-prune is the primary path
    }
    if (!res.ok) return 0;
    let body: {
      revoked?: {
        inviteId?: unknown;
        serviceRef?: unknown;
        boundAIDs?: unknown;
        revoke?: { inviteId?: unknown; issuedAt?: unknown } | null;
        revokeSig?: unknown;
      }[];
      cursor?: unknown;
    };
    try {
      body = (await res.json()) as typeof body;
    } catch {
      return 0;
    }
    opts.onAnswered?.(now());
    let pruned = 0;
    for (const r of body.revoked ?? []) {
      if (typeof r.inviteId !== "string") continue;
      // Only a revoke the box verifies itself prunes anyone: an admin's, or
      // the creating device's while it may still invite there. `.com`'s word
      // that an invite is revoked is not enough.
      const rv = r.revoke;
      if (
        !rv ||
        rv.inviteId !== r.inviteId ||
        typeof rv.issuedAt !== "number" ||
        typeof r.revokeSig !== "string" ||
        !/^[0-9a-f]{128}$/i.test(r.revokeSig)
      ) {
        continue;
      }
      // Kept even for an invite not seen here: a later join through it (on
      // this box, or handed over by another) is refused once it verifies.
      if (typeof r.serviceRef === "string") {
        await opts.store.noteWithdrawn(r.serviceRef, r.inviteId, rv.issuedAt, r.revokeSig);
      }
      const refs = opts.verifyRevoke({ inviteId: r.inviteId, issuedAt: rv.issuedAt }, hexToBytes(r.revokeSig));
      for (const ref of refs) {
        // Grant-prune by inviteId (covers personal + group; a personal invite is
        // a grant of one). Falls back to per-AID removal for any AID the grant
        // map didn't capture (an older bind), unless they hold another grant.
        pruned += await opts.store.revokeGroup(r.inviteId, ref);
        if (Array.isArray(r.boundAIDs) && r.serviceRef === ref) {
          for (const aid of r.boundAIDs) {
            if (typeof aid === "string" && (await opts.store.removeIfUngranted(ref, aid))) pruned++;
          }
        }
      }
    }
    if (typeof body.cursor === "number" && body.cursor > cursor) cursor = body.cursor;
    return pruned;
  }

  return {
    pollOnce,
    start() {
      if (timer) return;
      void pollOnce().catch(() => {});
      timer = setInterval(() => {
        void pollOnce().catch(() => {});
      }, intervalMs);
      if (typeof timer.unref === "function") timer.unref();
    },
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}

/**
 * Build the enforcement pre-handler for a given service-label resolver. It
 * intercepts requests to a RESTRICTED service and denies (403) those without a
 * valid allow-listed proof; OPEN services + unknown labels fall through
 * (returns null) so the normal serve path handles them.
 *
 * `resolveServiceRef(req, appServiceRef)` maps an inbound request to its
 * `<creator>-<slug>` service id, or null if the request isn't targeting a
 * gated service. On the SNI-routed per-app proxy path the router passes the
 * already-resolved `appServiceRef` (the service that selected the container),
 * which the resolver MUST prefer over any client-supplied `Host` — otherwise a
 * tier-2 leader-routed share URL or a spoofed `curl --resolve` Host skips
 * enforcement (v1-sec GAP 1). On the daemon's own chain `appServiceRef` is
 * undefined and the resolver falls back to its Host-based lookup.
 */
export function buildAccessEnforcementHandler(
  access: Pick<ServiceAccessHttp, "decide" | "store">,
  resolveServiceRef: (req: HttpRequest, appServiceRef?: string | null) => string | null,
  /**
   * Web-experience hook: on a DENY, this gets first refusal. For a top-level
   * browser navigation it returns the QR-login knock page (200 HTML); for an
   * API/asset request it returns null and the 403 JSON below is used. Absent ⇒
   * always 403 (no behavior change).
   */
  maybeServeKnock?: (serviceRef: string, req: HttpRequest) => HttpResponse | null,
  /**
   * On the SNI-routed app path only: a request this returns true for skips
   * the restricted-mode check, because the app proxy decides it instead. Used
   * for the owner's API keys (docs/app-apis.md §3): the proxy lets a valid key
   * through and answers any other `fsk_` key 401, so the container never sees
   * an unchecked request. Also for a members-only app's declared
   * `access.public_routes`, which the proxy forwards as anonymous.
   */
  proxyDecides?: (req: HttpRequest, serviceRef: string) => boolean,
): (req: HttpRequest, appServiceRef?: string | null) => Promise<HttpResponse | null> {
  return async (req: HttpRequest, appServiceRef?: string | null): Promise<HttpResponse | null> => {
    const serviceRef = resolveServiceRef(req, appServiceRef);
    if (!serviceRef) return null;
    if (access.store.mode(serviceRef) === "open") return null;
    if (appServiceRef && proxyDecides?.(req, serviceRef)) return null;
    const decision = access.decide(serviceRef, req);
    if (decision.allow) return null;
    const knock = maybeServeKnock?.(serviceRef, req);
    if (knock) return knock;
    return {
      status: 403,
      headers: H,
      body: JSON.stringify({ error: "access restricted", reason: decision.reason }),
    };
  };
}

// ── helpers ───────────────────────────────────────────────────────────

function parseEnvelope(req: HttpRequest): { request: Record<string, unknown>; signature: string } | null {
  let env: { request?: unknown; signature?: unknown };
  try {
    env = JSON.parse(req.body.toString("utf8"));
  } catch {
    return null;
  }
  if (!env.request || typeof env.request !== "object" || typeof env.signature !== "string") {
    return null;
  }
  return { request: env.request as Record<string, unknown>, signature: env.signature };
}

function parseSetMode(r: Record<string, unknown>): SetServiceAccessMode | null {
  if (
    typeof r.serverId !== "string" ||
    typeof r.serviceRef !== "string" ||
    (r.mode !== "open" && r.mode !== "restricted") ||
    typeof r.issuedAt !== "number"
  ) {
    return null;
  }
  return { serverId: r.serverId, serviceRef: r.serviceRef, mode: r.mode, issuedAt: r.issuedAt };
}

function parseRemoveAllow(r: Record<string, unknown>): RemoveServiceAllow | null {
  if (
    typeof r.serverId !== "string" ||
    typeof r.serviceRef !== "string" ||
    typeof r.aid !== "string" ||
    !/^[0-9a-f]{64}$/i.test(r.aid) ||
    typeof r.issuedAt !== "number"
  ) {
    return null;
  }
  return { serverId: r.serverId, serviceRef: r.serviceRef, aid: r.aid.toLowerCase(), issuedAt: r.issuedAt };
}

/** The visit header is `base64(JSON({ proof, sig }))`. */
function parseVisitHeader(header: string): { proof: ServiceVisitProof; sig: Uint8Array } | null {
  const json = Buffer.from(header, "base64").toString("utf8");
  const obj = JSON.parse(json) as { proof?: Record<string, unknown>; sig?: unknown };
  const p = obj.proof;
  if (
    !p ||
    typeof p.serverId !== "string" ||
    typeof p.serviceRef !== "string" ||
    typeof p.visitorAID !== "string" ||
    !/^[0-9a-f]{64}$/i.test(p.visitorAID) ||
    typeof p.issuedAt !== "number" ||
    typeof obj.sig !== "string" ||
    !/^[0-9a-f]{128}$/i.test(obj.sig)
  ) {
    return null;
  }
  return {
    proof: {
      serverId: p.serverId,
      serviceRef: p.serviceRef,
      visitorAID: hexToBytes(p.visitorAID),
      issuedAt: p.issuedAt,
    },
    sig: hexToBytes(obj.sig),
  };
}

/**
 * Extract the `Flagship-App-Session` token from a Cookie header (RFC-loose,
 * same parsing shape as `serviceAccessGate.ts`). Returns null if absent.
 */
export function readSessionCookie(cookieHeader: string | undefined): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const t = part.trim();
    if (t.startsWith(`${SESSION_COOKIE}=`)) {
      const v = t.slice(SESSION_COOKIE.length + 1);
      return v.length > 0 ? v : null;
    }
  }
  return null;
}

/**
 * Build the `Set-Cookie` value for a freshly issued browser session. HttpOnly
 * (no JS read), Secure (the box is HTTPS-only), SameSite=Lax (the friend lands
 * on the service from the redeem/deep-link), Path=/ (whole service origin),
 * Max-Age = the session lifetime.
 */
function sessionSetCookie(token: string, ttlMs: number): string {
  const maxAgeSec = Math.floor(ttlMs / 1000);
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

function bad(status: number, error: string): HttpResponse {
  return { status, headers: H, body: JSON.stringify({ error }) };
}

function jsonResponse(status: number, body: unknown): HttpResponse {
  return { status, headers: H, body: JSON.stringify(body) };
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) throw new Error("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
