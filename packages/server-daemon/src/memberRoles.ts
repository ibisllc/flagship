/**
 * Members' ranks in an app (docs/service-access-gating.md, "Open mode +
 * members" and "Account members, ranks and who may change them"), over the
 * owner's paired session only:
 *
 *   GET  /api/screens/services/:id/members
 *        → { mode, roles, defaultRole, descriptions,
 *            accountMembers:[{kind:"device", deviceId, devicePub, tier, rank, set, refused}
 *                           |{kind:"co-manager", shareId, label, rank, set, refused}],
 *            members:[{aid, role, grants:[{inviteId, role, tier}], direct, linkChanged?}],
 *            invites:[{inviteId, role, set, tier, creatorPub, creatorDeviceId,
 *                      creatorShareId, creatorLabel}] }
 *   a rank change is the admin's `members.rank` command (`POST /api/commands`, `rankCommandExecutor` below)
 *
 * Account members are the devices of the account that owns the box (from the
 * device book: admin devices are Master, the others Manager) and the accounts
 * co-managing it (Manager), unless an admin order set another rank or refused
 * them in this app. Members are the app's allow-list (people who joined
 * through an invite link), in either mode. Every redemption of an invite is
 * its own grant with a role (its own, else the invite's, else the app's
 * default); a person may hold several and has the highest, unless an admin
 * order on them (`aid:`) replaces it. Ranks are member < manager < master,
 * ordered and cumulative; there is no owner rank. Apps enforce them: the box
 * never blocks a request by rank.
 *
 * Every rank change is admin-only: a `members.rank` command (the command gate checked the `admin` permission, the
 * fresh head receipt and the window), newer than the last change for the same target. Companions get 403 (they could
 * read who the members are).
 */
import {
  parseAppRankTarget,
  type AppManifest,
  type AppMemberRoleTarget,
  type Command,
} from "@flagship/protocol";
import { CommandEffectError, type CommandExecution } from "./commandRoute.js";
import type { HttpRequest, HttpResponse } from "./runtime.js";
import {
  MEMBER_ROLE_LADDER,
  ladderRole,
  rankKey,
  type AccountRank,
  type EntryResult,
  type ServiceAccessStore,
} from "./serviceAccess.js";
import type { AccessEntry, AccessOrderEntry } from "./accessJournal.js";

export const MEMBER_ROLE_MAX_SKEW_MS = 10 * 60_000;

const J = { "content-type": "application/json" } as const;
const LIST_RE = /^\/api\/screens\/services\/([^/]+)\/members$/;

export function isMemberRolesPath(path: string): boolean {
  return LIST_RE.test(path);
}

/**
 * The ranks an admin can give (lowest first), the rank of a member they gave
 * none, and the app's one-line description of each rank (from its manifest).
 */
export function offeredRoles(manifest: Pick<AppManifest, "access"> | null): {
  roles: string[];
  defaultRole: string;
  descriptions: Record<string, string>;
} {
  const descriptions: Record<string, string> = {};
  for (const r of MEMBER_ROLE_LADDER) {
    const d = manifest?.access?.role_descriptions?.[r];
    if (typeof d === "string") descriptions[r] = d;
  }
  return {
    roles: [...MEMBER_ROLE_LADDER],
    defaultRole: ladderRole(manifest?.access?.default_role) ?? "member",
    descriptions,
  };
}

export interface MemberRolesHttpOptions {
  /** This box's FQDN. */
  serverDomain: string;
  store: Pick<
    ServiceAccessStore,
    | "mode"
    | "allowList"
    | "isAllowed"
    | "isOwner"
    | "roleOf"
    | "roles"
    | "setRole"
    | "setAccountRank"
    | "grants"
    | "grantRole"
    | "inviteRole"
    | "inviteTier"
    | "inviteCreator"
    | "principal"
    | "accountPeople"
    | "accountRank"
    | "rankOverride"
    | "coManagerRecord"
  >;
  /** An installed app's manifest; null when not installed here. */
  app: (serviceId: string) => { manifest: Pick<AppManifest, "access"> } | null;
  /** Did this member join before the account was renamed (renamedMembers.ts)? Their link names the old account. */
  linkChanged?: (serviceId: string, aid: string) => boolean;
  /** Every rank order this box accepted (docs/service-access-gating.md "One list per app"). */
  onEntry?: (serviceRef: string, entry: AccessEntry) => void;
  now?: () => number;
  log?: (m: string) => void;
}

type RankOptions = Omit<MemberRolesHttpOptions, "serverDomain" | "onEntry">;

/**
 * Apply a `members.rank` command another of the account's servers ran and handed over (docs/service-access-gating.md
 * "One list per app"): `verify` checks the command against the account history at the state it names (the box's own
 * holder, `verifyRelayedBoxCommand`), latest change wins per target, no freshness window.
 */
export function buildRankEntryApplier(
  opts: RankOptions & { verify: (command: unknown, receipt: unknown) => Command | null },
): (serviceRef: string, entry: AccessEntry) => Promise<EntryResult> {
  // A share target from another server: that server holds the share, this one may not (the command is admin-signed
  // and per app, so it holds anyway).
  const core = rankCore(opts, { anyShare: true });
  return async (serviceRef, entry) => {
    if (entry.kind !== "rank") return "skipped";
    const cmd = opts.verify(entry.command, entry.receipt);
    if (!cmd || cmd.op !== "members.rank" || cmd.payload.ref !== serviceRef || !opts.app(serviceRef)) return "refused";
    const r = await core.applyRank(serviceRef, { target: cmd.payload.target as string, rank: cmd.payload.rank as string, issuedAt: cmd.issuedAt });
    if (r === null) return "applied";
    return r.status === 409 ? "stale" : "refused";
  };
}

/**
 * The effect of a verified `members.rank` command: the rank is applied here, then handed to the app's other servers
 * (`onEntry`). The gate already checked `admin`, the receipt and the window; what is left is that the target exists.
 */
export function rankCommandExecutor(opts: RankOptions & {
  recordExecution?: (command: Command) => AccessOrderEntry["receipt"];
  onEntry?: (serviceRef: string, entry: AccessEntry) => void | Promise<void>;
}): (cmd: Command) => Promise<CommandExecution> {
  const core = rankCore(opts);
  return async (cmd) => {
    const p = cmd.payload as { ref: string; target: string; rank: string };
    if (!opts.app(p.ref)) throw new CommandEffectError("no-such-app", "no such app on this server");
    const target = parseAppRankTarget(p.target);
    if (!target) throw new CommandEffectError("bad-target", "that is not a rank target");
    if (p.rank === "refused" && target.kind !== "device" && target.kind !== "share") {
      throw new CommandEffectError("bad-target", "only a device or a co-manager can be refused");
    }
    const receipt = opts.recordExecution?.(cmd);
    const entry: AccessOrderEntry = { kind: "rank", command: cmd, ...(receipt ? { receipt } : {}) };
    const refused = await core.applyRank(p.ref, { target: p.target, rank: p.rank, issuedAt: cmd.issuedAt }, undefined, receipt ? entry : undefined);
    if (refused) {
      const detail = (JSON.parse(refused.body as string) as { error?: string }).error ?? "refused";
      throw new CommandEffectError(refused.status === 409 ? "stale" : "target-refused", detail);
    }
    await opts.onEntry?.(p.ref, entry);
    opts.log?.(`[members] ${p.ref}: ${p.target.split(":")[0]} rank set to ${p.rank}`);
    return { outcome: { target: p.target, rank: p.rank } };
  };
}

function rankCore(opts: RankOptions, flags: { anyShare?: boolean } = {}) {
  async function applyInvitedTarget(
    serviceId: string,
    target: AppMemberRoleTarget,
    targetKey: string,
    role: string,
    issuedAt: number,
    evidence?: string,
    replication?: AccessOrderEntry,
  ): Promise<HttpResponse | null> {
    const rank = ladderRole(role);
    if (!rank || !(MEMBER_ROLE_LADDER as readonly string[]).includes(role)) {
      return err(422, `"${role}" isn't a rank: use member, manager or master`);
    }
    if (target.kind !== "invite") {
      if (opts.store.isOwner(target.aid) || opts.store.principal(target.aid)) {
        return err(422, "that's one of the account's own devices: change it in Account members");
      }
      if (!opts.store.isAllowed(serviceId, target.aid)) return err(422, "not a member of this app");
    }
    if (target.kind === "grant" && !opts.store.grants(serviceId, target.aid).includes(target.inviteId)) {
      return err(422, "they didn't join through that invite");
    }
    const r = await opts.store.setRole(serviceId, target, targetKey, rank, issuedAt, evidence, replication);
    if (r === "stale") return err(409, "a newer change was already made: sign it again");
    return null;
  }

  /** A co-manager of this server, or one the app's journal knows invited people to it. */
  function knownShare(serviceId: string, shareId: string): boolean {
    if (opts.store.accountPeople().some((x) => x.kind === "co-manager" && x.shareId === shareId)) return true;
    const rec = opts.store.roles(serviceId).coManagers[shareId];
    return !!rec && !rec.ended;
  }

  /** Apply a verified app-rank order; null when applied. */
  async function applyRank(serviceId: string, order: { target: string; rank: string; issuedAt: number }, evidence?: string, replication?: AccessOrderEntry): Promise<HttpResponse | null> {
    const target = parseAppRankTarget(order.target)!;
    if (target.kind === "device" || target.kind === "share") {
      const p = target.kind === "device" ? opts.store.principal(target.pub) : null;
      if (target.kind === "device" && p?.kind !== "device") return err(422, "not a device of this account");
      if (target.kind === "share" && !flags.anyShare && !knownShare(serviceId, target.shareId)) {
        return err(422, "not an account that co-manages this server");
      }
      const key = target.kind === "device" ? rankKey(p!) : order.target;
      const r = await opts.store.setAccountRank(serviceId, key, order.rank as AccountRank, order.issuedAt, evidence, replication);
      if (r === "stale") return err(409, "a newer change was already made: sign it again");
      return null;
    }
    return applyInvitedTarget(serviceId, target, order.target, order.rank, order.issuedAt, evidence, replication);
  }

  return { applyInvitedTarget, applyRank };
}

export function buildMemberRolesHttp(
  opts: MemberRolesHttpOptions,
): (path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null> {

  function list(serviceId: string, manifest: Pick<AppManifest, "access">): HttpResponse {
    const { roles, defaultRole, descriptions } = offeredRoles(manifest);
    const set = opts.store.roles(serviceId);
    const known = new Set([...Object.keys(set.invites), ...Object.keys(set.creators)]);
    const accountMembers = opts.store.accountPeople().map((p) => {
      const override = opts.store.rankOverride(serviceId, p);
      const common = {
        rank: opts.store.accountRank(serviceId, p),
        set: override !== null,
        refused: override === "refused",
      };
      return p.kind === "device"
        ? { kind: "device" as const, deviceId: p.deviceId, devicePub: p.pub, tier: p.tier, ...common }
        : { kind: "co-manager" as const, shareId: p.shareId, label: p.label, ...common };
    });
    const members = opts.store
      .allowList(serviceId)
      .filter((aid) => !opts.store.isOwner(aid) && !opts.store.principal(aid))
      .map((aid) => {
        const grants = opts.store.grants(serviceId, aid).map((inviteId) => {
          known.add(inviteId);
          return {
            inviteId,
            role: opts.store.grantRole(serviceId, inviteId, aid, defaultRole),
            tier: opts.store.inviteTier(serviceId, inviteId),
          };
        });
        return {
          aid,
          role: opts.store.roleOf(serviceId, aid, defaultRole) ?? defaultRole,
          grants,
          direct: ladderRole(set.aids[aid]),
          // Joined before a rename: the apps offer "Send a new invite".
          ...(opts.linkChanged?.(serviceId, aid) ? { linkChanged: true } : {}),
        };
      });
    const invites = [...known].map((inviteId) => {
      const creatorPub = opts.store.inviteCreator(serviceId, inviteId);
      const creator = creatorPub ? opts.store.principal(creatorPub) : null;
      const tier = opts.store.inviteTier(serviceId, inviteId);
      // A co-manager's invite names them by the owner's label for the share.
      const co =
        tier === "co-manager" && creatorPub
          ? creator?.kind === "co-manager"
            ? { shareId: creator.shareId, label: creator.label }
            : opts.store.coManagerRecord(serviceId, creatorPub)
          : null;
      return {
        inviteId,
        role: opts.store.inviteRole(serviceId, inviteId, defaultRole),
        set: inviteId in set.invites,
        tier,
        creatorPub,
        creatorDeviceId: creator?.kind === "device" ? creator.deviceId : null,
        creatorShareId: co?.shareId ?? null,
        creatorLabel: co?.label ?? null,
      };
    });
    return json(200, {
      serviceId,
      mode: opts.store.mode(serviceId),
      roles,
      defaultRole,
      descriptions,
      accountMembers,
      members,
      invites,
    });
  }

  return async function handle(path, method, req) {
    const m = LIST_RE.exec(path);
    if (!m) return null;
    let serviceId: string;
    try {
      serviceId = decodeURIComponent(m[1]!);
    } catch {
      return err(400, "bad service id");
    }
    const app = opts.app(serviceId);
    if (!app) return err(404, "no such service");
    if (method !== "GET") return err(405, "method not allowed");
    return list(serviceId, app.manifest);
  };
}

function json(status: number, body: unknown): HttpResponse {
  return { status, headers: J, body: JSON.stringify(body) };
}

function err(status: number, error: string): HttpResponse {
  return json(status, { error });
}
