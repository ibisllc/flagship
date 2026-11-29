/**
 * In-process backing for the `/api/boot/*` contract when it is served by
 * the identity plane ITSELF (the reference deployment — boot.flagshipserver.com
 * collapsed onto flagship-com).
 *
 * The standalone `apps/boot` worker reaches the identity plane over HTTP (its
 * `HttpDirectoryClient` reads `/api/users/:u/pods` etc.) and over the notify
 * pipe (`POST /api/internal/notify-owner`, shared-secret authed). When the
 * boot routes run on `.com`, BOTH of those become same-process calls against
 * `flagship-state` storage + the local push forwarder — no self-fetch, no
 * cross-worker bridge, and crucially NO shared secret to drift (the box's
 * Ed25519 signature, re-verified against the directory-bound STK inside the
 * gate, is the only auth on the reference box path).
 *
 * These implement the SAME `DirectoryClient` / `NotifyPipe` interfaces the
 * boot-core router consumes, so the router itself is byte-identical across the
 * two deployments.
 */

import type { DirectoryClient, NotifyPipe } from "@flagship/boot-core";
import { usernameFromServerDomain } from "@flagship/boot-core";
import { currentBootKeyBinding } from "@flagship/control-plane";
import type {
  NameChangeStorage,
  ServerBootKeyStorage,
  ServerStorage,
  UsernameStorage,
  ServerShareStorage,
  WatchDelegateStorage,
} from "@flagship/storage";

export interface InProcessDirectoryDeps {
  servers: ServerStorage;
  usernames: UsernameStorage;
  watchDelegates: WatchDelegateStorage;
  /** Shares (docs/share-a-server.md §5.4). Absent ⇒ no share can approve start-up. */
  serverShares?: ServerShareStorage;
  /** Boot key bindings. Absent ⇒ boxes are accepted only under their STK. */
  serverBootKeys?: ServerBootKeyStorage;
  /** The apex box FQDNs sit under (`<server>.<user>.<apex>`); used only to
   *  derive the account label from a domain. Defaults to flagship.services. */
  apex?: string;
  /** Where a renamed account's servers went (`server_renames`): a box that was off through the rename still boots
   *  with its old name. Absent: every name is looked up as itself. */
  renames?: Pick<NameChangeStorage, "serverRenamedTo">;
}

/**
 * Resolve box STK / owner IRK / active boot-approval delegates for a
 * serverDomain directly from `flagship-state`, mirroring the semantics of
 * `HttpDirectoryClient` exactly (so the gate's authz binding is unchanged):
 *
 *   - box STK   ← servers.get(domain).identityPubKeyHex (null if revoked /
 *                 unknown — a revoked pod is no longer a valid box).
 *   - owner IRK ← usernames.get(<user>).irkPubHex, gated behind the server
 *                 actually existing + belonging to that account (so an owner
 *                 can't write to a domain that merely maps to their username
 *                 but was never registered).
 *   - delegates ← the account's un-revoked, "boot-approval"-scoped
 *                 watch-delegates (the gate filters expiry).
 */
export class InProcessDirectoryClient implements DirectoryClient {
  private readonly servers: ServerStorage;
  private readonly usernames: UsernameStorage;
  private readonly watchDelegates: WatchDelegateStorage;
  private readonly serverShares: ServerShareStorage | undefined;
  private readonly serverBootKeys: ServerBootKeyStorage | undefined;
  private readonly apex: string;
  private readonly renames: InProcessDirectoryDeps["renames"];

  constructor(deps: InProcessDirectoryDeps) {
    this.renames = deps.renames;
    this.servers = deps.servers;
    this.usernames = deps.usernames;
    this.watchDelegates = deps.watchDelegates;
    this.serverShares = deps.serverShares;
    this.serverBootKeys = deps.serverBootKeys;
    this.apex = deps.apex ?? "flagship.services";
  }

  /** The name the server is registered under now: the name itself when a server holds it, else where a rename moved
   *  it. A server registered under the name always wins, so a later holder of an old name is never shadowed. */
  async canonicalDomain(serverDomain: string): Promise<string> {
    const d = serverDomain.toLowerCase();
    if (!this.renames?.serverRenamedTo || (await this.servers.get(d))) return d;
    return (await this.renames.serverRenamedTo(d)) ?? d;
  }

  async boxStkForDomain(serverDomain: string): Promise<string | null> {
    const reg = await this.servers.get(await this.canonicalDomain(serverDomain));
    if (!reg) return null;
    // A revoked pod is no longer a valid box for boot operations.
    if (reg.revokedAt) return null;
    return reg.identityPubKeyHex.toLowerCase();
  }

  async ownerIrkForDomain(serverDomain: string): Promise<string | null> {
    const user = usernameFromServerDomain(await this.canonicalDomain(serverDomain), this.apex);
    if (!user) return null;
    // The server must exist + belong to this account (same precondition as
    // the HTTP client's boxStk-first guard) before we hand back the IRK.
    const stk = await this.boxStkForDomain(serverDomain);
    if (stk === null) return null;
    const rec = await this.usernames.get(user);
    if (!rec) return null;
    return rec.irkPubHex.toLowerCase();
  }

  async activeBootDelegatesForDomain(
    serverDomain: string,
  ): Promise<Array<{ pubKeyHex: string; expiresAt: number }> | null> {
    const user = usernameFromServerDomain(await this.canonicalDomain(serverDomain), this.apex);
    if (!user) return null;
    // Same existence precondition as the owner-IRK read.
    const stk = await this.boxStkForDomain(serverDomain);
    if (stk === null) return null;
    const rows = await this.watchDelegates.listForUser(user);
    const out: Array<{ pubKeyHex: string; expiresAt: number }> = [];
    for (const d of rows) {
      if (d.revokedAt) continue;
      let scopes: unknown;
      try {
        scopes = JSON.parse(d.scopesJson);
      } catch {
        continue;
      }
      if (Array.isArray(scopes) && scopes.includes("boot-approval")) {
        out.push({ pubKeyHex: d.delegatePubHex.toLowerCase(), expiresAt: d.expiresAt });
      }
    }
    return out;
  }

  async shareUnlockForMember(serverDomain: string, memberPubHex: string): Promise<{ sealedKeyHex: string } | null> {
    if (!this.serverShares) return null;
    if ((await this.boxStkForDomain(serverDomain)) === null) return null;
    const copy = await this.serverShares.unlockForMember(await this.canonicalDomain(serverDomain), memberPubHex.toLowerCase());
    return copy ? { sealedKeyHex: copy.sealedKeyHex } : null;
  }

  async boxBootKeyForDomain(serverDomain: string): Promise<string | null> {
    if (!this.serverBootKeys) return null;
    const cur = await currentBootKeyBinding(
      { servers: this.servers, serverBootKeys: this.serverBootKeys },
      serverDomain,
      await this.canonicalDomain(serverDomain),
    );
    return cur?.bootKeyPubHex ?? null;
  }

  async usernameForDomain(serverDomain: string): Promise<string | null> {
    // Authoritative: the server record's own username (not just an FQDN
    // derivation), so the parked mailbox row is scoped to the account the
    // phone's /api/secret-requests listing queries.
    const reg = await this.servers.get(await this.canonicalDomain(serverDomain));
    if (!reg || reg.revokedAt) return null;
    return reg.username;
  }
}

export interface InProcessNotifyDeps {
  servers: ServerStorage;
  /** Where a renamed account's servers went (see InProcessDirectoryDeps.renames). */
  renames?: Pick<NameChangeStorage, "serverRenamedTo">;
  /**
   * The push fan-out closure (`buildPushUserDevices`) — resolves the
   * account's registered devices + sends the encrypted Web Push. Absent ⇒
   * no push (the box still polls; the request is still parked by the router).
   */
  pushUserDevices?: (username: string, category: string, payload?: Uint8Array) => Promise<void>;
  /**
   * Wakes the devices of people the server is shared with who may approve
   * its start-up and asked to be told (docs/share-a-server.md §5.4). Absent ⇒
   * they find out when they open their app.
   */
  shareStartup?: {
    shares: ServerShareStorage;
    forward: (args: ShareStartupPush) => Promise<unknown>;
  };
}

/** What a co-manager's device gets: the owner's category and alert, no content. */
export interface ShareStartupPush {
  targets: Array<{ tokenId: string; platform: "apns" | "fcm" | "webpush" | "unifiedpush"; providerToken: string }>;
  category: string;
  sealedPayloadHex: string;
  webpushPayloadBytes: Uint8Array;
  displayData: Record<string, string>;
}

export const SHARE_STARTUP_KIND = "share-start-up";
const SHARE_STARTUP_WEBPUSH = JSON.stringify({
  kind: SHARE_STARTUP_KIND,
  body: "A server shared with you is asking you to unlock it.",
});

/**
 * The in-process NOTIFY PIPE. Where the standalone boot worker POSTs to
 * `/api/internal/notify-owner` (which then re-verifies + parks + pushes),
 * here the router has ALREADY parked + re-verified the request against the
 * same directory, so this pipe only has to fire the push for the owning
 * account, and for a disk unlock also the devices of shares that may approve
 * it. The box's STK signature was verified by the gate AND the router
 * before this runs, so there is nothing to re-authenticate — the shared
 * secret has no job on this path and is gone.
 */
export class InProcessNotifyPipe implements NotifyPipe {
  private readonly servers: ServerStorage;
  private readonly pushUserDevices?: (
    username: string,
    category: string,
    payload?: Uint8Array,
  ) => Promise<void>;
  private readonly shareStartup: InProcessNotifyDeps["shareStartup"];
  private readonly renames: InProcessNotifyDeps["renames"];

  constructor(deps: InProcessNotifyDeps) {
    this.servers = deps.servers;
    this.renames = deps.renames;
    this.pushUserDevices = deps.pushUserDevices;
    this.shareStartup = deps.shareStartup;
  }

  async notifyOwner(args: {
    serverDomain: string;
    signedRequest: unknown;
    purpose: string;
  }): Promise<boolean> {
    const reg = (await this.servers.get(args.serverDomain.toLowerCase())) ?? (await this.renamed(args.serverDomain));
    if (!reg || reg.revokedAt) return false;
    const shared = args.purpose === "unlock-key" ? this.pushShareStartup(reg.serverDomain) : Promise.resolve(false);
    const owner = this.pushOwner(reg.username, args);
    const [a, b] = await Promise.all([owner, shared]);
    return a || b;
  }

  private async renamed(serverDomain: string) {
    const to = this.renames?.serverRenamedTo ? await this.renames.serverRenamedTo(serverDomain.toLowerCase()) : null;
    return to ? await this.servers.get(to) : undefined;
  }

  private async pushShareStartup(serverDomain: string): Promise<boolean> {
    if (!this.shareStartup) return false;
    try {
      const rows = await this.shareStartup.shares.pushTargetsForServer(serverDomain.toLowerCase());
      if (rows.length === 0) return false;
      await this.shareStartup.forward({
        targets: rows.map((r) => ({ tokenId: r.tokenSha256.slice(0, 32), platform: r.platform, providerToken: r.providerToken })),
        category: "secret-request",
        sealedPayloadHex: "",
        webpushPayloadBytes: new TextEncoder().encode(SHARE_STARTUP_WEBPUSH),
        displayData: { kind: SHARE_STARTUP_KIND },
      });
      return true;
    } catch {
      return false;
    }
  }

  private async pushOwner(
    username: string,
    args: { serverDomain: string; signedRequest: unknown; purpose: string },
  ): Promise<boolean> {
    if (!this.pushUserDevices) return false;
    const sr = args.signedRequest as
      | { request?: Record<string, unknown>; signature?: unknown; deviceInfo?: unknown }
      | undefined;
    const r = sr?.request ?? {};
    const payload = new TextEncoder().encode(
      JSON.stringify({
        kind: "secret-request",
        serverFqdn: args.serverDomain,
        purpose: args.purpose,
        requestNonceHex: typeof r.nonce === "string" ? r.nonce.toLowerCase() : undefined,
        signedRequest: sr
          ? {
              request: r,
              signature: sr.signature,
              ...(sr.deviceInfo ? { deviceInfo: sr.deviceInfo } : {}),
            }
          : undefined,
      }),
    );
    try {
      await this.pushUserDevices(username, "secret-request", payload);
      return true;
    } catch {
      return false;
    }
  }
}
