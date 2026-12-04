/**
 * App-platform plumbing on the daemon: install/uninstall lifecycle + the
 * per-app runtime registry the reverse proxy consults to route inbound
 * SNI traffic.
 *
 * App identity is `(creator, slug)`. The URL form is host-relative:
 *
 *   creator === host  →  `<slug>.<host>.flagship.services`
 *   creator !== host  →  `<slug>-<creator>.<host>.flagship.services`
 *
 * Membership for an installed app is controlled by the **host's** IRK
 * (the box owner), not the creator's. When Bob hosts Alice's `game1`,
 * Bob's phone signs membership mutations.
 */

import {
  isSingletonStore,
  wantsFiles,
  type AppDataStores,
  signMembershipMutation,
  APP_SLUG_MAX,
  composeServiceId,
  isAppSlug,
  parseServiceId as parseServiceIdShared,
  deriveUrlFragment,
  type AppManifest,
  type Bytes,
  type InstallServiceRequest,
  type Keypair,
  type MembershipMutation,
  type ServiceEnvChange,
  serviceEnvChangeCanonicalBytes,
  serviceEnvValueSha256,
  verifyServiceEnvChange,
  parseServiceEnvChange,
  type UninstallServiceRequest,
} from "@flagship/protocol";
import type { AppEnv } from "./serviceEnvStore.js";
import type { UsedNonceStore } from "./updateConsumer.js";
import type { SwkOps } from "./keyCustodian.js";
import { AppRunner, type AppSpec, type StartCheck } from "./serviceRunner.js";
import { authorizeSensitiveOrder } from "./adminAuthorityLocal.js";
import { AppMembership, type AppMembershipSnapshot } from "./membership.js";
import type { InstalledServicesStore, PersistedService } from "./installedServicesStore.js";
import { pickPgUrlForApp } from "./runMigration.js";
import {
  DataProvisioner,
  credentialsToEnv,
  filesVolumeOf,
  postgresStoreNames,
  wantsAnyStore,
  type AppDataCredentials,
} from "./dataLayer/index.js";
import { MAX_DATA_GENERATION, isDataGeneration } from "./dataLayer/naming.js";
import { appendCode, isCodeDigest, isOrigin, legacyOrigin, manifestCodeDigest, mintOrigin, parseLineage, type AppLineage, type CodeHistoryEntry } from "./appLineage.js";
import type { AppAuthTokens } from "./serviceAuthToken.js";
import { whileDeploying, type DeployingTracker } from "./serviceActivity.js";
import type { DomainGate } from "./browser/domainGate.js";
import type { TabRegistry } from "./browser/tabRegistry.js";
import type { AuthorityHub } from "./authority/hub.js";
import { digestOf, runOrderOperation } from "./authority/orderOperation.js";
import type { AppPullState, AppPullStateStore, UpdatePolicy } from "./updateClient.js";
import type { BoxRuntimeCapabilities, NormalizedApp } from "@flagship/protocol";
import { parseAppManifest, runtimeExtras, type ParsedApp } from "./appModel.js";
import { acceleratorRequestFor, gpuApprovals } from "./gpu/approvals.js";
import { localAiEnvFor } from "./localAi/appEnv.js";

/** Restoring what was installed never re-judges admission: an app the box can no longer run stays listed and says why it won't start. */
const RESTORE_CAPABILITIES: BoxRuntimeCapabilities = {
  accelerators: [{ backend: "nvidia-cuda", devices: 8, capabilities: ["compute", "graphics", "video-encode", "video-decode"], sharing: ["exclusive", "partition", "cooperative"] }, { backend: "amd-rocm", devices: 8, capabilities: ["compute", "graphics", "video-encode", "video-decode"], sharing: ["exclusive", "partition", "cooperative"] }, { backend: "intel-level-zero", devices: 8, capabilities: ["compute", "graphics", "video-encode", "video-decode"], sharing: ["exclusive", "partition", "cooperative"] }],
  isolation: ["sandbox", "vm"],
  wasiWorlds: ["command", "http-proxy"],
  appGroups: true,
};

export interface InstalledService {
  creator: string;
  slug: string;
  /** Composite app id: `<creator>-<slug>` (single dash; creator is
   *  hyphen-free so it parses unambiguously). Container name + map key. */
  serviceId: string;
  manifest: AppManifest;
  /** Host-relative URL label: `<slug>` if self-authored, else `<slug>-<creator>`. */
  urlLabel: string;
  /** Per-app membership store. Mutations IRK-signed by the host. */
  membership: AppMembership;
  /** Local container port the daemon's reverse proxy forwards to. */
  containerPort: number;
  /** Provisioned data credentials (null if the app declared no stores). */
  data: AppDataCredentials | null;
  installedAt: number;
  /** SQL migrations already run against its database, by filename. */
  appliedMigrations?: string[];
  /** Manifest schema 2: the normalized app (runtime kind, resources, components). */
  app?: NormalizedApp;
  /** Manifest schema 2: the manifest as signed, kept so a restart restores it whole. */
  manifestSource?: string;
  /** The generation of its stores (dataLayer/naming.ts); absent = 0, the names every app started with. */
  dataGeneration?: number;
  /**
   * Earlier generations kept beside the live one (docs/restore-into-server.md
   * §6.6): what a replace swapped out, the undo point. Never mounted or given
   * to the app; dropped by undo/discard/expiry and by uninstall.
   */
  retainedData?: RetainedGeneration[];
  /** Which app this is (appLineage.ts): carried by copies, backups, restores and Migrate. */
  origin?: string;
  /** A side-by-side copy: the origin it was made from. */
  forkedFrom?: string;
  /** The code it has run, newest last. */
  codeHistory?: CodeHistoryEntry[];
}

/** An app as it was before a swap: its stores, code and schema, held until `expiresAt`. */
export interface RetainedGeneration {
  /** Who kept it (a restore's id): undo and discard name it. */
  ref: string;
  generation: number;
  data: AppDataCredentials | null;
  manifestJson: string;
  appliedMigrations: string[];
  codeHistory?: CodeHistoryEntry[];
  keptAt: number;
  expiresAt: number;
}

/** What a swap puts live: the stores of a prepared generation, and (a replace) new code. */
export interface DataSwap {
  generation: number;
  data: AppDataCredentials | null;
  /** The code to run with them; absent keeps the app's own (replace-data). */
  manifestJson?: string;
  appliedMigrations: string[];
  /** With new code: the history it brings (a backup's); absent keeps the app's own. */
  codeHistory?: CodeHistoryEntry[];
}

/** A schema migration shipped with a version of an app (`migrations/*.sql`). */
export interface AppMigrationFile {
  filename: string;
  sql: string;
}

export interface ServiceInstallArgs {
  request: InstallServiceRequest;
  signature: Bytes;
  verify: (req: InstallServiceRequest, sig: Bytes, irkPub: Bytes) => boolean;
  /** For tests + future port allocators. Default picks a random 49152–65535. */
  pickPort?: () => number;
  /** The version's `migrations/*.sql`, run once each before it starts. */
  migrations?: AppMigrationFile[];
  /**
   * A copy from another server (appCopy/): runs on the freshly made stores
   * before anything else touches them (restoring the copied data); a throw
   * fails the install and drops those stores.
   */
  prepareData?: (data: AppDataCredentials | null) => Promise<void>;
  /** Migrations the copied data already ran. */
  appliedMigrations?: string[];
  /** The copied app's members. */
  membership?: AppMembershipSnapshot;
  /** A copy or restore: the app's origin and code history as they came; absent mints a new origin. */
  lineage?: AppLineage;
  /** What the code is (appLineage.ts digests); absent: read from the manifest. */
  codeDigest?: string;
}

export interface ServiceRedeployArgs {
  request: InstallServiceRequest;
  signature: Bytes;
  verify: (req: InstallServiceRequest, sig: Bytes, irkPub: Bytes) => boolean;
  migrations?: AppMigrationFile[];
  codeDigest?: string;
}

export interface ServicePlatformDeps {
  /** Record an uninstall as a ledger operation, stopped if the grants it depends on are revoked. */
  operations?: { hub: AuthorityHub; grantDeps: string[] };
  /** Activity-feed hook for an app arriving, changing or leaving. */
  onAppEvent?: (kind: "app.installed" | "app.updated" | "app.removed", serviceId: string) => void;
  /** Called whenever the app set or an app's state may have changed. */
  onAppsChanged?: () => void;
  /** Whose box this is — used for the host-vs-creator URL collapse + as IRK-mutation owner.
   *  `adminRootPub` (Slice D, D-2): when present, service-collaborator membership
   *  invite-create + mutation are admin-gated; absent ⇒ legacy owner-IRK. */
  host: { username: string; irkPub: Bytes; adminRootPub?: Bytes };
  /**
   * The box's OWN daemon identity pubkey — an ADDITIONAL accepted signer for
   * host-authority mutations (install / setEnv / uninstall). The owner IRK
   * (`host.irkPub`) is phone-held, so a BOX-ORIGINATED deploy (a build-modes
   * deploy: scratch / git-import / mcp, all gated upstream by the paired
   * session) cannot sign with it — the box only holds its own identity key.
   * Accepting the daemon identity here lets those box-internal deploys sign
   * with a key the box actually has, WITHOUT weakening the phone path (the
   * owner IRK still verifies). Omit ⇒ owner-IRK-only (unchanged behavior).
   */
  hostIdentityPub?: Bytes;
  /**
   * SWK-derived operations (the KeyCustodian's `SwkOps` slice) used to derive
   * per-app secrets for member stable-id derivation. The platform holds only
   * the operation surface, never the raw SWK. Per `key_hierarchy.md` the SWK
   * is provisioned by the phone at first boot; per-app derivation rotates when
   * the SWK rotates.
   */
  swk: SwkOps;
  appRunner: AppRunner;
  /** Confirms a started container answers; absent ⇒ a started container counts. */
  startCheck?: StartCheck;
  dataProvisioner: DataProvisioner | null;
  /**
   * Per-app daemon-API auth tokens. When set, the platform mints a
   * fresh `FLAGSHIP_APP_TOKEN` at install time and injects it into the
   * container's env so the app can authenticate calls back to the
   * daemon (used by the browser API and any future app→daemon
   * surfaces). Optional — when null, apps simply don't get a token
   * and the daemon-side surfaces that require it return 401.
   */
  appAuthTokens?: AppAuthTokens | null;
  /**
   * Browser-feature surfaces. When all three are configured AND the
   * app's manifest declares `browser.domains`, install registers the
   * domain grant and uninstall revokes it + closes the app's tabs.
   * Apps without a manifest browser.domains are NOT entitled to the
   * browser API regardless of these deps.
   */
  domainGate?: DomainGate | null;
  tabRegistry?: TabRegistry | null;
  /**
   * Update-pack canonical-home registration. When `pullStateStore`
   * is set AND the app is cross-creator (creator !== host), install
   * records an initial AppPullState so the pull scheduler can fetch
   * updates from the canonical home.
   *
   * `cloneService` is the daemon-injected hook that clones the canonical
   * repo into the working tree and returns the HEAD commit (lineage
   * anchor + initial tip). Production wires it to a real git client;
   * tests inject a fake. When unset, install records canonicalUrl +
   * empty anchor (the first pull then materializes history) — this
   * is "register but don't clone yet" and is sometimes useful for
   * deferred-fetch flows.
   */
  pullStateStore?: AppPullStateStore | null;
  cloneService?: ((args: {
    serviceId: string;
    canonicalUrl: string;
  }) => Promise<{ currentTip: string }>) | null;
  /**
   * Per-app generic env store. When set, the app's owner-set env vars
   * (sealed at rest by the store) are injected into the deployed
   * container's process environment at install/deploy; uninstall
   * forgets them. Optional — when null, an app simply runs without any
   * owner-set env vars (just the FLAGSHIP_* / data-layer ones).
   */
  envStore?: import("./serviceEnvStore.js").AppEnvStore | null;
  /**
   * Spent nonces of env changes (`changeEnv`), kept across restarts so a
   * captured order can't be replayed. Null keeps them in memory (tests).
   */
  envNonceStore?: UsedNonceStore | null;
  /** This box's FQDN: an env change must name it. Unset skips the check (tests). */
  serverFqdn?: string;
  /**
   * Fired after a service is successfully uninstalled (the container is stopped
   * + the data/env/token/route state is torn down locally). The per-service
   * leadership gossip wires this to RELEASE the box's `<slug>.<user>` route at
   * the hub (so a stale claim doesn't outlive the service + the next request
   * re-resolves) and to trigger a gossip re-announce (so siblings recompute
   * leads without this service). Best-effort — invoked only on a real removal
   * (NOT on the idempotent already-gone path), awaited, never allowed to fail
   * the uninstall.
   */
  onServiceRemoved?: ((slug: string) => void | Promise<void>) | null;
  /**
   * After a successful install or update (with the app as now installed).
   * The egress gateway turns the manifest's `network.egress` hosts into
   * access requests for the owner. Best-effort, awaited, never fails the install.
   */
  onServiceInstalled?: ((app: InstalledService) => void | Promise<void>) | null;
  /**
   * Where the installed-service list is kept across daemon restarts. Saved on
   * every install, uninstall, alias and membership change; read once at boot
   * by `restore()`. Null keeps it in memory only (tests).
   */
  registry?: InstalledServicesStore | null;
  onLog?: (m: string) => void;
  /**
   * Run one SQL migration as the app's own database role, in a transaction.
   * Unset ⇒ migrations are not run (tests that don't exercise them).
   */
  runSql?: ((a: { pgUrl: string; sql: string }) => Promise<void>) | null;
  /** Marks a service as deploying while an install or redeploy of it runs (its status pill). */
  activity?: DeployingTracker | null;
  /** What this box can run (manifest v2 admission); absent: release 0.3's container-only set. */
  runtimeCapabilities?: () => BoxRuntimeCapabilities;
  /** Owned gateway ports for app groups' member links (appGroups/portBook.ts). */
  linkPorts?: { portFor(key: string): Promise<number>; release(prefix: string): Promise<number[]> } | null;
  /** Uninstall: what a runtime keeps per app goes too (appRuntimes.ts forget). */
  onAppForgotten?: ((serviceId: string) => Promise<void>) | null;
  /** Reject mutations whose `issuedAt` is more than this old (ms). Default 5 min. */
  maxAgeMs?: number;
  now?: () => number;
}

export class ServicePlatform {
  private readonly apps = new Map<string, InstalledService>();
  private readonly byUrlLabel = new Map<string, InstalledService>();
  private readonly maxAgeMs: number;
  private readonly now: () => number;

  /** Whether a new app may come onto this server (the backup policy's limit): null, or the sentence why not. */
  private admitNewApp: (() => string | null) | null = null;

  private readonly envNonces: UsedNonceStore;
  /** One install, redeploy, uninstall or store swap of an app at a time. */
  private readonly appLocks = new Map<string, Promise<unknown>>();

  private withAppLock<T>(serviceId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.appLocks.get(serviceId) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const tail = run.catch(() => {});
    this.appLocks.set(serviceId, tail);
    void tail.then(() => {
      if (this.appLocks.get(serviceId) === tail) this.appLocks.delete(serviceId);
    });
    return run;
  }


  private parse(json: string, restoring = false): ParsedApp {
    return parseAppManifest(json, restoring ? RESTORE_CAPABILITIES : this.deps.runtimeCapabilities?.());
  }

  /** The v2 fields an installed app carries (none for a v1 manifest). */
  private static v2Fields(p: { app: NormalizedApp; source: string }): Pick<InstalledService, "app" | "manifestSource"> {
    return p.app.schemaVersion === 2 ? { app: p.app, manifestSource: p.source } : {};
  }

  constructor(private readonly deps: ServicePlatformDeps) {
    this.maxAgeMs = deps.maxAgeMs ?? 5 * 60_000;
    this.now = deps.now ?? (() => Date.now());
    this.envNonces = deps.envNonceStore ?? memoryUsedNonceStore();
  }

  /** Gate every new app (install, copy, import) on the backup policy's limit. Redeploys aren't gated. */
  setAdmitNewApp(fn: (() => string | null) | null): void {
    this.admitNewApp = fn;
  }

  /**
   * Verify a host-authority mutation (install / setEnv / uninstall) against
   * EITHER the owner IRK (phone-signed) OR the box's own daemon identity key
   * (box-originated build-modes deploys, which can't reach the phone-held
   * IRK). The owner IRK is always tried first; the daemon identity is an
   * additive box-internal signer, only when configured.
   */
  private verifyHostAuthority<T>(
    req: T,
    sig: Bytes,
    verify: (req: T, sig: Bytes, pub: Bytes) => boolean,
  ): boolean {
    if (verify(req, sig, this.deps.host.irkPub)) return true;
    if (this.deps.hostIdentityPub && verify(req, sig, this.deps.hostIdentityPub)) return true;
    return false;
  }

  /** Composite app id used as the container name + registry key.
   *  `<creator>-<slug>` — single dash. Unambiguous because usernames
   *  (the creator) are hyphen-free (see control-plane labels.ts), so
   *  the FIRST hyphen always separates creator from slug even when
   *  the slug itself contains hyphens. Stable for the life of the
   *  package — never rotates on a URL-stem Replace. */
  static serviceId(creator: string, slug: string): string {
    return composeServiceId(creator, slug);
  }

  /** Inverse of `serviceId`. Splits at the FIRST hyphen (creator is
   *  hyphen-free). Returns null when the id has no hyphen. */
  static parseServiceId(serviceId: string): { creator: string; slug: string } | null {
    return parseServiceIdShared(serviceId);
  }

  /**
   * Compute the inbound URL label for an installed app on this box.
   *
   *   creator === host →  "game1"
   *   creator !== host →  "game1-alice"
   *
   * Delegates to the shared protocol derivation so .com and the box
   * can never drift on what URL a user sees.
   */
  static urlLabel(host: string, creator: string, slug: string): string {
    return deriveUrlFragment(composeServiceId(creator, slug), host);
  }

  /**
   * The canonical home of an app — where update-packs are pulled from.
   * Always the creator's pod, regardless of who is hosting:
   *
   *   `<slug>.<creator>.flagship.services`
   *
   * (For self-authored apps, this is also where THIS box lives, so
   * registering a pull state is generally a no-op.)
   *
   * NOTE (cert model A′): this is a TIER-2 name — leader-routed,
   * hardware-agnostic — which no per-box wildcard covers. HTTPS to it
   * only verifies once the shared per-service cert phase ships
   * (docs/cert-model-A-prime-migration.md, Phase 5). Update pulls keep
   * dialing it unchanged; TLS is the part that arrives with tier 2.
   */
  static canonicalUrl(creator: string, slug: string): string {
    return `${slug}.${creator}.flagship.services`;
  }

  list(): InstalledService[] {
    return [...this.apps.values()].map((a) => ({ ...a }));
  }

  /** Look up an app by the leftmost SNI label. Used by the reverse proxy. */
  byLabel(urlLabel: string): InstalledService | undefined {
    return this.byUrlLabel.get(urlLabel.toLowerCase());
  }

  byServiceId(serviceId: string): InstalledService | undefined {
    return this.apps.get(serviceId);
  }

  /**
   * Install an app per a phone-signed request. The signature is verified
   * against the **host's** IRK pubkey (the daemon's `deps.host.irkPub`).
   */
  install(args: ServiceInstallArgs): Promise<InstallResult> {
    const id = ServicePlatform.serviceId(args.request.creator, args.request.slug);
    const existed = this.apps.has(id);
    return whileDeploying(this.deps.activity, id, () => this.withAppLock(id, async () => {
      const res = await this.installNow(args);
      if (res.ok) this.notifyApp(existed ? "app.updated" : "app.installed", id);
      return res;
    }));
  }

  private notifyApp(kind: "app.installed" | "app.updated" | "app.removed", serviceId: string): void {
    try {
      this.deps.onAppEvent?.(kind, serviceId);
    } catch {
      /* the feed never fails an install */
    }
  }

  private async installNow(args: ServiceInstallArgs): Promise<InstallResult> {
    const { request: r, signature, verify } = args;

    if (Math.abs(this.now() - r.issuedAt) > this.maxAgeMs) {
      return { ok: false, reason: "stale request" };
    }
    if (!this.verifyHostAuthority(r, signature, verify)) {
      return { ok: false, reason: "invalid signature (must be host's IRK)" };
    }
    if (r.serverId.split(".")[1] !== this.deps.host.username && !r.serverId.startsWith(this.deps.host.username + ".")) {
      // Conservative serverId sanity check; the daemon already verifies
      // the signature against the host's IRK so this is defense-in-depth.
    }

    const parsed = this.parse(r.manifestJson);
    if (!parsed.ok) {
      return { ok: false, reason: `manifest invalid: ${parsed.errors.join("; ")}` };
    }

    if (!isAppSlug(r.slug)) {
      return { ok: false, reason: `app name must be 1–${APP_SLUG_MAX} lowercase letters, digits and single hyphens` };
    }
    const serviceId = ServicePlatform.serviceId(r.creator, r.slug);
    if (this.apps.has(serviceId)) {
      return { ok: false, reason: `app ${serviceId} already installed` };
    }
    const urlLabel = ServicePlatform.urlLabel(this.deps.host.username, r.creator, r.slug);
    if (this.byUrlLabel.has(urlLabel)) {
      // E.g., a self-authored `game1` would collide with an existing
      // `game1.<host>...` from another (creator==host, slug==game1)
      // install. Should never happen because (creator, slug) is the
      // identity, but verify defensively.
      return { ok: false, reason: `URL ${urlLabel} already in use` };
    }
    const refused = this.admitNewApp?.() ?? null;
    if (refused) return { ok: false, reason: refused };

    // 1. Provision data stores per the manifest.
    let data: AppDataCredentials | null = null;
    const stores = parsed.manifest.data.stores;
    if (wantsAnyStore(stores)) {
      if (!this.deps.dataProvisioner) {
        return { ok: false, reason: "manifest declares data.stores but daemon has no DataProvisioner (data-services compose stack not running?)" };
      }
      try {
        data = await this.deps.dataProvisioner.provisionApp({
          creator: r.creator,
          slug: r.slug,
          stores: stores ?? {},
          ...(parsed.app.resources?.diskMiB !== undefined ? { dedicatedDiskBytes: parsed.app.resources.diskMiB * 1024 * 1024 } : {}),
        });
      } catch (e) {
        return { ok: false, reason: `data provisioning failed: ${(e as Error).message}` };
      }
    }

    // 2. Mint the app's daemon-API token (browser API + future surfaces auth).
    // We do this BEFORE deploy so the env var is set on first container start.
    let apiToken: string | null = null;
    if (this.deps.appAuthTokens) {
      try {
        apiToken = await this.deps.appAuthTokens.mint(serviceId);
      } catch (e) {
        // A failed token mint shouldn't kill an install — the app just
        // won't be able to use the browser surface until re-installed.
        // Log it; carry on.
        // (No actual logger here — leaving as a soft failure.)
        void e;
      }
    }

    // 3. Deploy the container with FLAGSHIP_* env injected. Owner-set
    // generic env vars (sealed at rest) are injected here too — they
    // sit BELOW the data-layer + reserved FLAGSHIP_* vars so an owner
    // can never shadow a reserved name. Keys with the reserved
    // `FLAGSHIP_` prefix are dropped defensively. Values are read
    // transiently for this deploy and never logged.
    const port = args.pickPort?.() ?? randomPort();
    const spec = await this.containerSpec({
      serviceId,
      creator: r.creator,
      slug: r.slug,
      manifest: parsed.manifest,
      app: parsed.app,
      data,
      apiToken,
      hostPort: port,
    });
    let prepared: { ok: true } | { ok: false; reason: string } = { ok: true };
    if (args.prepareData) {
      try {
        await args.prepareData(data);
      } catch (e) {
        prepared = { ok: false, reason: `restoring the copied data failed: ${(e as Error).message}` };
      }
    }
    const migrated = prepared.ok
      ? await this.migrate(serviceId, data, args.appliedMigrations ?? [], args.migrations)
      : { ok: false as const, reason: prepared.reason, applied: [] };
    try {
      if (!migrated.ok) throw new Error(migrated.reason);
      await this.deps.appRunner.deploy(spec);
      await this.assertStarted(spec);
    } catch (e) {
      // Roll back the provisioned data so a failed deploy doesn't leak a half-done tenant.
      if (data && this.deps.dataProvisioner) {
        await this.deps.dataProvisioner.dropCredentials(data).catch(() => {});
      }
      // Roll back the minted token too — a stale entry would let a
      // re-attempted install collide on the same serviceId.
      if (apiToken && this.deps.appAuthTokens) {
        await this.deps.appAuthTokens.forget(serviceId).catch(() => {});
      }
      return {
        ok: false,
        reason: migrated.ok ? `container deploy failed: ${(e as Error).message}` : migrated.reason,
      };
    }

    // 3. Build the per-app membership store (mutations gated by host's IRK).
    const membership = this.newMembership(serviceId);
    if (args.membership) membership.restore(args.membership);

    const installed: InstalledService = {
      creator: r.creator,
      slug: r.slug,
      serviceId,
      manifest: parsed.manifest,
      urlLabel,
      membership,
      containerPort: port,
      data,
      installedAt: this.now(),
      appliedMigrations: migrated.ok ? migrated.applied : [],
      ...ServicePlatform.v2Fields(parsed),
      origin: args.lineage?.origin ?? mintOrigin(),
      ...(args.lineage?.forkedFrom ? { forkedFrom: args.lineage.forkedFrom } : {}),
      codeHistory: appendCode(args.lineage?.codeHistory, {
        digest: isCodeDigest(args.codeDigest) ? args.codeDigest : manifestCodeDigest(r.manifestJson),
        version: parsed.manifest.version,
        at: this.now(),
      }),
    };
    this.apps.set(serviceId, installed);
    this.byUrlLabel.set(urlLabel.toLowerCase(), installed);
    this.persist();
    await this.notifyInstalled(installed);

    // Browser feature: register the domain grant if the manifest
    // declares one AND the daemon has the gate wired in. Without a
    // grant, the app's calls to /api/browser/* return 403.
    if (this.deps.domainGate && parsed.manifest.browser?.domains) {
      this.deps.domainGate.setGrant(serviceId, parsed.manifest.browser.domains);
    }

    // Update-pack: record canonical-home pull state on first install
    // for cross-creator apps. Self-authored apps don't need this — the
    // pull scheduler skips them since this box IS the canonical home.
    if (
      this.deps.pullStateStore &&
      r.creator !== this.deps.host.username
    ) {
      const canonicalUrl = ServicePlatform.canonicalUrl(r.creator, r.slug);
      const updatePolicy: UpdatePolicy = "manual";
      let currentTip = "";
      if (this.deps.cloneService) {
        try {
          const r2 = await this.deps.cloneService({ serviceId, canonicalUrl });
          currentTip = r2.currentTip;
        } catch (e) {
          // Cloning is best-effort; the pull scheduler will recover on its
          // next tick if the canonical home was unreachable transiently.
          // We log and proceed (the install itself succeeded).
          void e;
        }
      }
      const pullState: AppPullState = {
        canonicalUrl,
        lineageAnchor: currentTip,
        currentTip,
        lastAppliedMigration: "",
        updatePolicy,
      };
      try {
        await this.deps.pullStateStore.put(serviceId, pullState);
      } catch {
        // Same rationale: don't fail the install over a state-write
        // hiccup; the scheduler is the recovery path.
      }
    }

    return { ok: true, app: installed };
  }

  /**
   * Apply one owner-signed `flagship/service-env-change/v1`: set or unset the
   * single variable the signature names. Same trust root as install /
   * uninstall (the owner IRK, or the box's own identity). The order must be
   * fresh and its nonce unused (each is spent once, kept across restarts), so
   * a captured order can't be played again, and a `set` value must hash to
   * the signed `valueSha256`. The new value takes effect on the next deploy
   * (the app's env is set at container start).
   *
   * The values are SECRET: this method never logs them, never returns them,
   * and never surfaces them in an error.
   */
  async changeEnv(args: {
    change: ServiceEnvChange;
    /** The value for a `set`; absent for an `unset`. */
    value?: string;
    signature: Bytes;
  }): Promise<{ ok: true } | { ok: false; reason: string }> {
    const { change: c, signature } = args;
    try {
      serviceEnvChangeCanonicalBytes(c);
    } catch (e) {
      return { ok: false, reason: (e as Error).message };
    }
    if (this.deps.serverFqdn && c.serverId.toLowerCase() !== this.deps.serverFqdn.toLowerCase()) {
      return { ok: false, reason: "this change is for another server" };
    }
    if (Math.abs(this.now() - c.issuedAt) > this.maxAgeMs) {
      return { ok: false, reason: "stale request" };
    }
    if (!this.verifyHostAuthority(c, signature, verifyServiceEnvChange)) {
      return { ok: false, reason: "invalid signature (must be host's IRK)" };
    }
    if (c.op === "set") {
      if (typeof args.value !== "string" || serviceEnvValueSha256(args.value) !== c.valueSha256) {
        return { ok: false, reason: "the value doesn't match the signed change" };
      }
    } else if (args.value !== undefined) {
      return { ok: false, reason: "an unset carries no value" };
    }
    if (!this.deps.envStore) {
      return { ok: false, reason: "no env store configured" };
    }
    if (await this.envNonces.has(c.nonce, c.issuedAt)) {
      return { ok: false, reason: "this change was already applied" };
    }
    await this.envNonces.mark(c.nonce);
    try {
      const next = { ...((await this.deps.envStore.get(c.serviceId)) ?? {}) };
      if (c.op === "set") next[c.name] = args.value!;
      else delete next[c.name];
      await this.deps.envStore.put(c.serviceId, next);
    } catch {
      // Never surface a value in a thrown error.
      return { ok: false, reason: "failed to persist env" };
    }
    return { ok: true };
  }

  /**
   * Add the host as the first member with role `owner`. Called by the
   * install endpoint when the request's `addOwnerToMembership` is
   * true. The mutation is signed by the host's IRK supplied here so
   * the membership store records a real, auditable mutation rather
   * than a synthetic exception.
   */
  /**
   * Replace an installed service's code in place: a new image and manifest
   * under the same service id, address, loopback port, app token, members and
   * data. Stores the new manifest adds are provisioned; stores it drops keep
   * their data and credentials (removing data is uninstall's job, never an
   * edit's). Same host authority as install. If the new container won't
   * start, the previous one is brought back and the service is unchanged.
   */
  private async notifyInstalled(app: InstalledService): Promise<void> {
    try {
      await this.deps.onServiceInstalled?.(app);
    } catch {
      // advisory: the install itself already succeeded
    }
  }

  redeploy(args: ServiceRedeployArgs): Promise<RedeployResult> {
    const id = ServicePlatform.serviceId(args.request.creator, args.request.slug);
    return whileDeploying(this.deps.activity, id, () => this.withAppLock(id, () => this.redeployNow(args)));
  }

  /**
   * Stop an installed app's container and keep everything else: its data, address, members and
   * settings (offline control, docs/data-sovereignty.md). It stays stopped until it is started
   * again or the server restarts, which brings every installed app back.
   */
  async stopService(serviceId: string): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (!this.apps.has(serviceId)) return { ok: false, reason: "not installed" };
    try {
      await this.deps.appRunner.stop(serviceId);
      return { ok: true };
    } catch (e) {
      return { ok: false, reason: (e as Error).message };
    }
  }

  /** Start the app again from what is installed: after its working tree moved (an update). */
  async restartService(serviceId: string): Promise<{ ok: true } | { ok: false; reason: string }> {
    const app = this.apps.get(serviceId);
    if (!app) return { ok: false, reason: "not installed" };
    const apiToken = this.deps.appAuthTokens ? await this.deps.appAuthTokens.tokenForApp(serviceId).catch(() => null) : null;
    try {
      const spec = await this.containerSpec({ serviceId, creator: app.creator, slug: app.slug, manifest: app.manifest, app: app.app, data: app.data, apiToken, hostPort: app.containerPort });
      await this.deps.appRunner.restart(spec);
      await this.assertStarted(spec);
      return { ok: true };
    } catch (e) {
      return { ok: false, reason: (e as Error).message };
    }
  }

  private async redeployNow(args: ServiceRedeployArgs): Promise<RedeployResult> {
    const { request: r, signature, verify } = args;
    if (Math.abs(this.now() - r.issuedAt) > this.maxAgeMs) {
      return { ok: false, reason: "stale request" };
    }
    if (!this.verifyHostAuthority(r, signature, verify)) {
      return { ok: false, reason: "invalid signature (must be host's IRK)" };
    }
    const serviceId = ServicePlatform.serviceId(r.creator, r.slug);
    const old = this.apps.get(serviceId);
    if (!old) return { ok: false, reason: `app ${serviceId} is not installed` };
    const parsed = this.parse(r.manifestJson);
    if (!parsed.ok) {
      return { ok: false, reason: `manifest invalid: ${parsed.errors.join("; ")}` };
    }
    const manifest = parsed.manifest;

    const want = manifest.data.stores ?? {};
    const added: AppDataStores = {};
    const addedNames: string[] = [];
    const havePg = new Set(Object.keys(old.data?.postgres ?? {}));
    const missingPg = postgresStoreNames(want).filter((n) => !havePg.has(n));
    if (missingPg.length > 0) {
      added.postgres = missingPg;
      addedNames.push(...missingPg.map((n) => `postgres:${n}`));
    }
    if (wantsFiles(want) && !old.data?.files) {
      added.files = true;
      addedNames.push("files");
    }
    // `held2`: the old credentials plus any store made just now (kept even if
    // the new version fails, so a retry reuses it); `data`: the same with the
    // new manifest's single-vs-named store flags, which set the env names.
    let held2 = old.data;
    if (addedNames.length > 0) {
      if (!this.deps.dataProvisioner) {
        return { ok: false, reason: "the new version declares data stores but this server has no data layer" };
      }
      let fresh: AppDataCredentials;
      try {
        fresh = await this.deps.dataProvisioner.provisionApp({
          creator: r.creator,
          slug: r.slug,
          stores: added,
          ...(old.dataGeneration ? { generation: old.dataGeneration } : {}),
          ...(parsed.app.resources?.diskMiB !== undefined ? { dedicatedDiskBytes: parsed.app.resources.diskMiB * 1024 * 1024 } : {}),
        });
      } catch (e) {
        return { ok: false, reason: `data provisioning failed: ${(e as Error).message}` };
      }
      held2 = {
        ...(old.data ?? { creator: r.creator, slug: r.slug }),
        ...(old.data?.postgres || fresh.postgres ? { postgres: { ...old.data?.postgres, ...fresh.postgres } } : {}),
        ...(old.data?.files || fresh.files ? { files: old.data?.files ?? fresh.files! } : {}),
      };
    }
    const data: AppDataCredentials | null = held2 && {
      ...held2,
      ...(want.postgres !== undefined ? { postgresSingleton: isSingletonStore(want.postgres) } : {}),
    };

    const apiToken = this.deps.appAuthTokens
      ? await this.deps.appAuthTokens.tokenForApp(serviceId).catch(() => null)
      : null;
    const base = { serviceId, creator: r.creator, slug: r.slug, apiToken, hostPort: old.containerPort };
    const spec = await this.containerSpec({ ...base, manifest, app: parsed.app, data });
    const migrated = await this.migrate(serviceId, data, old.appliedMigrations ?? [], args.migrations);
    if (!migrated.ok) {
      // Each file runs in its own transaction: the failed one left nothing
      // behind, and any before it in this batch are recorded as done.
      const kept: InstalledService = { ...old, data: held2, appliedMigrations: migrated.applied };
      this.apps.set(serviceId, kept);
      this.byUrlLabel.set(old.urlLabel.toLowerCase(), kept);
      this.persist();
      return { ok: false, reason: migrated.reason };
    }
    try {
      await this.deps.appRunner.restart(spec);
      await this.assertStarted(spec);
    } catch (e) {
      const reason = (e as Error).message;
      try {
        await this.deps.appRunner.restart(await this.containerSpec({ ...base, manifest: old.manifest, app: old.app, data: old.data }));
        this.deps.onLog?.(`[service-platform] ${serviceId}: the new version didn't start; every process of the previous version is back`);
      } catch (back) {
        this.deps.onLog?.(`[service-platform] ${serviceId}: new version failed and the previous one didn't come back: ${(back as Error).message}`);
      }
      if (held2 !== old.data || migrated.applied.length !== (old.appliedMigrations ?? []).length) {
        const kept: InstalledService = { ...old, data: held2, appliedMigrations: migrated.applied };
        this.apps.set(serviceId, kept);
        this.byUrlLabel.set(old.urlLabel.toLowerCase(), kept);
        this.persist();
      }
      return { ok: false, reason: `the new version didn't start: ${reason}` };
    }

    const { app: _oldApp, manifestSource: _oldSource, ...oldBase } = old;
    void _oldApp;
    void _oldSource;
    const updated: InstalledService = {
      ...oldBase,
      manifest,
      data,
      appliedMigrations: migrated.applied,
      ...ServicePlatform.v2Fields(parsed),
      codeHistory: appendCode(old.codeHistory, { digest: isCodeDigest(args.codeDigest) ? args.codeDigest : manifestCodeDigest(r.manifestJson), version: manifest.version, at: this.now() }),
    };
    this.apps.set(serviceId, updated);
    this.byUrlLabel.set(updated.urlLabel.toLowerCase(), updated);
    if (this.deps.domainGate) {
      if (manifest.browser?.domains) this.deps.domainGate.setGrant(serviceId, manifest.browser.domains);
      else if (old.manifest.browser?.domains) this.deps.domainGate.revoke(serviceId);
    }
    this.persist();
    await this.notifyInstalled(updated);
    return { ok: true, app: updated, addedStores: addedNames };
  }

  /** The generations an app holds (live and retained); a new one takes the next free number. */
  private nextGeneration(app: InstalledService): number {
    const used = [app.dataGeneration ?? 0, ...(app.retainedData ?? []).map((r) => r.generation)];
    const next = Math.max(...used) + 1;
    if (next > MAX_DATA_GENERATION) throw new Error("this app has used every store generation");
    return next;
  }

  /**
   * Make the next generation of an app's stores beside the live ones
   * (docs/restore-into-server.md §3.3): what `stores` asks for (default:
   * the stores the app holds now), empty, in the same profile. The live app
   * is untouched and keeps running. Whatever an interrupted attempt left
   * under that generation's names is cleared first.
   */
  prepareDataGeneration(serviceId: string, opts: { stores?: AppDataStores } = {}): Promise<{ generation: number; data: AppDataCredentials | null }> {
    return this.withAppLock(serviceId, async () => {
      const app = this.apps.get(serviceId);
      if (!app) throw new Error(`app ${serviceId} is not installed`);
      const stores: AppDataStores = opts.stores ?? storesOf(app.data);
      const generation = this.nextGeneration(app);
      if (!wantsAnyStore(stores)) return { generation, data: null };
      const dp = this.deps.dataProvisioner;
      if (!dp) throw new Error("this server has no data layer");
      const dedicated = Object.values(app.data?.postgres ?? {}).some((p) => p.profile === "dedicated");
      await dp.clearGeneration({ creator: app.creator, slug: app.slug, stores, generation, dedicated });
      const diskMiB = app.app?.resources?.diskMiB;
      const data = await dp.provisionApp({
        creator: app.creator,
        slug: app.slug,
        stores,
        generation,
        ...(diskMiB !== undefined ? { dedicatedDiskBytes: diskMiB * 1024 * 1024 } : {}),
      });
      return { generation, data };
    });
  }

  /**
   * Run the app's own migrations not yet in `applied` against prepared
   * stores (a restore's next generation), as the app's role, in the same
   * sandbox an update uses. The live app is not touched.
   */
  migrateData(serviceId: string, data: AppDataCredentials | null, applied: string[], files: AppMigrationFile[]): Promise<{ ok: true; applied: string[] } | { ok: false; reason: string; applied: string[] }> {
    return this.migrate(serviceId, data, applied, files);
  }

  /** Drop a prepared generation that never went live (a failed or refused restore line). */
  async dropPreparedGeneration(serviceId: string, data: AppDataCredentials | null): Promise<void> {
    if (!data || !this.deps.dataProvisioner) return;
    const app = this.apps.get(serviceId);
    if (app && sameStores(app.data, data)) throw new Error("refusing to drop the live stores");
    if (app?.retainedData?.some((r) => sameStores(r.data, data))) throw new Error("refusing to drop a kept generation");
    await this.deps.dataProvisioner.dropGeneration(data);
  }

  /**
   * Put a prepared generation live: stop the app, start it on the new
   * stores (and, for a replace, the new code), check it answers. The old
   * generation, code and schema are kept as `retain.ref` until
   * `retain.expiresAt`. On any failure the app is started again exactly as
   * it was and nothing is kept; the caller drops the prepared stores.
   * `guard` re-reads the live app just before the stop: a non-null answer
   * refuses the swap with that reason (the app changed since the owner chose).
   */
  swapDataGeneration(
    serviceId: string,
    next: DataSwap,
    retain: { ref: string; expiresAt: number },
    guard?: (app: InstalledService) => string | null,
  ): Promise<{ ok: true; app: InstalledService } | { ok: false; reason: string; changed?: boolean }> {
    return whileDeploying(this.deps.activity, serviceId, () => this.withAppLock(serviceId, async () => {
      const old = this.apps.get(serviceId);
      if (!old) return { ok: false as const, reason: "not installed" };
      if (!isDataGeneration(next.generation) || next.generation <= (old.dataGeneration ?? 0)) return { ok: false as const, reason: "not a newer store generation" };
      if (old.retainedData?.some((r) => r.ref === retain.ref)) return { ok: false as const, reason: "this restore already kept an earlier copy of the app" };
      const refused = guard?.(old) ?? null;
      if (refused) return { ok: false as const, reason: refused, changed: true };
      const parsed = next.manifestJson !== undefined ? this.parse(next.manifestJson) : null;
      if (parsed && !parsed.ok) return { ok: false as const, reason: `manifest invalid: ${parsed.errors.join("; ")}` };
      const manifest = parsed?.ok ? parsed.manifest : old.manifest;
      const v2 = parsed?.ok ? ServicePlatform.v2Fields(parsed) : { ...(old.app ? { app: old.app } : {}), ...(old.manifestSource ? { manifestSource: old.manifestSource } : {}) };
      const apiToken = this.deps.appAuthTokens ? await this.deps.appAuthTokens.tokenForApp(serviceId).catch(() => null) : null;
      const base = { serviceId, creator: old.creator, slug: old.slug, apiToken, hostPort: old.containerPort };
      const spec = await this.containerSpec({ ...base, manifest, app: v2.app, data: next.data });
      try {
        await this.deps.appRunner.restart(spec);
        await this.assertStarted(spec);
      } catch (e) {
        try {
          await this.deps.appRunner.restart(await this.containerSpec({ ...base, manifest: old.manifest, app: old.app, data: old.data }));
        } catch (back) {
          this.deps.onLog?.(`[service-platform] ${serviceId}: the restored copy didn't start and the earlier one didn't come back: ${(back as Error).message}`);
          return { ok: false as const, reason: `it didn't start (${(e as Error).message}), and the earlier copy didn't come back: ${(back as Error).message}` };
        }
        return { ok: false as const, reason: `it didn't start: ${(e as Error).message}` };
      }
      const kept: RetainedGeneration = {
        ref: retain.ref,
        generation: old.dataGeneration ?? 0,
        data: old.data,
        manifestJson: old.manifestSource ?? JSON.stringify(old.manifest),
        appliedMigrations: old.appliedMigrations ?? [],
        ...(old.codeHistory ? { codeHistory: old.codeHistory } : {}),
        keptAt: this.now(),
        expiresAt: retain.expiresAt,
      };
      const { app: _a, manifestSource: _m, ...oldBase } = old;
      void _a;
      void _m;
      const updated: InstalledService = {
        ...oldBase,
        manifest,
        ...v2,
        data: next.data,
        dataGeneration: next.generation,
        appliedMigrations: next.appliedMigrations,
        ...(next.manifestJson !== undefined
          ? { codeHistory: appendCode(next.codeHistory ?? old.codeHistory, { digest: next.codeHistory?.at(-1)?.digest ?? manifestCodeDigest(next.manifestJson), version: manifest.version, at: this.now() }) }
          : {}),
        retainedData: [...(old.retainedData ?? []), kept],
      };
      this.apps.set(serviceId, updated);
      this.byUrlLabel.set(updated.urlLabel.toLowerCase(), updated);
      if (this.deps.domainGate && parsed?.ok) {
        if (manifest.browser?.domains) this.deps.domainGate.setGrant(serviceId, manifest.browser.domains);
        else if (old.manifest.browser?.domains) this.deps.domainGate.revoke(serviceId);
      }
      this.persist();
      await this.notifyInstalled(updated);
      this.notifyApp("app.updated", serviceId);
      return { ok: true as const, app: updated };
    }));
  }

  /**
   * Undo: put a kept generation back live (the same swap, start check and
   * fall-back), then drop the generation it replaces. Every change made
   * since the swap is lost; the caller has the owner's signed order for it.
   */
  revertDataGeneration(serviceId: string, ref: string): Promise<{ ok: true; app: InstalledService } | { ok: false; reason: string }> {
    return whileDeploying(this.deps.activity, serviceId, () => this.withAppLock(serviceId, async () => {
      const cur = this.apps.get(serviceId);
      if (!cur) return { ok: false as const, reason: "not installed" };
      const kept = cur.retainedData?.find((r) => r.ref === ref);
      if (!kept) return { ok: false as const, reason: "there is no earlier copy to put back" };
      const parsed = this.parse(kept.manifestJson, true);
      if (!parsed.ok) return { ok: false as const, reason: `the earlier copy's manifest is no longer valid: ${parsed.errors.join("; ")}` };
      const apiToken = this.deps.appAuthTokens ? await this.deps.appAuthTokens.tokenForApp(serviceId).catch(() => null) : null;
      const base = { serviceId, creator: cur.creator, slug: cur.slug, apiToken, hostPort: cur.containerPort };
      const spec = await this.containerSpec({ ...base, manifest: parsed.manifest, app: parsed.app, data: kept.data });
      try {
        await this.deps.appRunner.restart(spec);
        await this.assertStarted(spec);
      } catch (e) {
        await this.deps.appRunner.restart(await this.containerSpec({ ...base, manifest: cur.manifest, app: cur.app, data: cur.data })).catch((back: Error) =>
          this.deps.onLog?.(`[service-platform] ${serviceId}: the earlier copy didn't start and the restored one didn't come back: ${back.message}`),
        );
        return { ok: false as const, reason: `the earlier copy didn't start: ${(e as Error).message}` };
      }
      const replaced = cur.data;
      const { app: _a, manifestSource: _m, ...curBase } = cur;
      void _a;
      void _m;
      const rest = (cur.retainedData ?? []).filter((r) => r.ref !== ref);
      const { dataGeneration: _g, retainedData: _r, ...plain } = curBase;
      void _g;
      void _r;
      const updated: InstalledService = {
        ...plain,
        manifest: parsed.manifest,
        ...ServicePlatform.v2Fields(parsed),
        data: kept.data,
        appliedMigrations: kept.appliedMigrations,
        ...(kept.codeHistory ? { codeHistory: kept.codeHistory } : {}),
        ...(kept.generation > 0 ? { dataGeneration: kept.generation } : {}),
        ...(rest.length > 0 ? { retainedData: rest } : {}),
      };
      this.apps.set(serviceId, updated);
      this.byUrlLabel.set(updated.urlLabel.toLowerCase(), updated);
      if (this.deps.domainGate) {
        if (parsed.manifest.browser?.domains) this.deps.domainGate.setGrant(serviceId, parsed.manifest.browser.domains);
        else if (cur.manifest.browser?.domains) this.deps.domainGate.revoke(serviceId);
      }
      this.persist();
      if (replaced && this.deps.dataProvisioner) {
        await this.deps.dataProvisioner.dropGeneration(replaced).catch((e: Error) =>
          this.deps.onLog?.(`[service-platform] ${serviceId}: couldn't drop the restored copy's stores after the undo: ${e.message}`),
        );
      }
      this.notifyApp("app.updated", serviceId);
      return { ok: true as const, app: updated };
    }));
  }

  /** Drop a kept generation now (discard, or its time is up). The live app is not touched. */
  discardRetainedGeneration(serviceId: string, ref: string): Promise<{ ok: true } | { ok: false; reason: string }> {
    return this.withAppLock(serviceId, async () => {
      const cur = this.apps.get(serviceId);
      const kept = cur?.retainedData?.find((r) => r.ref === ref);
      if (!cur || !kept) return { ok: false as const, reason: "there is no earlier copy to delete" };
      if (kept.data && this.deps.dataProvisioner) {
        if (sameStores(cur.data, kept.data)) return { ok: false as const, reason: "refusing to drop the live stores" };
        await this.deps.dataProvisioner.dropGeneration(kept.data);
      }
      const rest = (cur.retainedData ?? []).filter((r) => r.ref !== ref);
      const { retainedData: _r, ...plain } = cur;
      void _r;
      const updated: InstalledService = { ...plain, ...(rest.length > 0 ? { retainedData: rest } : {}) };
      this.apps.set(serviceId, updated);
      this.byUrlLabel.set(updated.urlLabel.toLowerCase(), updated);
      this.persist();
      return { ok: true as const };
    });
  }

  /** Every kept generation whose time is up, for the expiry sweep. */
  expiredRetained(now = this.now()): Array<{ serviceId: string; ref: string }> {
    return [...this.apps.values()].flatMap((a) => (a.retainedData ?? []).filter((r) => r.expiresAt <= now).map((r) => ({ serviceId: a.serviceId, ref: r.ref })));
  }

  /** Images kept copies ran: an undo needs them, so any image sweep must leave them. */
  keptImages(): string[] {
    const out = new Set<string>();
    for (const a of this.apps.values()) {
      for (const r of a.retainedData ?? []) {
        try {
          const img = (JSON.parse(r.manifestJson) as { runtime?: { image?: unknown } }).runtime?.image;
          if (typeof img === "string" && img) out.add(img);
        } catch {
          /* a kept manifest is the app's own; a broken one names no image */
        }
      }
    }
    return [...out];
  }

  /** Files volumes of kept generations: never set aside by the orphan sweep. */
  retainedVolumes(): string[] {
    return [...this.apps.values()].flatMap((a) => (a.retainedData ?? []).flatMap((r) => (r.data?.files ? [r.data.files.volume] : [])));
  }

  /**
   * Run the SQL migrations not yet applied, in filename order. Returns the
   * full applied list (earlier ones plus those that ran), or why one failed.
   */
  private async migrate(
    serviceId: string,
    data: AppDataCredentials | null,
    applied: string[],
    files: AppMigrationFile[] | undefined,
  ): Promise<{ ok: true; applied: string[] } | { ok: false; reason: string; applied: string[] }> {
    const done = [...applied];
    const pending = (files ?? [])
      .filter((f) => f.filename.toLowerCase().endsWith(".sql") && !done.includes(f.filename))
      .sort((a, b) => a.filename.localeCompare(b.filename));
    if (pending.length === 0 || !this.deps.runSql) return { ok: true, applied: done };
    const pgUrl = pickPgUrlForApp(data);
    if (!pgUrl) {
      return { ok: false, reason: `migration ${pending[0]!.filename} needs a Postgres store, and the manifest declares none`, applied: done };
    }
    for (const f of pending) {
      try {
        await this.deps.runSql({ pgUrl, sql: f.sql });
      } catch (e) {
        return { ok: false, reason: `migration ${f.filename} failed: ${(e as Error).message}`, applied: done };
      }
      done.push(f.filename);
      this.deps.onLog?.(`[service-platform] ${serviceId}: ran migration ${f.filename}`);
    }
    return { ok: true, applied: done };
  }

  /** Throw (after removing the container) when a started app never answers. */
  private async assertStarted(spec: AppSpec): Promise<void> {
    if (!this.deps.startCheck) return;
    const r = await this.deps.startCheck(spec);
    if (r.ok) return;
    await this.deps.appRunner.stop(spec.serviceId).catch(() => {});
    throw new Error(r.reason);
  }

  private newMembership(serviceId: string): AppMembership {
    return new AppMembership(
      serviceId,
      this.deps.host.username,
      this.deps.host.irkPub,
      this.deps.swk,
      { onChange: () => this.persist() },
      this.deps.host.adminRootPub,
    );
  }

  /** The container a service runs as: its image, port and full environment. */
  private async containerSpec(a: {
    serviceId: string;
    creator: string;
    slug: string;
    manifest: AppManifest;
    /** Manifest schema 2: how it runs (WASI, an app group, its own limits). */
    app?: NormalizedApp | undefined;
    data: AppDataCredentials | null;
    apiToken: string | null;
    hostPort: number;
  }): Promise<AppSpec> {
    // Owner-set generic env vars (sealed at rest) sit BELOW the data-layer +
    // reserved FLAGSHIP_* vars so an owner can never shadow a reserved name.
    // Values are read transiently for this deploy and never logged.
    const ownerEnv = this.deps.envStore
      ? sanitizeOwnerEnv(await this.deps.envStore.get(a.serviceId).catch(() => null))
      : {};
    const containerPort = a.manifest.runtime.port;
    const env: Record<string, string> = {
      ...ownerEnv,
      ...(a.manifest.runtime.env ?? {}),
      ...(a.data ? credentialsToEnv(a.data) : {}),
      FLAGSHIP_APP_ID: a.serviceId,
      FLAGSHIP_CREATOR: a.creator,
      FLAGSHIP_SLUG: a.slug,
      FLAGSHIP_HOST: this.deps.host.username,
      // 12-factor: tell the app the port it should bind. After runtime.env so
      // the manifest can't override the platform's PORT.
      PORT: String(containerPort),
      ...(a.apiToken ? { FLAGSHIP_APP_TOKEN: a.apiToken } : {}),
      // Local AI (manifest v2 `localAi`): the app's own endpoint, answered only under the owner's grant.
      ...(await localAiEnvFor(a.serviceId, a.app)),
    };
    // `port` = allocated host-loopback port the proxy dials; `containerPort`
    // = the app's manifest listen port. Publish maps host→container.
    const filesVolume = filesVolumeOf(a.data);
    const extras = await runtimeExtras({
      serviceId: a.serviceId,
      app: a.app,
      data: a.data,
      appImage: a.manifest.runtime.image,
      ...(this.deps.linkPorts ? { linkPortFor: (k: string) => this.deps.linkPorts!.portFor(k) } : {}),
    });
    // Manifest v2 `accelerator`: claimed at deploy only with the owner's signed approval (gpu/approvals.ts).
    const accelerator = await acceleratorRequestFor(a.serviceId, a.app);
    return {
      serviceId: a.serviceId,
      image: a.manifest.runtime.image,
      env,
      port: a.hostPort,
      containerPort,
      ...(filesVolume ? { filesVolume } : {}),
      ...extras,
      ...(accelerator ? { accelerator } : {}),
    };
  }

  private persistChain: Promise<void> = Promise.resolve();

  /** Save the installed-service list. Ordered, never throws. */
  private persist(): void {
    this.deps.onAppsChanged?.();
    const registry = this.deps.registry;
    if (!registry) return;
    const services: PersistedService[] = [...this.apps.values()].map((a) => ({
      creator: a.creator,
      slug: a.slug,
      serviceId: a.serviceId,
      manifestJson: a.manifestSource ?? JSON.stringify(a.manifest),
      urlLabel: a.urlLabel,
      hostPort: a.containerPort,
      data: a.data,
      installedAt: a.installedAt,
      appliedMigrations: a.appliedMigrations ?? [],
      membership: a.membership.snapshot(),
      ...(a.dataGeneration ? { dataGeneration: a.dataGeneration } : {}),
      ...(a.retainedData?.length ? { retainedData: a.retainedData } : {}),
      ...(a.origin ? { origin: a.origin } : {}),
      ...(a.forkedFrom ? { forkedFrom: a.forkedFrom } : {}),
      ...(a.codeHistory?.length ? { codeHistory: a.codeHistory } : {}),
    }));
    this.persistChain = this.persistChain
      .then(() => registry.save(services))
      .catch((e) => this.deps.onLog?.(`[service-platform] could not save the installed services: ${(e as Error).message}`));
  }

  /** Wait for pending saves (shutdown, tests). */
  flush(): Promise<void> {
    return this.persistChain;
  }

  /**
   * Bring back the services saved before the daemon restarted: routing,
   * members and browser grants at once, then each container, recreated from
   * its image with the same port, data credentials and token. A container
   * that won't start (Docker still coming up at boot) is retried; the service
   * stays registered either way so the owner sees it and can remove it.
   */
  async restore(opts: { retries?: number; retryDelayMs?: number } = {}): Promise<{ restored: string[]; failed: string[] }> {
    let loaded!: () => void;
    this.registryLoaded = new Promise<void>((r) => (loaded = r));
    try {
      return await this.restoreSaved(opts, loaded);
    } finally {
      loaded();
    }
  }

  private registryLoaded: Promise<void> = Promise.resolve();

  /** Resolves once the services saved before a restart are back in the list (their containers may still be starting). */
  whenRegistryLoaded(): Promise<void> {
    return this.registryLoaded;
  }

  private async restoreSaved(
    opts: { retries?: number; retryDelayMs?: number },
    loaded: () => void,
  ): Promise<{ restored: string[]; failed: string[] }> {
    const registry = this.deps.registry;
    if (!registry) return { restored: [], failed: [] };
    let saved: PersistedService[];
    try {
      saved = await registry.load();
    } catch (e) {
      this.deps.onLog?.(`[service-platform] could not read the installed services: ${(e as Error).message}`);
      return { restored: [], failed: [] };
    }
    const pending: { app: InstalledService; spec: AppSpec }[] = [];
    for (const p of saved) {
      if (this.apps.has(p.serviceId)) continue;
      const parsed = this.parse(p.manifestJson, true);
      if (!parsed.ok) {
        this.deps.onLog?.(`[service-platform] skipping saved ${p.serviceId}: manifest no longer valid (${parsed.errors.join("; ")})`);
        continue;
      }
      const membership = this.newMembership(p.serviceId);
      membership.restore(p.membership ?? ({ members: [], lastSeen: {}, redeemed: {} } as AppMembershipSnapshot));
      const app: InstalledService = {
        creator: p.creator,
        slug: p.slug,
        serviceId: p.serviceId,
        manifest: parsed.manifest,
        urlLabel: p.urlLabel,
        membership,
        containerPort: p.hostPort,
        data: p.data,
        installedAt: p.installedAt,
        appliedMigrations: p.appliedMigrations ?? [],
        ...ServicePlatform.v2Fields(parsed),
        ...(isDataGeneration(p.dataGeneration) && p.dataGeneration > 0 ? { dataGeneration: p.dataGeneration } : {}),
        ...(Array.isArray(p.retainedData) && p.retainedData.length > 0 ? { retainedData: p.retainedData } : {}),
        ...savedLineage(p),
      };
      this.apps.set(app.serviceId, app);
      this.byUrlLabel.set(app.urlLabel.toLowerCase(), app);
      if (this.deps.domainGate && parsed.manifest.browser?.domains) {
        this.deps.domainGate.setGrant(app.serviceId, parsed.manifest.browser.domains);
      }
      const apiToken = this.deps.appAuthTokens
        ? await this.deps.appAuthTokens.tokenForApp(app.serviceId).catch(() => null)
        : null;
      pending.push({
        app,
        spec: await this.containerSpec({
          serviceId: app.serviceId,
          creator: app.creator,
          slug: app.slug,
          manifest: app.manifest,
          app: app.app,
          data: app.data,
          apiToken,
          hostPort: app.containerPort,
        }),
      });
    }
    loaded();
    const restored: string[] = [];
    let todo = pending;
    const retries = opts.retries ?? 5;
    for (let attempt = 0; todo.length > 0 && attempt <= retries; attempt++) {
      if (attempt > 0) await new Promise((r) => setTimeout(r, opts.retryDelayMs ?? 15_000));
      const next: typeof todo = [];
      for (const t of todo) {
        try {
          // Under the Rust reconciler a container still running this spec is adopted, not restarted.
          const runner = this.deps.appRunner;
          await (typeof runner.resume === "function" ? runner.resume(t.spec) : runner.restart(t.spec));
          restored.push(t.app.serviceId);
        } catch (e) {
          // Live sync holds this app stopped here (a copy, or a leader without the crown): not a failure, no retry.
          if ((e as { code?: unknown }).code === "app-held") {
            this.deps.onLog?.(`[service-platform] ${t.app.serviceId} stays stopped: ${(e as Error).message}`);
            continue;
          }
          if (attempt === retries) {
            this.deps.onLog?.(`[service-platform] could not start ${t.app.serviceId}: ${(e as Error).message}`);
          }
          next.push(t);
        }
      }
      todo = next;
    }
    return { restored, failed: todo.map((t) => t.app.serviceId) };
  }

  /**
   * Add the host as a member of the freshly-installed app. The signing
   * key is supplied by the install handler — typically the host's IRK
   * already in scope. The mutation is a normal IRK-signed add targeting
   * the host's own IRK pubkey, so it shows up in the membership log
   * exactly like any other "add member" event.
   */
  addHostAsOwner(args: {
    serviceId: string;
    hostIrk: Keypair;
    role?: "owner" | "admin" | "member" | "viewer";
  }): { ok: true } | { ok: false; reason: string } {
    const app = this.apps.get(args.serviceId);
    if (!app) return { ok: false, reason: "unknown app" };
    const role = args.role ?? "owner";
    const mutation: MembershipMutation = {
      serviceId: args.serviceId,
      targetIrkPub: this.deps.host.irkPub,
      role,
      issuedAt: this.now(),
    };
    const sig = signMembershipMutation(mutation, args.hostIrk);
    const result = app.membership.applyMutation(mutation, sig);
    if (!result.ok) return { ok: false, reason: `apply: ${result.reason}` };
    return { ok: true };
  }

  async uninstall(args: {
    request: UninstallServiceRequest;
    signature: Bytes;
    verify: (req: UninstallServiceRequest, sig: Bytes, irkPub: Bytes) => boolean;
  }): Promise<UninstallResult> {
    const res = await this.withAppLock(ServicePlatform.serviceId(args.request.creator, args.request.slug), () => this.uninstallNow(args));
    if (res.ok && !res.alreadyGone) {
      const id = ServicePlatform.serviceId(args.request.creator, args.request.slug);
      this.notifyApp("app.removed", id);
      await gpuApprovals()?.forget(id).catch(() => {});
    }
    return res;
  }

  private async uninstallNow(args: {
    request: UninstallServiceRequest;
    signature: Bytes;
    verify: (req: UninstallServiceRequest, sig: Bytes, irkPub: Bytes) => boolean;
  }): Promise<UninstallResult> {
    const { request: r, signature, verify } = args;
    if (Math.abs(this.now() - r.issuedAt) > this.maxAgeMs) {
      return { ok: false, reason: "stale request" };
    }
    // Uninstall is admin-only (docs/service-access-gating.md "Account
    // members"): the admin root on a box that pins one, else the owner IRK;
    // the box's own identity still uninstalls for box-internal flows.
    const adminSigned = authorizeSensitiveOrder({
      order: r,
      signature,
      verify,
      ownerIrkPub: this.deps.host.irkPub,
      ...(this.deps.host.adminRootPub ? { adminRootPub: this.deps.host.adminRootPub } : {}),
      username: this.deps.host.username,
      now: this.now(),
    });
    if (!adminSigned && !(this.deps.hostIdentityPub && verify(r, signature, this.deps.hostIdentityPub))) {
      return { ok: false, reason: "invalid signature (only an admin device can uninstall an app)" };
    }
    const serviceId = ServicePlatform.serviceId(r.creator, r.slug);
    const app = this.apps.get(serviceId);
    if (!app) {
      // Idempotent: uninstalling something already gone is success.
      return { ok: true, alreadyGone: true };
    }
    const ops = this.deps.operations;
    if (!ops) return this.destroyApp(serviceId, app, r.slug);
    const ran = await runOrderOperation(
      ops.hub,
      {
        kind: "app-uninstall",
        requester: "owner",
        idempotencyKey: digestOf("app-uninstall", serviceId, Buffer.from(signature).toString("hex")),
        canonicalPayload: ["flagship/operation/app-uninstall/v1", serviceId].join("|"),
        grantDeps: ops.grantDeps,
        approvedBy: "admin",
        orderSignatureHex: Buffer.from(signature).toString("hex"),
        label: `uninstall ${serviceId}`,
      },
      async (ctx) => {
        // Stopping the container and dropping its data is the point of no return.
        await ctx.crossPointOfNoReturn();
        return { value: await this.destroyApp(serviceId, app, r.slug), resultDigest: digestOf("app-uninstall", serviceId) };
      },
    );
    if (ran.ran) return ran.value;
    if (ran.reason === "already-applied") return { ok: true, alreadyGone: true };
    return { ok: false, reason: ran.reason === "in-progress" ? "an uninstall of this app is already running" : (ran.detail ?? "uninstall refused") };
  }

  private async destroyApp(serviceId: string, app: InstalledService, slug: string): Promise<UninstallResult> {
    // Stop container; best-effort.
    try {
      await this.deps.appRunner.stop(serviceId);
    } catch {
      // container may already be gone
    }
    await this.deps.onAppForgotten?.(serviceId).catch(() => {});
    await this.deps.linkPorts?.release(`group:${serviceId}:`).catch(() => {});
    // Drop data stores: every one it holds (its databases and its files
    // folder), including any a later version's manifest stopped declaring
    // (redeploy keeps those rather than lose data).
    if (this.deps.dataProvisioner) {
      for (const r of app.retainedData ?? []) {
        if (r.data) await this.deps.dataProvisioner.dropGeneration(r.data).catch(() => {});
      }
    }
    if (app.data && this.deps.dataProvisioner) {
      try {
        await this.deps.dataProvisioner.dropCredentials(app.data);
      } catch {
        // best-effort
      }
    }
    // Drop the daemon-API token so any container that's still alive can't
    // call back; idempotent + best-effort.
    if (this.deps.appAuthTokens) {
      await this.deps.appAuthTokens.forget(serviceId).catch(() => {});
    }
    // Drop the app's owner-set env so values don't outlive the app.
    if (this.deps.envStore) {
      await this.deps.envStore.forget(serviceId).catch(() => {});
    }
    // Browser feature: close any tabs the app opened, then revoke its
    // domain grant. Order matters — close tabs first so the gate is
    // still in place during shutdown (paranoid; close shouldn't navigate).
    if (this.deps.tabRegistry) {
      await this.deps.tabRegistry.closeAllForApp(serviceId).catch(() => {});
    }
    if (this.deps.domainGate) {
      this.deps.domainGate.revoke(serviceId);
    }
    // Update-pack: drop pull state so the scheduler doesn't keep
    // contacting the canonical home for an app no longer installed.
    if (this.deps.pullStateStore?.delete) {
      await this.deps.pullStateStore.delete(serviceId).catch(() => {});
    }
    this.apps.delete(serviceId);
    this.byUrlLabel.delete(app.urlLabel.toLowerCase());
    this.persist();
    // Per-service leadership teardown: release the box's `<slug>.<user>` route
    // at the hub + re-announce so the claim doesn't outlive the service. The
    // route is keyed by the bare slug (the gossip claimer maps slug → the tier-2
    // FQDN), so pass the slug. Best-effort — never fail the uninstall.
    if (this.deps.onServiceRemoved) {
      try {
        await this.deps.onServiceRemoved(slug);
      } catch {
        // gossip release/re-announce is advisory; the local removal already succeeded.
      }
    }
    return { ok: true };
  }

  /**
   * V5 — apply a user-chosen URL stem alias to an already-installed
   * app. The internal `serviceId` is preserved; only `urlLabel` flips +
   * the reverse-proxy index is re-keyed under the new label.
   *
   * Returns `{ ok: false, reason }` when:
   *   - the serviceId isn't installed (e.g., daemon hasn't pulled it yet)
   *   - the new label is malformed
   *   - the new label is already used by another app on this box
   *
   * Idempotent: applying the same label twice is a no-op. The
   * AliasReconciler relies on this — on each tick it walks .com's
   * authoritative alias map and calls setAlias for every entry,
   * trusting setAlias to do the right thing whether the daemon was
   * already in sync or not.
   */
  setAlias(serviceId: string, newLabel: string): SetAliasResult {
    const app = this.apps.get(serviceId);
    if (!app) return { ok: false, reason: "unknown serviceId" };
    const lower = newLabel.toLowerCase();
    if (lower.length > APP_SLUG_MAX || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(lower)) {
      return { ok: false, reason: `invalid label (DNS-safe; 1..${APP_SLUG_MAX} chars)` };
    }
    if (app.urlLabel.toLowerCase() === lower) {
      return { ok: true, unchanged: true };
    }
    // The box keeps `.com`'s reserved names off its apps itself: an alias map from a compromised `.com`
    // (the reconciler applies it unsigned) must not park an app on a control or mail name.
    if (RESERVED_ALIAS_LABELS.has(lower)) {
      return { ok: false, reason: `'${lower}' is a reserved name` };
    }
    // Collision check — another installed app already owns this
    // label on this box.
    const existing = this.byUrlLabel.get(lower);
    if (existing && existing.serviceId !== serviceId) {
      return {
        ok: false,
        reason: `URL stem '${lower}' is already used by ${existing.serviceId}`,
      };
    }
    const oldLabel = app.urlLabel.toLowerCase();
    this.byUrlLabel.delete(oldLabel);
    const updated: InstalledService = { ...app, urlLabel: lower };
    this.apps.set(serviceId, updated);
    this.byUrlLabel.set(lower, updated);
    this.persist();
    // Domain gate, when present, is keyed by serviceId — no rebind
    // needed there. Caddy / Fastify routing is driven off byLabel(),
    // so the next inbound request to the new label will land in the
    // updated entry.
    return { ok: true, oldLabel, newLabel: lower };
  }
}

/** control-plane serviceRename.ts RESERVED_LABELS: names no app may be renamed to. */
const RESERVED_ALIAS_LABELS = new Set([
  "www", "api", "admin", "root", "mail", "smtp", "imap", "pop", "ftp",
  "ns", "ns1", "ns2", "dns", "host", "localhost", "test", "staging",
  "dev", "prod", "voi", "voici",
]);

export type SetAliasResult =
  | { ok: true; unchanged?: boolean; oldLabel?: string; newLabel?: string }
  | { ok: false; reason: string };

export type RedeployResult =
  | { ok: true; app: InstalledService; addedStores: string[] }
  | { ok: false; reason: string };

export type InstallResult =
  | { ok: true; app: InstalledService }
  | { ok: false; reason: string };

export type UninstallResult =
  | { ok: true; alreadyGone?: boolean }
  | { ok: false; reason: string };

function safeJsonParse(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

function randomPort(): number {
  // Ephemeral range; collisions are statistically rare and AppRunner.deploy
  // surfaces the conflict via docker if one occurs.
  return 49152 + Math.floor(Math.random() * (65535 - 49152));
}

// ──────────────────────────────────────────────────────────────────────
// HTTP surface (consumed by runtime.ts's default handler)
// ──────────────────────────────────────────────────────────────────────

import { verifyInstallService, verifyUninstallService, ed } from "@flagship/protocol";
import type { HttpRequest, HttpResponse } from "./runtime.js";

export interface ServiceHttpDeps {
  platform: ServicePlatform;
  /**
   * The host's IRK keypair, needed so the install endpoint can sign
   * the synthetic "add host as owner" membership mutation when the
   * install request asked for it.
   *
   * The IRK private key is NOT phone-resident — only the host's
   * **identity** key is on the daemon. So how does the daemon get an
   * IRK signature? In the v1 design, the phone supplies the
   * pre-signed "add me as owner" mutation alongside the install
   * request, and the daemon merely applies it. For now we accept a
   * keypair to keep tests + early dev paths simple; production
   * callers should set this to `null` and pass a phone-signed
   * mutation in the install request body instead. (TODO)
   */
  hostIrk: Keypair | null;
}

const J: Record<string, string> = { "content-type": "application/json" };

export function buildServiceHttpHandlers(deps: ServiceHttpDeps) {
  return async function handle(req: HttpRequest): Promise<HttpResponse | null> {
    if (req.path === "/api/services") {
      if (req.method === "GET") return listServices(deps);
      if (req.method === "POST") return installService(deps, req);
      return { status: 405, headers: J, body: JSON.stringify({ error: "method not allowed" }) };
    }
    // One owner-signed env change (flagship/service-env-change/v1), the
    // same trust root as install/uninstall. Values are SECRET, never echoed.
    const envM = /^\/api\/services\/([^/]+)\/env$/.exec(req.path);
    if (envM && req.method === "POST") {
      return changeServiceEnv(deps, decodeURIComponent(envM[1]!), req);
    }
    // An owner-signed update in place (the same signed install request, for an app already
    // installed): a new manifest and code, transactional, every process rolled back on failure.
    const putM = /^\/api\/services\/([^/]+)$/.exec(req.path);
    if (putM && req.method === "PUT") return updateService(deps, decodeURIComponent(putM[1]!), req);
    if (req.path.startsWith("/api/services/") && req.method === "DELETE") {
      const serviceId = req.path.slice("/api/services/".length);
      return uninstallService(deps, serviceId, req);
    }
    return null;
  };
}

function listServices(deps: ServiceHttpDeps): HttpResponse {
  const apps = deps.platform.list().map((a) => ({
    serviceId: a.serviceId,
    creator: a.creator,
    slug: a.slug,
    urlLabel: a.urlLabel,
    installedAt: a.installedAt,
    image: a.manifest.runtime.image,
    name: a.manifest.name,
    version: a.manifest.version,
  }));
  return { status: 200, headers: J, body: JSON.stringify({ apps }) };
}

async function updateService(deps: ServiceHttpDeps, serviceId: string, req: HttpRequest): Promise<HttpResponse> {
  const body = safeJsonParse(req.body.toString("utf8")) as { request?: Record<string, unknown>; signature?: string } | null;
  const r = body?.request ?? {};
  if (
    !body ||
    typeof body.signature !== "string" ||
    typeof r.serverId !== "string" ||
    typeof r.creator !== "string" ||
    typeof r.slug !== "string" ||
    typeof r.manifestJson !== "string" ||
    typeof r.addOwnerToMembership !== "boolean" ||
    typeof r.issuedAt !== "number"
  ) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed request" }) };
  }
  if (ServicePlatform.serviceId(r.creator, r.slug) !== serviceId) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "the request names another app" }) };
  }
  let signature: Uint8Array;
  try {
    signature = hexToBytes(body.signature);
  } catch {
    return { status: 400, headers: J, body: JSON.stringify({ error: "invalid hex" }) };
  }
  const res = await deps.platform.redeploy({
    request: { serverId: r.serverId, creator: r.creator, slug: r.slug, manifestJson: r.manifestJson, addOwnerToMembership: r.addOwnerToMembership, issuedAt: r.issuedAt },
    signature,
    verify: verifyInstallService,
  });
  if (!res.ok) return { status: 400, headers: J, body: JSON.stringify({ error: res.reason }) };
  return { status: 200, headers: J, body: JSON.stringify({ ok: true, serviceId, addedStores: res.addedStores }) };
}

async function installService(deps: ServiceHttpDeps, req: HttpRequest): Promise<HttpResponse> {
  const body = safeJsonParse(req.body.toString("utf8")) as {
    request?: Record<string, unknown>;
    signature?: string;
  } | null;
  if (!body || typeof body.signature !== "string") {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed body" }) };
  }
  const r = body.request ?? {};
  if (
    typeof r.serverId !== "string" ||
    typeof r.creator !== "string" ||
    typeof r.slug !== "string" ||
    typeof r.manifestJson !== "string" ||
    typeof r.addOwnerToMembership !== "boolean" ||
    typeof r.issuedAt !== "number"
  ) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed request" }) };
  }
  let signature: Uint8Array;
  try {
    signature = hexToBytes(body.signature);
  } catch {
    return { status: 400, headers: J, body: JSON.stringify({ error: "invalid hex" }) };
  }
  const installResult = await deps.platform.install({
    request: {
      serverId: r.serverId,
      creator: r.creator,
      slug: r.slug,
      manifestJson: r.manifestJson,
      addOwnerToMembership: r.addOwnerToMembership,
      issuedAt: r.issuedAt,
    },
    signature,
    verify: verifyInstallService,
  });
  if (!installResult.ok) {
    return { status: 400, headers: J, body: JSON.stringify({ error: installResult.reason }) };
  }
  // Optionally add the host as owner. In the dev path we hold the IRK
  // here; in production the phone pre-signs the membership mutation
  // and ships it alongside the install request (TODO surface).
  // The legacy membership log no longer decides who may use an app (the access store does), and under keyd the box
  // key refuses to sign membership records on purpose: a refusal is reported, not an install failure.
  let ownerMembership = false;
  if (r.addOwnerToMembership && deps.hostIrk) {
    try {
      ownerMembership = deps.platform.addHostAsOwner({
        serviceId: installResult.app.serviceId,
        hostIrk: deps.hostIrk,
        role: "owner",
      }).ok;
    } catch (e) {
      console.warn(`[services] ${installResult.app.serviceId}: owner membership record not written: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return {
    status: 200,
    headers: J,
    body: JSON.stringify({
      ok: true,
      serviceId: installResult.app.serviceId,
      urlLabel: installResult.app.urlLabel,
      port: installResult.app.containerPort,
      ownerMembership,
    }),
  };
}

async function uninstallService(deps: ServiceHttpDeps, serviceId: string, req: HttpRequest): Promise<HttpResponse> {
  const body = safeJsonParse(req.body.toString("utf8")) as {
    request?: Record<string, unknown>;
    signature?: string;
  } | null;
  if (!body || typeof body.signature !== "string") {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed body" }) };
  }
  const r = body.request ?? {};
  if (
    typeof r.serverId !== "string" ||
    typeof r.creator !== "string" ||
    typeof r.slug !== "string" ||
    typeof r.issuedAt !== "number"
  ) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed request" }) };
  }
  if (ServicePlatform.serviceId(r.creator, r.slug) !== serviceId) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "serviceId / (creator,slug) mismatch" }) };
  }
  let signature: Uint8Array;
  try {
    signature = hexToBytes(body.signature);
  } catch {
    return { status: 400, headers: J, body: JSON.stringify({ error: "invalid hex" }) };
  }
  const result = await deps.platform.uninstall({
    request: {
      serverId: r.serverId,
      creator: r.creator,
      slug: r.slug,
      issuedAt: r.issuedAt,
    },
    signature,
    verify: verifyUninstallService,
  });
  if (!result.ok) {
    return { status: 400, headers: J, body: JSON.stringify({ error: result.reason }) };
  }
  return { status: 200, headers: J, body: JSON.stringify({ ok: true, alreadyGone: result.alreadyGone ?? false }) };
}

/**
 * Owner-signed env change: `{ change, value?, signature }`. The response
 * never echoes a value; an error is a generic reason that never names one.
 */
async function changeServiceEnv(deps: ServiceHttpDeps, serviceId: string, req: HttpRequest): Promise<HttpResponse> {
  const body = safeJsonParse(req.body.toString("utf8")) as { change?: unknown; value?: unknown; signature?: unknown } | null;
  const change = parseServiceEnvChange(body?.change);
  if (!body || !change || typeof body.signature !== "string") {
    return { status: 400, headers: J, body: JSON.stringify({ error: "malformed body" }) };
  }
  if (change.serviceId !== serviceId) {
    return { status: 400, headers: J, body: JSON.stringify({ error: "serviceId / change mismatch" }) };
  }
  if (body.value !== undefined && typeof body.value !== "string") {
    return { status: 400, headers: J, body: JSON.stringify({ error: "value must be a string" }) };
  }
  let signature: Uint8Array;
  try {
    signature = hexToBytes(body.signature);
  } catch {
    return { status: 400, headers: J, body: JSON.stringify({ error: "invalid hex" }) };
  }
  const result = await deps.platform.changeEnv({
    change,
    ...(typeof body.value === "string" ? { value: body.value } : {}),
    signature,
  });
  if (!result.ok) {
    return { status: 400, headers: J, body: JSON.stringify({ error: result.reason }) };
  }
  return { status: 200, headers: J, body: JSON.stringify({ ok: true }) };
}

void ed; // silence unused-import; kept for future when the daemon needs raw signing here

/**
 * Drop any reserved `FLAGSHIP_`-prefixed keys from owner-set env so it
 * can never shadow a daemon-injected var (defense-in-depth — setEnv
 * already rejects them at write time, this guards a legacy/forged blob
 * on disk). Returns a plain map; values are not logged anywhere.
 */
/** Spent env-change nonces, in memory (tests and store-less runs). */
function memoryUsedNonceStore(): UsedNonceStore {
  const used = new Set<string>();
  return {
    has: async (nonce) => used.has(nonce.toLowerCase()),
    mark: async (nonce) => {
      used.add(nonce.toLowerCase());
    },
  };
}

function sanitizeOwnerEnv(env: AppEnv | null): Record<string, string> {
  if (!env) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (k.startsWith("FLAGSHIP_")) continue;
    out[k] = v;
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) throw new Error("invalid hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** The store set a set of credentials holds, as a manifest would ask for it. */
export function storesOf(data: AppDataCredentials | null): AppDataStores {
  const names = Object.keys(data?.postgres ?? {});
  const out: AppDataStores = {};
  if (names.length > 0) out.postgres = data?.postgresSingleton ? true : names;
  if (data?.files) out.files = true;
  return out;
}

/** Whether two sets of credentials share any database or folder. */
function sameStores(a: AppDataCredentials | null, b: AppDataCredentials | null): boolean {
  if (!a || !b) return false;
  const names = (c: AppDataCredentials) => new Set([...Object.values(c.postgres ?? {}).map((p) => `pg:${p.database}`), ...(c.files ? [`f:${c.files.volume}`] : [])]);
  const x = names(a);
  for (const n of names(b)) if (x.has(n)) return true;
  return false;
}

/** An app saved before origins gets its legacy one, from the id it is seen under (appLineage.ts). */
function savedLineage(p: PersistedService): Pick<InstalledService, "origin" | "forkedFrom" | "codeHistory"> {
  const l = parseLineage({ origin: p.origin, forkedFrom: p.forkedFrom, codeHistory: p.codeHistory ?? [] });
  if (l) return { origin: l.origin, ...(l.forkedFrom ? { forkedFrom: l.forkedFrom } : {}), ...(l.codeHistory.length ? { codeHistory: l.codeHistory } : {}) };
  return { origin: isOrigin(p.origin) ? p.origin : legacyOrigin(p.serviceId) };
}

/** The lineage an app carries into a copy or a backup. */
export function lineageOf(app: InstalledService): AppLineage {
  return {
    origin: app.origin ?? legacyOrigin(app.serviceId),
    ...(app.forkedFrom ? { forkedFrom: app.forkedFrom } : {}),
    codeHistory: app.codeHistory ?? [],
  };
}
