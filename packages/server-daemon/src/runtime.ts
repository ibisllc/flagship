import { writeFileDurable } from "./durableFile.js";
import type { AuthorityHub } from "./authority/hub.js";
import { DATA_HOST_ALIAS, sandboxedRunSql } from "./migrationSandbox.js";
import { sandboxRunArgs } from "./egress/sandboxNetworking.js";
import { serveControlHttp, type ControlHttpOptions } from "./controlHttp.js";
import { languageFor, t, VARY_LANGUAGE } from "./i18n/index.js";
import { SealedInstalledServicesStore, type InstalledServicesStore } from "./installedServicesStore.js";
import { connect as netConnect, type Socket } from "node:net";
import { createServer as createTlsServer, type Server as TlsServer, type TLSSocket } from "node:tls";
import acme from "acme-client";
import { readFile } from "node:fs/promises";
import { DIRECT_APEX, ed, egressSuggestions, rescueDiscoveryId, type Bytes, type Keypair } from "@flagship/protocol";
import type { BoxSigner, SwkOps } from "./keyCustodian.js";
import { ServicePlatform, buildServiceHttpHandlers, type InstalledService } from "./servicePlatform.js";
import { AliasReconciler } from "./aliasReconciler.js";
import { BoxReadToken } from "./boxReadToken.js";
import { DirectNames, directNameService } from "./directNames.js";
import { bareDomainRedirect, CustomDomainServing, lazyCustomDomainIssuer } from "./customDomains.js";
import type { AcmeIssuer } from "./acme.js";
import { DirectCertificates } from "./acme/directCertificates.js";
import { prepareAppRequest, type AppAccessMode, type SessionResolver } from "./serviceProxy.js";
import type { AccessAuthorityHook } from "./accessAuthority.js";
import { AppConnectionLimiter, handleAppConnection, type AppConnectionOptions } from "./appConnection.js";
import {
  AppApiKeyStore,
  ApiKeyHandOver,
  apiKeyFromHeaders,
  buildAppApiKeysHttp,
  type ApiKeyAuthenticator,
  type AppApiKeysHttp,
} from "./appApiKeys.js";
import { FileAppEnvStore, type AppEnvStore } from "./serviceEnvStore.js";
import { fileUsedNonceStore } from "./updateConsumer.js";
import { AppRunner, buildStartCheck, realCommandRunner, setBuildDiskWatch, setFilesVolumeGuard, startEndpointReconciler, stopEndpointReconciler, type CommandRunner } from "./serviceRunner.js";
import { RuntimeRouter } from "./appRuntimes.js";
import { wireAppRuntimes, type AppRuntimes } from "./appRuntimeWiring.js";
import { runSetupStep, runsUnprivileged } from "./privileged.js";
import { ensureGvisor, gvisorMirrorBases, type GvisorResult } from "./appSandbox/gvisor.js";
import { keepAppSandbox, setEgressFence } from "./appSandbox/state.js";
import { dockerRepaired, wakeDocker } from "./dockerHealth.js";
import { FILES_HELPER_IMAGE } from "./volumeDump.js";
import { ServiceActivity } from "./serviceActivity.js";
import { NO_FRAME_HEADERS } from "./pageHeaders.js";
import { ensureContainerLinksUnmanaged } from "./containerLinks.js";
import { CertManager, type CertMaterial } from "./certManager.js";
import { listenForFrontend } from "./tlsUpstream.js";
import { cameViaLan, LanIngressPorts, refuseRescueOffLan } from "./lanIngress.js";
import type { OpaqueTlsKeyd } from "./acme/opaqueIssuer.js";
import {
  DataProvisioner,
  DataStack,
  RealFilesAdmin,
  RealPostgresAdmin,
  type DataProvisionerOptions,
  type FilesAdmin,
} from "./dataLayer/index.js";
import type { AcmeIssuancePhase, LeEnvironment } from "./acme/letsEncryptIssuer.js";
import { PersistentAcmeStore, shouldServeStaleCert } from "./acme/persistentStore.js";
import { keydCsrSource, localCsrSource, ServiceIssuer } from "./acme/serviceIssuer.js";
import { BoxCertificates } from "./acme/boxCertificates.js";
import {
  superviseTunnelClient,
  type SupervisedTunnelClient,
} from "./tunnel/tunnelClient.js";
import { boxStreamGate } from "./tunnel/relayMesh.js";
import { RelayTrustVerifier, servicesApexOf } from "./relayTrustVerifier.js";
import {
  RelayLockdownController,
  relayTrustEnforceFromEnv,
  type RelaySosEvent,
} from "./relayLockdown.js";
import type { HybridServiceBlessing, ServiceBlessing } from "@flagship/protocol";
import { buildOrdersHandler, type OrderExecutor } from "./orders.js";
import { corsPreflight, withCors } from "./cors.js";
import { acceptSiblingUpgrade } from "./sibling/wsServer.js";
import type { UpdateServer } from "./updateServer.js";
import { bootEgress, type EgressRuntime } from "./egress/boot.js";
import { ensureUnfencedNetworks } from "./egress/networks.js";
import { checkpointingStore } from "./archV2Boot.js";
import { AppQuotaManager, LoopVolumes, RealPgQuota, buildDiskWatcher, hostDiskUse } from "./appQuota/index.js";
import { withTransportAuthority, type TransportAuthority } from "./pqAuthority.js";

export interface OpaqueTlsOptions {
  /** Unix socket the frontend forwards decrypted connections to. */
  upstreamSocket: string;
  /** TCP port the frontend listens on; the tunnel dials it in place of a local TLS server. */
  frontendPort: number;
  /** keyd's ACME and TLS operations; the runtime orders and activates certificates through them. */
  keyd: OpaqueTlsKeyd;
  /** Unix group allowed to open the upstream socket (the frontend's). */
  socketGroup?: string;
  /**
   * The Rust ingress's decision socket (rustProxyDecide.ts): the ingress asks here whether an app
   * request may reach its container. `enabled` is the owner's proxy setting.
   */
  decide?: { socket: string; enabled: () => boolean };
}

export interface DaemonRuntimeOptions {
  /** Runs an owner command through the box command gate (`BoxCommandRouter.submit`); the screens that return a secret of one run use it. */
  submitCommand?: (command: unknown, beside: { receipt?: unknown; attachment?: string }) => Promise<{ ok: true; state?: string } | { ok: false; code: string; detail?: string }>;
  /**
   * Live sync (docs/app-sync-and-failover.md §10): true while the app is synced and this server isn't its write lead
   * (a copy, or a master waiting for the crown). Its server-specific name (`<app>.<server>.<user>`) and its direct
   * name then answer the neutral 409 cluster page instead of the app; the canonical name is the lead's.
   */
  clusterElsewhere?: (serviceId: string) => boolean;
  /** The apps live sync is on for here: a direct-capable box also holds their direct names (directNames.ts). */
  clusterApps?: () => ReadonlySet<string>;
  /**
   * The Rust controller on an arch-v2 box (rustStack/coreOwnership.ts): app containers on the live
   * network and the model server are reconciled by core. `mode` is the owner's reconciler setting.
   */
  rustCore?: { mode: () => "shadow" | "rust" };
  /** The `.com` doorbell (doorbell.ts): lets the alias poll skip a minute that
   *  would come back unchanged. Absent ⇒ it polls every minute as before. */
  doorbell?: import("./doorbell.js").Doorbell;
  /**
   * Contact with other owners' apps (chat/system.ts). Absent: messages stay among the owner's own
   * deployments and a start for another owner goes nowhere.
   */
  crossOwnerChat?: import("./chat/system.js").CrossOwnerChat;
  /** The admin's grant for `*.<user>.<apex>` on this box's certificate (serverWildcardGrant.ts). */
  serverWildcardGrant?: { issuedAt: number; signatureHex: string };
  /** The grant held now (a renewal replaces it without a restart); falls back to `serverWildcardGrant`. */
  serverWildcardGrantNow?: () => { issuedAt: number; signatureHex: string } | undefined;
  /** Server FQDN, e.g. "home.alice.flagship.services". */
  serverFqdn: string;
  /**
   * 32-byte server identity private key. The pubkey must already be registered.
   * Still consumed for the peer sibling-handshake (`myStk` needs the raw
   * keypair). Every OTHER identity use goes through `custodian` — the proxy and
   * tunnel client never see this seed.
   */
  identityPrivKey: Uint8Array;
  /**
   * TLS terminated by flagship-tlsd with the key in flagship-keyd (SECURITY-HARDENING-PLAN.md
   * 6.3). The daemon then holds no certificate private key: it listens on `upstreamSocket` for
   * the frontend's decrypted connections and gets its certificate through `issuer`.
   */
  opaqueTls?: OpaqueTlsOptions;
  /**
   * The box's KeyCustodian (BoxSigner slice). The internet-facing app-proxy
   * signs injected identity headers and the tunnel client signs its HELLO
   * through this, so neither closure holds the raw identity `Keypair`.
   */
  custodian: BoxSigner;
  /** WebSocket URL of the .services tunnel hub. */
  tunnelHubUrl: string;
  /** Base URL of the .com control plane (for DNS-01 publish/delete). */
  controlPlaneBaseUrl: string;
  /** Email for the ACME account. */
  acmeEmail: string;
  /** "staging" for Let's Encrypt's pebble or "production" for prod issuance. */
  acmeEnvironment: LeEnvironment;
  /**
   * If true (default), request a wildcard `*.<serverFqdn>` SAN in addition
   * to the server FQDN. Set false to issue only the server FQDN (e.g.
   * during early bootstrap before the control-plane DNS-01 path is set up
   * for this environment).
   */
  wildcard?: boolean;
  /**
   * Optional pre-existing ACME account key PEM. If absent (and `dataDir`
   * is also absent), a fresh account key is generated and discarded on
   * shutdown. With `dataDir`, the runtime loads/persists the account key
   * automatically — you should usually use that instead.
   */
  accountKeyPem?: string;
  /**
   * Directory for persistent ACME state (account key + cert + private
   * key). Default: none (in-memory only). Production: `/var/flagship`
   * on the LUKS-encrypted root. Files are written `0700` dir / `0600`
   * file with atomic write-then-rename.
   */
  dataDir?: string;
  /**
   * Live sync's write fence: why an app must not start on this server now (it holds only a copy, or leads without
   * `.com`'s crown), or null. Consulted by every app start, the boot restore included.
   */
  appStartGate?: (serviceId: string) => string | null;
  /**
   * Renewal window in ms. The runtime re-issues the cert when the live
   * one has less than this remaining. Same value gates the startup
   * "reuse-disk-cert" decision and the periodic renewal scheduler.
   * Default: 30 days (LE's published recommendation). LE issues 90-day
   * certs, so 30d-remaining means the cert is ~60 days old — that's
   * roughly one issuance per 60 days, keeping the fleet well under LE's
   * duplicate/rate limits while still leaving a 30-day margin for a box
   * that sleeps, travels, or sits behind a flaky residential ISP. A pure
   * system constant: no per-box / blob / account-wide setting feeds it.
   */
  renewalWindowMs?: number;
  /**
   * How often the daemon wakes up to check whether the cert is in the
   * renewal window. Default 6 hours; 0 disables periodic renewal
   * (used by tests, or by callers that prefer to drive renewals
   * externally). With the default 30d window + 6h check, a long-lived
   * daemon can miss several checks and still renew with weeks to spare.
   */
  renewalCheckIntervalMs?: number;
  /** The registration generation `.com` last reported for this box (servingStore.ts); certificate orders carry it. */
  regGen?: () => number;
  /** Test seam — replace with mock store. */
  persistentStore?: PersistentAcmeStore;
  /**
   * Called when a new cert is issued (or renewed). Fires AFTER persistence.
   */
  onCertIssued?: (cert: CertMaterial, notAfter: number, names: string[]) => void;
  /**
   * Called when the box serves the certificate it already holds because it
   * cannot get a new one yet (inside its renewal window, or past its end).
   * Not a new issuance: no "live" report, no status beat. The daemon uses it
   * to know which certificate its owner's phone will see.
   */
  onCertFallback?: (cert: CertMaterial, notAfter: number, names: string[]) => void;
  /**
   * How long startup waits for the relay's first HELLO_ACK before it goes on
   * without it (default 60 s: the first dial is jittered up to 30 s). The
   * relay is one way to reach the box, not a condition of serving the owner
   * on the local network.
   */
  relayGraceMs?: number;
  /**
   * Fine-grained ACME issuance observability. Fires per-step as the
   * issuer walks the order (`acme-order` → `dns01-publish-*` →
   * `tlsalpn-served` → `acme-validating`). The daemon maps these onto
   * signed ProvisionEvent sub-phases so a stuck cert is locatable from
   * the phone + a public `dig` with no box access. Best-effort.
   */
  onAcmePhase?: (phase: AcmeIssuancePhase) => void;
  /**
   * Called when an in-process ACME attempt FAILS (with the attempt
   * number + error). The runtime does NOT exit — it backs off and
   * retries in-process so the daemon stays up to serve TLS-ALPN-01 and
   * let DNS-01 propagate. The daemon uses this to surface the real error
   * via a `failed` provision phase while keeping the box alive.
   */
  onCertAttemptFailed?: (attempt: number, error: string) => void;
  /**
   * Backoff schedule for the in-process ACME retry loop, in ms. The
   * runtime cycles through these (clamping to the last entry) between
   * failed issuance attempts. Production default is a gentle ramp that
   * respects LE rate limits while still recovering within minutes once
   * the transient cause clears. Tests inject a short / single-entry
   * schedule. An empty array disables retry (one attempt only).
   */
  certRetryBackoffMs?: number[];
  /**
   * Test seam: replace the real setTimeout used by the ACME retry loop
   * so tests can advance time deterministically. Default `setTimeout`.
   */
  setTimeoutImpl?: (cb: () => void, ms: number) => unknown;
  /**
   * Optional secondary listener for domain-granted events from the
   * hub. The runtime always wires its internal SiblingRouter to
   * receive the event (so apps see it via /api/live_siblings/poll);
   * this hook is for tests / observability that need to assert events
   * were forwarded.
   */
  onDomainGranted?: (e: { fqdn: string; ownerServerId: string }) => void;
  /**
   * Issues the certificates for the custom domains of the apps whose main name this box holds
   * (docs/app-sync-and-failover.md §6). Default: Let's Encrypt over TLS-ALPN-01 with the box's ACME account key, built
   * on first use; with `opaqueTls` none (the TLS frontend has no challenge responder for these names yet).
   */
  customDomainIssuer?: AcmeIssuer | null;
  /**
   * Peer-backup mailboxes (docs/peer-backup.md §5.3): what the tunnel
   * announces to a hub offering pb-mail-v1, and who answers the mail.
   */
  peerMail?: {
    /** `relayId`: the verified mesh relay of the tunnel asking (relay-bound announcements, relay-mesh.md §7.6). */
    announcements: (relayId?: string) => Promise<Array<{ pikPubHex: string; epoch: number; sigHex: string; relayId?: string; relaySigHex?: string }>>;
    onMail: (mailboxId: string, envelope: Uint8Array) => Promise<Uint8Array>;
  };
  /**
   * Override the STK pubkey lookup used to verify inbound sibling-WS
   * handshakes. Production fetches from .com `/api/server/by-domain`;
   * tests inject a static map. Default: a fetcher pointed at
   * `controlPlaneBaseUrl`.
   */
  peerStkLookup?: (peerServerId: string) => Promise<Uint8Array | null>;
  /**
   * REQUIRED when starting a tunnel client. Returns the daemon's
   * current entitlement bundle (root + optional app certs from the
   * phone). Production loads from on-disk cache populated by
   * PhoneOrders; tests mint an in-test bundle with a fake IRK.
   */
  entitlements?: () => import("./tunnel/tunnelClient.js").EntitlementBundle | Promise<import("./tunnel/tunnelClient.js").EntitlementBundle>;
  /**
   * The hybrid tunnel hello (pq-suites.md §36): sent instead of the certificates while `ready()` holds. With it
   * `entitlements` is only the fallback for a relay that predates version 3.
   */
  hybridHello?: import("./tunnel/tunnelClient.js").TunnelClientOptions["hybridHello"];
  /**
   * Optional supervisor overrides for the tunnel client. Production
   * uses the defaults (30s initial jitter, 1s→60s full-jitter
   * exponential backoff, 30s keep-alive, 3 missed pongs); tests pass
   * `initialJitterMs: 0` + injected `setTimeoutImpl` / `wsFactory` to
   * drive reconnect synthetically.
   */
  tunnelSupervisor?: import("./tunnel/tunnelClient.js").SupervisorOptions;
  /**
   * The serving authority's HELLO fields (servingStore.ts). `rehelloRef` is set once the tunnel exists so a
   * newly adopted policy reaches the relay without waiting for a reconnect.
   */
  servingHello?: {
    fields: () => import("./tunnel/tunnelClient.js").ServingHelloFields;
    rehelloRef?: { current: (() => void) | null };
  };
  /**
   * Box-side stop-apps (docs/architecture-v2/relay-mesh.md §9.6): the box's own serving decision. While it answers
   * false, the tunnel opens no stream for any name but the box's control name, so a relay that ignores the owner's
   * dead-man still can't keep the apps serving.
   */
  servingAppsAllowed?: () => boolean;
  /** `mesh-v1` (relay-mesh.md §9): attachments for a mesh relay, move hints and the hourly relay check. */
  relayMesh?: {
    client: import("./tunnel/tunnelClient.js").TunnelMeshOptions;
    supervisor: import("./tunnel/tunnelClient.js").SupervisorMeshOptions;
  };
  /**
   * LAN-direct (docs/lan-direct.md): also accept connections on the box's
   * private LAN addresses at `port`, forwarded into the same loopback TLS
   * server the tunnel feeds. Omit to leave the box relay-only.
   */
  lanDirect?: { port: number };
  /**
   * Direct access (docs/direct-access-and-domains.md): also accept connections on the box's public addresses that
   * the owner's signed order allows, forwarded into the same loopback TLS server. Omit to stay relay-only.
   */
  directAccess?: import("./directAccess.js").DirectAccessController;
  /**
   * The overlay's UDP path (docs/overlay-network.md §9; transport/overlayUdp.ts): the pinned QUIC binary, fed into
   * the same loopback TLS server through a forwarder that admits only this box's zone. Omit (or no binary) to keep
   * every peer on the paths it had.
   */
  overlayUdp?: Omit<import("./transport/overlayUdp.js").OverlayUdpOptions, "backendPort" | "hostAddresses">;
  /**
   * Run every app and staging container in gVisor (docs/app-runtimes.md §5.1):
   * set it up at boot, keep retrying, and start no app without it. The
   * production entry turns it on; tools and demos that run the runtime don't.
   */
  appSandbox?: boolean;
  /**
   * At boot, wake (or repair) a dockerd that isn't running, in the background
   * (dockerHealth.ts). The production entry turns it on.
   */
  healDocker?: boolean;
  /**
   * Resolve the owner-signed relay TrustExceptions that may cover a failing
   * relay cert-hash, verified against the IRK-anchored device set (never a
   * `.com`-asserted roster). Built by the daemon entry from the box's config
   * (owner IRK + username); see `makeRelayTrustExceptionResolver`. Wired into
   * the RelayLockdownController so ONE phone-signed override, fanned out via
   * `.com`, satisfies this box too. Absent ⇒ no exceptions resolvable (under
   * ENFORCE a failing verdict then locks down; OBSERVE just propagates it).
   */
  resolveRelayTrustExceptions?: (certHash: string) => Promise<{
    exceptions: import("@flagship/protocol").TrustException[];
    allowedDevicePubs: string[];
  }>;
  /**
   * Emit an owner SOS when the box enters relay-lockdown (ENFORCE only). The
   * daemon entry supplies the real STK-signed `flagship/push-relay/v1`
   * trust-alert fan-out; absent ⇒ the controller's log-only default.
   */
  onRelaySos?: (e: RelaySosEvent) => void;
  /**
   * Called when a fresh ACME account key is generated. Fires AFTER
   * persistence. Useful for tests / observability.
   */
  onAccountKeyGenerated?: (pem: string) => void;
  /**
   * How to respond to incoming HTTPS requests once the cert is up.
   * Default: a tiny "Flagship daemon — no app configured" page on /,
   * `/api/orders-from-user` if `orders` is configured, 404 elsewhere.
   * Replace with a real reverse-proxy / app router.
   *
   * Replacing this entirely also disables the built-in routes for
   * `/api/orders-from-user` and `/api/services` — usually you want
   * `additionalHandlers` instead.
   */
  handleHttp?: (req: HttpRequest) => Promise<HttpResponse>;
  /**
   * Optional pre-handlers tried before the default handler. Each
   * returns null to fall through. The first non-null response wins.
   * Use this to overlay extra surfaces (the browser feature's
   * `/api/browser/*`, the alert inbox)
   * without losing the built-in `/api/orders-from-user` + `/api/services`
   * routes.
   */
  additionalHandlers?: Array<(req: HttpRequest) => Promise<HttpResponse | null>>;
  /**
   * Update-pack distribution server. When set, requests to the
   * per-app reverse proxy for `/.flagship/update` are routed here
   * before the container is consulted.
   */
  updateServer?: UpdateServer;
  /**
   * Phone-server orders endpoint. When set, the default HTTP handler
   * dispatches `POST /api/orders-from-user` to a signature-verifying
   * dispatcher backed by `executor`. Custom `handleHttp` implementations
   * should integrate `buildOrdersHandler` themselves.
   */
  orders?: {
    pskPub: Uint8Array;
    executor: OrderExecutor;
    /** Slice D — the pinned admin master root (`ServerConfig.adminRootPub`);
     *  present ⇒ the destructive order types are gated by `requireMasterAdmin`,
     *  absent ⇒ legacy pskPub verification (a strict no-op on pre-wipe boxes). */
    adminRootPub?: Uint8Array;
    /** This box's owner account (cfg.userId) — for the delegated-grant check. */
    username?: string;
  };
  /**
   * App-platform plumbing.
   *
   * - `dataServicesEnvFile`: the key=value file written by
   *   `installer/data-services/init.sh`. When readable, the runtime
   *   builds a `DataProvisioner` wired to the running compose stack.
   *   Without it, apps with `data.stores` declarations fail to install
   *   (apps with no stores still deploy).
   * - `hostUsername`: the host's username (the middle label of
   *   `<server>.<host>.flagship.services`). Required to build
   *   `ServicePlatform` (otherwise app install/uninstall is not exposed).
   * - `hostIrkPub`: the host's IRK pubkey, the authority for
   *   membership mutations on every app installed here.
   * - `hostIrk`: optional. When supplied, the install endpoint can
   *   automatically add the host as `owner` of newly-installed apps
   *   (the typical UX). Future production callers pass `null` and
   *   provide a phone-pre-signed membership mutation in the install
   *   body instead.
   * - `swk`: Server Working Key, used to derive per-app secrets
   *   (member stable-id derivation, cross-app fingerprint resistance).
   *
   * `AppRunner` is built unconditionally (it just shells to docker).
   */
  servicePlatform?: {
    /** Record uninstalls as ledger operations. */
    operations?: { hub: AuthorityHub; grantDeps: string[] };
    /** Called when the box's apps may have changed (the heartbeat reports them). */
    onAppsChanged?: () => void;
    dataServicesEnvFile?: string;
    hostUsername?: string;
    hostIrkPub?: Bytes;
    /** Slice D (D-2) — the pinned admin master root (`ServerConfig.adminRootPub`);
     *  present ⇒ service-membership invite/mutation are admin-gated. */
    hostAdminRootPub?: Bytes;
    hostIrk?: Keypair | null;
    /** The custodian's SwkOps slice (per-app secret derivation + env sealing);
     *  presence gates the ServicePlatform on. Never the raw SWK. */
    swk?: SwkOps;
    /**
     * Optional browser-feature wiring. The caller builds + starts
     * BrowserManager / TabRegistry / DomainGate / PhonePipe externally
     * and hands them in here; the runtime just plumbs them through to
     * ServicePlatform so install/uninstall hooks domain grants on the gate.
     * Apps' /api/browser/* calls are routed by the caller's
     * `opts.handleHttp` overlay, not by the default handler — keeps
     * runtime.ts decoupled from the browser surface.
     */
    appAuthTokens?: import("./serviceAuthToken.js").AppAuthTokens;
    domainGate?: import("./browser/domainGate.js").DomainGate;
    tabRegistry?: import("./browser/tabRegistry.js").TabRegistry;
    /**
     * Update-pack canonical-home registration. When set, ServicePlatform
     * records an initial AppPullState for cross-creator installs so
     * the pull scheduler can fetch updates. `cloneService` is invoked at
     * install time to materialize the initial working tree (production
     * wires this to a /.flagship/update?since= bundle fetch).
     */
    pullStateStore?: import("./updateClient.js").AppPullStateStore;
    cloneService?: (args: {
      serviceId: string;
      canonicalUrl: string;
    }) => Promise<{ currentTip: string }>;
    /**
     * V5 — base URL the AliasReconciler polls for the user's app
     * aliases. Defaults to `https://flagshipserver.com` when the
     * field is absent (production). Set to `false` to disable the
     * reconciler entirely (tests + air-gapped dev). Set to an
     * explicit string to point at a staging .com (e.g.
     * `http://localhost:8787`).
     */
    aliasReconcilerComBase?: string | false;
    /** V5 — override the 60-second default. */
    aliasReconcilerIntervalMs?: number;
    /**
     * Per-app generic env store. When omitted, the runtime builds a
     * `FileAppEnvStore` under `<dataDir>/data/app-env` automatically
     * whenever `swk` + `dataDir` are present, so an owner's set-app-env
     * order persists sealed and is injected into the deployed app's
     * runtime environment. Tests inject an `InMemoryAppEnvStore`.
     */
    envStore?: import("./serviceEnvStore.js").AppEnvStore;
    /**
     * Fired after a service is successfully uninstalled — the per-service
     * leadership gossip wires this to release the box's `<slug>.<user>` route at
     * the hub + re-announce. Plumbed straight through to ServicePlatform. The
     * caller passes a late-binding thunk because the gossip loop is wired AFTER
     * the runtime (and thus ServicePlatform) is up.
     */
    onServiceRemoved?: (slug: string) => void | Promise<void>;
    /** Activity-feed hook for apps installed, updated or removed. */
    onAppEvent?: (kind: "app.installed" | "app.updated" | "app.removed", serviceId: string) => void;
    /** Override the installed-service store (tests). Default: SWK-sealed under dataDir. */
    registry?: InstalledServicesStore | null;
  };
}

export interface HttpRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: Buffer;
}

export interface HttpResponse {
  status: number;
  headers?: Record<string, string>;
  body: string | Buffer;
  /**
   * A body too large to hold in memory (a server backup): `length` bytes
   * piped from `open()` after the head, instead of `body`. Only the daemon's
   * own HTTP surface writes it.
   */
  stream?: { length: number; open: () => NodeJS.ReadableStream };
}

/**
 * A gate fronting the per-app proxy path. It receives the request AND the
 * serviceId the SNI-router already resolved to select the app container
 * (`null` on the daemon's own fallback surface). Service-access enforcement
 * MUST key off `appServiceRef` — the trusted, SNI-selected service — not the
 * client-supplied `Host`, or a tier-2 leader-routed share URL (whose Host is
 * `<svc>.<user>.flagship.services`, not under the box wildcard) or a spoofed
 * `curl --resolve` Host would skip the gate entirely (v1-sec GAP 1).
 */
export type AppGate = (
  req: HttpRequest,
  appServiceRef: string | null,
) => Promise<HttpResponse | null>;

/** Member identity on the app path (docs/app-apis.md §5). */
export interface AppIdentity {
  resolveSession: SessionResolver;
  /** For a denied browser navigation: the knock page, or null for the "is private" page. */
  deniedPage?: (serviceRef: string, req: HttpRequest) => HttpResponse | null;
  /** The app's open / members-only mode; null when it can't be determined (⇒ members-only). */
  accessMode?: (serviceId: string) => AppAccessMode | null;
  /** N07 — may guests of this app be honoured now (a current freshness checkpoint)? Absent ⇒ not checked. */
  externalFresh?: (app: InstalledService) => boolean;
  /** The Rust access decision, in shadow or authoritative (accessAuthority.ts). */
  authority?: AccessAuthorityHook;
}

/**
 * The connection options for one app's traffic: the app gates (keyed by the
 * SNI-selected service), then the proxy's decision with the member session,
 * API keys and identity headers. The live TLS handler and the tests share it.
 */
export function appConnectionOptions(
  app: InstalledService,
  deps: {
    gates: ReadonlyArray<AppGate>;
    injector: BoxSigner;
    updateServer?: UpdateServer;
    apiKeys: ApiKeyAuthenticator | null;
    identity: AppIdentity | null;
    limiter: AppConnectionLimiter;
    /** The SNI the app was selected by: the app's own origin for the sibling-app guard (never the Host header). */
    routedHost?: string;
  },
): AppConnectionOptions {
  return {
    serviceId: app.serviceId,
    // Enforce on the SAME service the SNI selected, never the client Host.
    gate: (req) => runAppGates(deps.gates, req, app.serviceId),
    prepare: (req, info) =>
      prepareAppRequest(
        app,
        req,
        {
          injector: deps.injector,
          updateServer: deps.updateServer,
          apiKeys: deps.apiKeys,
          ...(deps.identity ? { resolveSession: deps.identity.resolveSession } : {}),
          ...(deps.identity?.deniedPage ? { deniedPage: deps.identity.deniedPage } : {}),
          ...(deps.identity?.accessMode ? { accessMode: deps.identity.accessMode } : {}),
          ...(deps.identity?.externalFresh ? { externalFresh: deps.identity.externalFresh } : {}),
          ...(deps.identity?.authority ? { authority: deps.identity.authority } : {}),
        },
        { ...info, ...(deps.routedHost ? { routedHost: deps.routedHost } : {}) },
      ),
    upstream: { endpoint: { serviceId: app.serviceId, env: "live", component: "main", role: "http" } },
    limiter: deps.limiter,
  };
}

export interface DaemonRuntime {
  /** Wait until the daemon is reachable end-to-end (cert installed). */
  ready(): Promise<void>;
  close(): Promise<void>;
  certManager: CertManager;
  /** Order now whatever certificate is missing or names other names (e.g. after the admin's wildcard grant). */
  renewCertificates?(): void;
  /**
   * App-platform handles. `appRunner` is unconditional (it just shells
   * to docker). `dataProvisioner` is null when the data-services
   * compose stack isn't configured. `servicePlatform` is null when
   * `servicePlatform.hostIrkPub` + `servicePlatform.swk` weren't supplied —
   * the daemon then runs without an app-install surface, useful for
   * tunnel-only / cert-only test profiles.
   */
  appRunner: AppRunner;
  /** WASI apps, app groups and dedicated databases (appRuntimeWiring.ts, P04/P05). */
  appRuntimes: AppRuntimes;
  dataProvisioner: DataProvisioner | null;
  /** Per-app disk limits (appQuota/manager.ts): budgets and events are wired by index.ts. */
  appQuota: AppQuotaManager;
  servicePlatform: ServicePlatform | null;
  /**
   * App-claim primitives: add/remove FQDNs from this pod's
   * controlledDomains list and push a HELLO update to the tunnel hub.
   * Capability enforcement happens at a higher layer (the phone-order
   * dispatcher or N0j's /api/url/claim handler) — `urlController`
   * itself is the lower-level mutation primitive.
   */
  urlController: UrlController;
  /**
   * Relay-trust lockdown controller (task #5). Observes every HELLO_ACK
   * verdict; gates `resolveBackend` so a locked-down box (ENFORCE only)
   * refuses new streams while the WS stays up for recovery. Exposed for
   * diagnostics + the lock/SOS UI. Under OBSERVE (default) it never locks.
   */
  relayLockdown: RelayLockdownController;
  /** The egress gateway: its status, and the app-approval screens handler. */
  egress: EgressRuntime;
  /** The app chat harness (its approval screens are mounted from it). */
  chat: import("./chat/harness.js").ChatHarness | null;
  /** API keys apps accept from machine clients: the screens handler (`/services/:id/api-keys`). */
  appApiKeys: AppApiKeysHttp;
  /** The key store itself (server backups carry the keys) and the hand-over of a created key's secret. */
  appApiKeyStore: AppApiKeyStore;
  apiKeyHandOver: ApiKeyHandOver;
  /**
   * Box-initiated outbound streams over the tunnel (the AI provider relay,
   * docs/ai-privacy-and-staging.md §4). Available only while the live hub
   * connection advertised `outbound-v1`.
   */
  outboundRelay: import("./tunnel/relayFetch.js").OutboundConnector;
  /** Drop the tunnel and dial again now (the outbound proxy changed). */
  reconnectTunnel(): void;
  /** The box's direct names (fshp.app) and the account's apps that offer direct access; null without direct access. */
  directNames?: DirectNames | null;
  /** LAN-direct listener; null when `lanDirect` wasn't requested. */
  lan: import("./lanDirect.js").LanListener | null;
  /** The overlay's UDP path; null when not requested or its binary isn't available. */
  overlayUdp: import("./transport/overlayUdp.js").OverlayUdp | null;
  /**
   * In-pod live-siblings router. Receives FRAME_DOMAIN_GRANTED events
   * from the tunnel hub and inbound sibling-app-message frames from
   * peer connections; fans out to app subscribers via
   * /api/live_siblings/poll. The sibling-WS connection layer (N0e-2)
   * registers/removes peers via setSibling/removeSibling.
   */
  siblingRouter: import("./sibling/router.js").InMemorySiblingRouter;
  /**
   * App backup service. PhoneOrder backup-app calls into this; the
   * resulting one-shot fetch URL is served at /api/backups/<id>.
   * Null when no ServicePlatform / dataDir is wired.
   */
  appBackup: import("./serviceBackup.js").AppBackupService | null;
  /**
   * W10 — per-app env-var sealed store. Names-only accessor for the
   * `/api/screens/services/:appId/env` editor; the value path goes
   * through ServicePlatform.setEnv (signed envelope). Null when no
   * ServicePlatform is wired or no envStore is configured.
   */
  envStore: AppEnvStore | null;
  /** Services with a new version going live (their status pill), shared by every deploy path. */
  serviceActivity: ServiceActivity;
  /**
   * Append a handler to the live HTTP-handler chain. Handlers are
   * tried in registration order; the first non-null response wins.
   * Use this to wire surfaces that depend on the runtime's own
   * post-startup state (servicePlatform, urlController, appBackup).
   */
  addHandler(h: (req: HttpRequest) => Promise<HttpResponse | null>): void;
  /**
   * A check that runs before every handler (the PQ strict guard, pqChannel.ts): the first
   * non-null response wins and no handler sees the request.
   */
  addGuard(h: (req: HttpRequest) => Promise<HttpResponse | null>): void;
  /**
   * How each request reached the box, for the strict gate (pqAuthority.ts `TransportAuthority`):
   * handlers run inside it, so an order a phone sends over the PQ channel needs no second hybrid
   * signature of its own.
   */
  setTransportAuthority(fn: (req: HttpRequest) => TransportAuthority | null): void;
  /** Runs a request through the guards and the handler chain (the PQ channel's inner requests). */
  dispatchHttp(req: HttpRequest): Promise<HttpResponse>;
  /**
   * Append a gate that fronts the PER-APP reverse proxy (the SNI-routed
   * `<urlLabel>.<serverFqdn>` path). Gates are tried in registration order;
   * the first non-null response is returned INSTEAD of proxying to the
   * app's container.
   *
   * This is a separate chain from `addHandler` on purpose: the app path
   * must NOT fall through the daemon's whole `/api/*` surface (an app owns
   * its own URL space), but service-access enforcement (restricted-mode
   * knock page / 403) and the knock-status poll (the knock page polls
   * same-origin on the SERVICE subdomain) have to run there. Without this
   * chain the enforcement only fronted the daemon's own surface and a
   * `restricted` service still served on a real box (caught by the live
   * gating e2e).
   */
  addAppGate(h: AppGate): void;
  /**
   * Who a browser visitor of an app is (the member-session resolver), and the
   * page a denied browser navigation gets (the knock page). index.ts sets
   * this once the access + session stores exist; until then every app
   * visitor is anonymous.
   */
  setAppIdentity(h: AppIdentity): void;
  /** N05 — track large downloads against the requesting session's grant (see `ControlHttpOptions.onDownload`). */
  setDownloadTracker(h: ((req: HttpRequest, cancel: (reason: string) => void, label: string) => (() => void) | null) | null): void;
  /**
   * Append a WebSocket upgrade handler. Handlers are tried in
   * registration order until one returns true (accepted + detached
   * the socket); if none accept, the inbound request falls back to
   * the HTTP handler chain (which will typically respond 501 for
   * Upgrade requests it doesn't recognize).
   *
   * The handler MUST take ownership of the socket if it returns true.
   */
  addUpgradeHandler(
    h: (args: UpgradeRequest) => boolean,
  ): void;
  /**
   * THEFT RESPONSE — revoke this daemon's currently-installed leaf cert via
   * RFC 8555 §7.6, authorized by the ACME account key the issuer holds.
   * `reason` is an RFC 5280 CRL reason code; default 1 (keyCompromise) —
   * the correct reason when a box is stolen and its cert private key is
   * exposed. Throws if no live cert is installed.
   *
   * BLAST RADIUS (cert model A′): the box's own cert is per-box
   * (`[<server>.<user>, *.<server>.<user>]`, box-local key), so revoking it
   * affects only this box. The re-mint-survivors-before-revoke ordering
   * applies only to a SHARED tier-2 service cert (`<service>.<user>`), whose
   * key lives on every box serving that service.
   */
  revokeCurrentCert(reason?: number): Promise<void>;
  /**
   * The persisted ACME cert store (or null when running store-less, e.g. a
   * dataDir-less test/cert-only profile). Exposed so the per-service leadership
   * gossip can PRE-WARM an already-provisioned tier-2 `<service>.<user>` cert
   * into the CertManager the moment this box becomes the route lead — the lead
   * must not first discover it needs a cert at request time.
   */
  certStore: PersistentAcmeStore | null;
}

export interface UpgradeRequest {
  socket: TLSSocket;
  method: string;
  path: string;
  headers: Record<string, string>;
  headBuffer: Buffer;
}

export interface UrlController {
  /** Add an FQDN to the controlled list. Idempotent. Pushes a HELLO update. */
  claim(fqdn: string): Promise<void>;
  /** Remove an FQDN. Idempotent. Pushes a HELLO update. */
  release(fqdn: string): Promise<void>;
  /** Snapshot of extra (non-base) claimed FQDNs. */
  list(): string[];
}

function buildDefaultHandler(
  opts: DaemonRuntimeOptions,
  servicePlatformRef: { current: ServicePlatform | null },
): (req: HttpRequest) => Promise<HttpResponse> {
  const orderHandler = opts.orders
    ? buildOrdersHandler({
        serverFqdn: opts.serverFqdn,
        pskPub: opts.orders.pskPub,
        executor: opts.orders.executor,
        ...(opts.orders.adminRootPub ? { adminRootPub: opts.orders.adminRootPub } : {}),
        ...(opts.orders.username ? { username: opts.orders.username } : {}),
      })
    : null;

  return async function defaultHandler(req: HttpRequest): Promise<HttpResponse> {
    if (req.path === "/api/orders-from-user") {
      if (!orderHandler) {
        return {
          status: 404,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ error: "orders endpoint not configured" }),
        };
      }
      return orderHandler(req);
    }

    if (req.path === "/api/services" || req.path.startsWith("/api/services/")) {
      if (!servicePlatformRef.current) {
        return {
          status: 503,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ error: "ServicePlatform not configured" }),
        };
      }
      const appsHandler = buildServiceHttpHandlers({
        platform: servicePlatformRef.current,
        hostIrk: opts.servicePlatform?.hostIrk ?? null,
      });
      const r = await appsHandler(req);
      if (r) return r;
    }

    if (req.path === "/" || req.path === "") {
      return {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8", ...VARY_LANGUAGE, ...NO_FRAME_HEADERS },
        body: defaultApexPage(opts.serverFqdn, languageFor(req.headers)),
      };
    }
    return {
      status: 404,
      headers: { "content-type": "text/plain" },
      body: "not found",
    };
  };
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * The default page at the box's apex when the owner hasn't assigned one.
 * Brand tokens mirror apps/web/public/tokens.css (canvas/ink/teal + the
 * square/ring/core mark). Everything is INLINE — fonts fall back to the
 * brand's system stacks and the favicon is a data URI — because a visitor's
 * browser must never be sent to flagshipserver.com for assets: the box is
 * the privacy boundary, and this page must not leak its visitors. The lone
 * outbound reference is the visible wordmark link. noindex keeps the
 * CT-log-discoverable hostname out of search engines.
 */
export function defaultApexPage(serverFqdn: string, lang = "en"): string {
  const fqdn = escapeHtml(serverFqdn);
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${fqdn} · Flagship</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%2314B8A6'/%3E%3Ccircle cx='32' cy='32' r='23' fill='%23FFFFFF'/%3E%3C/svg%3E">
<style>
  :root {
    --canvas: #F7F6F2;
    --ink: #14140F;
    --ink-muted: #555149;
    --ink-faint: #8A8478;
    --rule: #E5E3DC;
    --teal: #14B8A6;
    --teal-bright: #2DD4BF;
    --teal-deep: #0F8B7E;
    --teal-soft: rgba(20,184,166,0.10);
    --code-ink: var(--teal-deep);
    --lg-frame: #0A0A09;
    --lg-ring: #FFFFFF;
    --lg-core: var(--teal);
    --sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", ui-sans-serif, system-ui, sans-serif;
    --mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
    --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
    color-scheme: light dark;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --canvas: #0A0A09;
      --ink: #ECE7D6;
      --ink-muted: #8A8478;
      --ink-faint: #565249;
      --rule: #25231C;
      --code-ink: var(--teal-bright);
      --lg-frame: #FFFFFF;
    }
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    min-height: 100dvh;
    display: grid;
    place-items: center;
    background: var(--canvas);
    color: var(--ink);
    font-family: var(--sans);
    font-size: 15.5px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  ::selection { background: var(--teal); color: var(--canvas); }
  main { max-width: 34rem; padding: clamp(20px, 4vw, 56px); width: 100%; }
  .mark { display: block; width: 56px; height: 56px; margin-bottom: 40px; }
  .mark .core { animation: breathe 3.2s var(--ease-out) infinite; transform-origin: center; }
  @keyframes breathe {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.78; transform: scale(0.94); }
  }
  h1 {
    margin: 0 0 14px;
    font-size: clamp(27px, 5.4vw, 36px);
    line-height: 1.08;
    letter-spacing: -0.026em;
    font-weight: 600;
  }
  .accent-bar {
    display: inline-block;
    width: 0.5em;
    height: 0.72em;
    margin-right: 0.32em;
    background: var(--teal);
    border-radius: 2px;
  }
  .host {
    margin: 0 0 22px;
    font-family: var(--mono);
    font-size: 13px;
    letter-spacing: 0.01em;
    color: var(--code-ink);
  }
  .host .dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    margin-right: 9px;
    border-radius: 999px;
    background: var(--teal);
    box-shadow: 0 0 0 0 rgba(45,212,191,0.45);
    animation: ping 3.2s var(--ease-out) infinite;
    vertical-align: 1px;
  }
  @keyframes ping {
    0% { box-shadow: 0 0 0 0 rgba(45,212,191,0.45); }
    60%, 100% { box-shadow: 0 0 0 9px rgba(45,212,191,0); }
  }
  .host .state { color: var(--ink-faint); }
  p { margin: 0 0 14px; color: var(--ink-muted); }
  p strong { color: var(--ink); font-weight: 600; }
  hr { border: 0; border-top: 1px solid var(--rule); margin: 36px 0 18px; }
  .colophon { font-size: 12px; color: var(--ink-faint); }
  .colophon .lock { color: var(--teal); vertical-align: -1px; margin-right: 3px; }
  .wordmark {
    display: inline-block;
    margin-top: 14px;
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.18em;
    color: var(--ink-faint);
    text-decoration: none;
    border-bottom: 1px solid transparent;
  }
  .wordmark .gy { color: var(--code-ink); }
  .reveal { opacity: 0; transform: translateY(10px); animation: reveal 600ms var(--ease-out) forwards; }
  .reveal:nth-child(2) { animation-delay: 70ms; }
  .reveal:nth-child(3) { animation-delay: 140ms; }
  .reveal:nth-child(4) { animation-delay: 210ms; }
  .reveal:nth-child(5) { animation-delay: 280ms; }
  .reveal:nth-child(6) { animation-delay: 350ms; }
  @keyframes reveal { to { opacity: 1; transform: none; } }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: 0.01ms !important; animation-delay: 0ms !important; }
  }
</style>
</head>
<body>
<main>
  <svg class="mark reveal" viewBox="0 0 64 64" role="img" aria-label="Flagship">
    <rect x="7" y="7" width="50" height="50" rx="7" fill="var(--lg-frame)"/>
    <circle cx="32" cy="32" r="18" fill="var(--lg-ring)"/>
    <circle class="core" cx="32" cy="32" r="16" fill="var(--lg-core)"/>
  </svg>
  <h1 class="reveal"><span class="accent-bar" aria-hidden="true"></span>${t(lang, "This is a Flagship server.")}</h1>
  <p class="host reveal"><span class="dot" aria-hidden="true"></span>${fqdn} <span class="state">· ${t(lang, "online")}</span></p>
  <p class="reveal">${t(lang, "It runs on private hardware and answers to its owner's keys — not to a cloud.")}</p>
  <p class="reveal">${t(lang, "If you're the owner, you can choose what appears here from the <strong>Flagship app</strong>.")}</p>
  <div class="reveal">
    <hr>
    <p class="colophon"><svg class="lock" aria-hidden="true" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg> ${t(lang, "TLS terminates on this server. Flagship relays ciphertext it cannot read.")}</p>
    <div class="wordmark">${t(lang, "Get yours at")} <span class="gy">flagshipserver.com</span></div>
  </div>
</main>
</body>
</html>`;
}

/**
 * Bring up the full daemon runtime:
 *   1. local TLS server with SNI/ALPN-aware cert resolution
 *   2. tunnel client connected to the .services hub
 *   3. ACME with Let's Encrypt for the server's cert
 *
 * Returns once the cert is installed (so the daemon is serving real HTTPS).
 */
/** True when the relay answered within `graceMs`; false when startup should go on without it. */
export async function waitForRelay(ready: () => Promise<unknown>, graceMs: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      ready().then(() => true, () => false),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), graceMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function startDaemonRuntime(opts: DaemonRuntimeOptions): Promise<DaemonRuntime> {
  const wantWildcard = opts.wildcard ?? true;
  // SAN list — PER-BOX wildcard cert (cert model A′). Each box mints
  // `[<server>.<user>, *.<server>.<user>]` with its own box-local key:
  // distinct names per box (no LE duplicate-cert collisions) and the
  // box-scoped wildcard covers every `<label>.<server>.<user>` service/
  // device name natively, so the canonical hierarchical
  // `<service>.<server>.<user>` is the served form (the `--` name-pin
  // hack is retired). The per-user wildcard `*.<user>` is GONE; tier-2
  // `<service>.<user>` names ride a separate shared per-service cert.
  const sans = boxCertSans(opts.serverFqdn, wantWildcard, opts.serverWildcardGrant !== undefined);
  const certManager = new CertManager();
  // The default handler needs to refer to ServicePlatform, but ServicePlatform
  // is constructed below (after the cert + tunnel). The ref-cell lets
  // us bind the handler now and populate it later.
  const servicePlatformRef: { current: ServicePlatform | null } = { current: null };
  const directNamesRef: { current: DirectNames | null } = { current: null };
  const customDomainsRef: { current: CustomDomainServing | null } = { current: null };
  let chatHarness: import("./chat/harness.js").ChatHarness | null = null;
  const baseHandleHttp = opts.handleHttp ?? buildDefaultHandler(opts, servicePlatformRef);
  // Mutable handler chain. We push internally-built handlers (live_siblings,
  // url) into this AFTER startup wires their dependencies. The closure
  // below captures the array by reference so post-startup additions are
  // visible to subsequent requests.
  const extras: Array<(req: HttpRequest) => Promise<HttpResponse | null>> = [
    ...(opts.additionalHandlers ?? []),
  ];
  // Gates fronting the per-app proxy path (service-access enforcement +
  // knock endpoints). See DaemonRuntime.addAppGate.
  const appGates: Array<AppGate> = [];
  // Same idea for WebSocket upgrade handlers — `addUpgradeHandler`
  // pushes here, the onUpgrade closure consults this list before
  // falling through to the built-in sibling-handshake path.
  const extraUpgrades: Array<(args: UpgradeRequest) => boolean> = [];
  const guards: Array<(req: HttpRequest) => Promise<HttpResponse | null>> = [];
  let transportOf: ((req: HttpRequest) => TransportAuthority | null) | null = null;
  const handleHttp: (req: HttpRequest) => Promise<HttpResponse> = (req) => {
    const a = transportOf?.(req) ?? null;
    return a ? withTransportAuthority(a, () => chainHttp(req)) : chainHttp(req);
  };
  const chainHttp: (req: HttpRequest) => Promise<HttpResponse> = async (req) => {
    for (const g of guards) {
      const r = await g(req);
      if (r) return r;
    }
    for (const h of extras) {
      const r = await h(req);
      if (r) return r;
    }
    return baseHandleHttp(req);
  };

  // The owner's API keys for apps (docs/app-apis.md §3), loaded below once
  // the SWK and owner are known; the app proxy reads them through this cell.
  const appApiKeysRef: { current: AppApiKeyStore | null } = { current: null };
  // Concurrent forwarded connections per app (streams, uploads, WebSockets).
  const appConnLimiter = new AppConnectionLimiter();
  // Member sessions on the app path (index.ts sets it; see setAppIdentity).
  const appIdentityRef: { current: AppIdentity | null } = { current: null };
  const downloadTrackerRef: { current: ((req: HttpRequest, cancel: (reason: string) => void, label: string) => (() => void) | null) | null } = { current: null };

  // Local TLS server. The tunnel hub forwards inbound TCP from
  // `<serverFqdn>:443` to this socket; the TLS handshake terminates here.
  const tls: { close(): unknown; address?(): unknown } = opts.opaqueTls
    ? { close: () => undefined }
    : createTlsServer({
        ALPNProtocols: ["acme-tls/1", "http/1.1"],
        SNICallback: (servername, cb) => {
          const ctx = certManager.contextFor(servername);
          if (!ctx) {
            cb(new Error(`no cert for ${servername}`));
            return;
          }
          cb(null, ctx);
        },
      });
  const lanPorts = new LanIngressPorts();
  /**
   * The canonical address when this server must not serve `app` under `sni` now: a synced app this server isn't the
   * write lead of, asked for by its server-specific name or its direct name. The canonical (relay) name is the
   * lead's, so it is always served (by the lead) and never gets this page. Null: serve it.
   */
  const clusterElsewhereFor = (sni: string, app: InstalledService): string | null =>
    clusterElsewhereAddress(sni, app, opts.serverFqdn, (id) => opts.clusterElsewhere?.(id) ?? false, (n) => directNamesRef.current?.has(n) ?? false);
  const onSecureConnection = (socket: TLSSocket) => {
    if (socket.alpnProtocol === "acme-tls/1") {
      socket.end();
      return;
    }
    // Per-app routing: if the SNI's leftmost label matches an installed
    // app, forward the request to its container (gated by membership);
    // otherwise fall back to the daemon's own HTTP surface.
    const sni = ((typeof socket.servername === "string" ? socket.servername : null) ?? opts.serverFqdn).toLowerCase();
    // TIER-1 per-box name `<svc>.<server>.<user>` (under the box wildcard) OR
    // TIER-2 leader-routed short name `<svc>.<user>` (the hub routes its SNI to
    // whichever box holds the slot; the box terminates TLS with the tier-2 cert
    // and must serve the SAME app). Both forms put the app's urlLabel in the
    // leftmost label, so resolve either and look the app up by it.
    const leftmost =
      leftmostLabel(sni, opts.serverFqdn) ?? tier2ServiceLabel(sni, opts.serverFqdn);
    const found = leftmost && servicePlatformRef.current
      ? servicePlatformRef.current.byLabel(leftmost)
      : directApp(sni, directNamesRef.current, servicePlatformRef.current) ??
        customDomainApp(sni, customDomainsRef.current, servicePlatformRef.current);
    // A synced app this server doesn't serve now: its server-specific and direct names get the cluster page below.
    const elsewhere = found ? clusterElsewhereFor(sni, found) : null;
    const app = elsewhere ? undefined : found;
    if (app) {
      // App traffic streams (SSE, downloads, uploads) and passes WebSocket
      // upgrades through, decided like any request (docs/app-apis.md §1).
      handleAppConnection(
        socket,
        appConnectionOptions(app, {
          gates: appGates,
          injector: opts.custodian,
          updateServer: opts.updateServer,
          apiKeys: appApiKeysRef.current,
          identity: appIdentityRef.current,
          limiter: appConnLimiter,
          routedHost: sni,
        }),
      );
      return;
    }
    // A custom domain never reaches the daemon's own surface: its bare name redirects to www, anything else is a 404.
    const custom = customDomainsRef.current;
    if (custom?.isCustomName(sni)) {
      const www = custom.bareRedirectTarget(sni);
      handleHttpConnection(socket, async (req) =>
        www ? bareDomainRedirect(www, req.path) : { status: 404, headers: { "content-type": "text/plain; charset=utf-8" }, body: "" },
      );
      return;
    }
    // SNI doesn't match an installed app. If the SNI is the pod's
    // canonical address, fall through to the daemon's own HTTP
    // surface. Otherwise the SNI is an unclaimed name under the box's
    // own wildcard `*.<serverFqdn>` (cert model A′) — serve the
    // disambiguation fallback page (N0f) UNLESS the request is a
    // sibling-handshake upgrade (N0e-2): peers reach us via the FQDN
    // they're trying to talk to, so the WS path needs to work on every
    // SNI we serve.
    const viaLan = cameViaLan(socket, lanPorts);
    handleHttpConnection(socket, async (req) => {
      const offLan = refuseRescueOffLan(req, viaLan);
      if (offLan) return offLan;
      // Default fallback when not handled by upgrade or extras.
      const ownFqdn = opts.serverFqdn.toLowerCase();
      const isOwnHost = sni === ownFqdn;
      const inBoxZone = sni.endsWith(`.${ownFqdn}`);
      if (elsewhere) return clusterElsewhereResponse(elsewhere, req.path, languageFor(req.headers));
      // A server-specific name with no app here gets the SAME page, its canonical link derived from the name, so a
      // prober can't tell "not installed here" from "installed, not serving" (owner, 2026-12-04).
      if (!isOwnHost && inBoxZone) {
        const canonical = canonicalAppAddress(sni.slice(0, sni.indexOf(".")), opts.serverFqdn);
        if (canonical) return clusterElsewhereResponse(canonical, req.path, languageFor(req.headers));
        return { status: 404, headers: { "content-type": "text/plain; charset=utf-8", ...NO_FRAME_HEADERS }, body: "" };
      }
      // CORS for the daemon's own /api/* surface only (NOT the app-proxy
      // path above, which serves the user's own apps). The browser webapp
      // is a different origin (web.<control-apex>) and calls the box's API
      // directly, so it needs ACAO. Preflight short-circuits before auth.
      const preflight = corsPreflight(req);
      if (preflight) return preflight;
      return withCors(req, await handleHttp(req));
    }, {
      onDownload: (req, cancel) => downloadTrackerRef.current?.(req, cancel, `download ${req.path.split("?")[0]}`) ?? null,
      onUpgrade: (args) => {
        // Try registered upgrade handlers first (post-startup wiring
        // pushes screensWs etc. onto extraUpgrades). The sibling-WS
        // path is the runtime's own built-in upgrade — checked last
        // so external handlers can override if needed.
        for (const h of extraUpgrades) {
          if (h(args)) return true;
        }
        if (args.path !== "/.flagship/sibling-handshake") return false;
        if (!opts.servicePlatform?.swk) return false; // no STK → can't auth siblings
        const accepted = acceptSiblingUpgrade({
          socket: args.socket as unknown as import("node:net").Socket,
          headBuffer: args.headBuffer,
          headers: args.headers,
          myServerId: opts.serverFqdn,
          myStk: identity, // identity keypair is the STK in this runtime
          lookupPeerStk: opts.peerStkLookup ?? defaultPeerStkLookup(opts),
          router: siblingRouter,
          liveSiblings: () => listLiveSiblings(siblingRouter),
          onReady: ({ peerServerId }) => {
            siblingRouter.setSibling({
              siblingId: peerServerId,
              fqdns: [],
              online: true,
              transport: null,
            });
          },
          onClose: ({ peerServerId }) => {
            if (peerServerId) siblingRouter.removeSibling(peerServerId);
          },
        });
        return accepted;
      },
    });
  };
  let tlsPort: number;
  if (opts.opaqueTls) {
    // flagship-tlsd terminates TLS; we take its decrypted connections here.
    const upstream = await listenForFrontend(opts.opaqueTls.upstreamSocket, onSecureConnection, opts.opaqueTls.socketGroup);
    let decisions: { close(): unknown } | null = null;
    if (opts.opaqueTls.decide) {
      // The Rust ingress's app proxy asks here; the decision is the one onSecureConnection makes.
      const { listenForDecisions } = await import("./rustProxyDecide.js");
      const decide = opts.opaqueTls.decide;
      decisions = await listenForDecisions(
        decide.socket,
        {
          enabled: decide.enabled,
          appForSni: (sni) => {
            const label = leftmostLabel(sni, opts.serverFqdn) ?? tier2ServiceLabel(sni, opts.serverFqdn);
            const found = label && servicePlatformRef.current
              ? servicePlatformRef.current.byLabel(label)
              : directApp(sni, directNamesRef.current, servicePlatformRef.current) ??
                  customDomainApp(sni, customDomainsRef.current, servicePlatformRef.current);
            // Not served here (sync on, not the lead): the daemon answers the cluster page (onSecureConnection).
            return found && clusterElsewhereFor(sni.toLowerCase(), found) ? undefined : found;
          },
          // routedHost as on the TS path: the access authority, the origin check and the app's Host follow the SNI.
          options: (app, sni) =>
            appConnectionOptions(app, {
              gates: appGates,
              injector: opts.custodian,
              ...(opts.updateServer ? { updateServer: opts.updateServer } : {}),
              apiKeys: appApiKeysRef.current,
              identity: appIdentityRef.current,
              limiter: appConnLimiter,
              routedHost: sni,
            }),
        },
        opts.opaqueTls.socketGroup,
        (m) => console.warn(m),
      ).catch((e: Error) => {
        console.warn(`[rust-proxy] the decision socket is not available: ${e.message}`);
        return null;
      });
    }
    tls.close = () => {
      decisions?.close();
      return upstream.close();
    };
    tlsPort = opts.opaqueTls.frontendPort;
  } else {
    const real = tls as unknown as TlsServer;
    real.on("secureConnection", onSecureConnection);
    await new Promise<void>((resolve) => real.listen(0, "127.0.0.1", () => resolve()));
    const tlsAddr = real.address();
    if (!tlsAddr || typeof tlsAddr === "string") throw new Error("could not bind TLS backend");
    tlsPort = tlsAddr.port;
  }
  // LAN-direct is an optimisation: if it can't start, the box is relay-only.
  const lan = opts.lanDirect
    ? await (await import("./lanDirect.js"))
        .startLanListener({
          port: opts.lanDirect.port,
          backendPort: tlsPort,
          zone: opts.serverFqdn,
          lanPorts,
        })
        .catch((e: Error) => {
          console.warn(`[lan-direct] could not start (${e.message}); relay only`);
          return null;
        })
    : null;

  // Direct access needs the owner's signed order; without one it binds nothing. Its names on the direct domain
  // (directNames.ts) are the ones the owner signed for this box; the box checks each order itself.
  const directNamesReader = new BoxReadToken({
    comBaseUrl: opts.controlPlaneBaseUrl,
    username: opts.serverFqdn.toLowerCase().split(".")[1] ?? "",
    serverFqdn: opts.serverFqdn,
    boxPublicKey: () => opts.custodian.boxPublicKey(),
    signAsBox: (msg) => opts.custodian.signAsBox(msg),
  });
  const directNames =
    opts.directAccess && opts.controlPlaneBaseUrl
      ? new DirectNames({
          controller: opts.directAccess,
          comBaseUrl: opts.controlPlaneBaseUrl,
          username: opts.serverFqdn.toLowerCase().split(".")[1] ?? "",
          serverFqdn: opts.serverFqdn,
          signAsBox: (m) => opts.custodian.signAsBox(m),
          readFetch: (url, init) => directNamesReader.fetch(url, init),
          ...(opts.clusterApps ? { clusterApps: opts.clusterApps } : {}),
        })
      : null;
  directNamesRef.current = directNames;
  // The overlay's UDP path: like LAN-direct an optimisation, so a failure leaves the box on the paths it had.
  let overlayForwarder: import("./lanDirect.js").LanListener | null = null;
  let overlayUdp: import("./transport/overlayUdp.js").OverlayUdp | null = null;
  if (opts.overlayUdp?.binary) {
    try {
      const { startLanListener, lanAddressesFromInterfaces } = await import("./lanDirect.js");
      const { OverlayUdp, hostCandidateAddresses } = await import("./transport/overlayUdp.js");
      const { publicInterfaceAddresses } = await import("./directAccess.js");
      overlayForwarder = await startLanListener({
        port: 0,
        backendPort: tlsPort,
        zone: opts.serverFqdn,
        listAddresses: () => ["127.0.0.1"],
        ingress: "public",
        maxPerSource: 128,
        log: (m) => console.log(`[overlay] ${m}`),
      });
      const backendPort = overlayForwarder.endpoints()[0]?.port;
      if (backendPort) {
        const os = await import("node:os");
        const made = new OverlayUdp({
          ...opts.overlayUdp,
          backendPort,
          hostAddresses: () => hostCandidateAddresses([...lanAddressesFromInterfaces(os.networkInterfaces()), ...publicInterfaceAddresses()]),
        });
        if (await made.start()) overlayUdp = made;
      }
    } catch (e) {
      console.warn(`[overlay] could not start (${(e as Error).message}); the other paths work as before`);
    }
  }
  const directListener = opts.directAccess
    ? (await import("./directAccess.js")).startDirectListener({
        controller: opts.directAccess,
        backendPort: tlsPort,
        zone: opts.serverFqdn,
        ...(directNames ? { directNames: () => directNames.names() } : {}),
      })
    : null;
  const stopDirectNames = directNames?.start() ?? null;

  // Announce the box on the local network so its owner's phone can find it
  // with no DNS (docs/data-sovereignty.md). A no-op when LAN-direct is off.
  const lanDiscovery =
    lan && process.env.FLAGSHIP_LAN_DISCOVERY !== "0"
      ? (await import("./lanDiscovery.js")).startLanDiscovery({
          id: rescueDiscoveryId(opts.custodian.boxPublicKey(), opts.serverFqdn),
          endpoints: () => lan.endpoints(),
        })
      : null;

  // The same Ed25519 keypair the daemon uses for its server-identity
  // (signing tunnel HELLO, etc.) doubles as the X-Flagship-Signature
  // injector key — but the proxy + tunnel now sign through `opts.custodian`,
  // NOT this raw keypair. `identity` remains ONLY for the peer sibling-
  // handshake (`myStk`), which needs the actual keypair; every internet-facing
  // signer is custodian-backed.
  const identity: Keypair = {
    privateKey: opts.identityPrivKey,
    publicKey: ed.getPublicKey(opts.identityPrivKey),
  };

  // Tunnel client: forwards FRAME_OPEN(SNI) → 127.0.0.1:tlsPort.
  // PER-BOX addressing (cert model A′): the box claims its apex
  // `<server>.<user>` PLUS its own wildcard `*.<server>.<user>` — the
  // space where `<service>.<server>.<user>` and device names live. The
  // claim is box-scoped, so there's nothing for the hub to arbitrate
  // between sibling boxes; tier-2 `<service>.<user>` leader routing is a
  // separate claim.
  const tunnelInitialDomains = tunnelDomainsFor(opts.serverFqdn, wantWildcard);
  // In-pod live-siblings router. Receives the hub's domain-granted
  // broadcast (and, once N0e-2 lands the WS layer, inbound
  // sibling-app-message frames from peer pods).
  const { InMemorySiblingRouter } = await import("./sibling/router.js");
  const siblingRouter = new InMemorySiblingRouter();

  if (!opts.entitlements && !opts.hybridHello) {
    throw new Error(
      "[runtime] DaemonRuntimeOptions.entitlements is required " +
        "(N12b: tunnel client now sends IRK-signed entitlement certs, not controlledDomains). " +
        "Production loads from disk; tests inject a mint-on-the-fly bundle.",
    );
  }
  // Relay-trust (docs/maintainer-trust-enforcement.md, task #5). On every
  // HELLO_ACK the box verifies the hub's relay blessing + proof-of-
  // possession (OBSERVE: logs the verdict, keeps relaying). The lockdown
  // controller is the ENFORCE half — gated behind
  // FLAGSHIP_RELAY_TRUST_ENFORCE (default OFF), so deploying this never
  // bricks the live fleet. Only when enforce is ON AND a verdict FAILS (no
  // covering owner exception) does the box stop relaying user traffic; the
  // WS/control channel stays up so a fresh blessing or exception can lift
  // it. SOS is the log-only owner-notify hook (push wiring operator-
  // supplied), mirroring the vibe-code W10 hook.
  const relayTrustVerifier = new RelayTrustVerifier({
    comBaseUrl: opts.controlPlaneBaseUrl,
    servicesApex: servicesApexOf(opts.serverFqdn),
  });
  const relayLockdown = new RelayLockdownController({
    enforce: relayTrustEnforceFromEnv(),
    // Owner-override resolution: reads the owner-signed relay exceptions from
    // `.com`'s directory + verifies them against the box's IRK-anchored roster
    // (built by the daemon entry from cfg — owner IRK + username). ONE
    // phone-signed exception, fanned out via `.com`, thereby satisfies this box
    // too. Absent in cert-only/test profiles ⇒ no exceptions resolvable.
    ...(opts.resolveRelayTrustExceptions
      ? { resolveTrustExceptions: opts.resolveRelayTrustExceptions }
      : {}),
    // Real STK-signed push-relay SOS when supplied; else the log-only default.
    ...(opts.onRelaySos ? { sos: opts.onRelaySos } : {}),
    // The tunnel is created below; a re-HELLO's HELLO_ACK re-runs the check.
    recheck: () => void tunnel.rehello().catch(() => {}),
    onLockdown: () => {
      const n = tunnel.closeStreams();
      console.log(`[relay-trust] lockdown closed ${n} open stream(s)`);
    },
  });
  const onHelloAckTrust = (e: {
    serviceBlessing: unknown;
    hubSig: string | undefined;
    nonce: Uint8Array;
  }): void => {
    void (async () => {
      const verdict = await relayTrustVerifier.verify(
        (e.serviceBlessing as ServiceBlessing | HybridServiceBlessing | undefined) ?? undefined,
        e.hubSig,
        e.nonce,
      );
      await relayLockdown.onVerdict(verdict);
    })();
  };

  // Supervised tunnel client: reconnects on any WS close with full-jitter
  // exponential backoff (capped at 60s), and runs a 30s ping/pong keep-
  // alive so a half-open connection (Fly cycled the TCP without telling
  // us) gets force-closed and reconnected within ~90s.
  let tunnelDiagnosticWrite = Promise.resolve();
  const recordTunnelFailure = (code: string) => {
    if (!opts.dataDir) return;
    tunnelDiagnosticWrite = tunnelDiagnosticWrite.then(() => writeFileDurable(`${opts.dataDir}/tunnel-failure`, code)).catch(() => {});
  };
  const tunnel: SupervisedTunnelClient = superviseTunnelClient({
    hubUrl: opts.tunnelHubUrl,
    sign: (msg) => opts.custodian.signAsBox(msg),
    ...(opts.entitlements ? { getEntitlements: opts.entitlements } : {}),
    ...(opts.hybridHello ? { hybridHello: opts.hybridHello } : {}),
    // Under ENFORCE a locked-down box refuses NEW streams (returns null →
    // the hub gets FRAME_CLOSE_REMOTE) while the WS itself stays up for
    // recovery. Under OBSERVE isRelayAllowed() is always true.
    resolveBackend: boxStreamGate({
      controlName: opts.serverFqdn,
      relayAllowed: () => relayLockdown.isRelayAllowed(),
      directApex: DIRECT_APEX,
      // Only on a mesh relay, which gets leases from this box alone: an older relay reads them from .com, which a box
      // hears of a heartbeat later, so the box would keep apps stopped after the owner's renewal reached the relay.
      ...(opts.servingAppsAllowed ? { appsAllowed: () => tunnel.meshRelay() === null || opts.servingAppsAllowed!() } : {}),
      target: { host: "127.0.0.1", port: tlsPort },
    }),
    ...(opts.relayMesh ? { mesh: opts.relayMesh.client, meshSupervisor: opts.relayMesh.supervisor } : {}),
    onHelloAckTrust,
    ...(opts.servingHello ? { servingHello: opts.servingHello.fields } : {}),
    ...(opts.peerMail ? { mailboxAnnouncements: opts.peerMail.announcements, onMail: opts.peerMail.onMail } : {}),
    onDomainGranted: (e) => {
      customDomainsRef.current?.onDomainGranted(e);
      siblingRouter.broadcastDomainGranted({
        fqdn: e.fqdn,
        ownerSiblingId: e.ownerServerId,
      });
      opts.onDomainGranted?.(e);
    },
    // Defaults: initialJitterMs=30s, baseReconnectMs=1s, maxReconnectMs=60s,
    // keepAliveIntervalMs=30s, maxMissedPongs=3. Tests can override via
    // opts.tunnelSupervisor if they need deterministic timing.
    ...(opts.tunnelSupervisor ?? {}),
    onFailure: code => {
      recordTunnelFailure(code);
      opts.tunnelSupervisor?.onFailure?.(code);
    },
    onConnected: () => {
      recordTunnelFailure("");
      opts.tunnelSupervisor?.onConnected?.();
    },
  });
  void tunnelInitialDomains;
  if (opts.servingHello?.rehelloRef) opts.servingHello.rehelloRef.current = () => void tunnel.rehello().catch(() => {});
  // The relay is one way in, not a precondition: a box whose relay or `.com`
  // is gone must still come up and serve its owner on the LAN with the
  // certificate it holds. The tunnel keeps dialing
  // in the background and claims its domains when it connects.
  if (!(await waitForRelay(() => tunnel.ready(), opts.relayGraceMs ?? 60_000))) {
    console.warn(
      `[runtime] the relay hasn't answered after ${Math.round((opts.relayGraceMs ?? 60_000) / 1000)} s; going on without it (the local network works, the relay keeps trying)`,
    );
  }

  // The box's certificates come from `.com`'s issuance service (plan H1/H9; acme/serviceIssuer.ts): a control
  // certificate for exactly its own name and an app certificate for its app wildcards, each key made here (or in
  // keyd) and never sent anywhere. The box holds no ACME account and writes no DNS record.
  // With the TLS key in keyd nothing secret is persisted here: keyd keeps the keys and the chains.
  const store: PersistentAcmeStore | null = opts.opaqueTls
    ? null
    : opts.persistentStore ?? (opts.dataDir ? new PersistentAcmeStore(opts.dataDir) : null);
  const keydTls = opts.opaqueTls?.keyd;
  const serviceIssuer = new ServiceIssuer({
    controlPlaneBaseUrl: opts.controlPlaneBaseUrl,
    serverFqdn: opts.serverFqdn,
    boxPubHex: Buffer.from(opts.custodian.boxPublicKey()).toString("hex"),
    signAsBox: (m) => opts.custodian.signAsBox(m),
    regGen: () => opts.regGen?.() ?? 1,
    wildcardGrant: () => (opts.serverWildcardGrantNow ? opts.serverWildcardGrantNow() : opts.serverWildcardGrant),
    csr:
      keydTls?.csr
        ? keydCsrSource({ tlsCreateKey: (n) => keydTls.acme.tlsCreateKey(n), tlsCsr: (h) => keydTls.csr!(h) })
        : localCsrSource(),
    ...(opts.dataDir ? { pendingPath: `${opts.dataDir}/issuance-pending.json` } : {}),
  });
  const boxCerts = new BoxCertificates({
    issuer: serviceIssuer,
    serverFqdn: opts.serverFqdn,
    certManager,
    store,
    ...(keydTls?.list
      ? {
          keyd: {
            install: (h: string, chain: string) => keydTls.acme.tlsInstall(h, chain),
            activate: (h: string, slot?: "control" | "apps") => keydTls.activate(h, slot),
            ...(keydTls.serving ? { serving: () => keydTls.serving!() } : {}),
            list: () => keydTls.list!(),
            active: () => keydTls.active(),
          },
        }
      : {}),
    // The heartbeat reports the control certificate (the box's own name), or the app one until it exists.
    onInstalled: (cls, cert, notAfter, names) => {
      if (cls === "control" || !boxCerts.has("control")) opts.onCertIssued?.(cert, notAfter, names);
    },
    onAttemptFailed: (cls, attempt, error) => opts.onCertAttemptFailed?.(attempt, `${cls}: ${error}`),
  });

  // What an older release left: one combined certificate under the box's own ACME account. It keeps serving until
  // the two new ones are in; it is never renewed (docs/runbooks/issuance-migration.md).
  const existing = keydTls
    ? await keydTls.active().then((a) => (a ? { certPem: a.chainPem, privateKeyPem: "", names: a.names, notAfter: a.notAfter, issuedAt: 0, legacy: a.legacy } : null))
    : store
      ? await store.loadCert(opts.serverFqdn)
      : null;
  if (existing && !keydTls && shouldServeStaleCert(existing, sans)) {
    certManager.install({ certPem: existing.certPem, privateKeyPem: existing.privateKeyPem }, existing.notAfter);
    opts.onCertFallback?.({ certPem: existing.certPem, privateKeyPem: existing.privateKeyPem }, existing.notAfter, sans);
  } else if (existing && keydTls && existing.notAfter > Date.now()) {
    opts.onCertFallback?.({ certPem: existing.certPem, privateKeyPem: "" }, existing.notAfter, existing.names);
  }
  await boxCerts.load();
  if (!wantWildcard) boxCerts.onlyControl();
  boxCerts.start(opts.renewalCheckIntervalMs ?? 10 * 60_000);
  // One certificate per direct name: served by this process's TLS server, or from its own slot in keyd, which
  // flagship-tlsd / flagship-ingress serve for exactly that name.
  let directCertsTimer: NodeJS.Timeout | null = null;
  let stopDirectCerts: (() => void) | null = null;
  if (directNames) {
    const directKeyd =
      keydTls?.directNames && keydTls.directServing
        ? {
            setNames: (names: string[]) => keydTls.directNames!(names),
            install: (h: string, chain: string) => keydTls.acme.tlsInstall(h, chain),
            activate: (h: string) => keydTls.activate(h, "direct"),
            serving: () => keydTls.directServing!(),
          }
        : null;
    if (!keydTls || directKeyd) {
      const directCerts = new DirectCertificates({
        issuer: serviceIssuer,
        names: () => directNames.names(),
        namesReady: () => directNames.ready(),
        ...(directKeyd ? { keyd: directKeyd } : { certManager, store }),
      });
      stopDirectCerts = directNames.onChange(() => void directCerts.tick());
      directCertsTimer = setInterval(() => void directCerts.tick(), opts.renewalCheckIntervalMs ?? 10 * 60_000);
      directCertsTimer.unref?.();
    }
  }
  // Custom domains (docs/app-sync-and-failover.md §6): the holder of an app's main name issues and serves its domain.
  const customIssuer: AcmeIssuer | null =
    opts.customDomainIssuer !== undefined
      ? opts.customDomainIssuer
      : opts.opaqueTls
        ? null
        : lazyCustomDomainIssuer({
            email: opts.acmeEmail,
            environment: opts.acmeEnvironment,
            alpn: certManager,
            accountKey: async () => {
              const held = opts.accountKeyPem ?? (await store?.loadAccountKey());
              if (held) return held;
              const made = (await acme.crypto.createPrivateKey()).toString();
              await store?.saveAccountKey(made);
              return made;
            },
          });
  const customDomains = new CustomDomainServing({
    serverFqdn: opts.serverFqdn,
    apps: () => (servicePlatformRef.current?.list() ?? []).map((a) => ({ serviceId: a.serviceId, label: a.urlLabel })),
    readDomain: async (serviceId) => {
      const user = opts.serverFqdn.toLowerCase().split(".")[1] ?? "";
      const res = await fetch(
        `${opts.controlPlaneBaseUrl.replace(/\/$/, "")}/api/users/${encodeURIComponent(user)}/apps/${encodeURIComponent(serviceId)}/custom-domain`,
        { signal: AbortSignal.timeout(15_000) },
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return (await res.json()) as { fqdn: string | null; confirmed?: boolean };
    },
    issuer: customIssuer,
    certManager,
    persistence: store
      ? {
          put: (key, certPem, privateKeyPem, names, notAfter) => store.saveCert(key, { certPem, privateKeyPem, names, notAfter }),
          load: (key) => store.loadCert(key),
        }
      : null,
  });
  customDomainsRef.current = customDomains;
  const stopCustomDomains = opts.controlPlaneBaseUrl ? customDomains.start({ tickMs: opts.renewalCheckIntervalMs ?? 10 * 60_000 }) : null;
  if (opts.servicePlatform?.hostUsername) {
    console.log("[runtime] per-service certificates are retired: app names are served by the box's app certificate");
  }

  // App-platform construction. AppRunner is unconditional (apps that
  // don't use the data layer can still deploy); DataProvisioner is
  // wired only if the data-services env file is supplied + readable;
  // ServicePlatform is wired only when host IRK + SWK are supplied.
  // One runner for container apps, app groups and WASI apps (appRuntimes.ts, P04/P05).
  const appRunner = new RuntimeRouter(realCommandRunner, {}, { onLog: (m) => console.warn(m) });
  if (opts.appStartGate) appRunner.setStartGate(opts.appStartGate);
  if (opts.rustCore) {
    const { createBoxCoreOwnership } = await import("./rustStack/coreOwnershipBox.js");
    const { setCoreOwnership } = await import("./rustStack/coreOwnership.js");
    setCoreOwnership(createBoxCoreOwnership({ cmd: realCommandRunner, runner: appRunner, mode: opts.rustCore.mode, log: (m) => console.warn(m) }));
  }
  startEndpointReconciler(realCommandRunner, (e) => console.warn(`[endpoints] ${e instanceof Error ? e.message : String(e)}`));
  const serviceActivity = new ServiceActivity();
  if (runsUnprivileged()) await runSetupStep("container-links").catch((e: Error) => console.warn(`[runtime] container links: ${e.message}`));
  else await ensureContainerLinksUnmanaged(realCommandRunner, { log: (m) => console.warn(m) });
  // The sandbox bridges (build, staging, apps) and the egress gateway that
  // fences them (egress/, docs/ai-privacy-and-staging.md §3). Before any
  // container starts, so every app, staging copy and build gets its args.
  if (opts.healDocker) {
    void wakeDocker({ cmd: realCommandRunner as Required<CommandRunner>, log: (m) => console.warn(m) }).then((h) => {
      if (!h.ok) console.warn(`[docker] ${h.reason}`);
      // Networks and apps were set up against a dead dockerd: start over.
      else if (h.repaired) dockerRepaired(h.repaired);
    });
  }
  if (opts.appSandbox) {
    keepAppSandbox({
      // Docker first (it shares the boot wake above): when it's down, its
      // reason is what the server page shows, and each retry tries again.
      setup: async () => {
        const docker = await wakeDocker({ cmd: realCommandRunner as Required<CommandRunner>, log: (m) => console.warn(m) });
        if (!docker.ok) return { ok: false, reason: docker.reason };
        if (docker.repaired) dockerRepaired(docker.repaired);
        if (runsUnprivileged()) {
          return (
            (await runSetupStep<GvisorResult>("gvisor").catch((e: Error) => ({ ok: false as const, reason: `gVisor couldn't be set up: ${e.message}` }))) ??
            { ok: false, reason: "gVisor couldn't be set up" }
          );
        }
        return ensureGvisor({ cmd: realCommandRunner as Required<CommandRunner>, probeImage: FILES_HELPER_IMAGE, mirrors: gvisorMirrorBases(opts.controlPlaneBaseUrl), log: (m) => console.log(m) });
      },
      // Apps that couldn't start while it was down start now.
      onRecovered: () => void servicePlatformRef.current?.restore().catch(() => {}),
      log: (m) => console.warn(m),
    });
  }
  const egress = await bootEgress({
    cmd: realCommandRunner,
    ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
    ...(opts.servicePlatform?.swk ? { swk: opts.servicePlatform.swk } : {}),
    serverDomain: opts.serverFqdn,
    app: (id) => {
      const app = servicePlatformRef.current?.byServiceId(id);
      return app ? { name: app.manifest.name, declared: app.manifest.network?.egress ?? [] } : null;
    },
    // Apps held back while the gateway was down start now.
    onRecovered: () => void servicePlatformRef.current?.restore().catch(() => {}),
  });
  // Fail closed: with the gateway down a live app would reach the whole
  // internet past its owner-signed access list, so no app starts until it
  // runs, and the server page says why (appSandbox/state.ts).
  if (opts.appSandbox && !egress.disabled) setEgressFence(() => egress.status());
  const appApiKeyStore = new AppApiKeyStore(
    opts.dataDir && opts.servicePlatform?.swk ? `${opts.dataDir}/data/app-api-keys.sealed` : null,
    opts.servicePlatform?.swk ?? null,
  );
  try {
    const { dropped } = await appApiKeyStore.load(opts.serverFqdn);
    if (dropped > 0) console.warn(`[api-keys] dropped ${dropped} key(s) that do not belong to this server`);
  } catch (e) {
    console.warn(`[api-keys] could not read the API keys: ${(e as Error).message}`);
  }
  appApiKeysRef.current = appApiKeyStore;
  const apiKeyHandOver = new ApiKeyHandOver();
  const appApiKeys = buildAppApiKeysHttp({
    store: appApiKeyStore,
    installed: (id) => servicePlatformRef.current?.byServiceId(id) !== undefined,
    handOver: apiKeyHandOver,
    submit: (command, beside) => opts.submitCommand?.(command, beside) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
  });
  if (!egress.status().enforced) {
    // Unfenced: the bridges exist with their fixed names, none internal, so
    // builds still reach the internet (the behaviour before the gateway).
    // Apps and staging copies don't start until the gateway does.
    await ensureUnfencedNetworks(realCommandRunner, (m) => console.warn(m));
  }
  // The data layer's compose stack: brought up in the background when it's
  // down (an older box's unit never retried), never blocking HTTPS. The
  // provisioner asks it before every provision (dataLayer/stack.ts).
  const dataEnvFile = opts.servicePlatform?.dataServicesEnvFile;
  const dataStack = dataEnvFile ? new DataStack({ cmd: realCommandRunner, envFile: dataEnvFile }) : null;
  // Per-app disk limits (appQuota/): each files folder is its own sized
  // disk image, mounted here before any app starts; only on a real box
  // (Linux, as root or through the broker), and FLAGSHIP_FILES_QUOTA=0 keeps plain volumes.
  const loopVolumes =
    process.platform === "linux" && (process.getuid?.() === 0 || runsUnprivileged()) && process.env.FLAGSHIP_FILES_QUOTA !== "0"
      ? new LoopVolumes(realCommandRunner)
      : null;
  if (loopVolumes) {
    const mounted = await loopVolumes.mountAll().catch((e: Error) => {
      console.warn(`[app-quota] couldn't mount the files images: ${e.message}`);
      return 0;
    });
    if (mounted > 0) console.log(`[app-quota] mounted ${mounted} files image(s)`);
  }
  const dataProvisioner = await maybeBuildDataProvisioner(
    dataEnvFile,
    appRunner.dataHostAlias,
    dataStack,
    new RealFilesAdmin(realCommandRunner, loopVolumes),
  );
  dataStack?.start();
  const appRuntimes = await wireAppRuntimes({
    router: appRunner,
    egress,
    loopVolumes,
    dataProvisioner,
    ...(opts.dataDir ? { dataDir: opts.dataDir } : {}),
    platform: () => servicePlatformRef.current,
  });
  const appQuota = new AppQuotaManager({
    apps: () =>
      (servicePlatformRef.current?.list() ?? []).map((a) => ({
        serviceId: a.serviceId,
        files: a.data?.files,
        // A dedicated instance is held to its own disk image (dataLayer/dedicated.ts), not the shared quota.
        postgres: Object.values(a.data?.postgres ?? {}).filter((p) => p.profile !== "dedicated").map((p) => ({ database: p.database, role: p.role })),
      })),
    budgets: () => null,
    files: loopVolumes,
    pg: () => dataProvisioner?.pgQuota() ?? null,
    ...(dataProvisioner ? { devDatabases: () => dataProvisioner.devDatabases() } : {}),
    hostDisk: () => hostDiskUse(),
    statePath: opts.dataDir ? `${opts.dataDir}/data/app-quota.json` : null,
  });
  await appQuota.load();
  if (loopVolumes) {
    dataProvisioner?.setFilesSize((volume) => appQuota.imageSizeFor(volume));
    setFilesVolumeGuard(async (volume) => {
      if ((await appQuota.prepareVolume(volume)) === "plain") {
        console.warn(`[app-quota] ${volume} is still a plain volume (a container holds it); it has no limit until the app restarts`);
      }
    });
  }
  if (process.platform === "linux") {
    setBuildDiskWatch(buildDiskWatcher({ disk: () => hostDiskUse() }));
    appQuota.start();
  }

  const apOpts = opts.servicePlatform;
  let aliasReconciler: AliasReconciler | null = null;
  let envStore: AppEnvStore | null = null;
  if (apOpts?.hostUsername && apOpts.hostIrkPub && apOpts.swk) {
    // Per-app generic env store. Injected variant wins (tests);
    // otherwise a SWK-sealed file store under <dataDir>/data/app-env.
    // Without a dataDir we run store-less — apps just get no owner env.
    if (apOpts.envStore) {
      envStore = apOpts.envStore;
    } else if (opts.dataDir) {
      const fileStore = new FileAppEnvStore(
        `${opts.dataDir}/data/app-env`,
        apOpts.swk,
      );
      await fileStore.load();
      envStore = fileStore;
    }
    servicePlatformRef.current = new ServicePlatform({
      ...(apOpts.operations ? { operations: apOpts.operations } : {}),
      ...(apOpts.onAppEvent ? { onAppEvent: apOpts.onAppEvent } : {}),
      ...(apOpts.onAppsChanged ? { onAppsChanged: apOpts.onAppsChanged } : {}),
      host: {
        username: apOpts.hostUsername,
        irkPub: apOpts.hostIrkPub,
        ...(apOpts.hostAdminRootPub ? { adminRootPub: apOpts.hostAdminRootPub } : {}),
      },
      // The box's own daemon identity is an additive accepted signer for
      // host-authority mutations, so a BOX-ORIGINATED build-modes deploy
      // (which signs with the daemon identity — the box can't reach the
      // phone-held owner IRK) is accepted. Phone-signed installs still
      // verify against the owner IRK. Only set when a hostIrk is wired.
      ...(apOpts.hostIrk ? { hostIdentityPub: apOpts.hostIrk.publicKey } : {}),
      swk: apOpts.swk,
      appRunner,
      startCheck: appRunner.startCheck(buildStartCheck(realCommandRunner)),
      runtimeCapabilities: () => appRuntimes.capabilities(),
      linkPorts: appRuntimes.ports,
      onAppForgotten: (id) => appRunner.forget(id),
      dataProvisioner,
      appAuthTokens: apOpts.appAuthTokens ?? null,
      domainGate: apOpts.domainGate ?? null,
      tabRegistry: apOpts.tabRegistry ?? null,
      pullStateStore: apOpts.pullStateStore ?? null,
      cloneService: apOpts.cloneService ?? null,
      envStore,
      envNonceStore: opts.dataDir ? fileUsedNonceStore(`${opts.dataDir}/data/app-env-used-nonces.json`) : null,
      serverFqdn: opts.serverFqdn,
      onServiceInstalled: (app) => egress.noteInstalled(app.serviceId, egressSuggestions(app.manifest.network)),
      onServiceRemoved: async (slug: string) => {
        await egress.pruneUninstalled();
        // Uninstalling an app drops its API keys.
        await appApiKeyStore
          .pruneTo((id) => servicePlatformRef.current?.byServiceId(id) !== undefined)
          .catch((e) => console.warn(`[api-keys] could not drop an uninstalled app's keys: ${(e as Error).message}`));
        await apOpts.onServiceRemoved?.(slug);
      },
      registry:
        apOpts.registry !== undefined
          ? apOpts.registry
          : opts.dataDir
            ? checkpointingStore(new SealedInstalledServicesStore(`${opts.dataDir}/data/installed-services.sealed`, apOpts.swk))
            : null,
      onLog: (m) => console.warn(m),
      // Creator SQL runs in a one-shot sandbox, never in this process (SEC-MIG-002).
      runSql: dataProvisioner
        ? sandboxedRunSql(
            realCommandRunner,
            undefined,
            (port) => appRuntimes.dedicated?.socketForPort(port) ?? Promise.resolve(null),
            async (port) => {
              const serviceId = (await appRuntimes.dedicated?.memberForPort(port)) ?? null;
              const netArgs = serviceId ? sandboxRunArgs("flagship-apps", DATA_HOST_ALIAS) : null;
              return serviceId && netArgs ? { serviceId, network: "flagship-apps", netArgs } : null;
            },
          )
        : null,
      activity: serviceActivity,
    });
    void servicePlatformRef.current.restore().then(({ restored, failed }) => {
      if (restored.length > 0 || failed.length > 0) {
        console.log(
          `[runtime] restored ${restored.length} installed service(s)` +
            (failed.length ? `; ${failed.length} would not start: ${failed.join(", ")}` : ""),
        );
      }
      // Files images no volume or installed app owns: set aside after a day,
      // deleted a week later (loopVolumes.ts sweepOrphans). Only once the
      // installed list is back, so an app's own image is never taken.
      if (loopVolumes) {
        const sweep = () => {
          const keep = new Set((servicePlatformRef.current?.list() ?? []).flatMap((a) => (a.data?.files ? [a.data.files.volume] : [])));
          // A restore's undo point keeps the app's earlier folder (docs/restore-into-server.md §6.6).
          for (const v of servicePlatformRef.current?.retainedVolumes() ?? []) keep.add(v);
          // Dedicated databases' images are theirs too (dataLayer/dedicated.ts).
          void (appRuntimes.dedicated?.volumes() ?? Promise.resolve([]))
            .then((vs) => {
              for (const v of vs) keep.add(v);
              return loopVolumes.sweepOrphans({ keep });
            })
            .catch((e: Error) => console.warn(`[app-quota] orphan sweep skipped: ${e.message}`));
        };
        sweep();
        setInterval(sweep, 24 * 60 * 60_000).unref();
      }
    });
    const extras: string[] = [];
    if (apOpts.appAuthTokens) extras.push("app-tokens");
    if (apOpts.domainGate) extras.push("browser-gate");
    console.log(
      `[runtime] ServicePlatform ready for host ${apOpts.hostUsername}` +
        (extras.length ? ` (with ${extras.join(", ")})` : ""),
    );
    // V5 — periodic poll of /api/users/:u/apps/aliases on .com so a
    // phone-driven Replace stem flow rebinds the reverse-proxy index
    // automatically. Opt-out via opts.servicePlatform.aliasReconcilerComBase = false.
    const reconcileBase = apOpts.aliasReconcilerComBase;
    if (reconcileBase !== false) {
      const comBaseUrl = reconcileBase ?? "https://flagshipserver.com";
      aliasReconciler = new AliasReconciler({
        comBaseUrl,
        username: apOpts.hostUsername,
        readToken: new BoxReadToken({
          comBaseUrl,
          username: apOpts.hostUsername,
          serverFqdn: opts.serverFqdn,
          boxPublicKey: () => opts.custodian.boxPublicKey(),
          signAsBox: (msg) => opts.custodian.signAsBox(msg),
          ...(opts.doorbell ? { fetchImpl: opts.doorbell.fetch } : {}),
        }),
        platform: servicePlatformRef.current,
        intervalMs: apOpts.aliasReconcilerIntervalMs ?? 60_000,
        onApplied: (changes) => {
          for (const c of changes) {
            console.log(
              `[runtime] alias applied: ${c.serviceId} ${c.oldLabel ?? "(new)"} → ${c.newLabel}`,
            );
          }
        },
        onError: (e) => {
          console.warn(`[runtime] alias reconcile error: ${String(e)}`);
        },
      });
      aliasReconciler.start();
      const reconciler = aliasReconciler;
      opts.doorbell?.onRing("aliases", () => void reconciler.reconcileNow().catch(() => {}));
      console.log(`[runtime] AliasReconciler polling ${apOpts.hostUsername} → ${reconcileBase ?? "flagshipserver.com"}`);
    }
  } else {
    console.log(`[runtime] ServicePlatform skipped (host IRK / SWK not provided)`);
  }

  // URL controller — under the entitlement model, claims happen at
  // the hub via FRAME_REQUEST_TRANSFER, not via HELLO updates. The
  // hub's allocator validates that the pod has a derivable claim
  // (from its presented entitlement cert) and atomically reassigns;
  // the result surfaces back through the next FRAME_DOMAIN_GRANTED
  // snapshot the hub broadcasts.
  //
  // The local set tracks in-flight + locally-acknowledged claims so
  // /api/url/owned can show what this app asked for. The snapshot
  // received from the hub is the source of truth.
  const requestedClaims = new Set<string>();
  const urlController: UrlController = {
    async claim(fqdn: string) {
      const lower = fqdn.toLowerCase();
      requestedClaims.add(lower);
      tunnel.requestTransfer(lower);
    },
    async release(fqdn: string) {
      const lower = fqdn.toLowerCase();
      requestedClaims.delete(lower);
      // No dedicated release-frame yet — when a holder explicitly
      // gives up a slot, the next holder's FRAME_REQUEST_TRANSFER
      // takes over via FCFS in the allocator. Apps that genuinely
      // want to abandon a held slot rely on socket-death
      // redistribution or a peer's transfer-request.
    },
    list(): string[] {
      return [...requestedClaims];
    },
  };

  // Wire app-facing HTTP surfaces — /api/live_siblings/* (sibling
  // discovery + opaque app messaging) and /api/url/* (URL claims) —
  // when an AppAuthTokens map is wired. Without it, apps can't
  // authenticate so the routes would always 401; we just don't mount
  // them. URL claims are now hub-driven via FRAME_REQUEST_TRANSFER —
  // no daemon-side capability store needed (N12d).
  const appAuthTokens = opts.servicePlatform?.appAuthTokens;
  // App backup service. Wired only when we have a place to put backup
  // archives + a way to find an app's source tree (ServicePlatform).
  const { AppBackupService } = await import("./serviceBackup.js");
  const appBackup =
    opts.dataDir && servicePlatformRef.current
      ? new AppBackupService({
          backupDir: `${opts.dataDir}/backups`,
          resolveSource: async ({ creator, slug }) => {
            const ap = servicePlatformRef.current;
            if (!ap) return null;
            const serviceId = ServicePlatform.serviceId(creator, slug);
            const app = ap.byServiceId(serviceId);
            if (!app) return null;
            // Vibe-coded apps live under <dataDir>/data/app-clones/<serviceId>;
            // cross-creator apps under their Forgejo checkout. The runtime
            // doesn't currently track per-app source paths centrally — the
            // common path is the daemon's app-clones dir. Caller may
            // override later when Forgejo discovery lands.
            return `${opts.dataDir}/data/app-clones/${serviceId}`;
          },
          // "Include user data": the same per-app Postgres dump and files
          // archive an app copy sends (appCopy/ops.ts).
          dataExporter: async ({ creator, slug, outDir }) => {
            const app = servicePlatformRef.current?.byServiceId(ServicePlatform.serviceId(creator, slug));
            if (!app) throw new Error(`app ${creator}/${slug} is not installed`);
            const { realAppCopyOps } = await import("./appCopy/ops.js");
            const ops = realAppCopyOps();
            for (const [store, cred] of Object.entries(app.data?.postgres ?? {})) {
              await ops.dumpDatabase(cred, `${outDir}/postgres-${store}.dump`);
            }
            if (app.data?.files) {
              await ops.archiveFiles(app.data.files.volume, `flagship-${app.serviceId}`, `${outDir}/files.tar`);
            }
          },
        })
      : null;

  if (appAuthTokens) {
    const { buildSiblingHttpHandlers } = await import("./sibling/httpHandlers.js");
    const { buildUrlHttpHandlers } = await import("./sibling/urlHttpHandlers.js");
    extras.push(
      buildSiblingHttpHandlers({
        router: siblingRouter,
        appAuthTokens,
        thisSiblingId: opts.serverFqdn,
      }),
    );
    extras.push(
      buildUrlHttpHandlers({
        appAuthTokens,
        urlController,
        thisSiblingId: opts.serverFqdn,
        canonicalFqdnsForApp: (serviceId) => {
          const ap = servicePlatformRef.current;
          if (!ap) return [];
          const app = ap.byServiceId(serviceId);
          if (!app) return [];
          // The pod's wildcard already covers <app>.<server>.<user>; the
          // canonical FQDN we surface is the leftmost-label form so apps
          // can show + reason about their identity URL.
          const host = apOpts?.hostUsername ?? "";
          const label = host
            ? ServicePlatform.urlLabel(host, app.creator, app.slug)
            : app.slug;
          return [`${label}.${opts.serverFqdn}`];
        },
      }),
    );
    // App-to-app messages. Among the owner's own deployments they need no approval; another owner's app
    // is reached at its canonical name, held by one of that owner's boxes (chat/system.ts).
    const { ChatHarness } = await import("./chat/harness.js");
    const { buildChatHttpHandlers } = await import("./chat/http.js");
    const cross = opts.crossOwnerChat;
    const harness = new ChatHarness({
      self: { account: apOpts?.hostUsername ?? "" },
      lead: cross?.lead ?? { generation: () => 1, mayAdmit: () => false },
      admission: null,
      transport: cross?.transport ?? { sendToLead: async () => { throw new Error("cross-owner chat is not connected"); }, sendOnRoute: async () => {} },
      notifier: cross?.notifier ?? { approval: () => {} },
      hostsApp: (app) => servicePlatformRef.current?.byServiceId(`${app.author}--${app.slug}`) !== undefined,
      crossOwner: cross !== undefined,
    });
    chatHarness = harness;
    if (cross) {
      cross.attach(harness, (serviceRef) => {
        const app = servicePlatformRef.current?.byServiceId(serviceRef);
        return app ? { author: app.creator, slug: app.slug } : null;
      });
      // First of the app gates: a frame for an app is the box's, never the app's, and never knocks.
      appGates.unshift(cross.gate);
    }
    extras.push(
      buildChatHttpHandlers({
        harness,
        appAuthTokens,
        identityOf: (serviceId) => {
          const app = servicePlatformRef.current?.byServiceId(serviceId);
          return app ? { author: app.creator, slug: app.slug } : null;
        },
      }),
    );
    console.log(`[runtime] mounted /api/live_siblings/* + /api/url/* + /api/chat/v1/* handlers`);
  }

  return {
    ready: () => Promise.resolve(),
    close: async () => {
      boxCerts.stop();
      stopDirectNames?.();
      stopDirectCerts?.();
      stopCustomDomains?.();
      if (directCertsTimer) clearInterval(directCertsTimer);
      appQuota.stop();
      relayLockdown.stop();
      aliasReconciler?.stop();
      stopEndpointReconciler();
      await tunnel.close();
      lanDiscovery?.close();
      await lan?.close();
      await directListener?.close();
      overlayUdp?.close();
      await overlayForwarder?.close();
      tls.close();
    },
    certManager,
    renewCertificates: () => void boxCerts.tick(),
    chat: chatHarness,
    appRunner,
    appRuntimes,
    dataProvisioner,
    appQuota,
    servicePlatform: servicePlatformRef.current,
    urlController,
    relayLockdown,
    egress,
    appApiKeys,
    appApiKeyStore,
    apiKeyHandOver,
    outboundRelay: {
      outboundAvailable: () => tunnel.outboundAvailable(),
      openOutbound: (host, port) => tunnel.openOutbound(host, port),
    },
    reconnectTunnel: () => tunnel.reconnect(),
    directNames,
    lan,
    overlayUdp,
    siblingRouter,
    appBackup,
    envStore,
    serviceActivity,
    addHandler(h) {
      extras.push(h);
    },
    setTransportAuthority(fn) {
      transportOf = fn;
    },
    addGuard(h) {
      guards.push(h);
    },
    dispatchHttp: (req) => handleHttp(req),
    addAppGate(h) {
      appGates.push(h);
    },
    setAppIdentity(h) {
      appIdentityRef.current = h;
    },
    setDownloadTracker(h) {
      downloadTrackerRef.current = h;
    },
    addUpgradeHandler(h) {
      extraUpgrades.push(h);
    },
    // The service ordered the box's certificates, so the service revokes them when the owner removes the box.
    revokeCurrentCert: async () => {
      throw new Error("[runtime] this box's certificates are revoked by Flagship when the server is removed");
    },
    certStore: store,
  };
}

/**
 * Compose the per-app request handler: try each registered app gate in
 * order (service-access enforcement, knock endpoints); the first non-null
 * response wins, otherwise proxy to the app. The `gates` array is captured
 * by reference so gates registered after startup (index.ts wires them once
 * the access stores exist) apply to subsequent requests.
 *
 * Exported for tests: the live bug this closes (restricted mode not
 * enforced on a real box) was exactly this composition missing from the
 * SNI-routed app path.
 */
export function buildGatedAppHandler(
  gates: ReadonlyArray<AppGate>,
  proxyToApp: (req: HttpRequest) => Promise<HttpResponse>,
  /**
   * The serviceId the SNI-router resolved to select this app container. Passed
   * through to every gate so enforcement keys off the trusted, SNI-selected
   * service — NOT the client `Host` (v1-sec GAP 1). `null` when unknown.
   */
  appServiceRef: string | null = null,
): (req: HttpRequest) => Promise<HttpResponse> {
  return async (req) => (await runAppGates(gates, req, appServiceRef)) ?? proxyToApp(req);
}

/** The first app gate's response, or null when every gate lets the request through. */
export async function runAppGates(
  gates: ReadonlyArray<AppGate>,
  req: HttpRequest,
  appServiceRef: string | null,
): Promise<HttpResponse | null> {
  for (const g of gates) {
    const r = await g(req, appServiceRef);
    if (r) return r;
  }
  return null;
}

/** Whether a request carries an app API key (`fsk_…`) for the proxy to check. */
export function carriesAppApiKey(req: HttpRequest): boolean {
  return apiKeyFromHeaders(req.headers) !== null;
}

/**
 * Revoke the daemon's currently-installed leaf cert (RFC 8555 §7.6). Split
 * out and exported so the theft-response path and tests can drive it with a
 * fake issuer + cert manager. Throws if no live cert is installed.
 *
 * See `DaemonRuntime.revokeCurrentCert` for the re-mint-survivors-BEFORE-
 * revoke ordering the multi-box flow must honour.
 */
export async function revokeCurrentCert(deps: {
  issuer: { revokeCertificate(certPem: string, reason?: number): Promise<void> };
  certManager: { currentCertPem(): string | null };
  reason?: number;
}): Promise<void> {
  const certPem = deps.certManager.currentCertPem();
  if (!certPem) {
    throw new Error("[runtime] revokeCurrentCert: no live cert installed to revoke");
  }
  await deps.issuer.revokeCertificate(certPem, deps.reason ?? 1);
}

async function maybeBuildDataProvisioner(
  envFile: string | undefined,
  appDataHost: string | undefined,
  stack: DataStack | null,
  files: FilesAdmin,
): Promise<DataProvisioner | null> {
  if (!envFile) return null;
  const ready = stack ? { ready: () => stack.ready() } : {};
  const admins = await loadDataAdmins(envFile, appDataHost, true);
  if (admins) return new DataProvisioner({ ...admins, files, ...ready });
  if (!stack?.applies()) return null;
  // A box whose secrets don't exist yet (first boot races init.sh): files
  // folders work at once; Postgres calls fail fast with the stack's reason
  // until it's healthy, then Postgres is attached. No restart needed.
  const provisioner = new DataProvisioner({ files, ...ready });
  stack.onHealthy(async () => {
    const late = await loadDataAdmins(envFile, appDataHost, false);
    if (late) provisioner.attach(late);
  });
  console.warn(`[runtime] data layer not set up yet; it is attached once the data-services stack is healthy`);
  return provisioner;
}

async function loadDataAdmins(
  envFile: string,
  appDataHost: string | undefined,
  quietOnMissing: boolean,
): Promise<Pick<DataProvisionerOptions, "postgres" | "endpoints" | "nameKey" | "pgQuota"> | null> {
  let env: Record<string, string>;
  try {
    env = parseEnvFile(await readFile(envFile, "utf8"));
  } catch (e) {
    if (quietOnMissing) {
      console.warn(`[runtime] data-services env file ${envFile} unreadable: ${(e as Error).message}`);
    }
    return null;
  }
  // DATA_NAME_KEY keys the opaque database and role names (init.sh adds it
  // to an older env file on its next run).
  const required = ["POSTGRES_ADMIN_USER", "POSTGRES_ADMIN_PASSWORD", "DATA_NAME_KEY"];
  for (const k of required) {
    if (!env[k]) {
      console.warn(`[runtime] data-services env missing ${k}; data layer disabled`);
      return null;
    }
  }
  // Admin connections run from the daemon HOST process, so they reach the
  // data services over the host loopback. The per-app credential URLs (the
  // ones injected INTO containers) are a different matter: a container is
  // on the dedicated app bridge, so its `127.0.0.1` is its own namespace —
  // it must reach the host data services via the host-gateway alias.
  const pgUrl = `postgresql://${env.POSTGRES_ADMIN_USER}:${encodeURIComponent(env.POSTGRES_ADMIN_PASSWORD!)}@127.0.0.1:5432/postgres`;
  const appHost = appDataHost ?? "127.0.0.1";
  console.log(`[runtime] data layer wired (postgres admin ready); app data host = ${appHost}`);
  return {
    postgres: new RealPostgresAdmin({ adminUrl: pgUrl }),
    pgQuota: new RealPgQuota({ adminUrl: pgUrl }),
    nameKey: env.DATA_NAME_KEY!,
    endpoints: { postgresHost: appHost },
  };
}

/**
 * Run an app's SQL migration as the app's own role. Its credential URL names
 * the container-side alias of the data host; this runs on the host, which
 * reaches Postgres over loopback.
 */
export async function runAppSql(a: { pgUrl: string; sql: string }): Promise<void> {
  const url = new URL(a.pgUrl);
  url.hostname = "127.0.0.1";
  const { Client } = await import("pg");
  const c = new Client({ connectionString: url.toString(), connectionTimeoutMillis: 5000 });
  // A connection the server drops mid-query rejects that query; the client ALSO emits 'error', which with no listener
  // kills the daemon (gym 14: an app filling its own database crashed the box for every app).
  c.on("error", () => {});
  await c.connect();
  try {
    // The role's 30 s statement timeout (appQuota/pgQuota.ts) is for the app, not its migrations.
    await c.query("SET statement_timeout = 0");
    await c.query("SET idle_in_transaction_session_timeout = 0");
    await c.query("BEGIN");
    try {
      await c.query(a.sql);
      await c.query("COMMIT");
    } catch (e) {
      await c.query("ROLLBACK").catch(() => {});
      throw e;
    }
  } finally {
    await c.end().catch(() => {});
  }
}

/** Parse a flat KEY=VALUE env file. Lines starting with # are comments. */
function parseEnvFile(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const idx = trimmed.indexOf("=");
    if (idx < 0) continue;
    const key = trimmed.slice(0, idx).trim();
    const value = trimmed.slice(idx + 1).trim();
    if (key) out[key] = value;
  }
  return out;
}

interface IssueDeps {
  issuer: { issue(names: string[]): Promise<{ certPem: string; privateKeyPem: string; notAfter: number }> };
  certManager: CertManager;
  store: PersistentAcmeStore | null;
  serverFqdn: string;
  sans: string[];
  onCertIssued?: (cert: CertMaterial, notAfter: number, names: string[]) => void;
}

/**
 * Default in-process ACME retry backoff. A gentle ramp: a quick first
 * retry (the most common cause — DNS-01 not yet propagated, or LE's
 * negative cache — clears in seconds), then progressively longer waits
 * that respect Let's Encrypt's failed-validation rate limits (5 failures
 * per account/hostname/hour on prod) while still recovering within a few
 * minutes once the transient cause clears. The loop clamps to the last
 * entry, so it keeps retrying every 10 minutes indefinitely rather than
 * giving up — a long-lived demo box behind a flaky path eventually wins.
 */
export const DEFAULT_CERT_RETRY_BACKOFF_MS: number[] = [
  15_000, 30_000, 60_000, 120_000, 300_000, 600_000,
];

/**
 * Drive ACME issuance in-process with backoff, WITHOUT blocking startup
 * or exiting the process on failure. Returns immediately with a handle to
 * stop the loop (wired into runtime.close). The first attempt fires on
 * the next tick so the caller's TLS server + tunnel are already serving;
 * each failure backs off per `backoffMs` (clamped to the last entry) and
 * retries. Once an attempt installs a cert the loop stops.
 *
 * This is the antidote to the crash-loop: the old path awaited issuance
 * during startup and `process.exit(1)`'d on any throw, so systemd kept
 * restarting the daemon — guaranteeing it was DOWN exactly when LE tried
 * TLS-ALPN-01 and never giving DNS-01 time to propagate. Keeping the box
 * up across retries lets both challenge types actually complete.
 */
export function startCertRetryLoop(deps: {
  issuer: IssueDeps["issuer"];
  certManager: CertManager;
  store: PersistentAcmeStore | null;
  serverFqdn: string;
  sans: string[];
  onCertIssued?: (cert: CertMaterial, notAfter: number, names: string[]) => void;
  onCertAttemptFailed?: (attempt: number, error: string) => void;
  backoffMs: number[];
  setTimeoutImpl: (cb: () => void, ms: number) => unknown;
}): { stop: () => void } {
  let stopped = false;
  let attempt = 0;

  const run = async (): Promise<void> => {
    if (stopped) return;
    attempt += 1;
    try {
      await issueAndInstall({
        issuer: deps.issuer,
        certManager: deps.certManager,
        store: deps.store,
        serverFqdn: deps.serverFqdn,
        sans: deps.sans,
        onCertIssued: deps.onCertIssued,
      });
      console.log(
        `[runtime] 🔒 cert installed for ${deps.serverFqdn} on attempt ${attempt}`,
      );
      // Success — let the loop fall through (no reschedule).
    } catch (e) {
      if (stopped) return;
      const msg = e instanceof Error ? e.message : String(e);
      try {
        deps.onCertAttemptFailed?.(attempt, msg);
      } catch {
        // observability is best-effort
      }
      // Empty schedule ⇒ single attempt only.
      if (deps.backoffMs.length === 0) {
        console.error(
          `[runtime] cert issuance failed for ${deps.serverFqdn} (attempt ${attempt}); retry disabled: ${msg}`,
        );
        return;
      }
      const idx = Math.min(attempt - 1, deps.backoffMs.length - 1);
      const wait = deps.backoffMs[idx]!;
      console.error(
        `[runtime] cert issuance failed for ${deps.serverFqdn} (attempt ${attempt}); retrying in ${Math.round(wait / 1000)}s: ${msg}`,
      );
      deps.setTimeoutImpl(() => {
        void run();
      }, wait);
    }
  };

  // Kick the first attempt on the next tick so the caller has finished
  // wiring + returning the runtime before issuance starts.
  deps.setTimeoutImpl(() => {
    void run();
  }, 0);

  return {
    stop: () => {
      stopped = true;
    },
  };
}

/** Run the issuer, install the result in CertManager, and persist. */
async function issueAndInstall(deps: IssueDeps): Promise<void> {
  const result = await deps.issuer.issue(deps.sans);
  deps.certManager.install(
    { certPem: result.certPem, privateKeyPem: result.privateKeyPem },
    result.notAfter,
  );
  if (deps.store) {
    await deps.store.saveCert(deps.serverFqdn, {
      certPem: result.certPem,
      privateKeyPem: result.privateKeyPem,
      names: deps.sans,
      notAfter: result.notAfter,
    });
  }
  deps.onCertIssued?.(
    { certPem: result.certPem, privateKeyPem: result.privateKeyPem },
    result.notAfter,
    deps.sans,
  );
}

/**
 * Resolve the ACME account key:
 *   1. Use `explicitPem` if supplied (env var / test injection).
 *   2. Else, if a `store` is configured, load `account.pem` from disk.
 *   3. Else, mint a fresh key, persist it (if a store is configured),
 *      and call `onGenerated` for observability.
 *
 * CRITICAL: when we mint a fresh account key, `store.saveAccountKey()`
 * MUST succeed before we return. A daemon that crashed between mint and
 * first issuance with an unpersisted account key would burn a fresh LE
 * account on every restart loop, ultimately tripping LE's per-IP cap
 * and locking the box out of issuance entirely. We turn the persistence
 * failure into a hard boot error so the operator sees it immediately
 * rather than silently leaking accounts in the background.
 */
export async function resolveAccountKey(deps: {
  explicitPem: string | undefined;
  store: { loadAccountKey(): Promise<string | null>; saveAccountKey(pem: string): Promise<void> } | null;
  createPrivateKey: () => Promise<string>;
  onGenerated?: (pem: string) => void;
  /**
   * #28 seal-to-box: resolve the user's SHARED ACME account key, granted to
   * this box and sealed to its STK (see `unsealGrantedAccountKeyPem`). Returns
   * the PEM, or null when there's no active grant (or `.com` is unreachable —
   * the resolver swallows transient errors and returns null). Tried BEFORE the
   * on-disk key so a grant supersedes a previously self-generated account key
   * (the box adopts the shared key); the granted PEM is then persisted so a
   * later OFFLINE boot still has it. With no grant, behaviour is unchanged.
   */
  resolveGrantedPem?: () => Promise<string | null>;
}): Promise<string> {
  if (deps.explicitPem) return deps.explicitPem;
  if (deps.resolveGrantedPem) {
    let granted: string | null = null;
    try {
      granted = await deps.resolveGrantedPem();
    } catch {
      granted = null; // .com unreachable / unseal failed → fall back to disk
    }
    if (granted) {
      if (deps.store) {
        try {
          await deps.store.saveAccountKey(granted);
        } catch (e) {
          throw new Error(
            `[runtime] failed to persist granted ACME account key — refusing to boot to avoid an inconsistent issuance identity. Underlying error: ${(e as Error).message}`,
            { cause: e },
          );
        }
      }
      return granted;
    }
  }
  if (deps.store) {
    const loaded = await deps.store.loadAccountKey();
    if (loaded) return loaded;
  }
  const fresh = await deps.createPrivateKey();
  if (deps.store) {
    try {
      await deps.store.saveAccountKey(fresh);
    } catch (e) {
      throw new Error(
        `[runtime] failed to persist fresh ACME account key — refusing to boot to avoid burning LE accounts on a restart loop. Underlying error: ${(e as Error).message}`,
        { cause: e },
      );
    }
  }
  deps.onGenerated?.(fresh);
  return fresh;
}

/**
 * System-wide renewal window: renew when ≤30 days remain on the 90-day LE
 * cert (~one issuance per 60 days). A pure constant — no per-box / blob /
 * account-wide setting feeds it. Overridable via `opts.renewalWindowMs` for
 * tests only.
 */
export const DEFAULT_RENEWAL_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * Fleet-desync jitter bound. When a cert first becomes due, each box delays its
 * renewal by a uniform 0..this offset so a fleet that all crossed the 30-day
 * mark together does NOT burst against Let's Encrypt at the same instant. Set
 * well inside the 30-day safety margin so even a maximally-jittered box still
 * renews with ~27 days to spare.
 */
export const RENEWAL_JITTER_BOUND_MS = 3 * 24 * 60 * 60 * 1000;

/**
 * Base unit for exponential failure backoff (with jitter). A failed renewal
 * waits ~BASE * 2^failures + jitter before the next attempt, capped so the
 * box always retries within whatever margin remains before expiry.
 */
export const RENEWAL_BACKOFF_BASE_MS = 6 * 60 * 60 * 1000;

/** Mutable per-cert backoff schedule, owned by the periodic loop. */
export interface RenewalBackoffState {
  failures: number;
  /** Epoch-ms before which the loop must not re-attempt issuance. */
  nextAttemptAt: number;
}

/**
 * Periodic renewal check. Exported so tests can trigger it with a fake issuer
 * + injected clock/RNG without spinning up a real daemon.
 *
 * Jitter: the effective renewal threshold is `renewalWindowMs − jitter`, where
 * `jitter = random() · RENEWAL_JITTER_BOUND_MS`. So a box renews when ≤ ~27..30
 * days remain — desyncing the fleet so it never bursts against LE. `random`/
 * `now` are injectable seams; production passes the real clock + `Math.random`,
 * tests pass deterministic stand-ins (we never call `Math.random` where a test
 * can't pin it).
 *
 * Backoff: on failure the (caller-owned) `backoff` state records an exponential
 * delay WITH jitter, bounded to the remaining pre-expiry margin, so a flaky LE
 * path retries on a desynced schedule across 6-hour ticks rather than hammering
 * every tick — yet always retries while the cert can still be saved. A success
 * resets the schedule.
 */
export async function renewIfNeeded(
  deps: IssueDeps & {
    renewalWindowMs: number;
    now?: () => number;
    random?: () => number;
    backoff?: RenewalBackoffState;
  },
): Promise<{ renewed: boolean; reason?: string; error?: string }> {
  const now = deps.now ?? (() => Date.now());
  const random = deps.random ?? Math.random;
  const t = now();
  const msLeft = deps.certManager.msUntilExpiry(t);

  // Fleet-desync jitter: pull the renewal threshold IN by a per-box random
  // offset so boxes that crossed 30 days together don't fire together.
  const jitterMs = clampUnit(random()) * RENEWAL_JITTER_BOUND_MS;
  const effectiveWindowMs = deps.renewalWindowMs - jitterMs;
  if (msLeft >= effectiveWindowMs) {
    return { renewed: false, reason: "not in renewal window" };
  }

  // Honor any active backoff schedule before re-attempting a failed renewal.
  if (deps.backoff && t < deps.backoff.nextAttemptAt) {
    return { renewed: false, reason: "backing off" };
  }

  const daysLeft = Math.floor(msLeft / 86_400_000);
  console.log(
    `[runtime] cert for ${deps.serverFqdn} has ${daysLeft}d left — renewing`,
  );
  try {
    await issueAndInstall(deps);
    if (deps.backoff) {
      deps.backoff.failures = 0;
      deps.backoff.nextAttemptAt = 0;
    }
    console.log(`[runtime] cert renewed for ${deps.serverFqdn}`);
    return { renewed: true };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (deps.backoff) {
      deps.backoff.failures += 1;
      const wait = renewalBackoffDelayMs(deps.backoff.failures, msLeft, random);
      deps.backoff.nextAttemptAt = t + wait;
      console.error(
        `[runtime] renewal failed for ${deps.serverFqdn}: ${msg} — retrying in ~${Math.round(wait / 3_600_000)}h`,
      );
    } else {
      console.error(`[runtime] renewal failed for ${deps.serverFqdn}: ${msg}`);
    }
    return { renewed: false, error: msg };
  }
}

/** Clamp an injected RNG draw to [0,1) so a misbehaving seam can't push the
 *  jitter outside its bound. */
function clampUnit(r: number): number {
  if (!Number.isFinite(r) || r < 0) return 0;
  return r < 1 ? r : 0.999_999;
}

/**
 * Exponential-backoff-with-jitter delay for a failed renewal: ~BASE·2^(n−1)
 * plus a 0..BASE jitter, hard-capped at half the remaining pre-expiry margin
 * so we ALWAYS get at least one more attempt before the cert dies (and never
 * schedule a retry past expiry). `marginMs` is the ms left on the live cert.
 */
export function renewalBackoffDelayMs(
  failures: number,
  marginMs: number,
  random: () => number = Math.random,
): number {
  const exp = RENEWAL_BACKOFF_BASE_MS * 2 ** Math.max(0, failures - 1);
  const jitter = clampUnit(random()) * RENEWAL_BACKOFF_BASE_MS;
  const cap = Math.max(0, Math.floor(marginMs / 2));
  return Math.max(0, Math.min(exp + jitter, cap));
}


/**
 * Tiny HTTP/1.1 reader on the TLS socket. Real production path will
 * proxy to per-app Forgejo/etc. backends via the AppRunner; for now this
 * is a self-contained handler so the daemon can prove end-to-end without
 * an app in the picture.
 */
interface HandleHttpOptions {
  onDownload?: (req: HttpRequest, cancel: (reason: string) => void) => (() => void) | null;
  /**
   * Optional WebSocket upgrade hook. Invoked when an inbound request
   * is `Upgrade: websocket` for one of the path prefixes the caller
   * recognizes. When the hook returns true the socket is handed off
   * (no further HTTP parsing). When it returns false a 400 is sent.
   */
  onUpgrade?: (args: {
    socket: TLSSocket;
    method: string;
    path: string;
    headers: Record<string, string>;
    headBuffer: Buffer;
  }) => boolean;
}

/** Tests drive the daemon's HTTP/1.1 writer over a plain Duplex. */
export const _handleHttpConnectionForTest = (
  socket: import("node:stream").Duplex,
  handler: (req: HttpRequest) => Promise<HttpResponse>,
  opts?: Pick<HandleHttpOptions, "onDownload">,
): void => handleHttpConnection(socket as unknown as TLSSocket, handler, opts as HandleHttpOptions | undefined);

function handleHttpConnection(
  socket: TLSSocket,
  handler: (req: HttpRequest) => Promise<HttpResponse>,
  upgradeOpts?: HandleHttpOptions,
): void {
  serveControlHttp(socket, handler, upgradeOpts as ControlHttpOptions | undefined);
}

/**
 * Pull the leftmost DNS label out of an SNI hostname *if* it sits
 * under the daemon's serverFqdn. Returns null if the SNI doesn't end
 * with `.<serverFqdn>` (e.g., the server FQDN itself, or a hostname
 * outside our zone).
 *
 *   sni = "game1.alice.flagship.services"
 *   serverFqdn = "alice.flagship.services" → "game1"
 *
 *   sni = "game1-john.alice.flagship.services"
 *   serverFqdn = "alice.flagship.services" → "game1-john"
 *
 *   sni = "alice.flagship.services" (no leftmost) → null
 */
/**
 * Default STK pubkey lookup for inbound sibling-WS handshakes.
 * Fetches `<controlPlaneBaseUrl>/api/server/by-domain/<fqdn>` and
 * extracts identityPubKey/stkPubKey hex.
 */
function defaultPeerStkLookup(opts: DaemonRuntimeOptions): (peerServerId: string) => Promise<Uint8Array | null> {
  const base = (opts.controlPlaneBaseUrl ?? "https://flagshipserver.com").replace(/\/+$/, "");
  return async (peerServerId: string) => {
    try {
      const r = await fetch(`${base}/api/server/by-domain/${encodeURIComponent(peerServerId)}`);
      if (!r.ok) return null;
      const body = (await r.json()) as { stkPubKey?: string; identityPubKey?: string };
      const hex = body.identityPubKey ?? body.stkPubKey;
      if (typeof hex !== "string") return null;
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
      return out;
    } catch {
      return null;
    }
  };
}

/**
 * Snapshot of currently-live sibling serverIds from the router. Used
 * as the gossip getter on outbound + inbound sibling-WS handshakes.
 */
function listLiveSiblings(
  router: import("./sibling/router.js").InMemorySiblingRouter,
): string[] {
  return router.list().map((s) => s.siblingId);
}

/**
 * Where a visitor of `app` under `sni` must go instead, or null to serve it here: a synced app this server isn't the
 * write lead of (`elsewhere`), asked for by its server-specific name (`<app>.<server>.<user>`) or its direct name. The
 * canonical relay name (`<app>.<user>`) and custom domains are routed to the lead, so they are always served.
 */
export function clusterElsewhereAddress(
  sni: string,
  app: Pick<InstalledService, "serviceId" | "urlLabel">,
  serverFqdn: string,
  elsewhere: (serviceId: string) => boolean,
  isDirectName: (sni: string) => boolean,
): string | null {
  if (!elsewhere(app.serviceId)) return null;
  const perServer = leftmostLabel(sni, serverFqdn) !== null;
  if (!perServer && !isDirectName(sni)) return null;
  return canonicalAppAddress(app.urlLabel, serverFqdn);
}

/**
 * The app's canonical address, `https://<label>.<user>.<apex>` (the relay name the write lead serves), for the box's
 * own account. Null when the label or the box's name doesn't fit.
 */
export function canonicalAppAddress(label: string, serverFqdn: string): string | null {
  const zone = userZoneOf(serverFqdn);
  const l = label.toLowerCase();
  if (!zone || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) return null;
  return `https://${l}.${zone}`;
}

/**
 * The cluster page (owner, 2026-12-04): a synced app this server isn't serving now, or a server-specific name with no
 * app here at all (the same page, so the two can't be told apart). HTTP 409, not a redirect: never 421 (browsers
 * retry it on another connection), 503 (it isn't down) or 200 (it isn't the app). The canonical address is in the
 * page and in `Link: <…>; rel="canonical"`. The request's path is kept, encoded by the URL parser.
 */
export function clusterElsewhereResponse(canonical: string, path = "/", lang = "en"): HttpResponse {
  let href = canonical;
  try {
    const p = path.startsWith("/") && !path.startsWith("//") ? path : "/";
    href = new URL(p, canonical).href;
  } catch {
    /* the bare canonical address */
  }
  const esc = (v: string) => v.replace(/[<>"&']/g, (c) => ({ "<": "&lt;", ">": "&gt;", '"': "&quot;", "&": "&amp;", "'": "&#39;" })[c] ?? c);
  const link = `<a href="${esc(href)}">${esc(canonical.replace(/^https:\/\//, ""))}</a>`;
  const html = `<!doctype html>
<html lang="${lang}">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${t(lang, "Not served here · Flagship")}</title>
    <meta name="robots" content="noindex">
    <link rel="canonical" href="${esc(href)}">
    <style>
      :root { --bg:#0a0a0a; --fg:#eee; --muted:#888; --accent:#7ad; }
      body { font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--fg); padding: 4rem 1.5rem; max-width: 640px; margin: 0 auto; line-height: 1.55; }
      a { color: var(--accent); word-break: break-all; }
    </style>
  </head>
  <body>
    <p>${t(lang, "This app runs as a cluster and this server isn't serving it right now. Open it at {0}.", link)}</p>
  </body>
</html>`;
  return {
    status: 409,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      link: `<${href.replace(/[<>\s]/g, encodeURIComponent)}>; rel="canonical"`,
      ...VARY_LANGUAGE,
      ...NO_FRAME_HEADERS,
    },
    body: html,
  };
}

/**
 * For a serverFqdn `<server>.<user>.flagship.services`, return the user
 * zone `<user>.flagship.services`. Returns null if the shape doesn't
 * match. No longer on the cert/claim path (model A′ is box-scoped) —
 * kept as the canonical parser for user-zone (tier-2) name handling.
 */
export function userZoneOf(serverFqdn: string): string | null {
  const apex = apexFromBoxFqdn(serverFqdn);
  if (!apex) return null;
  const lower = serverFqdn.toLowerCase();
  const head = lower.slice(0, -(apex.length + 1));
  const parts = head.split(".");
  if (parts.length < 2) return null;
  const user = parts[parts.length - 1]!;
  if (!/^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$/.test(user) || user.includes("--")) return null;
  return `${user}.${apex}`;
}

/**
 * The data-plane apex this box lives under, derived from its own FQDN.
 * A box FQDN is `<server>.<user>.<apex>`, so the apex is everything after
 * the first two labels — `flagship.services` in prod, `gym.flagship.services`
 * in the test env. Returns null for a malformed FQDN (fewer than 3 labels).
 * This is the single apex source for the tier-2 service-cert handlers so they
 * are NOT hardcoded to the prod apex (which 403'd every tier-2 mint under the
 * gym apex).
 */
export function apexFromBoxFqdn(serverFqdn: string): string | null {
  const parts = serverFqdn.toLowerCase().split(".");
  if (parts.length < 4) return null; // <server>.<user>.<≥2-label apex>
  return parts.slice(2).join(".");
}

/**
 * PER-BOX cert SANs (cert model A′): `[<server>.<user>, *.<server>.<user>]`.
 * The key is box-local and the names are distinct per box, so issuance never
 * hits LE's duplicate-cert limit; the box-scoped wildcard covers every
 * `<label>.<server>.<user>` service/device name. `wantWildcard=false`
 * (e.g. ACME unavailable) yields just the apex.
 */
/**
 * `accountWildcard`: the admin granted this box the account's app names (serverWildcardGrant.ts), so
 * the certificate also names `*.<user>.<apex>` and answers `<app>.<user>` for whichever app the relay
 * routes here. The set stays unique per box (its own `*.<server>.<user>`), so boxes never share it.
 */
export function boxCertSans(serverFqdn: string, wantWildcard: boolean, accountWildcard = false): string[] {
  if (!wantWildcard) return [serverFqdn];
  // With the account's `*.<user>` the box's own name is covered by it, and Let's Encrypt refuses an
  // order that names both ("redundant with a wildcard domain in the same request").
  return accountWildcard ? [`*.${serverFqdn}`, `*.${serverFqdn.split(".").slice(1).join(".")}`] : [serverFqdn, `*.${serverFqdn}`];
}

/**
 * PER-BOX tunnel claim (cert model A′). The box claims its own apex
 * `<server>.<user>` PLUS its own wildcard `*.<server>.<user>` — exactly the
 * name space its cert covers. Tier-2 `<service>.<user>` leader routing is a
 * separate claim.
 */
export function tunnelDomainsFor(serverFqdn: string, wantWildcard: boolean): string[] {
  return wantWildcard ? [serverFqdn, `*.${serverFqdn}`] : [serverFqdn];
}

/** The app a verified direct name (`<slug>--<creator>.<direct apex>`) routes to, when the box holds that name. */
export function directApp(
  sni: string,
  names: Pick<DirectNames, "has"> | null,
  platform: Pick<ServicePlatform, "byServiceId"> | null,
): InstalledService | undefined {
  if (!names || !platform || !names.has(sni)) return undefined;
  const svc = directNameService(sni);
  return svc ? platform.byServiceId(ServicePlatform.serviceId(svc.creator, svc.slug)) : undefined;
}

/** The app a custom domain's `www` name serves (docs/app-sync-and-failover.md §6). */
export function customDomainApp(
  sni: string,
  domains: Pick<CustomDomainServing, "appForSni"> | null,
  platform: Pick<ServicePlatform, "byServiceId"> | null,
): InstalledService | undefined {
  const serviceId = domains?.appForSni(sni);
  return serviceId && platform ? platform.byServiceId(serviceId) : undefined;
}

function leftmostLabel(sni: string, serverFqdn: string): string | null {
  const suffix = `.${serverFqdn.toLowerCase()}`;
  const lower = sni.toLowerCase();
  if (!lower.endsWith(suffix)) return null;
  const head = lower.slice(0, lower.length - suffix.length);
  if (head.length === 0 || head.includes(".")) return null;
  return head;
}

/**
 * The service label of a TIER-2 leader-routed SNI `<svc>.<user>.<apex>` for
 * THIS box's own user zone — i.e. one label short of the box's per-box wildcard
 * (`leftmostLabel` covers `<svc>.<server>.<user>`). The hub routes a tier-2
 * SNI's traffic to whichever box holds the `<svc>.<user>` slot; that box
 * terminates TLS and must serve the same app, so map `<svc>.<userZone>` → `<svc>`
 * for the app lookup. Returns null for anything that isn't exactly
 * `<label>.<this-box's-user-zone>`.
 */
function tier2ServiceLabel(sni: string, serverFqdn: string): string | null {
  const lower = sni.toLowerCase();
  // The box's own FQDN (`<server>.<user>`) is ALSO `<label>.<userZone>`; it is
  // the daemon's own surface, never an app — let leftmostLabel/own-host handle it.
  if (lower === serverFqdn.toLowerCase()) return null;
  const userZone = userZoneOf(serverFqdn);
  if (!userZone) return null;
  const suffix = `.${userZone.toLowerCase()}`;
  if (!lower.endsWith(suffix)) return null;
  const head = lower.slice(0, lower.length - suffix.length);
  if (head.length === 0 || head.includes(".")) return null;
  return head;
}

function statusText(s: number): string {
  if (s === 200) return "OK";
  if (s === 201) return "Created";
  if (s === 204) return "No Content";
  if (s === 206) return "Partial Content";
  if (s === 301) return "Moved Permanently";
  if (s === 302) return "Found";
  if (s === 304) return "Not Modified";
  if (s === 400) return "Bad Request";
  if (s === 401) return "Unauthorized";
  if (s === 403) return "Forbidden";
  if (s === 404) return "Not Found";
  if (s === 405) return "Method Not Allowed";
  if (s === 409) return "Conflict";
  if (s === 412) return "Precondition Failed";
  if (s === 416) return "Range Not Satisfiable";
  if (s === 500) return "Internal Server Error";
  if (s === 502) return "Bad Gateway";
  if (s === 503) return "Service Unavailable";
  return "OK";
}
