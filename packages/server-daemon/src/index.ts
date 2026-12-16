import { RetiredAccessOrders } from "./accessRetired.js";
import { buildInviteRevokeRelay } from "./inviteRevokeRelay.js";
import { languageFor } from "./i18n/index.js";
import { existsSync, readFileSync } from "node:fs";
import { setDockerRepairedHook } from "./dockerHealth.js";
import { readdir, readFile, rename, rm, stat, statfs } from "node:fs/promises";
import { onCorruptState, onNoSpace, withFileLock, writeFileDurable } from "./durableFile.js";
import { basename, join } from "node:path";
import { buildModelRedactor } from "./llm/modelPrivacy.js";
import { hostname as osHostname } from "node:os";
import { fileURLToPath } from "node:url";
import { X509Certificate } from "node:crypto";
import {
  swkCommitHex,
  appRankCanonicalBytes,
  derivePeerBackupKey,
  BOX_RELEASE,
  composeServiceId,
  deriveUrlFragment,
  ed,
  signServerRevokeBySelf,
  verifyRootEntitlement,
  verifyArchiveDownloadApproval,
  verifyBackupPolicy,
  verifyOfflineSecrets,
  verifyServerShareGrant,
  verifyRolloverAttestation,
  verifyServerShareRevoke,
  verifyAppListScope,
  verifyCaSignedAppSyncCrown,
  type Keypair,
  type ServerRevokeBySelf,
  type ServerShareRevoke,
  strictInForce,
  type PqSessionIdentity,
  parseDiskRekeyKeyPlain,
} from "@flagship/protocol";
import { InMemoryAlertInbox } from "./alertInbox.js";
import {
  buildAlertInboxHandlers,
} from "./alertInboxHttp.js";
import { buildSignedCertStatus, startDaemonStatusHeartbeat, type DaemonStatusHeartbeat } from "./daemonStatusHeartbeat.js";
import { Doorbell, type DoorbellLane } from "./doorbell.js";
import { buildSignedLanHint, hostAddresses, lanPortFromEnv, leafCertSha256 } from "./lanDirect.js";
import { buildSignedLanHintV2, DirectAccessController } from "./directAccess.js";
import { StrangerDirectController } from "./transport/strangerDirect.js";
import { fetchUdpEchoEndpoints, pinnedOverlayBinary } from "./transport/overlayUdp.js";
import { buildRescue } from "./rescue/rescue.js";
import { CredentialFirstSeen } from "./rescue/firstSeen.js";
import { exportNotice } from "./rescue/exportNotice.js";
import { DeviceRevocations, type SignedRevocation } from "./deviceRevocations.js";
import { makeRelayTrustExceptionResolver } from "./relayTrustExceptions.js";
import { sendPushRelay, sendRelayTrustAlert } from "./relaySos.js";
import { buildOwnerWake } from "./ownerWake.js";
import type { RelayLockdownController } from "./relayLockdown.js";
import { BackupLoop } from "./backupLoop.js";
import { RepairScheduler } from "./peerBackup/repairScheduler.js";
import { RepairStatsAccumulator } from "./peerBackup/repairStatsAccumulator.js";
import { FileShardRegistry } from "./peerBackup/fileShardRegistry.js";
import { FileShardBytesStore } from "./peerBackup/fileShardStore.js";
import {
  FileManifestStore,
  uploadBackupManifest,
  type BackupManifest,
} from "./peerBackup/manifest.js";
import {
  buildComStkResolver,
  buildHttpShardPusher,
  buildLivePeerProvider,
} from "./peerBackup/shipper.js";
import { quiesceDataServices, walkDataDir } from "./dataDirWalker.js";
import {
  dumpDataVolumes,
  isDumpSubtree,
  isRawDataMount,
  loadDataServicesCreds,
  realVolumeDumpRunner,
  reloadDataVolumes,
  type DedicatedDumpSource,
} from "./volumeDump.js";
import {
  buildMigrationPoller,
  fileMigrationMarkerStore,
  pollMigrationAwareHandoffConfirm,
} from "./migrationConsumer.js";
import {
  buildPbFramesRuntimeHandler,
  type PbFramesHandlerOptions,
} from "./peerBackup/httpPeerLink.js";
import { InMemoryCompanionTicketStore } from "./companion/companionTicketStore.js";
import { InMemoryCompanionWriteRequestStore } from "./companion/companionWriteRequestStore.js";
import { bootstrapBrowserBundle, type BrowserBundle } from "./browser/bootstrap.js";
import { buildBrowserProtected, type BrowserProtected } from "./browser/protectedTargets.js";
import { buildCloneApp } from "./cloneService.js";
import { loadConfig, parseConfig, type ServerConfig } from "./config.js";
import {
  BootUnlockModeSuppressor,
  SystemctlPowerRunner,
  executeLockAndPower,
  type AutoUnlockSuppressor,
  type BootSuspender,
  type HostPowerRunner,
} from "./hostPower.js";
import { executePowerCommand } from "./powerCommand.js";
import { ServingStore } from "./servingStore.js";
import { buildRelayMeshBox } from "./tunnel/relayMeshWiring.js";
import { ServingLockController } from "./servingLock.js";
import { BootSuspensionClient, bootBaseFromControl } from "./bootSuspensionClient.js";
import { buildFrontPageHttp, frontPageExecutor, FrontPageStore } from "./frontPage.js";
import { appApiKeyCreateExecutor, appApiKeyRevokeExecutor } from "./appApiKeys.js";
import { appAccessListExecutor, appEgressExecutor } from "./egress/approvals.js";
import { chatApprovalExecutor } from "./chat/approvalCommands.js";
import { appEnvExecutor, appInstallExecutor, appUninstallExecutor } from "./appCommands.js";
import { buildJournalHttp, journalReadExecutor, JournalctlReader } from "./journalHttp.js";
import { buildLegacyClientRoutes } from "./legacyClientRoutes.js";
import {
  buildAccessEnforcementHandler,
  buildRevocationPoller,
  buildServiceAccessHttp,
  ServiceAccessStore,
  ServiceSessionStore,
} from "./serviceAccess.js";
import { buildServiceAccessWeb, KNOCK_HOLDER_COOKIE } from "./serviceAccessWeb.js";
import { SESSION_COOKIE } from "./serviceAccess.js";
import { ServerWildcardGrantStore, buildServerWildcardGrantHttp } from "./serverWildcardGrant.js";
import { FileAppAuthTokens } from "./serviceAuthToken.js";
import { enrollmentDeviceInfo, forgetEnrollmentSecret, showServerCode } from "./enrollment.js";
import { buildGenerationGate, originGeneration } from "./appGeneration.js";
import { ImportProvenanceStore } from "./buildmodes/appProvenance.js";
import { ReleaseCatalogGate } from "./releaseCatalogGate.js";
import { UpdateReceiptReporter, buildUpdateReportsHttp, loadRolloutSalt } from "./canary/updateReceipts.js";
import { TrustedRootStore, refreshReleaseCatalog } from "./releaseCatalogFeed.js";
import { buildInvitePage } from "./invitePage.js";
import { buildMemberRolesHttp, buildRankEntryApplier, rankCommandExecutor } from "./memberRoles.js";
import { buildAppSessionResolver } from "./appMemberSession.js";
import { matchesPublicRoute } from "./serviceProxy.js";
import { buildDaemonHttp, type DaemonContext } from "./httpApi.js";
import {
  buildIdentityRotateHandlers,
  defaultPendingIdentityPath,
} from "./identityRotateHttp.js";
import { AppMembership } from "./membership.js";
import { KeyCustodian, type SwkOps } from "./keyCustodian.js";
import { KEYD_CEREMONY_TOKEN_PATH, KeydCustodian, type DeliveryProof } from "./keydCustodian.js";
import { writeKeydCaKeys } from "./keydCaKeys.js";
import { KEYD_STATE_DIR, KeydClient } from "@flagship/keyd";
import { keydTlsKeyd } from "./keydAsync.js";
import type { OpaqueTlsOptions } from "./runtime.js";
import { installKeyd, installTlsd } from "./keydInstall.js";
import { bootArchV2, privilegedHelperFor, rustPathHealthy } from "./archV2Boot.js";
import { autoCutover, buildOwnershipHttp, loadOwnership, readCutoverFacts, saveOwnership } from "./rustStack/ownership.js";
import { CORE_SOCKET, coreOwnership } from "./rustStack/coreOwnership.js";
import { decisionStats } from "./rustProxyDecide.js";
import { inspectNetwork } from "./egress/networks.js";
import { refreshBootChainAsRoot, type BootChainOutcome } from "./bootChainRefresh.js";
import {
  ArchV2Switcher,
  applySwitchAsRoot,
  buildArchV2SwitchHttp,
  diskAt,
  ownerSwitchAuthorizer,
  realSwitchFiles,
  settleSwitchAsRoot,
  type RootSwitchDeps,
} from "./archV2Switch.js";
import { rootTrialProbes } from "./archV2SwitchProbes.js";
import { activeEngine, loadArchV2Config } from "./engine/engine.js";
import { installGpudAsRoot, installGpudFromRelease, startAccelerators, startGpuApprovals } from "./gpu/wire.js";
import { gpuApprovals } from "./gpu/approvals.js";
import { localInferenceFor, startLocalAi } from "./localAi/wire.js";
import { denyCompanionWrite } from "./screens/companion.js";
import type { LocalAi } from "./localAi/index.js";
import { BROKER_V1_SOCKET } from "./rustStack/units.js";
import { readRustComponentStatuses } from "./rustStack/componentStatus.js";

/** Either custodian: the keys in this process, or in flagship-keyd. */
import { CompanionDelegations } from "./authority/companionDelegations.js";
import { reportCaLease } from "./caExpiryWatch.js";
import { buildMigrationSnapshots } from "./migrationSnapshots.js";
import { RestoredAccessDrafts } from "./restoredAccessDrafts.js";
import { buildTrackWork } from "./authority/sessionWork.js";
import { AuthClock, AuthTimeSource, AuthorityHub, FreshnessLeases, GrantIndex, LocalCheckpoints, OperationLedger, TokenFamily } from "./authority/index.js";
type KeyCustodianLike = KeyCustodian | KeydCustodian;

const SWK_RETIRED_PATH = "/var/flagship/swk-retired.hex";
const CGK_HEX_PATH = "/var/flagship/cgk.hex";

/** How long the pairing lane stays open after an account-key change ended every session. */
const PAIRING_REOPEN_MS = 7 * 24 * 60 * 60_000;
function pairingReopenPath(dataDir: string): string {
  return join(dataDir, "pairing-reopen.json");
}
function pairingReopened(dataDir: string): boolean {
  try {
    const v = JSON.parse(readFileSync(pairingReopenPath(dataDir), "utf8")) as { until?: unknown };
    return typeof v.until === "number" && Date.now() < v.until;
  } catch {
    return false;
  }
}

/** The SWKs an account-key change replaced (in-process boxes), oldest first; empty when none or unreadable. */
async function readRetiredSwks(path: string): Promise<Uint8Array[]> {
  const t = (await tryReadFile(path))?.trim() ?? "";
  if (!/^(?:[0-9a-f]{64})+$/.test(t)) return [];
  const out: Uint8Array[] = [];
  for (let i = 0; i < t.length; i += 64) out.push(hexToBytes(t.slice(i, i + 64)));
  return out;
}
import { IdentityInjector } from "./identityInjector.js";
import {
  defaultPairedSessionPath,
  FilePairedSessionStore,
} from "./pairedSessionStore.js";
import { reissueStableIds } from "./postRecovery/stableIdReissuer.js";
import {
  defaultJournalPath,
  FileJournalStore,
  startJournalPruner,
} from "./postRecovery/fileJournalStore.js";
import { buildRunMigration } from "./runMigration.js";
import { sandboxedRunSql } from "./migrationSandbox.js";
import { PublisherPins } from "./publisherPins.js";
import { ManagementReserve } from "./managementReserve.js";
import { freeBytesAt } from "./serverArchive/service.js";
import { SecuritySliver } from "./securitySliver.js";
import { applySliverPlan, offlineReplicaSliverPlan } from "./sliverFeeds.js";
import { realCommandRunner as realCommandRunnerStatic, type CommandRunner } from "./serviceRunner.js";
import { buildScreensHttp } from "./screens/screensHttp.js";
import { buildAppBackupHttpHandlers } from "./serviceBackupHttp.js";
import { buildAppRuntimeHttp } from "./appRuntimeHttp.js";
import { RuntimeRouter } from "./appRuntimes.js";
import { ownerOnlyGate } from "./ownerOnlyGate.js";
import { buildAppStatusReader } from "./appStatus.js";
import { collectServerMetrics } from "./screens/serverMetrics.js";
import { buildActivityResolver } from "./serviceActivity.js";
import { buildScreensUpgradeHandler } from "./screens/screensWs.js";
import { ScreensEventBus } from "./screens/screensEvents.js";
import { buildBrowserGrantAlerts } from "./browser/grantAlerts.js";
import { UpgradeTicketStore } from "./screens/upgradeTickets.js";
import { AccessAlertSetting } from "./egress/accessAlertSetting.js";
import { readServiceSource } from "./llm/serviceSource.js";
import type { EditableService } from "./buildmodes/buildOrchestrator.js";
import { VibeCodeSessionRegistry, fileVibeCodeSessionStore, type VibeCodeSession } from "./llm/vibeCodeSession.js";
import { buildVibeCodeHttpHandlers } from "./llm/vibeCodeHttp.js";
import { buildDeploySession, buildStagedChatDeploy } from "./llm/deploySession.js";
import { LlmHarness, type LlmCredential } from "./llmHarness.js";
import { ModelCatalog } from "./llm/modelCatalog.js";
import type { ChatRequest } from "@flagship/llm-providers";
import { FileBuildCredentialStore } from "./llm/buildCredentialStore.js";
import {
  buildVibeCodeStartStreaming,
  buildVibeCodeResumeStreaming,
  defaultModelsFromEnv,
  modelForProvider,
} from "./llm/vibeCodeStartStreaming.js";
import { FileBuildJournal } from "./buildmodes/buildJournal.js";
import { FileMcpKeyStore } from "./buildmodes/mcpKeyStore.js";
import { GitImporter } from "./buildmodes/gitImport.js";
import { httpAdapterIndex } from "./buildmodes/adapterIndex.js";
import { FileAdapterOrigins } from "./buildmodes/adapterOrigins.js";
import { combineNameHolders, type NameHolders } from "./llm/serviceName.js";
import { buildAppImage, buildArtifactPipeline } from "./buildmodes/deployArtifact.js";
import type { MarketplaceBoxDeps } from "./marketplace/routes.js";
import { StagingRunner } from "./buildmodes/staging.js";
import type { AgentRunner } from "./buildmodes/buildAgent.js";
import { BuildOrchestrator } from "./buildmodes/buildOrchestrator.js";
import { AdaptConsentGate } from "./buildmodes/adaptConsent.js";
import { fileBuildStore } from "./buildmodes/buildStore.js";
import { buildBuildModesHttpHandlers } from "./buildmodes/buildModesHttp.js";
import { ForgejoAppAdmin } from "./forgejoServiceAdmin.js";
import type { ServicePlatform } from "./servicePlatform.js";
import {
  carriesAppApiKey,
  runAppSql,
  startDaemonRuntime,
  type DaemonRuntime,
  type HttpRequest,
  type HttpResponse,
} from "./runtime.js";
import {
  buildAppDistribution,
  FileSubscriberRegistry,
} from "./subscriberRegistry.js";
import type { LeEnvironment } from "./acme/letsEncryptIssuer.js";
import type { OrderExecutor } from "./orders.js";
import type { PhonePipe } from "./browser/phonePipe.js";
import {
  FileAppPullStateStore,
  UpdateClient,
} from "./updateClient.js";
import { buildLineageResolverAdapter } from "./updatePack/lineageResolverAdapter.js";
import { UpdateScheduler } from "./updateScheduler.js";
import { UpdateServer } from "./updateServer.js";
import {
  defaultEndpointsCachePath,
  hubPortOf,
  resolveServicesEndpoints,
} from "./servicesEndpoints.js";
import {
  bundleFitsBox,
  defaultEntitlementBundlePath,
  loadEntitlementBundle,
} from "./entitlementBundleStore.js";
import { claimEntitlementDeposit, fetchEntitlementViaRelay } from "./entitlementRelay.js";
import { authorizeSensitiveOrder, setAdminGrantSource } from "./adminAuthorityLocal.js";
import { appSqlRunner } from "./dataLayer/appSql.js";
import { DbWriteHandOver, appDbWriteExecutor, buildOwnerDbHttp } from "./dataLayer/ownerDb.js";
import { DbWriteLedger } from "./dataLayer/useOnceLedger.js";
import { ActivityLog, defaultActivityLogPath } from "./shares/activityLog.js";
import { quotaNotices } from "./appQuota/notices.js";
import { readRetailImage, type RetailImage } from "./retailClaim/wipe.js";
import { RETAIL_STATE_DIR, freshKeydIdentity, retailLifecycle, retailPaths, startRetailClaim, ensureRetailHostConfig } from "./retailClaim/daemon.js";

const KEYD_SOCKET_DEFAULT = "/run/flagship-keyd/keyd.sock";
import { retailNotices } from "./retailClaim/notices.js";
import { retailBootMode } from "./retailClaim/firstBoot.js";
import { BoxReleaseConsumer } from "./retailClaim/releaseOrder.js";
import { withQuotaUsage } from "./appQuota/usage.js";
import { ShareStore, defaultShareStorePath, memberKey } from "./shares/shareStore.js";
import { journalRolloversAttested, readCaChain } from "./shares/memberRollover.js";
import { checkShareAcceptAdmin } from "./shares/acceptAdmin.js";
import { CoManagerCap, type CoManagerCapSource } from "./shares/coManagerCap.js";
import { BOOT_CA_TRUST_FILE, bootCaTrustBundle, caHolderBindingsFromFolder, caTrustChainFromFolder } from "./releaseVerifier.js";
import { RightsCheck } from "./rightsCheck.js";
import { HELD_REASON, heldAtBoot } from "./appSync/bootHold.js";
import { ShareInviteStore, buildShareInvites, defaultShareInviteStorePath } from "./shares/shareInvites.js";
import {
  ShareSessionStore,
  buildShares,
  defaultShareSessionPath,
  startShareEndsPoller,
} from "./shares/sharesHttp.js";
import { brokerFilesActive, ensureDocker, realAppCopyOps } from "./appCopy/ops.js";
import { keydCallerFor, keydCustody, type ArchiveKeyCustody } from "./serverArchive/archiveKeys.js";
import { backupRecipientsFromHead } from "./serverArchive/backupRecipients.js";
import { RestoreAuthorizations } from "./serverArchive/restoreAuth.js";
import { buildAppCopySource } from "./appCopy/source.js";
import { AppCopyStore } from "./appCopy/store.js";
import { buildAppCopyTarget } from "./appCopy/target.js";
import { strictAwareLanFetch, type SiblingFetchRef } from "./appCopy/lanFetch.js";
import { buildServerArchiveService } from "./serverArchive/service.js";
import { buildRestoreMergeService, restoringPage } from "./serverArchive/merge/service.js";
import { SAVED_DATA_FILE, SavedBackups } from "./serverArchive/saved.js";
import { legacyOrigin } from "./appLineage.js";
import { authorizeRestoreOrder } from "./serverArchive/merge/authorize.js";
import { parseServiceId as parseServiceIdForMerge, TAG_RESCUE_HISTORY, verifyCredentialSignature } from "@flagship/protocol";
import { orgNewestRingFor, type OrgKeyRings } from "@flagship/protocol";
import { verifyNameChange, type NameChange } from "@flagship/protocol";
import { buildRestoreWait, type RestoreWait } from "./serverArchive/restoreWait.js";
import { buildMigratePause, movingPage, type MigratePause } from "./serverArchive/migratePause.js";
import { BackupPolicyStore } from "./backupPolicy/policy.js";
import { BackupCap } from "./backupPolicy/cap.js";
import { PeerBackupEngine } from "./peerNet/engine.js";
import { buildBackupPolicyHttp } from "./backupPolicy/http.js";
import { buildClusterHolder } from "./clusterBackup/holder.js";
import { buildClusterSource } from "./clusterBackup/source.js";
import { buildClusterBackupHttp } from "./clusterBackup/http.js";
import { buildVaultClient } from "./vault/vaultClient.js";
import { measureAppArchiveBytes } from "./serverArchive/build.js";
import {
  executeSelfDeleteCommand,
  fileMarkerStore,
  realWipeContent,
} from "./selfDeleteConsumer.js";
import {
  executeDecommissionCommand,
  resumeDecommissionAtStart,
  type DecommissionOptions,
  fileMarkerStore as decommissionMarkerStore,
  pollReplacementRestored,
} from "./decommissionConsumer.js";
import {
  buildRehomePoller,
  readRehomeMarker,
  reconcileAdminRootPinOnRehome,
  rehomeAdminRootOverride,
} from "./transferRehomeConsumer.js";
import {
  DebugAccessController,
  buildDebugSystem,
  debugGrantFromInstallBlob,
  privdDebugSystem,
  realDebugCommandRunner,
} from "./debugAccessGate.js";
import { installPrivd, noteSandboxDisabled } from "./privdInstall.js";
import { runSetupStep, runsUnprivileged } from "./privileged.js";
import {
  buildSwkDepositPoller,
  fileSwkMarkerStore,
} from "./swkDepositConsumer.js";
import {
  buildCgkDepositPoller,
  fileCgkMarkerStore,
} from "./cgkDepositConsumer.js";
import {
  AdminRootPinLostError,
  buildAdminRootRotationPoller,
  fileAdminRootPinStore,
  recoverLostAdminRootPin,
  resolvePinnedAdminRoot,
  type RotationPq,
} from "./adminRootRotationConsumer.js";
import { currentOrgPin, startOrgAuthoritySync } from "./orgAuthorityPin.js";
import { OrgPlanCheck, setCurrentOrgPlan } from "./orgPlanCheck.js";
import { adoptOrgKeys, announceOrgBoxKem, fetchOrgRings, cgkRingsBetween, orgBoxKemSeed, orgBoxRotationDone, postOrgBoxLogHead, readOrgCgk, verifyOwnOrgRecipe, verifyServedRings } from "./orgBoxKeys.js";
import { ConnectorRuntime } from "./directory/connector.js";
import { startDirectoryConnectors } from "./directory/wiring.js";
import { buildServerOrderHolder, type ServerOrderHolder } from "./serverOrderHolder.js";
import { setUpOutboundProxy, type OutboundProxyRuntime } from "./outboundProxy/index.js";
import { communityRelaySeed } from "./outboundProxy/lane.js";
import {
  readAuthCodeBirthDate,
  wireGossip,
  resolveCgk,
  gossipCryptoFromOps,
  buildCertPrewarm,
  apexFromBoxFqdn,
  buildLeadsHttpHandler,
  type LeadsSnapshot,
} from "./gossip/index.js";
import type { GossipLoop } from "./gossip/gossipLoop.js";
import {
  addEmbeddedPairing,
  buildPairingDepositPoller,
  filePairingMarkerStore,
} from "./pairingDepositConsumer.js";
import { assertNodeFloor } from "./nodeFloor.js";
import { centralAuthorization } from "./centralAuthorization.js";
import { buildArtifactSwapper, readInstalledReleaseSync } from "./artifactUpdate.js";
import { buildArtifactCatalog } from "./artifactCatalog.js";
import {
  buildCurrentCommitProvider,
  applyEndorsedUpdate,
  updateApplyInProgress,
  executeUpdateCommand,
  filePendingVerifyStore,
  fileUsedNonceStore,
  realUpdateCommandRunner,
} from "./updateConsumer.js";
import {
  buildUpdateHealthSignal,
  runUpdateBootGate,
  type UpdateBootGateOutcome,
  type UpdateHealthSignal,
} from "./updateHealthGate.js";
import { RuntimeVerification } from "./runtimeVerification.js";
import { fileUpdateOutcomeStore, onUpdateOutcome, updateOutcomeActivity } from "./updateOutcome.js";
import { buildReleaseCatalog } from "./updateReleases.js";
import { runFirstBootUpdate } from "./firstBootUpdate.js";
import { installHealthReporter } from "./healthReporter.js";
import { ensureBootKeyBinding, hasBootKey, rebindBootKey, syncOwnerKeyFile, syncServerDomainFile } from "./bootKeyFiles.js";
import { bootPqPaths, ensureBootPqMaterial, syncBootUnlockFiles } from "./bootPq.js";
import { ensureBoxKemBinding, ensureStkPqBinding } from "./pqKeyBinding.js";
import { installUpdateGuard } from "./updateGuard.js";
import { daemonRestarts as restarts } from "./restartCoordinator.js";
import { buildRenameWatcher } from "./accountRenameRehome.js";
import { RenamedMembers, renamedMembersRef } from "./renamedMembers.js";
import { accountGoneGate } from "./accountGone.js";
import {
  AccountKeyEpochGate,
  buildAccountKeyRotationPoller,
  defaultAccountKeyPinPath,
  fileAccountKeyPinStore,
  resolvePinnedAccountKeys,
} from "./accountKeyRotationConsumer.js";
import { buildServerRekeyPoller, inProcessRekeyApplier, withDiskRekey } from "./serverRekeyConsumer.js";
import { changeDiskKeyslot, defaultDiskRekeyJournalPath, depositSealedDiskKey, diskBackupTarget, hostDiskKeyslotRunner, rootIsEncrypted } from "./diskRekey.js";
import { UmkMigrationDriver, defaultUmkMigrationJournalPath, executeUmkMigrationOp } from "./umkMigration.js";
import { installHostComponents } from "./hostComponents.js";
import { buildMaintainersReleaseGate } from "./selfUpdateReleaseGate.js";
import type { EntitlementBundle } from "./tunnel/tunnelClient.js";
import { providerRelay } from "./tunnel/relayFetch.js";
import { AccessPrincipals, AccountDeviceBook } from "./accessPrincipals.js";
import { accessAuthorityMode, accessAuthorityStatus, buildAccessAuthority } from "./accessAuthority.js";
import { AccessWrites, type AccessAnchors } from "./accessWrites.js";
import { AssurancePolicySync, ScopedPolicies } from "./assurancePolicySync.js";
import { pqAuthority, setPqAuthority, withTransportAuthority } from "./pqAuthority.js";
import { extractPairedSessionToken } from "./pairedSessionStore.js";

/** What a hybrid admin-root rotation hop is checked against, once the policy is wired. */
function rotationPq(): RotationPq | null {
  const a = pqAuthority();
  return a ? { policy: a.policy(), bindingFor: (pub) => a.bindingFor(pub), now: trustedNow() } : null;
}
import { PqChannelServer, SiblingPqPins, pqSessionFetch, pqStrictGuard, siblingChainRefusal } from "./pqChannel.js";
import { AccessJournal, type AccessEntry, type AccessOrderEntry } from "./accessJournal.js";
import { accessSyncKeyFromOps, buildAccessSync, type AccessPeers, type AccessSync } from "./accessSync.js";
import { buildPodsPeers, peerSiblings, type PodsPeers } from "./accessPeers.js";
import { BoxReadToken, ownDepositFetch } from "./boxReadToken.js";
import { startAuthState, type RunningAuthState } from "./authState/wiring.js";
import { BoxCommandRouter, CommandEffectError, serverIdForDomain, type OwnServerKeys } from "./commandRoute.js";
import { bootShareCustody, provisionStagedDisk, rewrapForKeyslot } from "./authState/bootShare.js";
import { tpmAvailable } from "./bootPqTpm.js";
import { OrgReadToken } from "./orgReadToken.js";
import { TrustedClock, setTrustedClock, trustedNow, writeBootCaTrust } from "./trustedClock.js";
import { warnIfSharedApplianceDiskKey } from "./applianceDiskKey.js";
import { AccessScopes, PlanCheck, signedListPlan, type ProState } from "./accessScope.js";
import { buildListScopeHttp } from "./accessScopeHttp.js";

/**
 * The `.com` doorbell (doorbell.ts): created once the box knows its account and
 * server, then handed to every poller as its `fetchImpl` so a poll the heartbeat
 * reply says is empty never leaves the box.
 */
const doorbellRef: { current: Doorbell | null } = { current: null };
/** The running auth-state holder (wireOwnerHandlers), for code wired before it starts (the disk re-key, Q01 P23). */
const authStateRef: { current: RunningAuthState | null } = { current: null };
/** When this box first saw each credential (rescue's 24-hour cooling of a newly enrolled admin). */
const rescueFirstSeenRef: { current: CredentialFirstSeen | null } = { current: null };
/** Set once the box's keys are loaded; until then no entry in the state is recognised as this box. */
const ownStkRef: { current: OwnServerKeys | null } = { current: null };
/** The `server.restore` commands the box gate has verified, waiting for their key envelopes (Q01 P24). */
const restoreAuthorizations = new RestoreAuthorizations();
/** This server's UMK migration driver (umkMigration.ts), when keyd holds the disk passphrase. */
const umkMigrationRef: { current: UmkMigrationDriver | null } = { current: null };
/** The one box command gate of this process and its executors (commandRoute.ts, q01-plan-v2 P29). */
const commandRouterRef: { current: BoxCommandRouter | null } = { current: null };
/** The rows of an `app.db-write` run, held for the request that sent it (dataLayer/ownerDb.ts). */
const dbWriteHandOver = new DbWriteHandOver();
/** Polls `.com`'s command lane now (after a doorbell ring or an adopted state). */
const commandLanePollRef: { current: (() => void) | null } = { current: null };
/** Cluster backup reads the account's servers and its plan from these (set once each is up). */
const clusterPeersRef: { current: PodsPeers | null } = { current: null };
/** The signed feature rights of this box's account or org (rightsCheck.ts), once fetched. */
const featureRightsRef: { current: RightsCheck | null } = { current: null };
/** Live app sync (appSync/service.ts), once built. */
const appSyncRef: { current: import("./appSync/service.js").AppSyncService | null } = { current: null };
/** The owner's connector choices under strict (pqChannel wiring sets it once the policy is replayed). */
const connectorGateRef: { current: ((connectorId: string) => string | null) | null } = { current: null };
/**
 * Whether a sibling's gossip frame may be counted, set once the owner's assurance policy is
 * loaded (wireOwnerHandlers): while strict, only servers the account's hybrid-signed order lists.
 */
const siblingAdmitRef: { current: ((stkHex: string) => string | null) | null } = { current: null };
/** Account master-key rotation: the epoch this box verified, and whether it holds the account key back. */
const accountKeyGate = new AccountKeyEpochGate();
/** The recipe's admin root (the seed the account-key lane is placed from), set at boot. */
const accountKeySeedRef: { adminRootSeedHex: string | null } = { adminRootSeedHex: null };
const bellFetch = (): { fetchImpl?: typeof fetch } =>
  doorbellRef.current ? { fetchImpl: doorbellRef.current.fetch } : {};
/** Poll a consumer the moment its lane starts to ring. */
const onRing = (lane: DoorbellLane | "aliases" | "rotations" | "grants" | "keyRotations", poll: () => Promise<unknown>): void =>
  doorbellRef.current?.onRing(lane, () => void poll().catch(() => {}));



/**
 * Volume-aware backup pre-step: write CONSISTENT dumps of the data the box
 * keeps for apps (Postgres and Forgejo, bind mounts under
 * `<dataRoot>/{postgres,forgejo}`, and each app's files volume) into the
 * reserved `_dumps/` subtree BEFORE the walker runs, so the walker ships those
 * dumps instead of descending into the live mounts and shipping torn PGDATA or
 * oversize packfiles. Best-effort: without the data-services creds only the
 * files volumes are dumped. Returns the walk options that skip the raw mounts
 * and raise the whole-file cap for the (legitimately large) dumps.
 */
async function dumpVolumesBeforeWalk(
  dataRoot: string,
  onLog: (m: string) => void,
  dedicated: DedicatedDumpSource | null,
): Promise<{ exclude: (rel: string) => boolean; raiseCapFor: (rel: string) => boolean }> {
  const envFile = process.env.FLAGSHIP_DATA_SERVICES_ENV ?? "/var/flagship/data-services.env";
  const creds = await loadDataServicesCreds(envFile);
  if (!creds) onLog(`[volume-dump] no data-services creds at ${envFile}; dumping files folders only`);
  try {
    const report = await dumpDataVolumes({ dataRoot, runner: realVolumeDumpRunner, creds, dedicated, onLog });
    if (!report.ok) {
      onLog(
        `[volume-dump] ${report.errors.length} store(s) failed to dump; they are omitted (not torn) this pass`,
      );
    }
  } catch (e) {
    // A wholesale failure (e.g. docker missing) must not stop the file walk —
    // non-store data under <dataRoot> still gets backed up.
    onLog(`[volume-dump] dump pass failed (continuing with file walk): ${(e as Error).message}`);
  }
  // The raw mounts are excluded whether or not the dump succeeded — a clean miss
  // beats a torn copy, and any store that DID dump rides via `_dumps/`.
  return { exclude: isRawDataMount, raiseCapFor: isDumpSubtree };
}

/**
 * Production daemon entry point. Brings up:
 *   - The local TLS server with SNI/ALPN-aware cert resolution.
 *   - The outbound WebSocket tunnel to flagship.services.
 *   - ACME via Let's Encrypt for `<server>.<user>.flagship.services`
 *     (and the wildcard SAN for app subdomains, via DNS-01 against the
 *     .com control plane).
 *   - The local 127.0.0.1 HTTP API for phone-issued orders + status.
 *
 * Inputs come from either:
 *   - FLAGSHIP_CONFIG=/etc/flagship/server.json (production install path)
 *   - or env vars (dev path, mirroring hello-daemon).
 */

interface RuntimeEnv {
  serverFqdn: string;
  identityPrivKeyHex: string;
  /**
   * Hardcoded fallback for the tunnel hub URL when both the live
   * discovery call and the on-disk cache fail. Production daemons get
   * the URL via `/api/services/endpoints` on flagshipserver.com.
   */
  tunnelHubFallback: string;
  controlPlaneBaseUrl: string;
  acmeEmail: string;
  acmeEnvironment: LeEnvironment;
  wildcard: boolean;
}

function envFromProcess(): Partial<RuntimeEnv> {
  return {
    serverFqdn: process.env.FLAGSHIP_SUBDOMAIN,
    identityPrivKeyHex: process.env.FLAGSHIP_IDENTITY_PRIV_HEX,
    tunnelHubFallback: process.env.FLAGSHIP_HUB ?? "wss://flagship-services.fly.dev:8443/tunnel",
    controlPlaneBaseUrl:
      process.env.FLAGSHIP_CONTROL_PLANE_BASE_URL ?? "https://flagshipserver.com",
    acmeEmail: process.env.FLAGSHIP_ACME_EMAIL ?? "ops@flagship.services",
    acmeEnvironment: (process.env.FLAGSHIP_ACME_STAGING === "1" ? "staging" : "production") as LeEnvironment,
    wildcard: process.env.FLAGSHIP_NO_WILDCARD !== "1",
  };
}

/**
 * Fallback config source: derive the owner ServerConfig from the InstallBlob the
 * installer always writes to /var/flagship/install-blob.json. The normal burn
 * never wrote a FLAGSHIP_CONFIG file (only the demo cloud-init did), so without
 * this `cfg` was null on EVERY real box and the entire owner-signed HTTP API —
 * /api/orders-from-user (paired-session mint), /api/power, /api/journal,
 * /api/front-page, dead-man — 404'd (the cfg===null short-circuit). Every field
 * the config needs is in the blob: serverDomain, username, phoneDelegatedPubKey
 * (reused as bakPublicKey, exactly as the demo cloud-init does), and
 * authCode.userPubKey (the account IRK — the real owner-signing key). Fails
 * closed (returns null) on a missing/malformed blob.
 */
async function configFromInstallBlob(): Promise<ServerConfig | null> {
  const blobPath = process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json";
  const raw = await tryReadFile(blobPath);
  if (!raw) return null;
  try {
    const b = JSON.parse(raw) as {
      serverDomain?: unknown;
      username?: unknown;
      phoneDelegatedPubKey?: unknown;
      ownerAidPubHex?: unknown;
      adminRootPubHex?: unknown;
      authCode?: { userPubKey?: unknown; adminRootPubKey?: unknown };
    };
    const serverId = b.serverDomain;
    const userId = b.username;
    const bak = b.phoneDelegatedPubKey;
    const irk = b.authCode?.userPubKey;
    const isHex32 = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/i.test(v);
    // An org server's recipe (docs/enterprise-accounts.md "Org servers") pins the org, not an IRK.
    const org = b as { kind?: unknown; orgId?: unknown; genesisHash?: unknown };
    if (org.kind === "org") {
      return parseConfig({ serverId, userId, bakPublicKey: typeof bak === "string" ? bak.toLowerCase() : bak, orgId: org.orgId, orgGenesisHash: org.genesisHash });
    }
    if (typeof serverId !== "string" || typeof userId !== "string" || !isHex32(bak) || !isHex32(irk)) {
      return null;
    }
    const ownerAid = b.ownerAidPubHex;
    // Slice D — the pinned admin master root. Per decision D-1 it rides INSIDE
    // the signed AuthCode (`authCode.adminRootPubKey`); we also accept a
    // top-level `adminRootPubHex` sibling for the cloud-init/demo path (mirrors
    // how `ownerAidPubHex` is written). Prefer the signature-covered AuthCode
    // field. Hex-serialized on disk (like `authCode.userPubKey`).
    const adminRoot =
      isHex32(b.authCode?.adminRootPubKey)
        ? (b.authCode?.adminRootPubKey as string)
        : b.adminRootPubHex;
    return {
      serverId,
      userId,
      bakPublicKey: hexToBytes(bak),
      irkPublicKey: hexToBytes(irk),
      ...(isHex32(ownerAid) ? { ownerAidPub: hexToBytes(ownerAid) } : {}),
      ...(isHex32(adminRoot) ? { adminRootPub: hexToBytes(adminRoot) } : {}),
    };
  } catch {
    return null;
  }
}

/** When the owner created this server: its install blob's AuthCode `issuedAt` (owner-signed, ms), or undefined. */
function installBlobIssuedAt(): number | undefined {
  try {
    const b = JSON.parse(readFileSync(process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json", "utf8")) as { authCode?: { issuedAt?: unknown } };
    const t = b.authCode?.issuedAt;
    return typeof t === "number" && Number.isSafeInteger(t) && t > 0 ? t : undefined;
  } catch {
    return undefined;
  }
}

async function tryLoadConfig(): Promise<ServerConfig | null> {
  const path = process.env.FLAGSHIP_CONFIG;
  if (path) {
    try {
      return withRotatedIrk(await loadConfig(path));
    } catch (e) {
      console.error(`[daemon] config load failed: ${(e as Error).message}; trying install-blob`);
      // fall through to the install-blob fallback
    }
  }
  const fromBlob = await configFromInstallBlob();
  if (fromBlob) {
    console.log("[daemon] owner config derived from /var/flagship/install-blob.json (no FLAGSHIP_CONFIG)");
  }
  return fromBlob;
}

async function withRotatedIrk(cfg: ServerConfig): Promise<ServerConfig> {
  const raw = await tryReadFile(join(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", ROTATED_IRK_FILE));
  if (!raw) return cfg;
  try {
    const hex = (JSON.parse(raw) as { irkPublicKey?: unknown }).irkPublicKey;
    if (typeof hex === "string" && /^[0-9a-f]{64}$/.test(hex)) return { ...cfg, irkPublicKey: Uint8Array.from(Buffer.from(hex, "hex")) };
  } catch {
    /* unreadable: the config's own key */
  }
  return cfg;
}

/** How this server was created, for its backups (a restore makes the new server the same way). */
async function installSettingsFromInstallBlob(): Promise<{ bootUnlockMode: "auto" | "approve"; diskEncryption: "luks" | "none" }> {
  const blobPath = process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json";
  const raw = await tryReadFile(blobPath);
  let b: { bootUnlockMode?: unknown; diskEncryption?: unknown } = {};
  try {
    b = raw ? (JSON.parse(raw) as typeof b) : {};
  } catch {
    b = {};
  }
  return {
    bootUnlockMode: b.bootUnlockMode === "approve" ? "approve" : "auto",
    diskEncryption: b.diskEncryption === "none" ? "none" : "luks",
  };
}

/**
 * Read the recipe's OPTIONAL embedded pairing order (`pairingOrder`) from the
 * on-disk install blob — the OFFLINE/advanced secret-free mode. The phone embeds
 * the owner-IRK-signed `add-paired-session` order in PLAINTEXT (`{request,
 * signature}` JSON) as an UNSIGNED recipe sibling (never in the signed
 * InstallBlob's canonical bytes, so existing recipe signatures are untouched),
 * exactly like `swkHex`; the builder writes it into /var/flagship/install-blob.json.
 * The daemon verifies the owner-IRK signature at boot and adds the session
 * LOCALLY with no `.com` call. Returns the raw JSON string (un-verified here —
 * `addEmbeddedPairing` verifies) or null when absent/malformed (the default
 * online recipe carries NO pairing material → the box falls through to the
 * `.com` pairing-deposit poller).
 *
 * The default secret-free recipe carries `pairingKeyPrivHex` NO MORE: it is
 * cleanly removed. Older recipes that still carry it pair through the EXISTING
 * `.com` pairing-deposit lane (the phone now seals the order to the box identity,
 * which the poller opens) — the dead `pairingKeyPrivHex` sibling is simply ignored.
 */
async function pairingOrderFromInstallBlob(): Promise<string | null> {
  const blobPath = process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json";
  const raw = await tryReadFile(blobPath);
  if (!raw) return null;
  try {
    const b = JSON.parse(raw) as { pairingOrder?: unknown };
    const v = b.pairingOrder;
    // Accept either the embedded JSON STRING or an already-parsed object (the
    // builder writes the string; be tolerant of either shape).
    if (typeof v === "string" && v.length > 0) return v;
    if (v && typeof v === "object") return JSON.stringify(v);
    return null;
  } catch {
    return null;
  }
}

/**
 * Read the recipe's Service Workload Key (`swkHex`) from the on-disk install
 * blob, for the offline (Advanced) mode only. The key is a sibling of the signed
 * blob, so it is used only when the owner's account key signed a commitment to it
 * for this server and order (`flagship/offline-secrets/v1`, SEC-RECIPE-001).
 * Returns the validated 64-hex string (lowercased), or null when it is absent,
 * malformed or not committed to — the box then waits for the key to arrive sealed
 * through the control plane, as the default recipe does.
 */
export async function swkHexFromInstallBlob(trust: {
  /** The owner account key this box pins (from its signed config), never the file's own claim. */
  ownerIrkPub: Uint8Array;
  /** This box's own name. */
  serverDomain: string;
  onRefused?: (why: string) => void;
}): Promise<string | null> {
  const blobPath = process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json";
  const raw = await tryReadFile(blobPath);
  if (!raw) return null;
  try {
    const b = JSON.parse(raw) as {
      swkHex?: unknown;
      offlineSecrets?: unknown;
      authCode?: { serial?: unknown; issuedAt?: unknown; expiresAt?: unknown };
    };
    const v = b.swkHex;
    if (typeof v !== "string" || !/^[0-9a-f]{64}$/i.test(v)) return null;
    // SEC-RECIPE-001: the key in the file counts only if the owner's account key committed to it
    // for this server and this order. An unsigned or mismatched key is ignored, never used.
    const verdict = verifyOfflineSecrets(b.offlineSecrets, v, {
      serverDomain: trust.serverDomain,
      serial: typeof b.authCode?.serial === "string" ? b.authCode.serial : "",
      userPub: trust.ownerIrkPub,
      issuedAt: typeof b.authCode?.issuedAt === "number" ? b.authCode.issuedAt : 0,
      expiresAt: typeof b.authCode?.expiresAt === "number" ? b.authCode.expiresAt : 0,
    });
    if (!verdict.ok) {
      trust.onRefused?.(verdict.reason);
      return null;
    }
    return v.toLowerCase();
  } catch {
    return null;
  }
}

/** The platform decides how serious an update-time condition is; the app never does (N14). */
async function feedSliver(sliver: SecuritySliver, alert: { kind: string } & Record<string, unknown>): Promise<void> {
  try {
    if (alert.kind === "publisher-key-change") {
      await sliver.raise({
        issueKey: `publisher-key:${String(alert.serviceId)}`, kind: "publisher-key", severity: "high", target: String(alert.serviceId),
        summary: alert.continuity === "valid-chain"
          ? `A new key (${String(alert.newFingerprint)}) signed an update; the old key (${String(alert.oldFingerprint)}) vouched for it.`
          : `A different key (${String(alert.newFingerprint)}) signed an update under the same name, with no vouching from the old key (${String(alert.oldFingerprint)}). Treat it as a new publisher.`,
        action: "Trust this new key for this service, or reject it and pause updates",
      });
    } else if (alert.kind === "publisher-rejected") {
      await sliver.raise({ issueKey: `publisher-rejected:${String(alert.serviceId)}`, kind: "publisher-rejected", severity: "moderate", target: String(alert.serviceId), summary: `An update was refused: ${String(alert.reason)}.`, action: null });
    } else if (alert.kind === "migration-failed" && alert.outcome === "schema-ahead") {
      await sliver.raise({ issueKey: `schema-ahead:${String(alert.serviceId)}`, kind: "schema-ahead", severity: "high", target: String(alert.serviceId), summary: "An update changed this app's data and then failed; the data is newer than the app's code, and updates are stopped.", action: "Restore a backup or contact the app's creator" });
    }
  } catch {
    /* the sliver never breaks an update */
  }
}

const AUTHORITY_ROOT = "owner-root:account";

/**
 * Open the authority state. The root grant stands for the account's own authority: everything
 * derived from a paired device hangs below it, so a recovery or rotation can lift it all at once.
 */
async function openAuthorityHub(dir: string): Promise<AuthorityHub> {
  const grants = new GrantIndex(join(dir, "grants.json"));
  await grants.load();
  if (!grants.get(AUTHORITY_ROOT) && !grants.unavailable) {
    await grants.issue({
      id: AUTHORITY_ROOT, kind: "owner-session", issuer: "account", subject: "account", accountGeneration: 1,
      audience: "box", capability: "owner", policyRevision: 1, issuedAt: Date.now(),
    });
  }
  const ledger = new OperationLedger(join(dir, "operations.json"), {
    grantsLive: (ids, at) => ids.every((i) => grants.isLive(i, at)),
    currentRevision: () => 0,
    verifyApproval: () => false,
  });
  await ledger.load();
  const recovered = await ledger.recover().catch(() => ({ unknown: [], expired: [] }));
  if (recovered.unknown.length) console.warn(`[authority] ${recovered.unknown.length} operation(s) were interrupted; their outcome is unknown until reconciled`);
  return new AuthorityHub(grants, ledger);
}

/** Persist the SWK hex to /var/flagship/swk.hex (mode 0600). A deposit claim
 *  MUST observe write failure so it never marks a consumed secret as durable. */
export async function persistSwkHex(path: string, swkHex: string): Promise<void> {
  await writeFileDurable(path, swkHex.trim() + "\n");
}

/** How long a held certificate must still run to count for the boot-health gate (onCertFallback). */
export const FALLBACK_HEALTHY_MARGIN_MS = 7 * 86_400_000;

/** Whether a certificate the box serves while new ones are ordered meets the boot-health gate: it names the box and has a week left. */
export function fallbackCountsAsHealthy(serverFqdn: string, names: readonly string[], notAfter: number, now: number): boolean {
  if (!(notAfter - now >= FALLBACK_HEALTHY_MARGIN_MS)) return false;
  const fqdn = serverFqdn.toLowerCase();
  const parent = fqdn.slice(fqdn.indexOf(".") + 1);
  return names.some((n) => n.toLowerCase() === fqdn || n.toLowerCase() === `*.${parent}`);
}

/** Snapshot the certificate metadata the synchronous screens BFF needs. */
export function liveCertInfo(
  certPem: string,
  notAfter: number,
  names: string[],
): { notAfter?: number; notBefore?: number; sans?: string[] } {
  let notBefore: number | undefined;
  try {
    const parsed = Date.parse(new X509Certificate(certPem).validFrom);
    if (Number.isFinite(parsed)) notBefore = parsed;
  } catch {
    // The cert is already installed by the runtime. Parsing metadata is
    // presentation-only; expiry + SANs remain useful if introspection fails.
  }
  return {
    ...(Number.isFinite(notAfter) ? { notAfter } : {}),
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(names.length > 0 ? { sans: [...names] } : {}),
  };
}

/** Best-effort persist of the CGK hex to /var/flagship/cgk.hex (mode 0600), so a
 *  reboot resolves it via the existing on-disk path (resolveCgk) and gossip wires
 *  on the next boot. Non-fatal: a write failure just means the next boot re-polls. */
export async function persistCgkHex(path: string, cgkHex: string): Promise<void> {
  try {
    await writeFileDurable(path, cgkHex.trim() + "\n");
  } catch (e) {
    console.warn(
      `[daemon] could not persist cgk.hex (${(e as Error).message}); will re-poll the cgk lane next boot`,
    );
  }
}

/** The box's outbound proxy (docs/outbound-proxy.md); null without an owner config. */
let outboundProxy: OutboundProxyRuntime | null = null;
let resolvedTunnelHub = "wss://flagship-services.fly.dev:8443/tunnel";

/** Host and port of a ws(s) URL, for the proxy's reachability test. */
function hostPortOf(url: string): { host: string; port: number } {
  const u = new URL(url);
  const port = Number(u.port) || (u.protocol === "ws:" || u.protocol === "http:" ? 80 : 443);
  return { host: u.hostname.replace(/^\[|\]$/g, ""), port };
}

async function main(): Promise<void> {
  assertNodeFloor();
  let cfg = await tryLoadConfig();
  const env = envFromProcess();

  // A retail box with no owner yet serves nothing and installs nothing: an unclaimed or locked box,
  // or a claimed one whose first boot has not finished. Its claim service is not this process: it runs
  // unprivileged in flagship-claim.service (retailClaim/claimMain.ts), and the image keeps this unit
  // off until a first boot is done. Started anyway, the daemon waits and does nothing.
  const retailImage = await readRetailImage();
  if (retailImage) await ensureRetailHostConfig((m) => console.log(m));
  if (retailImage && retailBootMode(await retailLifecycle(), existsSync(retailPaths(RETAIL_STATE_DIR).firstBootDone)) === "claim-only") {
    console.log("[retail] this box has no owner yet: the claim service runs in flagship-claim.service; the daemon waits");
    await new Promise<never>(() => {});
  }

  // ---- flagship-keyd (SECURITY-HARDENING-PLAN.md 5.1) ----
  // When keyd's socket is there, the box identity, workload and gossip keys live in that
  // process and this one holds only stand-ins. Without it (an older box, a developer run)
  // the keys load in-process as before, and says so; FLAGSHIP_KEYD_REQUIRED=1 refuses that.
  const keydSocket = process.env.FLAGSHIP_KEYD_SOCKET;
  const keyd: KeydCustodian | null = keydSocket && existsSync(keydSocket) ? new KeydCustodian({ socketPath: keydSocket, component: "daemon" }) : null;
  // A box without keyd gets it now (root, systemd, keyd in this release); its first start moves the keys in and
  // removes the readable copies. The TLS frontend and privd follow in the same start (hostComponents.ts), and the
  // daemon restarts once into all of them.
  const hostComponents = {
    keydRunning: keyd !== null,
    keydRequired: process.env.FLAGSHIP_KEYD_REQUIRED === "1",
    tlsUpstreamSet: !!process.env.FLAGSHIP_TLS_UPSTREAM,
    root: !runsUnprivileged() && process.getuid?.() === 0,
  };
  const reportKeyd = (keydUp: boolean) => {
    if (!keyd) {
      if (process.env.FLAGSHIP_KEYD_REQUIRED === "1") {
        console.error("[daemon] FLAGSHIP_KEYD_REQUIRED is set but flagship-keyd is not answering; refusing to hold keys in this process.");
        process.exit(2);
      }
      if (!keydUp) console.warn("[daemon] flagship-keyd is not running: the box keys are held in this process (weaker isolation).");
    } else {
      console.log(`[daemon] keys are held by flagship-keyd (box key ${Buffer.from(keyd.boxPublicKey()).toString("hex").slice(0, 16)}…)`);
    }
  };

  // ---- Architecture v2 path (engine-and-rust-path.md): engine, then the Rust units ----
  // Before anything starts a container: the engine is chosen (and Docker moved to Podman once,
  // when the box's switch asks for it), then keyd/broker/core are put on the Rust binaries.
  // The owner's switch between the stacks (archV2Switch.ts) is resumed, counted or put back here.
  const rootSwitchDeps = (): RootSwitchDeps => {
    if (!cfg) throw new Error("this server has no owner configuration");
    return {
      ...rootTrialProbes({ cmd: realCommandRunnerStatic as Required<CommandRunner>, log: (m) => console.log(m) }),
      files: realSwitchFiles,
      run: (c, a) => realUpdateCommandRunner(c, a),
      serverDomain: env.serverFqdn ?? "",
      authorize: ownerSwitchAuthorizer({
        ownerIrkPub: cfg.irkPublicKey,
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
        ...(env.controlPlaneBaseUrl ? { controlPlaneBaseUrl: env.controlPlaneBaseUrl } : {}),
        log: (m) => console.log(m),
      }),
      repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
      now: () => Date.now(),
      log: (m) => console.log(m),
    };
  };
  const archV2SwitchHooks: { note: (kind: string, detail: string, ok: boolean) => void } = {
    note: () => {},
  };
  const archV2Switcher = new ArchV2Switcher({
    files: realSwitchFiles,
    cmd: realCommandRunnerStatic as Required<CommandRunner>,
    config: () => loadArchV2Config(),
    engine: () => activeEngine(),
    repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
    disk: () => diskAt("/var/lib"),
    root: runsUnprivileged()
      ? { apply: () => runSetupStep("arch-v2-switch"), settle: () => runSetupStep("arch-v2-settle") }
      : { apply: () => applySwitchAsRoot(rootSwitchDeps()), settle: () => settleSwitchAsRoot(rootSwitchDeps()) },
    note: (kind, detail, ok) => archV2SwitchHooks.note(kind, detail, ok),
    log: (m) => console.log(m),
  });
  let archV2!: Awaited<ReturnType<typeof bootArchV2>>;
  const installed = await installHostComponents({
    ...hostComponents,
    installKeyd: () =>
      installKeyd({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        run: (cmd, args) => realUpdateCommandRunner(cmd, args),
        onLog: (m) => console.log(m),
      }),
    afterKeyd: async (keydUp) => {
      reportKeyd(keydUp);
      archV2 = await bootArchV2({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        cmd: realCommandRunnerStatic,
        run: (cmd, args) => realUpdateCommandRunner(cmd, args),
        log: (m) => console.log(m),
        switcher: archV2Switcher,
      });
      // GPUs (gpu/wire.ts): the pinned flagship-gpud on a box that has one; no-op without a GPU.
      if (runsUnprivileged()) await installGpudAsRoot((m) => console.log(m));
      else if (process.getuid?.() === 0) {
        await installGpudFromRelease(process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship", archV2.engine, (m) => console.log(m));
      }
    },
    // The TLS frontend goes in once keyd is answering and this release carries it.
    installTlsd: () =>
      installTlsd({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        run: (cmd, args) => realUpdateCommandRunner(cmd, args),
        onLog: (m) => console.log(m),
      }),
    // ---- flagship-privd (SEC-DAEMON-001) ----
    // Once keyd holds the keys this process gives up root: flagship-privd does the few host operations
    // it needs, and the daemon runs as `flagship`. Until privd answers it runs as root, as before.
    installPrivd: () =>
      installPrivd({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        helper: privilegedHelperFor(archV2),
        run: (cmd, args) => realUpdateCommandRunner(cmd, args),
        onLog: (m) => console.log(m),
      }),
  });
  if (installed.restartFor.length > 0) {
    console.log(`[daemon] restarting once into: ${installed.restartFor.join("; ")}`);
    process.exit(0);
  }
  if (runsUnprivileged()) {
    const viaBroker = process.env.FLAGSHIP_PRIVD_SOCKET === BROKER_V1_SOCKET;
    console.log(`[daemon] running as flagship; host operations go through flagship-privd${viaBroker ? `'s contract on ${BROKER_V1_SOCKET} (the Rust broker, TS privd as its fallback)` : ""}`);
  } else if (process.getuid?.() === 0) {
    console.warn("[daemon] running as root: flagship-privd is not in yet (weaker isolation).");
  }

  // Who owns apps on an arch-v2 box (rustStack/ownership.ts): read once; a change restarts the daemon.
  const rustOwnership = loadOwnership();
  const rustOnBox = archV2.config.rust === "on" && archV2.engine === "podman";
  // Rust owns the effects only while core answers; otherwise core (if it comes up) only compares.
  // core starts beside the daemon: give its socket a moment to appear before falling back to shadow.
  if (rustOnBox && rustOwnership.reconciler === "rust") for (let i = 0; i < 60 && !existsSync(CORE_SOCKET); i++) await new Promise((r) => setTimeout(r, 500));
  const reconcilerMode: "shadow" | "rust" = rustOnBox && rustOwnership.reconciler === "rust" && existsSync(CORE_SOCKET) ? "rust" : "shadow";
  if (rustOnBox) console.log(`[rust-ownership] apps: reconciler ${reconcilerMode}${reconcilerMode !== rustOwnership.reconciler ? " (the Rust controller is not answering)" : ""}, proxy ${rustOwnership.proxy}`);

  // TLS terminated by flagship-tlsd with the certificate key in keyd, when that frontend is installed.
  let opaqueTls: OpaqueTlsOptions | undefined;
  const tlsUpstream = process.env.FLAGSHIP_TLS_UPSTREAM;
  if (keyd && keydSocket && tlsUpstream) {
    const tlsClient = new KeydClient({ socketPath: keydSocket, component: "daemon-tls" });
    await tlsClient.connect();
    opaqueTls = {
      upstreamSocket: tlsUpstream,
      frontendPort: Number(process.env.FLAGSHIP_TLS_FRONTEND_PORT ?? "18443"),
      keyd: keydTlsKeyd(tlsClient),
      socketGroup: process.env.FLAGSHIP_TLS_SOCKET_GROUP ?? "flagship-keyd-clients",
      // The Rust ingress's app proxy (the owner's proxy setting); on arch-v2 only.
      ...(rustOnBox ? { decide: { socket: process.env.FLAGSHIP_TLS_DECIDE ?? "/run/flagship-tls/decide.sock", enabled: () => rustOwnership.proxy === "rust" } } : {}),
    };
    console.log("[daemon] TLS is terminated by flagship-tlsd; the certificate key is held by flagship-keyd");
    // The PEM files an older process wrote are not needed any more: keyd took the certificate
    // over, and the account key keyd uses is its own.
    for (const f of ["/var/flagship/acme/account.pem"]) await rm(f, { force: true }).catch(() => {});
    const certDir = "/var/flagship/acme/cert";
    for (const f of await readdir(certDir).catch(() => [] as string[])) if (f.endsWith(".key")) await rm(join(certDir, f), { force: true }).catch(() => {});
  } else if (keyd && !tlsUpstream) {
    console.warn("[daemon] the TLS key is still held in this process: flagship-tlsd is not installed");
  }

  if (!env.serverFqdn || (!env.identityPrivKeyHex && !keyd)) {
    console.error(
      "[daemon] Missing required inputs. Set FLAGSHIP_SUBDOMAIN + FLAGSHIP_IDENTITY_PRIV_HEX, " +
        "or supply FLAGSHIP_CONFIG with the same fields.",
    );
    process.exit(2);
  }

  const dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
  const adminRootPinPath = `${dataDir}/admin-root-pin.json`;

  // What happened on this box (apps' Activity tab). One log for the whole
  // process; shares, migration, updates, backups and app changes all write to it.
  const activityLog = new ActivityLog(defaultActivityLogPath(dataDir));
  // Set once the box's keys are loaded; until then no entry in the state is recognised as this box.
  // Every owner order is a command v1 (pq-suites.md §29): one gate on the holder's effective head, executors
  // registered by each subsystem below as it comes up.
  if (env.serverFqdn) {
    const fqdn = env.serverFqdn;
    commandRouterRef.current = new BoxCommandRouter({
      dataDir,
      serverFqdn: fqdn,
      hooks: () => authStateRef.current?.holder.commandGateHooks() ?? null,
      serverId: () => serverIdForDomain(authStateRef.current?.holder.head() ?? null, fqdn, ownStkRef.current),
      domainOf: (sid) => authStateRef.current?.holder.head()?.body.servers.find((x) => x.serverId === sid)?.domain.toLowerCase() ?? null,
    });
  }
  await activityLog.load().catch((e: Error) => console.warn(`[activity] load failed: ${e.message}`));
  archV2SwitchHooks.note = (kind, detail, ok) => activityLog.note(kind, detail, { ok });
  // A state file found unreadable is set aside and loaded closed; the owner
  // sees it in Activity (reports made before this line are replayed).
  onCorruptState((r) =>
    activityLog.note("server.state.corrupt", `${basename(r.path)} couldn't be read and was set aside. ${r.effect}`, { ok: false }),
  );
  void warnIfSharedApplianceDiskKey({
    warnedMarkerPath: `${dataDir}/appliance-disk-key-warning.json`,
    note: (kind, detail) => activityLog.note(kind, detail, { ok: false }),
  }).catch((e: Error) => console.warn(`[disk-key] check failed: ${e.message}`));
  // The update guard took the sandbox drop-in away after a crash loop under it (privdInstall.ts).
  void noteSandboxDisabled({ note: (kind, detail, extra) => activityLog.note(kind, detail, extra), dataDir })
    .catch((e: Error) => console.warn(`[sandbox] notice failed: ${e.message}`));
  // The owner-assigned front page (its own route below, and server backups).
  const frontPage = new FrontPageStore();
  await frontPage.load();
  onUpdateOutcome((r) => {
    const line = updateOutcomeActivity(r);
    activityLog.note(line.kind, line.detail, line.ok ? {} : { ok: false });
  });
  // The owner's GPU approvals (gpu/approvals.ts), before any app is deployed.
  startGpuApprovals({
    dataDir,
    serverDomain: () => (env.serverFqdn ?? "").toLowerCase(),
    keys: () => ({ irkPub: cfg?.irkPublicKey ?? null, adminRootPub: cfg?.adminRootPub ?? null }),
    note: (kind, detail, opts) => activityLog.note(kind, detail, opts),
    log: (m) => console.warn(m),
  });

  // Transfer-a-box re-home (docs/account-deletion-and-name-reclaim.md §4, Layer
  // A). If a prior boot's poller observed an ownership transfer it persisted a
  // marker; apply it BEFORE anything reads the canonical / owner IRK so cert SANs
  // + entitlement load against the NEW namespace. Same identity key carries
  // forward; only the FQDN + owner IRK move. The acquirer IRK only becomes
  // load-bearing once a fresh acquirer-IRK-signed entitlement verifies under it.
  {
    const rehomeMarkerPath =
      process.env.FLAGSHIP_REHOME_MARKER ?? `${dataDir}/transfer-rehome.json`;
    const marker = await readRehomeMarker(rehomeMarkerPath);
    if (marker && marker.newServerDomain !== env.serverFqdn.toLowerCase()) {
      console.log(
        `[daemon] re-home marker present: serving as ${marker.newServerDomain} ` +
          `(was ${env.serverFqdn}); owner → ${marker.acquirerUsername}`,
      );
      env.serverFqdn = marker.newServerDomain;
      if (cfg) {
        cfg = {
          ...cfg,
          userId: marker.acquirerUsername,
          irkPublicKey: hexToBytes(marker.acquirerIrkPubHex),
        };
        // Slice D §9.8 — the AUTHORITY anchor moves with the ownership, but
        // ONLY because the poller verified a giver-root-signed AdminRootTransfer
        // before it ever wrote `newAdminRootPubHex` into this marker (never
        // `.com`'s word). Applied HERE — before the admin-root-pin resolution
        // below — and paired with a ONE-TIME pin-file reset so a stale
        // GIVER-era pin in admin-root-pin.json can never override the
        // transferred root (see reconcileAdminRootPinOnRehome for why the
        // reset must not repeat on every boot: it would clobber the acquirer's
        // own later rotations).
        const adminOverride = rehomeAdminRootOverride(marker);
        if (adminOverride.kind === "repin") {
          cfg = { ...cfg, adminRootPub: hexToBytes(adminOverride.adminRootPubHex) };
        } else if (adminOverride.kind === "unpin") {
          const { adminRootPub: _giverRoot, ...rest } = cfg;
          cfg = rest;
        }
        if (adminOverride.kind !== "none") {
          try {
            await reconcileAdminRootPinOnRehome({
              marker,
              pinPath: adminRootPinPath,
              appliedPath: `${rehomeMarkerPath}.applied`,
              onLog: (m) => console.log(m),
            });
          } catch (e) {
            console.warn(
              `[daemon] admin-root pin reconciliation failed (${(e as Error).message}); ` +
                `will retry next boot`,
            );
          }
        }
      }
    }
  }

  const identityPrivKey = keyd ? keyd.identityKeypair().privateKey : hexToBytes(env.identityPrivKeyHex!);

  // ---- Discover the tunnel hub (so we can move infra without redeploying daemons) ----

  // ---- Admin master-root re-pin resolution (Slice D §5) ----
  // The box boots pinning the recipe's admin root (cfg.adminRootPub, the SEED);
  // recovery rotation persists any verified re-pin to admin-root-pin.json. Apply
  // the persisted pin NOW — before any sensitive-order handler is wired — so the
  // Phase-1 `authorizeSensitiveOrder` gate reads the rotated authority root.
  // Never trust `.com`'s reported root: only a proof that chained to the pinned
  // anchor could have written this file (the rotation consumer verifies it).
  // (adminRootPinPath is hoisted above the re-home marker apply, which resets
  // the pin file once on a transfer so a giver-era pin can't win here.)
  let adminRootSeedHex: string | undefined;
  if (cfg?.adminRootPub) {
    const seedHex = bytesToHexLocal(cfg.adminRootPub);
    adminRootSeedHex = seedHex;
    let pinned: string | null = null;
    try {
      pinned = await resolvePinnedAdminRoot(seedHex, fileAdminRootPinStore(adminRootPinPath));
    } catch (e) {
      if (!(e instanceof AdminRootPinLostError)) throw e;
      // Fail closed: the seed may be a root a recovery rotated away, so
      // nothing that takes admin orders is wired until the chain has been
      // replayed from the seed (verified hop by hop, as on a fresh box).
      console.error("[daemon] admin-root pin was lost; rebuilding it from the rotation chain before serving");
      for (;;) {
        pinned = env.controlPlaneBaseUrl
          ? await recoverLostAdminRootPin({
              seedAdminRootHex: seedHex,
              username: cfg.userId,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl,
              pinStore: fileAdminRootPinStore(adminRootPinPath),
              onLog: (m) => console.log(m),
            })
          : null;
        if (pinned) break;
        console.error("[daemon] couldn't fetch the admin-root rotation chain; retrying in 30 s");
        await new Promise((r) => setTimeout(r, 30_000));
      }
    }
    if (pinned && pinned !== seedHex) {
      cfg = { ...cfg, adminRootPub: hexToBytes(pinned) };
      console.log(
        `[daemon] admin root re-pinned from box-local state: ${seedHex.slice(0, 12)} → ${pinned.slice(0, 12)}`,
      );
    }
  }

  // ---- Account master-key rotation (docs/account-key-rotation.md) ----
  // The account key the box verified itself (its pin) overrides the config's, before anything that
  // checks the account key is wired. A lost pin holds the account key back until the lane is replayed.
  if (cfg?.adminRootPub && adminRootSeedHex && env.controlPlaneBaseUrl) {
    accountKeySeedRef.adminRootSeedHex = adminRootSeedHex;
    accountKeyGate.arm();
    const pinned = await resolvePinnedAccountKeys(fileAccountKeyPinStore(defaultAccountKeyPinPath(dataDir)));
    if (pinned === "lost") {
      accountKeyGate.setTrusted(null);
      console.error("[daemon] account-key pin was lost; requests signed with the account key wait until the lane is replayed");
    } else if (pinned) {
      accountKeyGate.setTrusted(pinned.epoch, pinned.rekeyDue);
      const irkHex = bytesToHexLocal(cfg.irkPublicKey);
      if (pinned.irkPubHex !== irkHex || (pinned.aidPubHex && (!cfg.ownerAidPub || bytesToHexLocal(cfg.ownerAidPub) !== pinned.aidPubHex))) {
        cfg = { ...cfg, irkPublicKey: hexToBytes(pinned.irkPubHex), ...(pinned.aidPubHex ? { ownerAidPub: hexToBytes(pinned.aidPubHex) } : {}) };
        console.log(`[daemon] account key from box-local state: epoch ${pinned.epoch}, ${pinned.irkPubHex.slice(0, 12)}`);
      }
    } else {
      accountKeyGate.setTrusted(0);
    }
  }

  // ---- Outbound proxy (docs/outbound-proxy.md) ----
  // Before the first network call (endpoint discovery, right below): a box
  // whose recipe or owner set a proxy never reaches anything directly.
  if (cfg) {
    try {
      outboundProxy = await setUpOutboundProxy({
        dataDir,
        installBlobPath: process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json",
        authority: {
          serverDomain: env.serverFqdn,
          username: cfg.userId,
          ownerIrkPub: cfg.irkPublicKey,
          ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        },
      });
    } catch (e) {
      console.error(`[outbound-proxy] setup failed: ${(e as Error).message}`);
    }
  }

  const endpoints = await resolveServicesEndpoints({
    controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
    cachePath: defaultEndpointsCachePath(dataDir),
    fallback: { tunnelHub: env.tunnelHubFallback! },
  });
  console.log(
    `[daemon] services endpoints (${endpoints.source}): tunnelHub=${endpoints.endpoints.tunnelHub}`,
  );
  resolvedTunnelHub = endpoints.endpoints.tunnelHub;

  // ---- Self-update boot health-gate (docs/server-update-mechanism.md) ----
  // Runs FIRST on every boot (fire-and-forget so bring-up is never blocked; the
  // attempt count is persisted inside BEFORE the health wait, so even a boot
  // that crashes later still walks toward the rollback bound). If a staged
  // update's marker exists: commit it once THIS boot proves healthy (tunnel
  // HELLO_ACK + a signed daemon-status heartbeat — marked below), restart to
  // retry when it doesn't, and ROLL BACK to the previous commit once the boot
  // budget is spent. A bad update can never brick a box. Code swap only —
  // /var/flagship keys/data are never touched.
  const selfUpdateRepoPath = process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship";
  // The box's own running commit (its /opt/flagship HEAD). Shared between the
  // public /api/leads advertisement and the authenticated screens BFF, and the
  // applied-commit truth the self-update consumer enforces `fromCommit` against.
  const currentCommitProvider = buildCurrentCommitProvider(dataDir);
  // The box's secret rollout salt (canary/updateReceipts.ts): decides its cohort for the catalog gate and
  // names it in update receipts. Not the server's public name, which anybody could hash.
  const rolloutSalt = await loadRolloutSalt(`${dataDir}/rollout-salt`);
  // Canary update receipts (V02, docs/runbooks/canary.md): content-free, only while the owner shares them.
  {
    const outcomes = fileUpdateOutcomeStore(`${dataDir}/update-outcome.json`);
    const reporter = new UpdateReceiptReporter({
      consentPath: `${dataDir}/update-reports.json`,
      outboxPath: `${dataDir}/update-receipts-outbox.json`,
      salt: () => rolloutSalt,
      stack: () => (archV2.config.engine === "podman" ? "arch-v2" : "classic"),
      outcome: () => outcomes.readSync(),
      controlBase: env.controlPlaneBaseUrl ?? "",
      defaultShare: process.env.FLAGSHIP_UPDATE_RECEIPTS === "1",
    });
    updateReceiptsRef.current = reporter;
    const tick = () =>
      reporter
        .sync()
        .then(() => reporter.flush())
        .then((r) => r.sent > 0 && console.log(`[update-receipts] sent ${r.sent}`))
        .catch((e: Error) => console.warn(`[update-receipts] ${e.message}`));
    setTimeout(() => void tick(), 120_000).unref?.();
    setInterval(() => void tick(), 15 * 60_000).unref?.();
  }
  // The signed release catalog (N13): only for a release that pins its root; refreshed beside the artifacts.
  {
    const roots = new TrustedRootStore({ pinnedPath: `${selfUpdateRepoPath}/release/catalog-root.json`, statePath: `${dataDir}/release-catalog-root.json` });
    if (await roots.load()) {
      const gate = new ReleaseCatalogGate({ path: `${dataDir}/release-catalog.json`, root: () => roots.current(), boxSalt: () => rolloutSalt });
      releaseCatalogRef.current = gate;
      const refresh = () =>
        refreshReleaseCatalog({ base: BOX_RELEASE.artifactBase, roots, gate })
          .then((m) => console.log(`[release-catalog] ${m}`))
          .catch((e: Error) => console.warn(`[release-catalog] ${e.message}`));
      releaseCatalogRefreshRef.current = refresh;
      void refresh();
      setInterval(() => void refresh(), 6 * 3_600_000).unref?.();
    }
  }
  const selfUpdateSwapper = buildArtifactSwapper({
    repoPath: selfUpdateRepoPath,
    runner: realUpdateCommandRunner,
    onLog: (m) => console.log(m),
  });
  const selfUpdateHealth: UpdateHealthSignal = buildUpdateHealthSignal();
  const updateGate = runUpdateBootGate({
    pendingStore: filePendingVerifyStore(`${dataDir}/update-pending.json`),
    swapper: selfUpdateSwapper,
    // Generous window: first boot after an update does a full ACME + tunnel
    // bring-up; a transient network outage shouldn't burn a boot attempt.
    // A release whose Rust binaries no longer run (keyd/broker/core fell back) is not healthy.
    awaitHealthy: async () => (await selfUpdateHealth.whenHealthy(10 * 60_000)) && (await rustPathHealthy(archV2.config, (m) => console.log(m))),
    // Below the catalog's security floor a failed update does not roll back there (restricted recovery).
    rollbackAllowed: (c) => (releaseCatalogRef.current ? releaseCatalogRef.current.rollbackAllowed(c) : true),
    requestRestart: () => {
      console.log("[self-update] restarting (health gate)");
      process.exit(0);
    },
    report: (event, info) =>
      fileUpdateOutcomeStore(`${dataDir}/update-outcome.json`).write({
        outcome: event === "update-applied" ? "applied" : "rolled-back",
        at: Date.now(),
        ...info,
        ...(event === "update-rollback-refused" ? { rollbackRefused: true as const } : {}),
      }),
    onLog: (m) => console.log(m),
  }).catch((): UpdateBootGateOutcome => ({ action: "none" }));

  // ---- Boot chain refresh (bootChainRefresh.ts) ----
  // Once this release is the verified one and the box is healthy: bring the initramfs unlock up
  // to the release's, through a one-time test boot (no-op when it already matches). On the first
  // boot of a box this keeps a copy of the initrd that booted it.
  void updateGate
    .then(async (gate) => {
      if (gate.action !== "none" && gate.action !== "committed") return;
      if (!(await selfUpdateHealth.whenHealthy(30 * 60_000)) || updateApplyInProgress()) return;
      const r = runsUnprivileged()
        ? await runSetupStep<BootChainOutcome>("boot-chain")
        : process.getuid?.() === 0 && existsSync("/run/systemd/system")
          ? await refreshBootChainAsRoot({ releaseRoot: selfUpdateRepoPath, trustedFiles: [fileURLToPath(import.meta.resolve("@flagship/boot-chain"))], log: (m) => console.log(m) })
          : null;
      if (!r) return;
      console.log(`[boot-chain] ${r.action}${"reason" in r ? ` (${r.reason})` : ""}`);
      if (r.action === "refreshed") {
        activityLog.note("server.bootchain.refreshed", `The new start-up unlock passed a test boot and is now the default (kernel ${r.kernel}).`);
      } else if (r.action === "rolled-back") {
        activityLog.note("server.bootchain.rolled-back", r.detail, { ok: false });
      }
    })
    .catch((e) => console.log(`[boot-chain] not refreshed: ${(e as Error).message}`));

  // Rolls back an update the gate above can't: one interrupted mid-apply, or
  // one whose code never gets far enough to run the gate (updateGuard.ts).
  // The same root step rebuilds root's config and the daemon's control plane on a box installed
  // before its bootstrap wrote them (rootConfigRepair.ts); the health reporter waits for it.
  const updateGuardStep = (
    runsUnprivileged()
      ? setupStepWhenBrokerAnswers("update-guard").then((r) => {
          const rc = (r as { rootConfig?: { repaired?: unknown; refused?: unknown } } | null)?.rootConfig;
          if (Array.isArray(rc?.repaired) && rc.repaired.length > 0) console.log(`[root-config] rebuilt from the owner-signed install blob on /boot: ${rc.repaired.join(", ")}`);
          else if (typeof rc?.refused === "string") console.log(`[root-config] left as it is: ${rc.refused}`);
        })
      : installUpdateGuard({
          repoPath: selfUpdateRepoPath,
          dataDir,
          run: (cmd, args) => realUpdateCommandRunner(cmd, args),
          onLog: (m) => console.log(m),
        })
  ).catch((e) => console.log(`[self-update] update guard not installed: ${(e as Error).message}`));

  // ---- Boot key files (bootKeyFiles.ts) ----
  // The premount checks a lease against this key before opening it.
  if (cfg) {
    void syncOwnerKeyFile(bytesToHexLocal(cfg.irkPublicKey))
      .then((changed) => changed && console.log("[boot-key] owner key on /boot updated"))
      .catch((e) => console.log(`[boot-key] owner key not updated: ${(e as Error).message}`));
    // After a rename re-home the premount should ask under the box's new name.
    void syncServerDomainFile(env.serverFqdn)
      .then((changed) => changed && console.log("[boot-key] server name on /boot updated"))
      .catch((e) => console.log(`[boot-key] server name not updated: ${(e as Error).message}`));
  }

  // ---- Box health reporter (healthReporter.ts) ----
  // A systemd timer, separate from this process, so the owner still gets
  // memory / OOM / restart numbers when this daemon is the thing failing.
  if (cfg && env.controlPlaneBaseUrl) {
    void (
      runsUnprivileged()
        ? updateGuardStep.then(() => runSetupStep("health-reporter"))
        : installHealthReporter({
            controlPlaneBaseUrl: env.controlPlaneBaseUrl,
            serverDomain: env.serverFqdn,
            proxyCurlrcPath: `${dataDir}/outbound-proxy.curlrc`,
            tunnelPort: hubPortOf(resolvedTunnelHub),
            tunnelFailurePath: `${dataDir}/tunnel-failure`,
            run: (cmd, args) => realUpdateCommandRunner(cmd, args),
            onLog: (m) => console.log(m),
          })
    ).catch((e) => console.log(`[health] reporter not installed: ${(e as Error).message}`));
  }

  // ---- Service Workload Key (SWK) resolution ----
  // The SWK gates the service/build platform (and peer-backup participation,
  // which stays inert until the owner toggles it). The phone provisions it at
  // first boot by embedding `swkHex` (= deriveSWK(umk, serverId)) as an UNSIGNED
  // recipe sibling that the builder writes into install-blob.json. Resolution
  // order:
  //   1. FLAGSHIP_SWK_HEX env       (dev runs)
  //   2. /var/flagship/swk.hex      (already-provisioned box, the stable path)
  //   3. install-blob.json swkHex   (first boot — the phone's provisioning)
  // When (3) supplies it and swk.hex doesn't yet exist, PERSIST it to swk.hex so
  // every later boot resolves via (2) — best-effort, never fatal. A malformed
  // blob sibling is ignored by swkHexFromInstallBlob (returns null) ⇒ the box
  // stays platform-less rather than crashing.
  const swkHexFilePath = "/var/flagship/swk.hex";
  let swkHex: string | null =
    process.env.FLAGSHIP_SWK_HEX ?? (await tryReadFile(swkHexFilePath));
  if (!swkHex) {
    const fromBlob = cfg
      ? await swkHexFromInstallBlob({
          ownerIrkPub: cfg.irkPublicKey,
          serverDomain: env.serverFqdn!,
          onRefused: (why) => console.warn(`[daemon] ignoring the workload key in the install blob: the owner did not sign for it (${why})`),
        })
      : null;
    if (fromBlob) {
      swkHex = fromBlob;
      console.log("[daemon] SWK provisioned from install blob; service platform enabled");
      try {
        await persistSwkHex(swkHexFilePath, fromBlob);
      } catch (e) {
        console.warn(
          `[daemon] could not persist swk.hex (${(e as Error).message}); will re-read the install blob next boot`,
        );
      }
    }
  }
  // When NOTHING above provisions an SWK the box stays platform-less — say so
  // LOUDLY rather than silently. Reached only by a legacy recipe (minted before
  // SWK provisioning) or a corrupted/missing sibling; once phone-provisioning is
  // in every recipe it should never fire. We deliberately do NOT mint a local
  // random fallback: that would let the box come up "working" with its secrets
  // AND peer-backups sealed under a key nothing can reproduce (backupLoop
  // encrypts chunks with the SWK), silently breaking the recovery guarantee the
  // deterministic deriveSWK(umk, serverId) exists to provide. Failing visibly —
  // reburn from a current recipe — is safer than an unrecoverable-data trap.
  if (!swkHex) {
    console.error(
      "[daemon] no SWK provisioned — build/service platform DISABLED. This box's " +
        "recipe is missing its Service Workload Key (deriveSWK); reburn from a " +
        "current recipe to enable build-a-service.",
    );
  }
  // ---- KeyCustodian — the single owner of the box's raw private key bytes ----
  // Constructed once here from the loaded material (identity seed + SWK when
  // provisioned + CGK when present) and threaded everywhere the raw keys used
  // to go. From this point on, no other module holds the identity `Keypair`
  // or the raw SWK: they hold a narrow interface slice (BoxSigner / SwkOps /
  // GossipOps) and call an operation. See keyCustodian.ts for the honest
  // in-process-boundary caveat.
  // An org box's gossip key is the org CGK it opened from the key ring (orgBoxKeys.ts); a new
  // version restarts the daemon so gossip and access sync re-key (see the org sync below).
  const orgCgk = cfg?.orgId ? await readOrgCgk(dataDir) : null;
  const legacyCgk = (cfg?.orgId ? orgCgk?.key : await resolveCgk({ cgkHexFilePath: "/var/flagship/cgk.hex" })) ?? undefined;
  if (keyd) {
    // The first boot under keyd moves any key still on this side of the socket into it, once,
    // and removes the readable copy. After that the daemon never sees the bytes again.
    // keyd lets a raw key in only with the boot ceremony's token (root reads it beside keyd's
    // state); without it the key stays where it was and the box keeps running as before.
    const ceremony = (swkHex && !keyd.hasSwk) || (legacyCgk && !keyd.hasCgk) || (cfg?.orgId && !keyd.hasCgk)
      ? ((await tryReadFile(process.env.FLAGSHIP_KEYD_CEREMONY_TOKEN ?? KEYD_CEREMONY_TOKEN_PATH))?.trim() ?? "")
      : "";
    if (swkHex && !keyd.hasSwk) {
      try {
        keyd.provisionSwk(hexToBytes(swkHex.trim()), ceremony);
        await rm(swkHexFilePath, { force: true }).catch(() => {});
        console.log("[daemon] workload key moved into flagship-keyd");
      } catch (e) {
        console.warn(`[daemon] flagship-keyd did not take the workload key (${(e as Error).message})`);
      }
    }
    if (cfg?.orgId && cfg.orgGenesisHash && !keyd.hasCgk && ceremony) {
      // An org box never hands keyd a raw CGK: it pins the org with the ceremony's token, and keyd
      // takes every version of the org CGK only on a key-ring version it verifies itself under this
      // genesis (cgk.orgAdopt, below), the first one included.
      try {
        // The chain head this box already verified, when it has one: keyd then refuses a chain that ends below it.
        const head = currentOrgPin();
        keyd.pinOrg(
          { orgId: cfg.orgId, genesisHash: cfg.orgGenesisHash, serverDomain: cfg.serverId, cgkVersion: 0, ...(head ? { oarVersion: head.state.current.version, oarHash: head.state.currentHash } : {}) },
          ceremony,
        );
      } catch (e) {
        console.warn(`[daemon] flagship-keyd did not pin the org (${(e as Error).message})`);
      }
    }
    if (legacyCgk && !keyd.hasCgk && !cfg?.orgId) {
      try {
        keyd.provisionCgk(legacyCgk, ceremony);
        await rm("/var/flagship/cgk.hex", { force: true }).catch(() => {});
        console.log("[daemon] gossip key moved into flagship-keyd");
      } catch (e) {
        console.warn(`[daemon] flagship-keyd did not take the gossip key (${(e as Error).message})`);
      }
    }
    if (keyd.hasSwk) swkHex = "held-by-keyd";
  }
  const custodian: KeyCustodianLike =
    keyd ??
    new KeyCustodian({
      identityPriv: identityPrivKey,
      swk: swkHex ? hexToBytes(swkHex.trim()) : undefined,
      cgk: legacyCgk,
      swkRetired: await readRetiredSwks(SWK_RETIRED_PATH),
    });
  // Raw workload-key bytes for the few consumers that take `swk: Bytes`. Under keyd this is
  // an opaque stand-in that derives labelled subkeys there; in-process it is the key itself.
  const swkBytes: Uint8Array | null = !swkHex ? null : keyd ? keyd.swkHandle() : hexToBytes(swkHex.trim());

  const { backupLoop, repairAccumulator, repairScheduler, pbFramesHandler } =
    wirePeerBackup({
      swkHex,
      swkBytes,
      swkOps: swkHex ? custodian.asSwkOps() : null,
      serverId: env.serverFqdn ?? null,
      identityPrivKeyHex: keyd ? null : (env.identityPrivKeyHex ?? null),
      identityKeypair: keyd ? keyd.identityKeypair() : null,
      controlPlaneBaseUrl: env.controlPlaneBaseUrl ?? null,
      dataDir,
    });

  // BFF in-memory ledgers (companion-dock).
  const {
    companionTicketStore,
    companionWriteRequestStore,
  } = wireBffStores();

  // ---- Order serial (provisioning-status channel) ----
  // The InstallBlob's authCode.serial is the order id keying the
  // per-order install-progress timeline the phone polls
  // (POST /api/order/<serial>/status). The bootstrap (installer/install.sh
  // + the builder's userdata.ts) writes it to /var/flagship/auth-code-serial
  // on first boot and POSTs the install-time phases. The daemon picks it
  // up here to report the two phases only IT can know:
  //   `pairing` — entitlement bundle loaded (paired with the phone)
  //   `live`    — ACME cert landed + HTTPS is genuinely serving
  // Dev runs supply FLAGSHIP_ORDER_SERIAL directly. Trimmed + validated;
  // an absent/malformed serial just disables the daemon-side status
  // reporter (never fatal).
  const orderSerial = normalizeOrderSerial(
    process.env.FLAGSHIP_ORDER_SERIAL ??
      (await tryReadFile("/var/flagship/auth-code-serial")),
  );

  // ---- Phone-issued orders endpoint ----
  // PSK pubkey is baked into the install trailer; install.sh writes it
  // to /var/flagship/psk.pub.hex on first boot. For dev runs we accept
  // FLAGSHIP_PSK_PUB_HEX directly.
  const pskPubHex =
    process.env.FLAGSHIP_PSK_PUB_HEX ?? (await tryReadFile("/var/flagship/psk.pub.hex"));
  const identityKeypair: Keypair = {
    privateKey: identityPrivKey,
    publicKey: ed.getPublicKey(identityPrivKey),
  };
  ownStkRef.current = { stkEd: bytesToHexLocal(identityKeypair.publicKey), stkMldsa: keyd?.pqPublicKeyHex() ?? null };
  // The six-digit server code on the machine's own screen, for the owner to compare with the phone's
  // at first contact (enrollment.ts). Public: it is a digest of the public key.
  if (env.serverFqdn) void showServerCode({ stkPubHex: bytesToHexLocal(identityKeypair.publicKey), serverDomain: env.serverFqdn }).catch(() => {});

  // Architecture v2 (docs/architecture-v2/pq-suites.md §9-§10): keyd holds an ML-DSA-65 key next
  // to the STK. Once `.com` holds the STK's key binding, the boot-key binding and the status
  // report also carry the STK's hybrid signature.
  const stkHybridRef: { current: ((msg: Uint8Array) => Uint8Array) | null } = { current: null };
  // The box's side of the PQ session (pqChannel.ts): its verified STK binding and keyd's signer.
  const stkPqIdentityRef: { current: PqSessionIdentity | null } = { current: null };
  // The same binding as it travels: the hybrid tunnel hello carries it (pq-suites.md §36).
  const stkBindingWireRef: { current: unknown } = { current: null };
  if (env.controlPlaneBaseUrl) {
    const base = env.controlPlaneBaseUrl;
    const serverDomain = env.serverFqdn;
    const mldsaPubHex = keyd?.pqPublicKeyHex() ?? null;
    void (async () => {
      if (keyd && mldsaPubHex) {
        const stkHybrid = (m: Uint8Array) => keyd.signHybridAsBox(m);
        try {
          const r = await ensureStkPqBinding({
            serverDomain,
            stkPubHex: Buffer.from(identityKeypair.publicKey).toString("hex"),
            mldsaPubHex,
            stkHybrid,
            controlPlaneBaseUrl: base,
          });
          if (r.status === "bound") console.log("[pq] the STK's ML-DSA key binding was sent to .com");
          stkHybridRef.current = stkHybrid;
          // The box's X-Wing receive key (pq-suites.md §23): phones seal the SWK, CGK and re-keys only to it.
          const kemPubHex = keyd.kemPublicKeyHex();
          if (kemPubHex) {
            await ensureBoxKemBinding({ serverDomain, stkPubHex: Buffer.from(identityKeypair.publicKey).toString("hex"), kemPubHex, stkHybrid, controlPlaneBaseUrl: base })
              .then((k) => k === "bound" && console.log("[pq] the box's receive key was sent to .com"))
              .catch((e) => console.warn(`[pq] receive key not checked: ${(e as Error).message}`));
          } else {
            console.warn("[pq] keyd holds no receive key: the owner's SWK, CGK and re-keys cannot reach this box");
          }
          stkBindingWireRef.current = r.wire;
          stkPqIdentityRef.current = { binding: r.binding, sign: (_purpose, payload) => stkHybrid(payload) };
        } catch (e) {
          console.warn(`[pq] STK key binding not checked: ${(e as Error).message}`);
        }
      }
      if (!hasBootKey()) return;
      await ensureBootKeyBinding({
        serverDomain,
        stkPub: identityKeypair.publicKey,
        signer: identityKeypair,
        ...(stkHybridRef.current ? { stkHybrid: stkHybridRef.current } : {}),
        controlPlaneBaseUrl: base,
      })
        .then((r) => r === "bound" && console.log("[boot-key] the boot key binding was signed again for this STK"))
        .catch((e) => console.warn(`[boot-key] boot key binding not checked: ${(e as Error).message}`));
      // Boot unlock v2 (pq-suites.md §19): only once the STK's hybrid key is bound on `.com`.
      if (stkHybridRef.current && process.env.FLAGSHIP_BOOT_PQ !== "0") {
        await ensureBootPqMaterial({
          serverDomain,
          stkPub: identityKeypair.publicKey,
          stk: identityKeypair,
          stkHybrid: stkHybridRef.current,
          controlPlaneBaseUrl: base,
          paths: bootPqPaths(dataDir),
          log: (m) => console.log(m),
        })
          .then((r) => r === "sent" && console.log("[boot-pq] the boot key's v2 material was sent to .com"))
          .catch((e) => console.warn(`[boot-pq] boot v2 material not checked: ${(e as Error).message}`));
      }
    })();
  }

  // ---- Secret-free-recipe SWK delivery consumer ----
  // (docs/recipe-delivery-and-remote-install.md). When NO SWK is provisioned
  // (env / swk.hex / install-blob swkHex all absent — the default secret-free
  // recipe), poll the `.com` swk lane: the owner's phone seals the SWK to THIS
  // box's identity and IRK-signs the wrapper; we verify under the config-pinned
  // owner IRK, unseal with the identity key, persist swk.hex, and RESTART so the
  // SWK resolution above picks it up and the service platform constructs. Runs
  // ONLY in the no-SWK + production (cfg present) state — the recipe-embedded
  // swkHex path is entirely untouched; demo/gym (cfg-absent) is a no-op.
  // The box's own deposits (SWK, CGK, pairing order, entitlement) are consume-once on `.com`, so
  // `.com` hands them only to this box's own read token, minted with its STK.
  const depositFetch: typeof fetch =
    cfg && env.controlPlaneBaseUrl && env.serverFqdn
      ? ownDepositFetch(
          new BoxReadToken({
            comBaseUrl: env.controlPlaneBaseUrl,
            username: cfg.userId,
            serverFqdn: env.serverFqdn,
            boxPublicKey: () => identityKeypair.publicKey,
            signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
          }),
        )
      : (...a) => fetch(...a);
  const depositReads = (): { fetchImpl: typeof fetch } => bellFetch().fetchImpl ? { fetchImpl: bellFetch().fetchImpl! } : { fetchImpl: depositFetch };
  if (cfg && env.controlPlaneBaseUrl && env.serverFqdn) {
    doorbellRef.current = new Doorbell({ serverDomain: env.serverFqdn, username: cfg.userId, fetchImpl: depositFetch });
    doorbellRef.current.onKeyEpoch((epoch) => accountKeyGate.hint(epoch));
  }
  // ---- Authenticated time (pq-suites.md §17) ----
  // Expiry checks read the box's authenticated clock: `.com`'s CA-signed time over a fresh nonce,
  // run forward on the monotonic clock, never earlier than the floor kept on disk and on /boot.
  if (env.controlPlaneBaseUrl) {
    const clock = new TrustedClock({
      comBaseUrl: env.controlPlaneBaseUrl,
      chain: () => {
        try {
          return caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
        } catch {
          return null;
        }
      },
      holderBindings: () => caHolderBindingsFromFolder(process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship"),
      floorPath: `${dataDir}/time-floor.json`,
      bootFloorPath: hasBootKey() ? "/boot/flagship-time-floor" : null,
      log: (m) => console.log(m),
    });
    await clock.load();
    if (!(await clock.refresh(8_000))) console.warn(`[time] no authenticated time yet (${clock.status().lastRefusal}); expiry checks use the system clock raised to the floor`);
    setTrustedClock(clock);
    if (hasBootKey()) {
      const repo = process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship";
      void writeBootCaTrust(`/boot/${BOOT_CA_TRUST_FILE}`, bootCaTrustBundle(repo), (m) => console.log(m));
    }
    const t = setInterval(() => void clock.refresh().then((ok) => (ok ? undefined : clock.checkpoint())), 6 * 60 * 60_000);
    if (typeof t.unref === "function") t.unref();
  }
  if (!swkHex && cfg && env.controlPlaneBaseUrl) {
    const swkPoller = buildSwkDepositPoller({
      serverDomain: env.serverFqdn,
      ownerIrkPub: cfg.irkPublicKey,
      // Under keyd the verified delivery goes to keyd sealed; the key never enters this process. A box
      // without keyd holds no receive key (pq-suites.md §23) and takes no delivery.
      ...(keyd ? { adoptSealed: (sealed: Uint8Array, proof: DeliveryProof) => keyd.provisionSwkSealed(sealed, proof) } : {}),
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      ...depositReads(),
      persistSwk: (hex) => persistSwkHex(swkHexFilePath, hex),
      restart: () => restarts.request("SWK provisioned via deposit; restarting to enable the service platform"),
      markerStore: fileSwkMarkerStore(`${dataDir}/swk-claimed.json`),
      // The delivery is checked under the account key: not while that key may have been replaced.
      guard: (claim) => restarts.guard(() => accountKeyGate.guard(claim)),
      onLog: (m) => console.log(m),
    });
    swkPoller.start();
    restarts.settle(() => swkPoller.pollOnce());
    onRing("swk", () => swkPoller.pollOnce());
    process.once("SIGTERM", () => swkPoller.stop());
    process.once("SIGINT", () => swkPoller.stop());
    console.log("[daemon] no SWK yet — swk-deposit consumer armed (secret-free recipe)");
  }

  // ---- Post-boot CGK delivery consumer (Phase 6) ----
  // (docs/multi-pod-liveness-session-leadership.md). When NO CGK is provisioned
  // (env / cgk.hex / install-blob cgkHex all absent — the default secret-free
  // recipe), per-service leadership gossip stays DISABLED. Poll the `.com` cgk
  // lane: the owner's phone seals the per-cloud CGK to THIS box's identity and
  // IRK-signs the wrapper; we verify under the config-pinned owner IRK, unseal
  // with the identity key, persist cgk.hex, and RESTART so the next boot resolves
  // the CGK from disk and `wireGossip` enables. Runs ONLY in the no-CGK +
  // production (cfg present) state — mirrors the SWK consumer EXACTLY (forged/
  // wrong-box → keep polling, never persist/brick; idempotent). demo/gym
  // (cfg-absent) is a no-op.
  const cgkHexFilePath = "/var/flagship/cgk.hex";
  const hasCgk = keyd ? keyd.hasCgk : (await resolveCgk({ cgkHexFilePath })) !== null;
  if (!hasCgk && cfg && !cfg.orgId && env.controlPlaneBaseUrl) {
    const cgkPoller = buildCgkDepositPoller({
      serverDomain: env.serverFqdn!,
      ownerIrkPub: cfg.irkPublicKey,
      ...(keyd ? { adoptSealed: (sealed: Uint8Array, proof: DeliveryProof) => keyd.provisionCgkSealed(sealed, proof) } : {}),
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      ...depositReads(),
      persistCgk: (hex) => persistCgkHex(cgkHexFilePath, hex),
      restart: () => restarts.request("CGK provisioned via deposit; restarting to enable gossip"),
      markerStore: fileCgkMarkerStore(`${dataDir}/cgk-claimed.json`),
      guard: (claim) => restarts.guard(() => accountKeyGate.guard(claim)),
      onLog: (m) => console.log(m),
    });
    cgkPoller.start();
    restarts.settle(() => cgkPoller.pollOnce());
    onRing("cgk", () => cgkPoller.pollOnce());
    process.once("SIGTERM", () => cgkPoller.stop());
    process.once("SIGINT", () => cgkPoller.stop());
    console.log("[daemon] no CGK yet — cgk-deposit consumer armed (secret-free recipe)");
  }

  // ---- Admin master-root rotation consumer (Slice D §5) ----
  // Armed ONLY when the box has a pinned admin root (a reburned box) + a control
  // plane. Fetches the account's rotation chain and re-pins ONLY on a proof that
  // chains from the box's CURRENTLY-pinned root (never `.com`'s word), persisting
  // the re-pin to admin-root-pin.json + restarting so the sensitive-order gate
  // re-binds. A legacy box with no admin root is a strict no-op.
  if (cfg?.adminRootPub && env.controlPlaneBaseUrl) {
    const adminRotationPoller = buildAdminRootRotationPoller({
      username: cfg.userId,
      seedAdminRootHex: bytesToHexLocal(cfg.adminRootPub),
      ...(adminRootSeedHex ? { recoverySeedHex: adminRootSeedHex } : {}),
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      ...bellFetch(),
      pinStore: fileAdminRootPinStore(adminRootPinPath),
      pq: rotationPq,
      restart: () => restarts.request("admin root rotated; restarting to re-bind the authority anchor"),
      onLog: (m) => console.log(m),
    });
    adminRotationPoller.start();
    onRing("rotations", () => adminRotationPoller.pollOnce());
    process.once("SIGTERM", () => adminRotationPoller.stop());
    process.once("SIGINT", () => adminRotationPoller.stop());
    console.log("[daemon] admin-root-rotation consumer armed (recovery re-pin, verify-then-pin)");
  }

  // ---- Paired-session store (phone-paired browser bearer tokens) ----
  const pairedSessions = new FilePairedSessionStore(defaultPairedSessionPath(dataDir));
  await pairedSessions.load();
  // ---- Authority index (N05): grants, operations and revocation of derived authority ----
  // Kept in the state directory beside the keys, never under data/, so restoring an app's data
  // cannot bring a revoked session back.
  const authorityHub = await openAuthorityHub(join(dataDir, "authority"));
  // Evidence, not a log of bodies: which grants were revoked and which operations changed state.
  authorityHub.onRevocation = (e) =>
    activityLog.note("authority.revoked", `${e.grants} grant${e.grants === 1 ? "" : "s"} revoked (${e.kinds.join(", ")}), epoch ${e.epoch}: ${e.reason}${e.stuckWork ? `; ${e.stuckWork} job(s) did not stop` : ""}`, { ok: e.stuckWork === 0 });
  authorityHub.ops.onTransition = (op) =>
    activityLog.note("authority.operation", `${op.kind} ${op.state}${op.reason ? ` (${op.reason})` : ""}, id ${op.id.slice(0, 8)}, payload ${op.payloadHash.slice(0, 12)}${op.resultDigest ? `, result ${op.resultDigest.slice(0, 12)}` : ""}`, { ok: op.state !== "failed" && op.state !== "outcome-unknown" });
  // Every org read the box makes carries its org read token (orgReadToken.ts), minted with the STK.
  const orgReadFetch: typeof fetch =
    cfg?.orgId && env.controlPlaneBaseUrl
      ? new OrgReadToken({
          comBaseUrl: env.controlPlaneBaseUrl,
          orgId: cfg.orgId,
          serverDomain: cfg.serverId,
          boxPublicKey: () => identityKeypair.publicKey,
          signAsBox: (m) => custodian.signAsBox(m),
          log: (m) => console.warn(m),
        }).fetchFor()
      : (...a) => fetch(...a);
  // ---- Enterprise org authority (docs/enterprise-accounts.md §6, §8) ----
  // An org server pins its org's genesis and replays the chain and seat book itself. A departed
  // seat's rotations stay pending (named once in Activity) until the org key ring holds, for every
  // key the seat could open here, a version since it left that leaves it out (orgBoxKeys.ts); the
  // box opens the newest version sealed to it and keeps it in org-keys.json.
  if (cfg?.orgId && cfg.orgGenesisHash && env.controlPlaneBaseUrl) {
    const orgKeyDeps = { dataDir, orgId: cfg.orgId, serverDomain: cfg.serverId, signAsBox: (m: Uint8Array) => custodian.signAsBox(m), controlPlaneBaseUrl: env.controlPlaneBaseUrl, fetchImpl: orgReadFetch };
    void announceOrgBoxKem(orgKeyDeps).catch((e) => console.warn(`[org] box KEM key not announced: ${(e as Error).message}`));
    let ringsCache: { at: number; rings: OrgKeyRings } | null = null;
    let keydOrgCgkTried = keyd && !keyd.hasCgk ? 0 : (orgCgk?.version ?? 0);
    let recipeChecked = false;
    // keyd keeps its own head of the org chain and refuses a chain cut below it (05c review F4): hand it the chain
    // this box pinned whenever that moved.
    let keydHeadSent = -1;
    const advanceKeydOrgHead = (pin: NonNullable<ReturnType<typeof currentOrgPin>>) => {
      if (!keyd || pin.state.current.version <= keydHeadSent) return;
      try {
        keydHeadSent = keyd.advanceOrgHead(pin.file.entries);
      } catch (e) {
        console.warn(`[org] flagship-keyd did not take the org chain head: ${(e as Error).message}`);
      }
    };
    const keydHeadTimer = setInterval(() => {
      const p = currentOrgPin();
      if (p) advanceKeydOrgHead(p);
    }, 60_000);
    keydHeadTimer.unref?.();
    const orgRings = async (): Promise<OrgKeyRings | null> => {
      const pin = currentOrgPin();
      if (!pin) return null;
      if (!recipeChecked) {
        recipeChecked = true;
        const v = await verifyOwnOrgRecipe(pin, process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json", Date.now());
        if (v.ok) activityLog.note("org.recipe.verified", `This server's recipe carries the approval of seat ${v.signers.map((s) => s.slice(0, 8)).join(", ")}`, { ok: true });
        else activityLog.note("org.recipe.unverified", `This server's recipe did not verify under the org's chain: ${v.reason}`, { ok: false });
      }
      if (ringsCache && Date.now() - ringsCache.at < 60_000) return ringsCache.rings;
      const rings = verifyServedRings(pin, await fetchOrgRings(orgKeyDeps), cfg.serverId, Date.now());
      ringsCache = { at: Date.now(), rings };
      const adopted = await adoptOrgKeys(dataDir, rings, cfg.serverId).catch((e) => {
        console.warn(`[org] keys not adopted: ${(e as Error).message}`);
        return null;
      });
      const cgkVersion = adopted?.keys["cgk|*"]?.version ?? 0;
      if (cgkVersion > (orgCgk?.version ?? 0) && !keyd) restarts.request(`org CGK v${cgkVersion} opened; restarting so gossip and access sync use it`);
      if (keyd) advanceKeydOrgHead(pin);
      if (keyd && cgkVersion > keydOrgCgkTried) {
        // keyd holds the CGK: hand it the chain, the newest version, the key and the versions in between (their
        // links back to the one keyd holds); it checks them itself (05c review F4).
        keydOrgCgkTried = cgkVersion;
        const ring = orgNewestRingFor(rings, "cgk", "*", `box:${cfg.serverId}`);
        const keyHex = adopted?.keys["cgk|*"]?.keyHex;
        if (ring && keyHex && ring.ring.version === cgkVersion) {
          try {
            // Every version below the newest: keyd uses those above the one it holds.
            const between = cgkRingsBetween(rings, 0, cgkVersion);
            keyd.adoptOrgCgk({ chain: pin.file.entries, ring: ring.ring, recipients: ring.recipients, approvals: ring.approvals, key: hexToBytes(keyHex), between });
            activityLog.note("org.cgk.rotated", `The org's server-to-server key moved to version ${cgkVersion}`, { ok: true });
            restarts.request(`org CGK v${cgkVersion} adopted by flagship-keyd; restarting so gossip and access sync use it`);
          } catch (e) {
            activityLog.note("org.cgk.refused", `flagship-keyd kept the org's server-to-server key: ${(e as Error).message}`, { ok: false });
          }
        }
      }
      return rings;
    };
    const notedPending = new Set<string>();
    // The org's Business plan, CA-signed (orgPlanCheck.ts): the box's backstop for new seats and new directory people.
    const orgPlan = new OrgPlanCheck({
      path: join(dataDir, "org-plan-attestation.json"),
      orgId: cfg.orgId,
      chain: () => {
        try {
          return caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
        } catch {
          return null;
        }
      },
      fetchAttestation: async () => {
        const r = await orgReadFetch(`${(env.controlPlaneBaseUrl ?? "").replace(/\/+$/, "")}/api/orgs/${cfg.orgId}/plan-attestation`, { signal: AbortSignal.timeout(20_000) });
        return r.ok ? await r.json() : null;
      },
      log: (m) => console.warn(m),
    });
    await orgPlan.load();
    orgPlan.start();
    setCurrentOrgPlan(orgPlan);
    // The org's signed feature rights (rightsCheck.ts): Business from the org's own plan, issued to this box only.
    if (env.serverFqdn) {
      const orgRights = new RightsCheck({
        path: join(dataDir, "org-feature-rights.json"),
        subjectKind: "org",
        subjectId: cfg.orgId,
        audience: `s:${env.serverFqdn.toLowerCase()}`,
        chain: () => {
          try {
            return caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
          } catch {
            return null;
          }
        },
        holderBindings: () => caHolderBindingsFromFolder(process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship"),
        fetchRights: async () => {
          const r = await orgReadFetch(`${(env.controlPlaneBaseUrl ?? "").replace(/\/+$/, "")}/api/orgs/${cfg.orgId}/feature-rights`, { signal: AbortSignal.timeout(20_000) });
          return r.ok ? await r.json() : null;
        },
        log: (m) => console.warn(m),
      });
      await orgRights.load();
      orgRights.start();
      featureRightsRef.current = orgRights;
    }
    const orgSync = await startOrgAuthoritySync({
      // New seats wait for an authenticated admission checkpoint; a plan attestation alone cannot prove admission.
      admitNewSeat: () => false,
      orgId: cfg.orgId,
      genesisHash: cfg.orgGenesisHash,
      serverDomain: cfg.serverId,
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      fetchImpl: orgReadFetch,
      pinPath: join(dataDir, "org-authority-pin.json"),
      hooks: {
        closeSessions: async (seat) => void (await authorityHub.revokeService(`org-seat:${seat}`, "org seat ended")),
        dropEnrolledAppIds: async () => undefined,
        freezeInvitesBy: async () => undefined,
        rotate: async (kind, seat) => {
          const pin = currentOrgPin();
          const rings = await orgRings().catch(() => null);
          const done = !!pin && !!rings && orgBoxRotationDone(pin, rings, kind, seat, cfg.serverId);
          const id = `${seat}|${kind}`;
          if (done) {
            if (notedPending.delete(id)) activityLog.note("org.rotation.done", `Key rotation done (${kind}) after seat ${seat.slice(0, 8)} left`, { ok: true });
          } else if (!notedPending.has(id)) {
            notedPending.add(id);
            activityLog.note("org.rotation.pending", `Key rotation pending (${kind}) after seat ${seat.slice(0, 8)} left`, { ok: false });
          }
          return done;
        },
      },
      onLog: (m) => console.log(m),
    });
    // The box's own record of what it did: its Activity chain's head, signed with the STK, every
    // 15 minutes when it moved (docs/enterprise-accounts.md §11; the audit export carries it).
    let sentHeadSeq = -1;
    const sendLogHead = async () => {
      const head = activityLog.head();
      if (head.seq <= sentHeadSeq) return;
      await postOrgBoxLogHead(orgKeyDeps, head);
      sentHeadSeq = head.seq;
    };
    const logHeadTimer = setInterval(() => void sendLogHead().catch((e) => console.warn(`[org] log head not sent: ${(e as Error).message}`)), 15 * 60_000);
    logHeadTimer.unref?.();
    void sendLogHead().catch((e) => console.warn(`[org] log head not sent: ${(e as Error).message}`));
    process.once("SIGTERM", () => orgSync.stop());
    process.once("SIGINT", () => orgSync.stop());
    console.log("[daemon] org authority sync armed (verify-then-pin from the org genesis)");
  }
  const restoredAccess = new RestoredAccessDrafts(join(dataDir, "authority", "restored-access.json"));
  await restoredAccess.load();
  // What an uninstall removes beyond the app itself (N11): every grant, key, session and held draft
  // that named it. The durable publisher pin stays: it is system identity metadata, not app content.
  const appRemovedHooks: Array<(serviceId: string) => Promise<void>> = [
    // A removed app's import record goes with it (a later app under the name starts from its own import).
    async (id) => new ImportProvenanceStore(join(dataDir, "data", "app-provenance")).forget(id),
    async (id) => void (await authorityHub.revokeService(id, "app uninstalled")),
    async (id) => void (await restoredAccess.remove(id)),
  ];
  // N13: space held back so an app that fills the disk cannot stop a revocation, lock or recovery
  // record being saved. A security write that finds the disk full releases it and goes through.
  {
    const reserve = new ManagementReserve(dataDir, 8 * 1024 * 1024, freeBytesAt);
    await reserve.ensure().catch(() => false);
    onNoSpace(() => reserve.release());
    setInterval(() => void reserve.ensure().catch(() => false), 60_000).unref();
  }
  {
    const owner = new TokenFamily(authorityHub, "owner-session", "account");
    const companion = new TokenFamily(authorityHub, "companion-session", "account");
    await pairedSessions.attachAuthority({ owner, companion, parentOf: () => [AUTHORITY_ROOT] });
  }
  // SEC-AUTH-001: companion tokens issued before the owner-only build gate
  // could build and deploy; end them once, on the first boot of this code.
  {
    const marker = join(dataDir, "companion-sessions-revoked.v1");
    if (!existsSync(marker)) {
      const n = await pairedSessions.removeCompanions();
      await writeFileDurable(marker, `${new Date().toISOString()}\n`);
      if (n > 0) console.warn(`[daemon] ended ${n} companion session(s) issued before the owner-only build gate`);
    }
  }

  // ---- Subscriber registry (per-app FQDN allowlist for update-pack pulls) ----
  const subscriberRegistry = new FileSubscriberRegistry(
    join(dataDir, "data", "subscribers"),
  );

  // ---- Pod-resident browser bundle (optional) ----
  const alertInbox = new InMemoryAlertInbox();
  const browserBundle = await wireBrowserBundle({
    dataDir,
    alertInbox,
    pairedSessions,
    onGrantRequest: (serviceId) => browserGrantAlertRef.current?.(serviceId),
    // What the app browser may never reach: this server, .com, the relay's own services, its own and metadata addresses.
    protectedTargets: buildBrowserProtected({
      ...(env.serverFqdn ? { serverFqdn: env.serverFqdn } : {}),
      ...(env.controlPlaneBaseUrl ? { controlPlaneBaseUrl: env.controlPlaneBaseUrl } : {}),
      ...(env.tunnelHubFallback ? { relayUrl: env.tunnelHubFallback } : {}),
      extraAddresses: [BROWSER_EGRESS.gateway, BROWSER_EGRESS.browser],
    }),
    ...(cfg && env.serverFqdn
      ? { serverDomain: env.serverFqdn, authority: () => ({ ownerIrkPub: cfg.irkPublicKey, ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}), username: cfg.userId }) }
      : {}),
  });
  // The apps' own tokens (FLAGSHIP_APP_TOKEN: app chat, live siblings, the SDK) exist whether or not the app browser runs: a box
  // with no Chromium still has apps that call it.
  const appAuthTokens = browserBundle?.appAuthTokens ?? (await (async () => {
    const t = new FileAppAuthTokens(join(dataDir, "app-tokens"));
    await t.load();
    return t;
  })());

  // Lock & power-off + dead-man: one suppressor + one host-power runner,
  // shared by the manual `power-off` order and the dead-man timer so the
  // suppress-before-power ordering lives in one place.
  const autoUnlockSuppressor: AutoUnlockSuppressor = new BootUnlockModeSuppressor();
  const hostPowerRunner: HostPowerRunner = new SystemctlPowerRunner();

  // The orders endpoint verifies phone orders against a "phone signing key".
  // Historically that was a per-server delegated key persisted to
  // /var/flagship/psk.pub.hex — but the phone discards its private half AND the
  // installer never writes the file, so on a real box the endpoint was
  // permanently disabled (no paired sessions ⇒ the /api/screens/* BFF 401s ⇒
  // the app's server pages never load). The phone + webapp actually sign owner
  // orders (add-paired-session, …) with the OWNER IRK, so fall the verification
  // key back to the config-pinned owner IRK — the same root authority that
  // /api/power, /api/journal, and /api/front-page already verify against. This
  // is what lets a real box mint the paired session its BFF needs.
  const ordersVerifyPub: Uint8Array | null = pskPubHex
    ? hexToBytes(pskPubHex.trim())
    : cfg
      ? cfg.irkPublicKey
      : null;
  const orders = ordersVerifyPub
    ? {
        pskPub: ordersVerifyPub,
        // Slice D (§2 row 10) — the pinned admin master root gates the
        // destructive order types on this endpoint (absent ⇒ legacy).
        ...(cfg?.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        ...(cfg ? { username: cfg.userId } : {}),
        ownerKeyHeld: () => accountKeyGate.ownerKeyHeld(),
        executor: defaultExecutor({
          backupLoop,
          identity: identityKeypair,
          serverFqdn: env.serverFqdn!,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
          phonePipe: browserBundle?.phonePipe ?? null,
          subscriberRegistry,
          pairedSessions,
        }),
      }
    : undefined;

  // ---- Bring up TLS + tunnel + ACME ----
  console.log(`[daemon] starting runtime for ${env.serverFqdn}`);
  console.log(`[daemon]   tunnel hub:    ${endpoints.endpoints.tunnelHub}`);
  console.log(`[daemon]   control plane: ${env.controlPlaneBaseUrl}`);
  console.log(`[daemon]   ACME env:      ${env.acmeEnvironment}`);
  console.log(`[daemon]   wildcard:      ${env.wildcard ? "yes" : "no"}`);

  // ---- Update-pack distribution wiring ----
  // The ServicePlatform isn't built until startDaemonRuntime resolves, but
  // the update-pack closures (runMigration, restartContainer) and the
  // front-page label resolver must reference it. This ref-cell is the
  // two-phase-init seam: created null here, back-patched to the live
  // platform right after the runtime is up (see below). Keep it owned by
  // main() so every late-binding consumer shares the SAME cell.
  const servicePlatformRefForServer: { current: ServicePlatform | null } = {
    current: null,
  };
  // Set by wireOwnerHandlers; read when a vibe-coded app deploys invite-only.
  const serviceAccessRef: { current: ServiceAccessStore | null } = { current: null };
  // Who a signing key is on this box (account devices, co-managers): the
  // device book is wired by wireOwnerHandlers, the shares by wireRuntimeSurfaces.
  const accessPrincipals = new AccessPrincipals(cfg?.ownerAidPub ? bytesToHexStr(cfg.ownerAidPub) : null);
  // Direct access (docs/direct-access-and-domains.md): the owner's admin-signed order lets the box be reached at
  // its own public addresses; without one nothing binds. FLAGSHIP_DIRECT_ACCESS=0 keeps the box relay-only.
  const directAccess =
    cfg && env.serverFqdn && process.env.FLAGSHIP_DIRECT_ACCESS !== "0"
      ? new DirectAccessController({
          serverDomain: env.serverFqdn,
          authority: () => ({
            ownerIrkPub: cfg!.irkPublicKey,
            ...(cfg!.adminRootPub ? { adminRootPub: cfg!.adminRootPub } : {}),
            username: cfg!.userId,
            activeGrants: accessPrincipals.book?.adminGrants() ?? [],
          }),
          statePath: join(dataDir, "direct-access.json"),
          activity: (kind, detail) => activityLog.note(kind, detail),
          log: (m) => console.log(m),
        })
      : null;
  // The owner's opt-in for showing strangers a direct path (docs/overlay-network.md §10): off unless an admin device
  // signed it on. The overlay's picker reads it.
  const strangerDirect =
    cfg && env.serverFqdn
      ? new StrangerDirectController({
          serverDomain: env.serverFqdn,
          authority: () => ({
            ownerIrkPub: cfg!.irkPublicKey,
            ...(cfg!.adminRootPub ? { adminRootPub: cfg!.adminRootPub } : {}),
            username: cfg!.userId,
            activeGrants: accessPrincipals.book?.adminGrants() ?? [],
          }),
          statePath: join(dataDir, "overlay-stranger-direct.json"),
          activity: (kind, detail) => activityLog.note(kind, detail),
          log: (m) => console.log(m),
        })
      : null;
  void strangerDirect?.start();
  // Device revocations the admin root delivered straight to this box: they apply at once and `.com`
  // cannot bring a revoked device back by listing it again (docs/data-sovereignty.md).
  if (cfg) {
    const revocations = new DeviceRevocations({
      path: `${dataDir}/data/flagship-access/device-revocations.json`,
      username: cfg.userId,
      adminRootPub: () => cfg?.adminRootPub,
      grantOf: (grantId) => accessPrincipals.book?.grantStatementById(grantId) ?? null,
    });
    await revocations.load();
    // keyd keeps its own record of every revocation, so it refuses a revoked device's master evidence
    // whatever this process later presents (identityAssertion.ts noteRevocation).
    if (custodian instanceof KeydCustodian) {
      const toKeyd = ({ grantId: _id, ...n }: SignedRevocation) => {
        try {
          custodian.noteEvidence(n);
        } catch (e) {
          console.warn(`[keyd] a device revocation was not kept: ${(e as Error).message}`);
        }
      };
      revocations.subscribeSigned(toKeyd);
      for (const r of revocations.signedRevocations()) toKeyd(r);
    }
    revocations.subscribe((grantId) => void accessPrincipals.book?.dropGrant(grantId));
    accessPrincipals.revocations = revocations;
  }
  // One access list per app across the account's servers: the hand-over is
  // wired by wireOwnerHandlers, and learns where the app's other servers are
  // once gossip is up (below).
  const accessSyncRef: { current: AccessSync | null } = { current: null };
  // Box-to-box requests over the PQ channel while strict (wireOwnerHandlers fills it in).
  const siblingFetchRef: SiblingFetchRef = { current: null };
  const accessPeersRef: { current: AccessPeers | null } = { current: null };
  // The co-manager cap counts across the account's servers once the hand-over and the plan check are up.
  const coManagerCapSourceRef: { current: CoManagerCapSource | null } = { current: null };
  // N11: the first publisher key verified per app, kept beside the box's keys so an uninstall or a
  // restore of app data cannot touch it.
  const publisherPins = new PublisherPins(join(dataDir, "publisher-pins.json"));
  await publisherPins.load();
  // N14: the security sliver's record, kept with the pins for the same reason.
  const securitySliver = new SecuritySliver(join(dataDir, "security-sliver.json"));
  await securitySliver.load();
  {
    // The CA lease this box checks against, watched daily: a notice while there is time to update.
    const watchCa = () => {
      let chain = null;
      try {
        chain = caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
      } catch {
        chain = null;
      }
      void reportCaLease(securitySliver, chain, Date.now()).catch(() => {});
    };
    watchCa();
    const t = setInterval(watchCa, 6 * 3600_000);
    if (typeof t.unref === "function") t.unref();
    // Other servers still missing an access-list change, one line per app.
    const replicaLines = new Set<string>();
    const watchReplicas = () => {
      const sync = accessSyncRef.current;
      if (!sync) return;
      const plan = offlineReplicaSliverPlan(sync.pending(), replicaLines, Date.now());
      for (const r of plan.raise) replicaLines.add(r.target);
      for (const k of plan.resolve) replicaLines.delete(k.slice("offline-replicas:".length));
      void applySliverPlan(securitySliver, plan).catch(() => {});
    };
    const r = setInterval(watchReplicas, 5 * 60_000);
    if (typeof r.unref === "function") r.unref();
  }
  const podsPeersRef: { current: PodsPeers | null } = { current: null };
  // Separate lists per server (feat/marketplace): the owner's surface, wired by
  // wireOwnerHandlers once the sync exists.
  const listScopeRef: ListScopeRef = { current: null };
  const {
    pullStateStore,
    updateServer,
    updateClient,
    updateScheduler,
    cloneService,
  } = wireUpdatePack({
    env: env as RuntimeEnv,
    dataDir,
    identityKeypair,
    publisherPins,
    securitySliver,
    subscriberRegistry,
    alertInbox,
    servicePlatformRef: servicePlatformRefForServer,
    appRemovedHooks,
  });

  // ---- Phone-pollable AlertInbox HTTP + admin proxy + identity rotate ----
  const additionalHandlers = wirePreRuntimeHandlers({
    dataDir,
    alertInbox,
    pairedSessions,
    browserBundle,
  });
  // SEC-AUTH-002: every control-API route passes this principal gate first. A Remote session builds or
  // deploys only the one app a phone-signed delegation names.
  const delegations = new CompanionDelegations(
    authorityHub,
    pairedSessions,
    (d, sig, verify) =>
      !!cfg &&
      authorizeSensitiveOrder({
        order: d,
        signature: sig,
        verify,
        ownerIrkPub: cfg.irkPublicKey,
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
        now: Date.now(),
      }),
    (id) => servicePlatformRefForServer.current?.byServiceId(id) !== undefined,
  );
  additionalHandlers.unshift(
    centralAuthorization({
      isCompanionRequest: (r) => pairedSessions.isCompanionRequest(r),
      delegation: { allows: (t, s, op) => delegations.allows(t, s, op), sessionService: (id) => delegations.buildSessionService(id) },
    }),
  );

  // Provisioning-STATUS reporter — the SINGLE canonical channel the phone
  // polls (POST /api/order/<serial>/status).
  const reportStatus = buildStatusReporter({
    orderSerial,
    controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
  });

  // ---- Entitlement bundle (REQUIRED to start the tunnel client) ----
  // Loads (or relays-then-loads) the IRK-signed entitlement; on any failure
  // it reports the terminal `error` phase and exits — same behavior as the
  // inline try/catch it replaces.
  // With the hybrid hello (pq-suites.md §36) the box needs no IRK-signed entitlement: one on disk is kept only as the
  // version 2 fallback for a relay that predates version 3, and none is requested from the phone.
  const entitlementBundle = await loadEntitlementsOrExit({
    env: env as RuntimeEnv,
    cfg,
    dataDir,
    identityKeypair,
    custodian,
    reportStatus,
    optional: Boolean(keyd?.pqPublicKeyHex()) && process.env.FLAGSHIP_HYBRID_HELLO !== "0",
  });

  // Signed daemon-status heartbeat — populates `daemon_status` with REAL cert
  // info + a fresh heartbeat so /pods shows true current liveness (the proper
  // fix for the "never came online" regression; the /pods provision-status
  // bridge is the fallback when this hasn't run yet). Fired from onCertIssued
  // (first report the instant the cert lands) + periodically thereafter.
  // Late-binding cell for the gossip loop so the heartbeat (started here, before
  // the gossip loop wires) can report the live "services I lead" set (Phase 6
  // Part 3). Back-patched once the loop exists; null/absent ⇒ no leadsServices.
  const gossipLoopRef: { current: GossipLoop | null } = { current: null };
  // Late-binding source for `GET /api/leads` — the box's client-facing read of the
  // live per-service leadership map. Defaults to gossip-disabled (empty) and is
  // back-patched once gossip wires (below). The handler itself is registered the
  // moment the runtime is up, so /api/leads is ALWAYS served (200, gossipActive
  // false until/unless gossip enables) — mirroring /api/services' always-present
  // route (which 503s rather than 404s when its platform is absent).
  const leadsSnapshotRef: { current: () => LeadsSnapshot } = {
    current: () => ({ gossipActive: false, leads: {}, leader: null }),
  };
  // Late-binding cell for the on-service-delete teardown: ServicePlatform is
  // built inside startDaemonRuntime (below), but the route claimer + gossip loop
  // it must drive aren't wired until AFTER the runtime is up. Back-patched once
  // gossip wires; null ⇒ no-op (no gossip / no claimer = nothing to release).
  const onServiceRemovedRef: { current: ((slug: string) => Promise<void>) | null } = {
    current: null,
  };
  // Late-binding cell for the relay-trust lockdown controller (built inside
  // startDaemonRuntime, below). The heartbeat (started here, before the runtime
  // wires) reads the box's PER-BOX relay-trust verdict through this so the
  // signed box-trust-status rides every beat once the runtime is up. Null until
  // then ⇒ no trustStatus is signed/sent (additive; identical to an old box).
  const relayLockdownRef: { current: RelayLockdownController | null } = {
    current: null,
  };
  // The owner's server order (docs/server-order.md): who leads and who's next. A `server.order` command v1 (Q01 P29):
  // from an app, `.com`'s lane, the heartbeat reply or siblings' gossip, every copy through the box command gate; the
  // holder keeps the newest verified one across restarts.
  const serverOrder = cfg
    ? buildServerOrderHolder({
        path: `${dataDir}/server-order.json`,
        stkOf: (sid) => authStateRef.current?.holder.head()?.body.servers?.find((x) => x.serverId === sid)?.stkEd ?? null,
        // Tell the siblings, and acknowledge to `.com` at once (the beat
        // carries `orderIssuedAt`) so the apps stop showing the leader gray.
        onAdopt: () => {
          void gossipLoopRef.current?.tick().catch(() => {});
          statusHeartbeatRef.current?.orderChanged();
        },
        onLog: (m) => console.log(m),
      })
    : null;
  await serverOrder?.load();
  if (serverOrder) {
    commandRouterRef.current?.register("server.order", async (cmd) => ({ outcome: { adopted: await serverOrder.adoptVerified(cmd, "command") } }));
  }
  /** A server order relayed by `.com` or a sibling: only a newer one is worth a trip through the gate. */
  const offerServerOrder = (raw: unknown, source: string) => {
    const c = (raw as { command?: { issuedAt?: unknown } } | null)?.command;
    if (!serverOrder || !c || typeof c.issuedAt !== "number" || c.issuedAt <= serverOrder.issuedAt()) return;
    void commandRouterRef.current
      ?.submit(c)
      .then((r) => {
        if (!r.ok) console.warn(`[server-order] the order from ${source} was not taken: ${r.code}`);
      })
      .catch(() => {});
  };
  // The owner's serving time limit (the one dead-man setting; servingStore.ts): verified under the pinned
  // sensitive-order key, fed by the heartbeat reply and the admins' apps, sent in every HELLO.
  const servingRehelloRef: { current: (() => void) | null } = { current: null };
  const servingLockRef: { current: ServingLockController | null } = { current: null };
  const servingStore =
    cfg && env.serverFqdn
      ? new ServingStore({
          path: `${dataDir}/serving.json`,
          account: cfg.userId,
          boxPub: () => bytesToHexLocal(identityKeypair.publicKey),
          adminKey: bytesToHexLocal(cfg.adminRootPub ?? cfg.irkPublicKey),
          serverFqdn: env.serverFqdn,
          onChange: () => {
            servingRehelloRef.current?.();
            void servingLockRef.current?.checkOnce();
          },
          log: (m) => console.log(m),
        })
      : null;
  await servingStore?.load();
  // The relay mesh (docs/architecture-v2/relay-mesh.md §9): the box signs an attachment for the relay that holds its
  // tunnel, follows signed move hints only to blessed relays in the directory, and checks its relay hourly.
  const relayMeshBox =
    cfg && env.serverFqdn && env.controlPlaneBaseUrl && process.env.FLAGSHIP_RELAY_MESH !== "0"
      ? await buildRelayMeshBox({
          dataDir,
          serverFqdn: env.serverFqdn,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          boxPub: bytesToHexLocal(identityKeypair.publicKey),
          regGen: () => servingStore?.view().regGen ?? 1,
          sign: (m) => custodian.signAsBox(m),
          note: (kind, detail, ok) => activityLog.note(kind, detail, { ok }),
          tunnelPort: hubPortOf(resolvedTunnelHub),
        })
      : null;
  const statusHeartbeatRef: { current: DaemonStatusHeartbeat | null } = { current: null };
  // A server created to restore a backup waits for it (docs/server-backup-
  // and-clone.md): the owner's `server.restore` command, sent once the box has
  // joined, opens the wait, and Home shows "Waiting for its backup" from the heartbeat.
  const restoreWait = cfg
    ? buildRestoreWait({
        path: `${dataDir}/restore-wait.json`,
        donePath: `${dataDir}/restore-done.json`,
        hasApps: () => (runtime.servicePlatform?.list().length ?? 0) > 0,
        onChange: () => statusHeartbeatRef.current?.backupWaitChanged(),
        note: (kind, detail) => activityLog.note(kind, detail),
        log: (m) => console.log(m),
      })
    : null;
  await restoreWait?.load();
  // The backup policy (phone / peer / none) and the size limit it sets
  // (docs/server-backup-and-clone.md, "Backup policy"): chosen at create time
  // beside the pairing order, changed from the server page, signed under the
  // sensitive-order authority.
  const backupPolicy = cfg
    ? new BackupPolicyStore({
        path: `${dataDir}/backup-policy.json`,
        serverDomain: env.serverFqdn!,
        peerAllowed: () => process.env.FLAGSHIP_PEER_BACKUP === "on",
        authorize: (order, sig) =>
          authorizeSensitiveOrder({
            ownerIrkPub: cfg.irkPublicKey,
            ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
            username: cfg.userId,
            order,
            signature: sig,
            verify: verifyBackupPolicy,
          }),
        log: (m) => console.log(m),
      })
    : null;
  await backupPolicy?.load();
  // Migrate's pause (docs/server-migration.md, "Data path"): the apps are
  // paused while the server moves, and their URLs say so.
  const migratePause = cfg
    ? buildMigratePause({
        path: `${dataDir}/migrate-pause.json`,
        containers: () => (servicePlatformRefForServer.current?.list() ?? []).map((a) => `flagship-${a.serviceId}`),
        run: async (args) => {
          const { realCommandRunner } = await import("./serviceRunner.js");
          await realCommandRunner.run("docker", args);
        },
        note: (kind, detail, ok) => activityLog.note(kind, detail, { ok: ok ?? true }),
        log: (m) => console.log(m),
      })
    : null;
  await migratePause?.load();
  // Peer backup between accounts (docs/peer-backup.md): runs while the policy
  // is Peer. Its pool is 2/3 of the disk, from the backup cap once that's up.
  const peerCapRef: { current: { reservedForPeersBytes(): number | null } | null } = { current: null };
  const peerEngine =
    cfg && backupPolicy && swkHex && env.controlPlaneBaseUrl && env.serverFqdn
      ? new PeerBackupEngine({
          serverId: env.serverFqdn,
          dataDir,
          pbk: derivePeerBackupKey(swkBytes!),
          sign: (msg) => custodian.signAsBox(msg),
          comBaseUrl: env.controlPlaneBaseUrl,
          policy: backupPolicy,
          reservedForPeersBytes: () => peerCapRef.current?.reservedForPeersBytes() ?? null,
          log: (m) => console.log(`[peer-backup] ${m}`),
        })
      : null;
  const adoptPairingSiblings = async (json: string) => {
    await backupPolicy?.adoptFromPairingJson(json);
  };
  const statusHeartbeat = startDaemonStatusHeartbeat({
    serverDomain: env.serverFqdn!,
    sign: (msg) => custodian.signAsBox(msg),
    readStkHybrid: () => stkHybridRef.current,
    controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
    onDoorbell: (raw: unknown) => {
      doorbellRef.current?.update(raw);
      // pq-suites.md §26.7.2: the doorbell carries the account's head receipt; the holder verifies and cross-checks it.
      const receipt = (raw as { receipt?: unknown } | null)?.receipt;
      const holder = authStateRef.current?.holder;
      if (receipt !== undefined && holder) void holder.offerReceipt(receipt).catch((e: Error) => console.warn(`[auth-state] doorbell receipt: ${e.message}`));
    },
    readHeadReceipt: () => authStateRef.current?.holder.newestReceipt() ?? null,
    // Unsigned hints: a plan or policy revision other than the signed rights held means fetch them now (rate-limited).
    onAccountTier: (tier: string, rightsRevision?: number) => {
      const r = featureRightsRef.current;
      const held = r?.summary();
      const plan = tier === "hobby" ? "pro" : tier === "maker" ? "pro-max" : tier;
      const stale = !held || r!.state() === "unknown" || (rightsRevision !== undefined && rightsRevision !== held.policyRevision) || (!held.plan.startsWith("business") && held.plan !== plan);
      if (r && stale) void r.refreshSoon(5 * 60_000).catch(() => {});
    },
    ...(servingStore ? { onServing: (raw: unknown) => void servingStore.offer(raw, ".com") } : {}),
    ...(serverOrder
      ? {
          onServerOrder: (raw: unknown) => offerServerOrder(raw, ".com"),
          readOrderIssuedAt: () => serverOrder.issuedAt(),
        }
      : {}),
    readLeads: () => gossipLoopRef.current?.currentLeads() ?? [],
    readRuns: () => servicePlatformRefForServer.current?.list().map((a) => a.slug),
    readTrustStatus: () => relayLockdownRef.current?.trustStatus() ?? null,
    readAwaitingBackup: () => restoreWait?.heartbeatView() ?? null,
    readUmkMigration: () => umkMigrationRef.current?.cachedView() ?? null,
    readDiskKeyslot: () => (custodian instanceof KeydCustodian ? custodian.diskKeyslotReport() : null),
  });
  statusHeartbeatRef.current = statusHeartbeat;
  // The owner's proxy failing: Activity, a report to .com (push + /pods), and the lane that
  // lets the owner fix or clear it while the box is offline (docs/outbound-proxy.md "Failure handling").
  if (outboundProxy) {
    const hub = hostPortOf(resolvedTunnelHub);
    outboundProxy.net.setCriticalHosts([hub.host]);
    void outboundProxy
      .startLane({
        controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
        signAsBox: (msg) => custodian.signAsBox(msg),
        note: (kind, detail, o) => activityLog.note(kind, detail, o),
        ohttpConfigPath: `${dataDir}/ohttp-config.json`,
        // The boot unlock's private relay, on a box whose boot partition holds the unlock's settings.
        ...((() => {
          const bootDir = process.env.FLAGSHIP_BOOT_DIR ?? "/boot";
          return existsSync(join(bootDir, "flagship-boot-host"))
            ? { bootOhttp: { ohttpPath: join(bootDir, "flagship-ohttp"), fallbackPath: join(bootDir, "flagship-ohttp-fallback") } }
            : {};
        })()),
        probeTarget: () => hostPortOf(resolvedTunnelHub),
        communityTrust: () => ({
          caKeys: caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" }).authorizedCaKeys(Date.now()),
          seedHex: communityRelaySeed(dataDir),
        }),
      })
      .catch((e: Error) => console.warn(`[outbound-proxy] lane didn't start: ${e.message}`));
  }
  const liveCertInfoRef: {
    current: { notAfter?: number; notBefore?: number; sans?: string[] } | null;
  } = { current: null };
  // The live leaf cert, for the signed LAN hint (it binds the hint to the
  // fingerprint the phone pins). Same source as the status heartbeat.
  const liveCertPemRef: { current: string | null } = { current: null };

  // Cross-owner app chat (chat/system.ts): frames go to an app's canonical name and the box that holds
  // that name at the relay is the one that talks; the notifier is bound later (setNotifier).
  const chatPodsRef: { current: import("./accessPeers.js").PodsPeers | null } = { current: null };
  const chatApex = (env.serverFqdn && apexFromBoxFqdn(env.serverFqdn)) || "flagship.services";
  const crossOwnerChat =
    cfg && env.controlPlaneBaseUrl && env.serverFqdn
      ? await (async () => {
          const { buildCrossOwnerChat } = await import("./chat/system.js");
          const { chatAppHost } = await import("./chat/wire.js");
          const self = env.serverFqdn!.toLowerCase();
          return buildCrossOwnerChat({
            self,
            account: cfg.userId,
            apex: chatApex,
            controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
            sign: (m) => custodian.signAsBox(m),
            holdsName: (app) => {
              const host = chatAppHost(app, cfg.userId, chatApex);
              if (runtime.urlController.list().some((f) => f.toLowerCase() === host)) return true;
              // No gossip (no CGK), so no box claims the name: the first live server in the owner's order speaks for the account.
              return gossipLoopRef.current === null && (chatPodsRef.current?.firstLive() ?? self) === self;
            },
          });
        })()
      : undefined;

  // The admin's grant for the account's app names on this box's certificate (serverWildcardGrant.ts).
  const wildcardGrants =
    cfg && env.serverFqdn
      ? new ServerWildcardGrantStore({
          path: join(dataDir, "server-wildcard-grant.json"),
          serverDomain: env.serverFqdn,
          stkPubHex: bytesToHexLocal(identityKeypair.publicKey),
          authority: () => ({ ownerIrkPub: cfg.irkPublicKey, ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}), username: cfg.userId }),
        })
      : null;
  const wildcardGrant = (await wildcardGrants?.load()) ?? undefined;

  let runtime: DaemonRuntime;
  try {
    // A Docker repaired after boot took the box's networks with it: restart
    // (systemd's Restart=always) so they and the apps come up on it again.
    setDockerRepairedHook((why) => {
      console.warn(`[docker] ${why}; restarting the daemon to set up again`);
      setTimeout(() => process.exit(0), 1000);
    });
    const syncHeldAtBoot = heldAtBoot(dataDir);
    runtime = await startDaemonRuntime({
      submitCommand: (command, beside) => commandRouterRef.current?.submit(command, beside) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
      ...(directAccess ? { directAccess } : {}),
      // Live sync's write fence (docs/app-sync-and-failover.md §10): a copy, or a master without the crown, never starts.
      appStartGate: (id) => {
        const sync = appSyncRef.current;
        return (sync ? sync.holdStopped(id) : syncHeldAtBoot.has(id)) ? HELD_REASON : null;
      },
      // The same fence for visitors: a synced app's server-specific and direct names answer the cluster page here.
      clusterElsewhere: (id) => {
        const sync = appSyncRef.current;
        return sync ? sync.holdStopped(id) : syncHeldAtBoot.has(id);
      },
      clusterApps: () => appSyncRef.current?.clusterApps() ?? new Set<string>(),
      // The overlay's UDP path (docs/overlay-network.md §9): only with the release's pinned QUIC binary.
      ...(() => {
        const bin = pinnedOverlayBinary(process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship");
        if (!bin.path) {
          console.log(`[overlay] UDP path not available (${bin.reason})`);
          return {};
        }
        return {
          overlayUdp: {
            binary: bin.path,
            listenPort: Number(process.env.FLAGSHIP_OVERLAY_UDP_PORT ?? 0) || 0,
            stkPubHex: Buffer.from(custodian.boxPublicKey()).toString("hex"),
            sign: (msg: Uint8Array) => custodian.signAsBox(msg),
            echoEndpoints: () => fetchUdpEchoEndpoints(env.controlPlaneBaseUrl),
            strangerDirect: () => strangerDirect?.enabled() === true,
          },
        };
      })(),
      serverFqdn: env.serverFqdn!,
      identityPrivKey,
      custodian,
      ...(crossOwnerChat ? { crossOwnerChat } : {}),
      ...(wildcardGrant ? { serverWildcardGrant: wildcardGrant } : {}),
      ...(wildcardGrants ? { serverWildcardGrantNow: () => wildcardGrants.current() ?? undefined } : {}),
      ...(servingStore ? { regGen: () => servingStore.view().regGen } : {}),
      ...(opaqueTls ? { opaqueTls } : {}),
      ...(rustOnBox ? { rustCore: { mode: () => reconcilerMode } } : {}),
      ...(doorbellRef.current ? { doorbell: doorbellRef.current } : {}),
      tunnelHubUrl: endpoints.endpoints.tunnelHub,
      ...(servingStore ? { servingHello: { fields: () => servingStore.helloFields(), rehelloRef: servingRehelloRef } } : {}),
      ...(servingStore ? { servingAppsAllowed: () => servingStore.appsAllowed() } : {}),
      ...(relayMeshBox ? { relayMesh: relayMeshBox } : {}),
      controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
      acmeEmail: env.acmeEmail!,
      acmeEnvironment: env.acmeEnvironment!,
      wildcard: env.wildcard,
      dataDir,
      ...(entitlementBundle ? { entitlements: () => entitlementBundle } : {}),
      ...(keyd?.pqPublicKeyHex() && process.env.FLAGSHIP_HYBRID_HELLO !== "0"
        ? {
            hybridHello: {
              serverId: env.serverFqdn,
              stkPubHex: Buffer.from(identityKeypair.publicKey).toString("hex"),
              signHybrid: (m: Uint8Array) => keyd.signHybridAsBox(m),
              binding: () => stkBindingWireRef.current,
              ready: () => stkPqIdentityRef.current !== null && stkBindingWireRef.current !== null,
            },
          }
        : {}),
      ...(peerEngine
        ? { peerMail: { announcements: (relayId?: string) => peerEngine.mailboxAnnouncements(relayId), onMail: (id: string, e: Uint8Array) => peerEngine.handleMail(id, e) } }
        : {}),
      // LAN-direct (docs/lan-direct.md): on by default at :443 on the box's
      // private LAN addresses only; FLAGSHIP_LAN_DIRECT=0 keeps the box
      // relay-only.
      ...(process.env.FLAGSHIP_LAN_DIRECT === "0"
        ? {}
        : { lanDirect: { port: lanPortFromEnv(process.env.FLAGSHIP_LAN_PORT) } }),
      // Every app in its own gVisor sandbox (docs/app-runtimes.md §5.1).
      appSandbox: true,
      healDocker: true,
      // Owner-override resolution for relay-trust: reads the owner-signed
      // relay TrustExceptions from `.com` + verifies them against the box's
      // IRK-anchored roster (anchor = the provisioned owner IRK). ONE
      // phone-signed override, fanned out via `.com`, thereby satisfies this
      // box too. Only when the box knows its owner (cfg present).
      ...(cfg
        ? {
            resolveRelayTrustExceptions: makeRelayTrustExceptionResolver({
              username: cfg.userId,
              ownerIrkPub: cfg.irkPublicKey,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
            }),
            // Real STK-signed push-relay SOS (category "cert-alert") when the
            // box locks down under ENFORCE — replaces the log-only default. The
            // authoritative detail rides the signed /pods box-trust-status; this
            // is the proactive owner wake.
            onRelaySos: () => {
              void sendRelayTrustAlert({
                targetUsername: cfg.userId,
                signer: custodian,
                controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
                log: (l) => console.log(l),
              });
            },
          }
        : {}),
      // The box serves the certificate it already holds because it can't get a
      // new one yet: say which one it is (screens and the LAN hint use it), nothing more.
      onCertFallback: (cert, notAfter, names) => {
        liveCertInfoRef.current = liveCertInfo(cert.certPem, notAfter, names);
        liveCertPemRef.current = cert.certPem;
        // The boot-health gate asks that the box serve its owner over TLS and send a signed heartbeat. A certificate
        // it holds and serves (after a stack switch: the one keyd took over) for its own name, well in date, meets
        // both once the heartbeat carries it; new ones are still ordered and replace it. One close to its end never
        // counts, so no update or switch is kept on a certificate about to lapse.
        if (fallbackCountsAsHealthy(env.serverFqdn!, names, notAfter, Date.now())) {
          statusHeartbeat.update(cert, notAfter, names);
          selfUpdateHealth.markHeartbeat();
        }
      },
      // The cert has landed and HTTPS is genuinely serving — the real
      // "your server is live" moment. Report it ONCE on the single canonical
      // channel (idempotent: only the first cert/renewal POSTs `live`). Cert
      // acquisition is async + retried in-process (the daemon stays up across
      // transient ACME failures rather than process.exit-ing), so `live` is
      // gated here on the cert actually landing — not when startDaemonRuntime
      // resolves (which happens BEFORE the first cert attempt).
      onCertIssued: (cert, notAfter, names) => {
        liveCertInfoRef.current = liveCertInfo(cert.certPem, notAfter, names);
        liveCertPemRef.current = cert.certPem;
        void reportStatus("live");
        // Feed the signed daemon-status heartbeat with the freshly-issued
        // cert so /pods gets REAL fingerprint/validity/issuer + a fresh
        // lastReported (true liveness), fired immediately + on renewals.
        statusHeartbeat.update(cert, notAfter, names);
        // Self-update boot health-gate: a signed heartbeat just fired — the
        // second of the two health signals a staged update needs to COMMIT.
        selfUpdateHealth.markHeartbeat();
      },
      // Fine-grained ACME observability stays in the daemon log only — it is
      // NOT its own UI vocabulary on the canonical channel (the `sealing`/
      // `live` window covers it for the phone). Pass an optional detail string
      // through on the (still un-`live`) sealing window so a stuck cert is
      // locatable, without minting a new phase. `reportStatus` is idempotent
      // per phase, so this only refreshes the detail until `live` lands.
      onAcmePhase: (phase) => {
        if (typeof phase === "string" && phase.length > 0) {
          void reportStatus("sealing", `acme: ${phase}`.slice(0, 280));
        }
      },
      // An ACME attempt failed — the runtime backs off + retries IN-PROCESS
      // (the box stays up so LE can reach it for TLS-ALPN-01 and DNS-01 has
      // time to propagate). Surface the real cause as the terminal canonical
      // `error` phase so the phone shows it, but DO NOT exit.
      onCertAttemptFailed: (attempt, error) => {
        void reportStatus("error", `acme attempt ${attempt}: ${error}`.slice(0, 280));
      },
      orders,
      servicePlatform: {
        onAppsChanged: () => statusHeartbeat.appsChanged(),
        // Construct the ServicePlatform (the services / build / deploy / screens
        // / vibe surfaces) when the box has its owner identity AND a sealing key.
        // host{username,irkPub} come from the persisted config; the SWK from
        // FLAGSHIP_SWK_HEX / /var/flagship/swk.hex. ALL THREE are required by the
        // runtime gate — previously NONE were passed, so the platform never
        // constructed on any box (GET /api/services → 503). A box without a
        // config or an SWK still runs platform-less (unchanged), so this only
        // turns the platform ON where those inputs exist.
        hostUsername: cfg?.userId,
        hostIrkPub: cfg?.irkPublicKey,
        // The alias poll goes to the control plane this box registered with (the gym's
        // included), not to the production default; a rename then reaches the box's routing.
        aliasReconcilerComBase: env.controlPlaneBaseUrl,
        // Slice D (D-2) — the pinned admin master root; when present, service-
        // membership invite/mutation are admin-gated (absent ⇒ legacy owner-IRK).
        ...(cfg?.adminRootPub ? { hostAdminRootPub: cfg.adminRootPub } : {}),
        // The box's own daemon identity keypair — accepted as an ADDITIVE
        // host-authority signer so a box-originated build-modes deploy
        // (which signs installs with this key, since the owner IRK private
        // half is phone-held) is accepted by ServicePlatform.install. The
        // phone-signed install path still verifies the owner IRK.
        hostIrk: identityKeypair,
        operations: { hub: authorityHub, grantDeps: [AUTHORITY_ROOT] },
        swk: swkHex ? custodian.asSwkOps() : undefined,
        // The data-services compose stack writes its admin creds here on
        // first boot. If it's missing, the runtime degrades gracefully:
        // apps declaring `data.stores` will refuse to install with a
        // clear error, but apps without data are unaffected.
        dataServicesEnvFile: process.env.FLAGSHIP_DATA_SERVICES_ENV ?? "/var/flagship/data-services.env",
        appAuthTokens,
        domainGate: browserBundle?.domainGate,
        tabRegistry: browserBundle?.tabRegistry,
        pullStateStore,
        cloneService,
        // On-service-delete teardown of the per-service route. Late-bound: the
        // gossip claimer + loop are wired below, after the runtime is up.
        onServiceRemoved: (slug) => onServiceRemovedRef.current?.(slug),
        onAppEvent: (kind, serviceId) => {
          // An uninstalled app's access state goes with it, so a reinstall
          // under the same id doesn't inherit its members or ranks.
          // A new or redeployed app gets its freshness checkpoint now, not at the next minute tick: an invitee's first
          // request right after the install would otherwise be turned away as stale.
          if (kind !== "app.removed") setTimeout(() => void renewFreshnessRef.current?.().catch(() => {}), 0);
          if (kind === "app.removed") void serviceAccessRef.current?.forget(serviceId).catch(() => {});
          if (kind === "app.removed") void accessSyncRef.current?.forget(serviceId).catch(() => {});
          if (kind === "app.removed") for (const hook of appRemovedHooks) void hook(serviceId).catch(() => {});
          activityLog.note(
            kind,
            kind === "app.installed"
              ? `Installed ${serviceId}.`
              : kind === "app.updated"
                ? `Redeployed ${serviceId}.`
                : `Removed ${serviceId}.`,
            { target: serviceId },
          );
        },
      },
      additionalHandlers,
      updateServer,
    });
    servicePlatformRefForServer.current = runtime.servicePlatform;
    await runtime.appApiKeyStore.attachAuthority({
      family: new TokenFamily(authorityHub, "app-api-key", "account"),
      parentOf: () => [AUTHORITY_ROOT],
    });
    // Self-update boot health-gate: startDaemonRuntime resolves only after the
    // supervised tunnel's first HELLO_ACK — the first of the two health signals.
    selfUpdateHealth.markTunnelUp();
    if (orders) {
      console.log(
        `[daemon] orders-from-user endpoint enabled (verify key: ${pskPubHex ? "psk.pub.hex" : "owner IRK"})`,
      );
    } else console.log(`[daemon] no owner IRK / psk; orders endpoint disabled`);

    // Secret-free pairing: come online ALREADY paired (no manual "Pair this
    // server" tap), with NO secret in the recipe. Two modes (both need the owner
    // IRK, cfg, to verify the order):
    //   OFFLINE (advanced/embed): the recipe carries the owner-IRK-signed
    //     `add-paired-session` order in plaintext (`pairingOrder` sibling) — add
    //     it LOCALLY, no `.com` call.
    //   DEFAULT (online): the recipe carries NO pairing material; the phone
    //     deposits the order SEALED to THIS box's identity into the `.com`
    //     pairing-deposit lane AFTER we register, so we POLL that lane on the
    //     heartbeat cadence until we claim it (mirrors the SWK consumer).
    // Fire-and-forget + best-effort; never blocks bring-up.
    if (cfg) {
      const pairingMarker = filePairingMarkerStore(`${dataDir}/pairing-claimed.json`);
      void (async () => {
        const embedded = await pairingOrderFromInstallBlob();
        if (embedded) {
          const out = await addEmbeddedPairing({
            embeddedJson: embedded,
            serverFqdn: env.serverFqdn!,
            ownerIrkPub: cfg.irkPublicKey,
            pairedSessions,
            markerStore: pairingMarker,
            onVerified: async (json) => {
              await adoptPairingSiblings(json);
            },
            onLog: (m) => console.log(m),
          });
          // An embedded order that doesn't verify falls through to the poller
          // (a box might also carry a fresh `.com` deposit).
          if (out.added) return;
        }
        if (!env.controlPlaneBaseUrl) return;
        const pairingPoller = buildPairingDepositPoller({
          serverFqdn: env.serverFqdn!,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          ownerIrkPub: cfg.irkPublicKey,
          unsealToBox: (blob) => custodian.unsealPairingOrder(blob),
          pairedSessions,
          ...depositReads(),
          markerStore: pairingMarker,
          onVerified: async (json) => {
              await adoptPairingSiblings(json);
            },
          reopened: () => pairingReopened(dataDir),
          guard: (claim) => restarts.guard(() => accountKeyGate.guard(claim)),
          onLog: (m) => console.log(m),
        });
        pairingPoller.start();
        onRing("pairing", () => pairingPoller.pollOnce());
        process.once("SIGTERM", () => pairingPoller.stop());
        process.once("SIGINT", () => pairingPoller.stop());
        console.log("[daemon] no embedded pairing — pairing-deposit consumer armed (secret-free recipe)");
      })();
    }
    console.log(
      `[daemon] tunnel online for ${env.serverFqdn}; ACME issuance running in-process (cert installs asynchronously)`,
    );

    // Client-facing per-service leadership read. Registered the moment the
    // runtime is up so `/api/leads` is ALWAYS served on the box's pinned pipe
    // (unauth + CORS-wrapped, exactly like /api/services). `leadsSnapshotRef`
    // defaults to gossip-disabled and is back-patched when gossip wires below.
    runtime.addHandler(
      buildLeadsHttpHandler({
        serverFqdn: env.serverFqdn!,
        snapshot: () => leadsSnapshotRef.current(),
        commit: currentCommitProvider,
      }),
    );
    // Peer-backup shard transport (box↔box). Registered on the PUBLIC pipe —
    // peers dial https://<fqdn>/api/peer-backup/frames; the handler verifies
    // the caller's STK envelope against the .com directory and owner-scopes
    // reads. 503s until wirePeerBackup had identity + .com reachability.
    runtime.addHandler(pbFramesHandler);
    // Org directory connectors (docs/org-directory.md): SCIM 2.0 at /scim/v2 and LDAP pull, on an org
    // box only. They propose changes sealed to the org admins and never hold an org key.
    if (cfg?.orgId && cfg.orgGenesisHash && env.controlPlaneBaseUrl) {
      const directory = startDirectoryConnectors({
        rt: new ConnectorRuntime({
          dataDir,
          orgId: cfg.orgId,
          serverDomain: cfg.serverId,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          pin: currentOrgPin,
          boxKemSeed: () => orgBoxKemSeed(dataDir),
          fetchImpl: orgReadFetch,
          log: (m) => console.warn(m),
          note: (kind, text, ok) => activityLog.note(kind, text, { ok }),
          newPeopleAllowed: () => featureRightsRef.current?.flag("org.directory-connectors") === true,
        }),
        dataDir,
        note: (kind, text, ok) => activityLog.note(kind, text, { ok }),
        log: (m) => console.warn(m),
      });
      runtime.addHandler(directory.handler);
      process.once("SIGTERM", () => directory.stop());
    }
    outboundProxy?.onChange(() => runtime.reconnectTunnel());
    // startDaemonRuntime now resolves once the tunnel is connected and the
    // local API + TLS server are serving — BEFORE the first ACME attempt
    // (cert acquisition is async + retried so a transient ACME failure can't
    // take the box down). The tunnel-online milestone is no longer its own UI
    // phase: the canonical channel already shows `pairing` (entitlement loaded)
    // and advances to `live` from `onCertIssued` once the cert lands.

    // Wire vibe-code + build-modes + the /api/screens/* BFF + the re-pair
    // watcher onto the live runtime (servicePlatform / appBackup /
    // urlController are now populated). These share a dense web of locals
    // (the vibe registry, build journal, BYOK harness/credentials, the
    // deploy session), so they're wired as ONE cohesive unit rather than
    // threading ~15 values through separate builders. Also starts the
    // update-pack scheduler. Same order + side effects as before.
    await wireRuntimeSurfaces({
      directAccess,
      strangerDirect,
      servingStore,
      wildcardGrants,
      publisherPins,
      securitySliver,
      frontPage,
      activityLog,
      restoreWait,
      backupPolicy,
      migratePause,
      peerEngine,
      peerCapRef,
      serverOrder,
      serviceAccessRef,
      accessPrincipals,
      coManagerCapSourceRef,
      accessSyncRef,
      siblingFetchRef,
      podsPeersRef,
      listScopeRef,
      runtime,
      cfg,
      env: env as RuntimeEnv,
      dataDir,
      swkHex,
      swkBytes,
      identityKeypair,
      custodian,
      pairedSessions,
      authorityHub,
      restoredAccess,
      accessPeersRef,
      delegations,
      browserBundle,
      alertInbox,
      backupLoop,
      repairAccumulator,
      companionTicketStore,
      companionWriteRequestStore,
      pullStateStore,
      updateClient,
      updateScheduler,
      liveCertInfoRef,
      liveCertPemRef,
      hostPowerRunner,
      stkHybridSigner: keyd?.pqPublicKeyHex() ? (m: Uint8Array) => keyd.signHybridAsBox(m) : null,
      retail: retailImage ? { image: retailImage } : null,
    });
  } catch (e) {
    const msg = (e as Error).message ?? String(e);
    console.error(`[daemon] runtime startup failed: ${(e as Error).stack ?? e}`);
    // Surface the terminal failure to the phone on the single canonical
    // channel before exiting; the detail carries the real cause. Await briefly
    // so the POST has a chance to land before exit.
    await reportStatus("error", `startup: ${msg}`.slice(0, 280));
    process.exit(1);
  }

  // Back-patch the heartbeat's trust-snapshot source now that the runtime's
  // relay-trust lockdown controller exists. From here the signed
  // box-trust-status rides every beat (detect + propagate — NOT gated by
  // FLAGSHIP_RELAY_TRUST_ENFORCE; only the data-plane lockdown is).
  relayLockdownRef.current = runtime.relayLockdown;

  // ---- Owner-IRK handlers: serving lock + power + front-page + journal ----
  // Production-only (needs cfg.irkPublicKey). Mounts onto the live runtime and
  // starts the serving lock (it does nothing unless the owner's verified
  // policy says lock-server).
  await wireOwnerHandlers({
    pairedSessions,
    servingStore,
    servingLockRef,
    publisherPins,
    appRemovedHooks,
    serverOrder,
    readStkHybrid: () => stkHybridRef.current,
    readStkPqIdentity: () => stkPqIdentityRef.current,
    authorityHub,
    restoredAccess,
    frontPage,
    activityLog,
    serviceAccessRef,
    accessPrincipals,
    coManagerCapSourceRef,
    accessSyncRef,
    siblingFetchRef,
    accessPeersRef,
    runtime,
    cfg,
    env: env as RuntimeEnv,
    autoUnlockSuppressor,
    hostPowerRunner,
    servicePlatformRef: servicePlatformRefForServer,
    identityKeypair,
    custodian,
    backupLoop,
    migratePause,
    listScopeRef,
    notifyListsMerged: cfg
      ? () =>
          void sendPushRelay({
            category: "access-lists",
            targetUsername: cfg.userId,
            signer: custodian,
            controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
            logTag: "[access-scope] lists-merged push",
            log: (l) => console.log(l),
          })
      : null,
  });

  // ---- The owner's switch between the classic stack and arch-v2 (archV2Switch.ts) ----
  // An app counts as back when its own container runs again.
  if (cfg && env.serverFqdn) {
    runtime.addHandler(
      buildArchV2SwitchHttp({
        components: () => readRustComponentStatuses(),
        serverId: env.serverFqdn,
        ownerIrkPub: cfg.irkPublicKey,
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
        activeGrants: () => accessPrincipals.book?.adminGrants() ?? [],
        gate: ownerOnlyGate(pairedSessions, pairedSessions),
        switcher: archV2Switcher,
        usedNonces: fileUsedNonceStore(`${process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship"}/arch-v2-used-nonces.json`, undefined, "Stack switch orders sent before now are refused; send the switch again."),
        config: () => loadArchV2Config(),
        engine: () => activeEngine(),
        requestRestart: () => {
          console.log("[arch-v2-switch] restarting to move this server");
          process.exit(0);
        },
      }),
    );
  }
  if (cfg && env.serverFqdn) {
    const ownershipFacts = async () => {
      const apps = await inspectNetwork(realCommandRunnerStatic, "flagship-apps").catch(() => null);
      return readCutoverFacts({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        stack: loadArchV2Config().rust === "on" ? "arch-v2" : "classic",
        engine: activeEngine(),
        appNetworks: apps?.subnets ?? [],
      });
    };
    // The arch-v2 default is Rust (owner, 2026-11-02): with no order ever sent, each Rust owner is taken
    // once the cut-over rule clears it (core's agreeing passes, the pinned ingress), then the daemon restarts.
    if (rustOnBox && rustOwnership.chosenBy === "default") {
      const holdOneUntil = Date.now() + 30 * 60_000;
      const tryCutover = () =>
        void autoCutover({
          current: () => rustOwnership,
          facts: ownershipFacts,
          save: (o) => saveOwnership(o),
          log: (m) => console.log(m),
          holdOneUntil,
          // The restart would fail a build going live (the gym's runtimes group lost one to it).
          busy: () => (buildBusyRef.current?.() ? "a build is being staged or going live" : null),
        })
          .then((changed) => {
            if (!changed) return;
            restarts.request("[rust-ownership] every component starts under the new setting");
          })
          .catch((e: Error) => console.warn(`[rust-ownership] arch-v2 default not taken yet: ${e.message}`));
      const t = setInterval(tryCutover, 60_000);
      if (typeof t.unref === "function") t.unref();
      setTimeout(tryCutover, 15_000).unref?.();
    }
    runtime.addHandler(
      buildOwnershipHttp({
        serverId: env.serverFqdn,
        ownerIrkPub: cfg.irkPublicKey,
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
        activeGrants: () => accessPrincipals.book?.adminGrants() ?? [],
        gate: ownerOnlyGate(pairedSessions, pairedSessions),
        current: () => rustOwnership,
        facts: ownershipFacts,
        save: (o) => saveOwnership(o),
        running: () => {
          const last = coreOwnership()?.lastResponse() ?? null;
          let ingress: unknown = null;
          try {
            ingress = JSON.parse(readFileSync("/run/flagship-rust/ingress.status", "utf8"));
          } catch {
            ingress = null;
          }
          return {
            reconciler: reconcilerMode,
            core: last ? { mode: last.mode, live: last.live, agreePasses: last.agreePasses, divergent: last.divergent, workloads: last.workloads, term: last.term } : null,
            proxyDecisions: { ...decisionStats },
            ingress,
            access: {
              mode: accessAuthorityStatus.mode,
              decisions: accessAuthorityStatus.decisions?.() ?? null,
              writes: accessAuthorityStatus.writes?.() ?? null,
            },
          };
        },
        requestRestart: () => {
          console.log("[rust-ownership] restarting so every component starts under the new setting");
          process.exit(0);
        },
      }),
    );
  }
  void archV2Switcher
    .settle({
      awaitHealthy: async () => (await selfUpdateHealth.whenHealthy(15 * 60_000)) && (await rustPathHealthy(loadArchV2Config(), (m) => console.log(m))),
      requestRestart: () => {
        console.log("[arch-v2-switch] restarting on the stack it had before");
        process.exit(0);
      },
    })
    .then((r) => r !== "none" && console.log(`[arch-v2-switch] trial: ${r}`))
    .catch((e: Error) => console.log(`[arch-v2-switch] trial check failed: ${e.message}`));

  // ---- Peer-backup periodic pass ----
  // Feed the BackupLoop the REAL data tree on a slow cadence (it previously
  // only ever ran with an empty file list — a ghost run that shipped nothing).
  // runOnce is a no-op while the owner has backup toggled OFF, and unchanged
  // restorable chunks are skipped, so an idle pass is cheap.
  if (backupLoop) {
    const backupIntervalMs = (() => {
      const raw = Number(process.env.FLAGSHIP_BACKUP_INTERVAL_MS);
      return Number.isFinite(raw) && raw >= 60_000 ? raw : 6 * 60 * 60_000;
    })();
    const loop = backupLoop;
    const backupTimer = setInterval(() => {
      void (async () => {
        const dataRoot = `${dataDir}/data`;
        const walkOpts = await dumpVolumesBeforeWalk(dataRoot, (m) => console.log(`[peer-backup] ${m}`), runtime.appRuntimes.dedicated);
        const files = await walkDataDir(dataRoot, {
          onLog: (m) => console.log(`[peer-backup] ${m}`),
          exclude: walkOpts.exclude,
          raiseCapFor: walkOpts.raiseCapFor,
        });
        const report = await loop.runOnce(files);
        if (report.chunksShipped > 0) {
          console.log(
            `[peer-backup] periodic pass: ${report.filesProcessed} files, ` +
              `${report.chunksShipped} chunks shipped, ${report.chunksSkipped} unchanged`,
          );
        }
      })().catch((e) =>
        console.log(`[peer-backup] periodic pass failed: ${(e as Error).message}`),
      );
    }, backupIntervalMs);
    if (typeof backupTimer.unref === "function") backupTimer.unref();
  }

  // ---- Server-migration consumer (docs/server-migration.md, the NEW box) ----
  // A freshly-provisioned pod polls `.com` for a migration assignment naming
  // its account. The admin-signed order is RE-VERIFIED under the config-pinned
  // authority before anything runs. The data comes on the archive path: the
  // owner's app has this box pull the old server's backup and restore it (a
  // server waiting for a backup), and the pre-seed is done once it is. On take-over the
  // box writes the re-home marker for the migrated name and restarts — the
  // same boot path transfer-a-box uses re-homes FQDN/cert/entitlement.
  // Armed only in production (cfg) with an SWK; a box with no session just
  // 404s cheaply on the heartbeat cadence.
  if (cfg && env.controlPlaneBaseUrl && env.serverFqdn && swkHex) {
    const controlPlaneBaseUrl = env.controlPlaneBaseUrl;
    const myServerDomain = env.serverFqdn;
    const migrationPoller = buildMigrationPoller({
      operations: { hub: authorityHub, grantDeps: [AUTHORITY_ROOT] },
      myServerDomain,
      myStk: identityKeypair,
      // The session's order is the owner's `server.migrate` command, judged here on this box's own account state.
      verifyOrder: async (command) => {
        const r = await (commandRouterRef.current?.verifyMigrateAsTarget(command) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }));
        if (!r.ok) return { ok: false, reason: `the migration order was refused (${r.code})` };
        const source = authStateRef.current?.holder.head()?.body.servers?.find((x) => x.serverId === r.sourceServerId);
        return source ? { ok: true, sourceDomain: source.domain } : { ok: false, reason: "the order names a server this account does not list" };
      },
      controlPlaneBaseUrl,
      // The data moves on the archive path (docs/server-migration.md, "Data
      // path"): the owner's app pauses the old server, makes its backup and
      // has this box pull and restore it as a server waiting for a backup.
      // The pre-seed (and the final delta) is done once that restore is.
      restore: async () =>
        restoreWait?.restoredAny()
          ? { complete: true }
          : { complete: false, detail: "waiting for the old server's backup" },
      onTakeOver: async ({ serverDomain }) => {
        activityLog.note("server.migration.taken-over", "This server took over the name from the old server.");
        // Symmetric restore step: the shard restore above landed `_dumps/**`
        // onto disk, but those are DUMPS — reload them INTO this fresh box's
        // data stack (psql < pg_dumpall / files tars into fresh volumes /
        // forgejo sqlite+repos) before it takes traffic. Idempotent +
        // best-effort per store; a store with no dump is simply skipped.
        // Without the data-services creds only the files folders reload.
        const dataRoot = `${dataDir}/data`;
        const envFile =
          process.env.FLAGSHIP_DATA_SERVICES_ENV ?? "/var/flagship/data-services.env";
        const creds = await loadDataServicesCreds(envFile);
        try {
          const rep = await reloadDataVolumes({
            dataRoot,
            runner: realVolumeDumpRunner,
            creds,
            dedicated: runtime.appRuntimes.dedicated,
            skipDedicated: (key: string) => appSyncRef.current?.holdStoppedInstance(key) ?? false,
            onLog: (m) => console.log(`[migration] ${m}`),
          });
          if (!rep.ok) {
            console.log(
              `[migration] volume reload had ${rep.errors.length} store failure(s); re-homing anyway`,
            );
          }
        } catch (e) {
          console.log(`[migration] volume reload failed (continuing): ${(e as Error).message}`);
        }
        // Re-home to the migrated name via the SAME marker+boot path
        // transfer-a-box uses (owner unchanged ⇒ same IRK): next boot
        // re-derives cert SANs for the migrated name, re-mints the A′ cert,
        // and the tunnel claims the name.
        const markerPath =
          process.env.FLAGSHIP_REHOME_MARKER ?? `${dataDir}/transfer-rehome.json`;
        await writeFileDurable(
          markerPath,
          JSON.stringify({
            newServerDomain: serverDomain,
            acquirerUsername: cfg.userId,
            acquirerIrkPubHex: bytesToHexLocal(cfg.irkPublicKey),
            oldServerDomain: myServerDomain,
            claimedAt: Date.now(),
          }),
        );
        console.log(
          `[migration] take-over complete — re-homing ${myServerDomain} → ${serverDomain}; restarting`,
        );
        process.exit(0);
      },
      ...bellFetch(),
      markerStore: fileMigrationMarkerStore(`${dataDir}/migration-state.json`),
      onLog: (m) => console.log(m),
    });
    migrationPoller.start();
    onRing("migration", () => migrationPoller.pollOnce());
    process.once("SIGTERM", () => migrationPoller.stop());
    process.once("SIGINT", () => migrationPoller.stop());
    console.log("[daemon] server-migration consumer armed");
  }

  // ---- Per-service leadership gossip loop (Phase 5) ----
  // CONTINUOUSLY gossips with account siblings to compute, per service, who
  // leads — then claims/releases the tier-2 leader-routed `<slug>.<user>` route
  // accordingly. ENTIRELY best-effort: disabled (no-op) when no CGK is
  // provisioned or no owner config exists. The `/internal/gossip` ingest handler
  // mounts on the live runtime; the announce+elect loop starts here. The route
  // claim/release is LIVE-wired to runtime.urlController (claim/release push a
  // tunnel HELLO update). Never throws / never bricks the daemon.
  const gossipLoop = await (async () => {
    if (!cfg) return null;
    try {
      // The name the relay routes and the box resolves (`slug`, or `slug--author` for another
      // author's app). Siblings must be labelled the same way or the election splits one app in two.
      const canonicalLabel = (a: { creator: string; slug: string }) => deriveUrlFragment(composeServiceId(a.creator, a.slug), cfg.userId);
      const selfStkHex = bytesToHexLocal(identityKeypair.publicKey);
      // Cert pre-warm seam: when this box becomes the route lead for a tier-2
      // `<slug>.<user>` meta-URL (gossip election round AND the route-nudge
      // handler), load its already-provisioned cert from the persisted ACME
      // store into the CertManager so the parked request isn't waiting on ACME.
      // It cannot MINT (that's the phone's IRK-signed `/api/service-certs/mint`
      // flow) — pre-warm = "load if already provisioned".
      const certPrewarm = runtime.certStore
        ? buildCertPrewarm({ certManager: runtime.certManager, store: runtime.certStore })
        : undefined;
      const result = await wireGossip({
        // The gossip key stays with the custodian (keyd on a hardened box); gossip gets its operations.
        ...(custodian.hasCgk ? { gossipCrypto: gossipCryptoFromOps(custodian) } : {}),
        user: cfg.userId,
        serverFqdn: env.serverFqdn!,
        identityPubHex: selfStkHex,
        birthDate: (await readAuthCodeBirthDate()) ?? Date.now(),
        urlController: runtime.urlController,
        ...(certPrewarm ? { certPrewarm } : {}),
        // A live-sync standby stays out of the app's election while its primary answers (appSync/manager.ts).
        listServiceSlugs: () =>
          servicePlatformRefForServer.current
            ?.list()
            .filter((a) => appSyncRef.current?.inElection(a.serviceId) ?? true)
            .map(canonicalLabel) ?? [],
        ...(serverOrder ? { serverOrder: { current: () => serverOrder.current(), rankOf: (stk: string) => serverOrder.rankOf(stk), offer: async (raw: unknown, from: string) => offerServerOrder(raw, from) } } : {}),
        headReceipts: {
          newest: () => authStateRef.current?.holder.newestReceipt() ?? null,
          offer: async (raw: unknown) => authStateRef.current?.holder.offerReceipt(raw),
        },
        // Gossip frames have never reached a sibling live, so the other
        // servers are also read from .com's list and asked directly: the same
        // view the one-list-per-app sync already leads by.
        extraSiblings: () => {
          const peers = podsPeersRef.current;
          if (!peers) return [];
          const labels = new Map((servicePlatformRefForServer.current?.list() ?? []).map((a) => [a.serviceId, canonicalLabel(a)]));
          return peerSiblings(peers.peerRunners(), (id) => labels.get(id), (stk) => serverOrder?.rankOf(stk) ?? null);
        },
        admitSibling: (stk) => siblingAdmitRef.current?.(stk) ?? null,
        // The zone this box lives in (`<server>.<user>.<apex>`): the gym's
        // boxes are under gym.flagship.services, so broadcast and the
        // leader-routed URLs must not assume the production apex.
        ...(apexFromBoxFqdn(env.serverFqdn!) ? { servicesApex: apexFromBoxFqdn(env.serverFqdn!)! } : {}),
        cgk: custodian.hasCgk ? gossipCryptoFromOps(custodian) : null,
        onLog: (m) => console.log(m),
      });
      if (result.enabled && result.handler && result.loop) {
        runtime.addHandler(result.handler);
        // The hub's on-demand route-nudge: mount on the SAME chain as
        // /internal/gossip so an unclaimed-meta-URL request claims instantly.
        if (result.routeNudgeHandler) runtime.addHandler(result.routeNudgeHandler);
        result.loop.start();
        // Back-patch the heartbeat's lead source so /pods can relay leadsServices.
        gossipLoopRef.current = result.loop;
        // Light up `/api/leads` with the LIVE full map (it served gossipActive:false
        // until now). result.leadsSnapshot reflects the current SiblingView on demand.
        leadsSnapshotRef.current = result.leadsSnapshot;
        // Back-patch the on-service-delete teardown so an uninstall releases the
        // box's `<slug>.<user>` route at the hub + re-announces.
        if (result.releaseRouteForRemovedService) {
          onServiceRemovedRef.current = result.releaseRouteForRemovedService;
        }
        return result.loop;
      }
    } catch (e) {
      console.warn(`[gossip] wiring failed (non-fatal): ${(e as Error).message}`);
    }
    return null;
  })();

  // Where each app's other servers are, for one access list per app: the
  // account's servers from .com, their order as this box holds it, and which
  // of them run an app asked of them directly (docs/service-access-gating.md).
  if (cfg && env.controlPlaneBaseUrl && env.serverFqdn) {
    const podsReader = new BoxReadToken({
      comBaseUrl: env.controlPlaneBaseUrl,
      username: cfg.userId,
      serverFqdn: env.serverFqdn,
      boxPublicKey: () => identityKeypair.publicKey,
      signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
    });
    const base = env.controlPlaneBaseUrl.replace(/\/+$/, "");
    const user = cfg.userId;
    const peers = buildPodsPeers({
      selfFqdn: env.serverFqdn,
      fetchPods: async () => {
        const r = await podsReader.fetch(`${base}/api/users/${encodeURIComponent(user)}/pods`);
        if (!r.ok) return null;
        const body = (await r.json()) as { pods?: unknown };
        return Array.isArray(body.pods) ? (body.pods as never) : null;
      },
      rankOf: (stk) => serverOrder?.rankOf(stk) ?? null,
      apps: () => servicePlatformRefForServer.current?.list().map((a) => a.serviceId) ?? [],
      probe: (peer, ref) => accessSyncRef.current?.probe(peer, ref) ?? Promise.resolve(false),
      log: (m) => console.warn(m),
    });
    accessPeersRef.current = peers;
    chatPodsRef.current = peers;
    podsPeersRef.current = peers;
    clusterPeersRef.current = peers;
    peers.start();
  }

  // ---- Bring up the daemon-local HTTP API (phone/loopback only) ----
  await wireLocalHttpApi({ cfg });

  // ---- Graceful-shutdown hooks (browser bundle + schedulers) ----
  wireShutdownHooks({ browserBundle, updateScheduler, repairScheduler, gossipLoop });

  // Stay alive forever (tunnel client + TLS server are event-driven and
  // hold the event loop on their own).
  await runtime.ready();
}

// ===========================================================================
// wire*() builders — main() is the readable sequence of these calls. Each
// builder owns one cohesive subsystem, takes exactly the deps it needs, and
// returns the typed bundle it produces. They are called in main()'s original
// order with identical side effects; this is a pure decomposition.
// ===========================================================================

/** Late-binding cell for the ServicePlatform (built only once the runtime is up). */
type ServicePlatformRef = { current: ServicePlatform | null };
type ListScopeRef = { current: ((path: string, method: string, req: HttpRequest) => Promise<HttpResponse | null>) | null };

interface PeerBackupBundle {
  backupLoop: BackupLoop | null;
  repairAccumulator: RepairStatsAccumulator;
  repairScheduler: RepairScheduler;
  /** Public-pipe frames endpoint (box↔box shard transport). Register on the runtime chain. */
  pbFramesHandler: ReturnType<typeof buildPbFramesRuntimeHandler>;
}

/**
 * Peer-backup participation. Two independent halves:
 *
 *  HOSTING (their-shards) — needs only an identity + `.com` reachability:
 *  the public frames endpoint accepts STK-verified peers' shards into the
 *  flat-file pool + persistent registry. Lit even without an SWK, so a
 *  box can reciprocate storage before its own platform is provisioned.
 *
 *  SHIPPING (my-shards) — needs the SWK (chunks encrypt under it): the
 *  BackupLoop ships shards via the .com matchmaker + HttpPeerLink and
 *  maintains the sealed manifest on .com (the fresh-box recovery root).
 *
 * Participation stays inert until the owner toggles backup on (the
 * BackupLoop `enabled` gate); the repair accumulator/scheduler wire-site
 * is unchanged (daemon=null today — flipped on by the upstream later).
 */
function wirePeerBackup(deps: {
  swkHex: string | null;
  swkBytes: Uint8Array | null;
  /** The custodian's SwkOps slice — used by the live BackupLoop (encryptChunk).
   *  The raw `swkHex` stays for the manifest seal/upload plumbing, which still
   *  calls the pure `sealBackupManifest`/`fetchBackupManifest` helpers. */
  swkOps: SwkOps | null;
  serverId: string | null;
  identityPrivKeyHex: string | null;
  /** The box identity when keyd holds it (replaces the hex). */
  identityKeypair?: Keypair | null;
  controlPlaneBaseUrl: string | null;
  dataDir: string;
}): PeerBackupBundle {
  const registry = new FileShardRegistry(`${deps.dataDir}/peer-backup/registry.json`);
  const peerPool = new FileShardBytesStore(`${deps.dataDir}/peer-pool`);
  const ownShards = new FileShardBytesStore(`${deps.dataDir}/peer-backup/own-shards`);
  const manifestStore = new FileManifestStore(`${deps.dataDir}/peer-backup/manifest.json`);

  const identity: Keypair | null = deps.identityKeypair
    ? deps.identityKeypair
    : deps.identityPrivKeyHex
    ? (() => {
        const priv = hexToBytes(deps.identityPrivKeyHex);
        return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
      })()
    : null;
  const live = !!(deps.serverId && identity && deps.controlPlaneBaseUrl);

  let backupLoop: BackupLoop | null = null;
  if (deps.swkHex) {
    const swk = deps.swkBytes!;
    const shipping =
      live && deps.serverId && identity && deps.controlPlaneBaseUrl
        ? {
            myServerId: deps.serverId,
            peerProvider: buildLivePeerProvider({
              controlPlaneBaseUrl: deps.controlPlaneBaseUrl,
              myServerId: deps.serverId,
              mySTK: identity,
              onLog: (m) => console.log(`[peer-backup] ${m}`),
            }),
            pusher: buildHttpShardPusher({ myServerId: deps.serverId, mySTK: identity }),
            registry,
            ownShards,
            manifestStore,
            uploadManifest: (m: BackupManifest) =>
              uploadBackupManifest(
                {
                  controlPlaneBaseUrl: deps.controlPlaneBaseUrl!,
                  serverId: deps.serverId!,
                  mySTK: identity,
                  swk,
                },
                m,
              ),
            onLog: (m: string) => console.log(`[peer-backup] ${m}`),
          }
        : undefined;
    backupLoop = new BackupLoop({ swk: deps.swkOps!, k: 3, n: 5, ...(shipping ? { shipping } : {}) });
  }

  const framesOpts: PbFramesHandlerOptions | null =
    live && deps.serverId && identity && deps.controlPlaneBaseUrl
      ? {
          myServerId: deps.serverId,
          mySTK: identity,
          store: peerPool,
          registry,
          resolveCallerStk: buildComStkResolver({ controlPlaneBaseUrl: deps.controlPlaneBaseUrl }),
          onShardAccepted: (info) => backupLoop?.recordHostedBytes(info.sizeBytes),
        }
      : null;
  const pbFramesHandler = buildPbFramesRuntimeHandler(() => framesOpts);

  const repairAccumulator = new RepairStatsAccumulator();
  const repairTickMs = (() => {
    const raw = process.env.FLAGSHIP_REPAIR_TICK_MS;
    if (!raw) return undefined;
    const n = Number(raw);
    return Number.isInteger(n) && n >= 1_000 ? n : undefined;
  })();
  const repairScheduler = new RepairScheduler({
    accumulator: repairAccumulator,
    daemon: null,
    ...(repairTickMs !== undefined ? { intervalMs: repairTickMs } : {}),
  });
  // Idempotent no-op today (daemon=null). Once the upstream wires a real
  // RepairDaemon and calls repairScheduler.setDaemon(daemon), a subsequent
  // .start() will arm the interval.
  repairScheduler.start();

  return { backupLoop, repairAccumulator, repairScheduler, pbFramesHandler };
}

interface BffStores {
  companionTicketStore: InMemoryCompanionTicketStore;
  companionWriteRequestStore: InMemoryCompanionWriteRequestStore;
}

/**
 * The in-memory BFF ledgers that the Screens-BFF (and, when wired, the signed
 * surfaces) share: P14 companion-dock tickets +
 * P14-Phase-2 write-relay queue. Each must be a single shared instance.
 */
function wireBffStores(): BffStores {
  return {
    companionTicketStore: new InMemoryCompanionTicketStore(),
    companionWriteRequestStore: new InMemoryCompanionWriteRequestStore(),
  };
}

/**
 * The optional pod-resident browser bundle. The compose stack publishes
 * Chromium's CDP on 127.0.0.1:9222; if the daemon can reach it we wire the
 * full browser surface, otherwise the daemon still boots and apps without
 * `browser.domains` are unaffected (they get 403). Returns null when disabled
 * or unreachable. The teardown hook is registered separately on exit.
 */
/**
 * SEC-BROWSER-001/002: whether the policed app browser is on is a release
 * setting (release/box-release.json `appBrowser`, compiled into BOX_RELEASE),
 * not an env flag. It ships on only when the release gym's browser-grants
 * group proves per-app contexts and continuous navigation enforcement on a
 * live box; otherwise the release step sets it false (scripts/set-app-browser.mjs).
 */
export const APP_BROWSER = { enabled: BOX_RELEASE.appBrowser };

/** Pinned with the `flagship-browser` network and the chromium service in installer/data-services/docker-compose.yml. */
export const BROWSER_EGRESS = { gateway: "172.31.250.1", browser: "172.31.250.2", denyPort: 18480 } as const;

/** The signed release catalog's gate, when the running release pins a catalog root (releaseCatalogFeed.ts). */
const releaseCatalogRef: { current: ReleaseCatalogGate | null } = { current: null };
/** Fetches the catalog now (bound beside the gate); at most once a minute when an update asks. */
const releaseCatalogRefreshRef: { current: (() => Promise<void>) | null } = { current: null };
let releaseCatalogAskedAt = 0;
const updateReceiptsRef: { current: UpdateReceiptReporter | null } = { current: null };
/**
 * Every update path asks this before anything changes; with no catalog for this release it allows, as before.
 * A target the kept catalog doesn't list yet (or a stale catalog) is asked again after one fresh fetch: the box
 * otherwise fetches every 6 h, and a release published since would be refused while the apps already offer it.
 */
const releaseAllowedByCatalog = async (target: string, current: string): Promise<{ ok: true } | { ok: false; reason: string }> => {
  const gate = releaseCatalogRef.current;
  if (!gate) return { ok: true };
  const v = await gate.allowsUpdateTo(target, current);
  if (v.ok || !["not-in-catalog", "stale-catalog", "no-catalog"].includes(v.reason) || !releaseCatalogRefreshRef.current) return v;
  if (Date.now() - releaseCatalogAskedAt < 60_000) return v;
  releaseCatalogAskedAt = Date.now();
  await releaseCatalogRefreshRef.current();
  return gate.allowsUpdateTo(target, current);
};

/**
 * A root step at start, retried while the broker's socket is not there yet: right after an update both restart
 * and the daemon can come up first (gym 10: the new release's update guard was never installed).
 */
async function setupStepWhenBrokerAnswers(step: string, waitMs = 5 * 60_000): Promise<unknown> {
  const deadline = Date.now() + waitMs;
  for (let delay = 2_000; ; delay = Math.min(delay * 2, 30_000)) {
    try {
      return await runSetupStep(step);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if ((code !== "ENOENT" && code !== "ECONNREFUSED") || Date.now() + delay > deadline) throw e;
      await new Promise((r) => setTimeout(r, delay));
    }
  }
}

/** The authenticated clock, bound when the authority layer starts; chat leases read it. */
const authClockRef: { current: AuthClock | null } = { current: null };

/** Set once the screens socket and the push relay exist: an app's browser grant request reaches the owner. */
const browserGrantAlertRef: { current: ((serviceId: string) => void) | null } = { current: null };

async function wireBrowserBundle(deps: {
  dataDir: string;
  alertInbox: InMemoryAlertInbox;
  pairedSessions: FilePairedSessionStore;
  serverDomain?: string;
  authority?: () => import("./egress/approvals.js").SensitiveAuthority;
  onGrantRequest?: (serviceId: string) => void;
  protectedTargets: BrowserProtected;
}): Promise<BrowserBundle | null> {
  const cdpEndpoint = process.env.FLAGSHIP_CHROMIUM_CDP ?? `http://${BROWSER_EGRESS.browser}:9222`;
  if (!APP_BROWSER.enabled || process.env.FLAGSHIP_DISABLE_BROWSER === "1") return null;
  try {
    deps.protectedTargets.startRefresh();
    // The browser container may not exist (yet) on this box: an unreachable address must not hold the daemon's whole start
    // (a connect to a black hole waits ~2 minutes). Past the limit the browser is off until the next start.
    const bundleStart = bootstrapBrowserBundle({
      cdpEndpoint,
      dataDir: deps.dataDir,
      alertInbox: deps.alertInbox,
      pairedSessionGate: ownerOnlyGate(deps.pairedSessions, deps.pairedSessions),
      protectedHosts: deps.protectedTargets.hosts,
      // The browser container sits alone on the `flagship-browser` network (docker-compose.yml) and reaches
      // the outside only through these proxies, on that network's gateway.
      egress: {
        listenHost: BROWSER_EGRESS.gateway,
        acceptFrom: (a) => a === BROWSER_EGRESS.browser || a === `::ffff:${BROWSER_EGRESS.browser}`,
        denyPort: BROWSER_EGRESS.denyPort,
        protectedAddresses: deps.protectedTargets.addresses,
        portLimited: deps.protectedTargets.portLimited,
      },
      ...(deps.serverDomain ? { serverDomain: deps.serverDomain } : {}),
      ...(deps.authority ? { authority: deps.authority } : {}),
      ...(deps.onGrantRequest ? { onGrantRequest: deps.onGrantRequest } : {}),
    });
    bundleStart.catch(() => {});
    const bundle = await Promise.race([
      bundleStart,
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`no answer from the browser at ${cdpEndpoint} within 20 s`)), 20_000).unref()),
    ]);
    console.log(`[daemon] browser bundle online (CDP ${cdpEndpoint})`);
    return bundle;
  } catch (e) {
    console.warn(
      `[daemon] browser bundle disabled: ${(e as Error).message}; ` +
        `apps with browser.domains will get 403`,
    );
    return null;
  }
}

interface UpdatePackBundle {
  pullStateStore: FileAppPullStateStore;
  updateServer: UpdateServer;
  updateClient: UpdateClient;
  updateScheduler: UpdateScheduler;
  cloneService: ReturnType<typeof buildCloneApp>;
}

/**
 * Update-pack distribution wiring: the per-app working-dir resolver, the pull
 * state store, the UpdateServer (serves packs to subscribers), the clone
 * service, and the UpdateClient/UpdateScheduler (pulls packs from canonical
 * homes). The runMigration + restartContainer closures read the live
 * ServicePlatform through the shared `servicePlatformRef` (back-patched once
 * the runtime is up). The scheduler is NOT started here — main() starts it
 * after the runtime is reachable, exactly as before.
 */
function wireUpdatePack(deps: {
  env: RuntimeEnv;
  dataDir: string;
  identityKeypair: Keypair;
  publisherPins: PublisherPins;
  securitySliver: SecuritySliver;
  subscriberRegistry: FileSubscriberRegistry;
  alertInbox: InMemoryAlertInbox;
  servicePlatformRef: ServicePlatformRef;
  appRemovedHooks: Array<(serviceId: string) => Promise<void>>;
}): UpdatePackBundle {
  const { env, dataDir, identityKeypair, subscriberRegistry, alertInbox } = deps;
  const appCloneRoot = join(dataDir, "data", "app-clones");
  const appWorkingDir = (serviceId: string) => join(appCloneRoot, serviceId);
  const pullStateStore = new FileAppPullStateStore(join(dataDir, "data", "app-state"));
  // Forgejo-backed app repos live under /var/flagship/data/forgejo/git/<host>/<slug>.git;
  // exact path is environment-specific so we make it overridable via env.
  const repoRoot =
    process.env.FLAGSHIP_REPO_ROOT ?? join(dataDir, "data", "forgejo", "git");
  const updateServer = new UpdateServer({
    appDistribution: buildAppDistribution({
      // Platform isn't strictly used by buildAppDistribution beyond its
      // type; the closure supplies the per-app repo path.
      platform: undefined as unknown as ServicePlatform,
      registry: subscriberRegistry,
      repoPath: (app) =>
        join(repoRoot, app.creator.toLowerCase(), `${app.slug.toLowerCase()}.git`),
    }),
    resolveServerPubkey: async (fqdn) => {
      // .com exposes /api/server/by-domain/<fqdn> as the registry source
      // of truth (registered at install time, signed by IRK). Returning
      // null causes UpdateServer to reject the puller with 401.
      try {
        const r = await fetch(
          `${env.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/by-domain/${encodeURIComponent(fqdn)}`,
        );
        if (!r.ok) return null;
        const body = (await r.json()) as { stkPubKey?: string; identityPubKey?: string };
        const hex = body.identityPubKey ?? body.stkPubKey;
        if (typeof hex !== "string") return null;
        return hexToBytes(hex);
      } catch {
        return null;
      }
    },
    cacheDir: join(dataDir, "data", "update-pack-cache"),
    // Releases are signed with this pod's identity key. A subscriber pins the first key it
    // verifies; a different one stops its updates for the owner (N11).
    publisher: {
      pubHex: bytesToHexStr(identityKeypair.publicKey),
      sign: (bytes) => bytesToHexStr(ed.sign(bytes, identityKeypair.privateKey)),
      keyEpoch: () => 0,
      identityGeneration: () => 1,
      chain: () => [],
    },
  });

  const cloneService = buildCloneApp({
    identity: identityKeypair,
    pullerServerId: env.serverFqdn,
    appWorkingDir,
  });
  const runMigration = buildRunMigration({
    serviceByServiceId: (serviceId) =>
      deps.servicePlatformRef.current?.byServiceId(serviceId) ?? null,
    // The sandbox, never the host: a creator's SQL runs as the app's role in a one-shot container.
    runSqlOverride: sandboxedRunSql(realCommandRunnerStatic),
  });
  const migrationSnapshots = buildMigrationSnapshots({
    dir: join(dataDir, "migration-snapshots"),
    ops: realAppCopyOps(),
    dataOf: (id) => deps.servicePlatformRef.current?.byServiceId(id)?.data ?? null,
  });
  deps.appRemovedHooks.push(async (id) => migrationSnapshots.forget(id));
  const updateClient = new UpdateClient({
    snapshotData: migrationSnapshots.snapshotData,
    restoreData: migrationSnapshots.restoreData,
    publisherPins: deps.publisherPins,
    identity: identityKeypair,
    pullerServerId: env.serverFqdn,
    state: pullStateStore,
    appWorkingDir,
    runMigration,
    restartContainer: async (serviceId) => {
      const r = await deps.servicePlatformRef.current?.restartService(serviceId);
      if (r && !r.ok) console.warn(`[update-pack] ${serviceId}: the updated app did not start: ${r.reason}`);
    },
    emitPhoneAlert: (alert) => {
      alertInbox.emit(alert);
      void feedSliver(deps.securitySliver, alert);
    },
  });
  const updateScheduler = new UpdateScheduler({
    client: updateClient,
    store: pullStateStore,
    onResult: (serviceId, r) => console.log(`[update-pack] ${serviceId} → ${r.kind}`),
    onError: (serviceId, e) => console.warn(`[update-pack] ${serviceId} threw: ${e.message}`),
  });

  return { pullStateStore, updateServer, updateClient, updateScheduler, cloneService };
}

/**
 * The pre-runtime loopback handlers (phone-pollable AlertInbox + admin proxy +
 * identity-rotate), assembled in the original push order into the
 * `additionalHandlers` array that startDaemonRuntime mounts. The browser
 * bundle's API handler goes first when present.
 */
function wirePreRuntimeHandlers(deps: {
  dataDir: string;
  alertInbox: InMemoryAlertInbox;
  pairedSessions: FilePairedSessionStore;
  browserBundle: BrowserBundle | null;
}): Array<(req: HttpRequest) => Promise<HttpResponse | null>> {
  const alertInboxHandle = buildAlertInboxHandlers({
    inbox: deps.alertInbox,
    gate: deps.pairedSessions,
  });
  const identityRotateHandle = buildIdentityRotateHandlers({
    gate: ownerOnlyGate(deps.pairedSessions, deps.pairedSessions),
    pendingPath: defaultPendingIdentityPath(deps.dataDir),
  });

  const additionalHandlers: Array<(req: HttpRequest) => Promise<HttpResponse | null>> = [];
  if (deps.browserBundle) additionalHandlers.push(deps.browserBundle.apiHandle);
  additionalHandlers.push(alertInboxHandle);
  additionalHandlers.push(identityRotateHandle);
  return additionalHandlers;
}

/** The reporter closure for the per-order provision-status channel. */
type StatusReporter = (phase: ProvisionStatusPhase, detail?: string) => void | Promise<void>;

/**
 * Provisioning-STATUS reporter — the SINGLE canonical channel the phone polls
 * (POST /api/order/<serial>/status). The box bootstrap reports the install-time
 * phases (booting → … → sealing); the daemon adds the two only it can know —
 * `pairing` (entitlement loaded) and `live` (cert serving) — plus the terminal
 * `error`. Best-effort + idempotent (one POST per phase — repeats for an
 * already-reported phase are dropped so renewals/retries don't spam .com).
 * Disabled (a no-op) when no serial was baked through.
 */
function buildStatusReporter(deps: {
  orderSerial: string | null;
  controlPlaneBaseUrl: string;
}): StatusReporter {
  const reportedStatusPhases = new Set<string>();
  return (phase: ProvisionStatusPhase, detail?: string) => {
    if (!deps.orderSerial) return;
    if (reportedStatusPhases.has(phase)) return;
    reportedStatusPhases.add(phase);
    return reportProvisionStatus({
      serial: deps.orderSerial,
      controlPlaneBaseUrl: deps.controlPlaneBaseUrl,
      phase,
      ...(detail !== undefined ? { detail } : {}),
    });
  };
}

/**
 * Load (or relay-then-load) the IRK-signed entitlement bundle REQUIRED to start
 * the tunnel client. If none is on disk and we know the owner IRK (cfg), ask the
 * phone via the blind mailbox; any relay failure falls through to whatever
 * exists on disk. Validates podCanonical + podPubKey against this server.
 * On any failure it reports the terminal `error` phase and process.exit(1)s —
 * identical to the inline try/catch it replaces. On success reports `pairing`.
 */
async function loadEntitlementsOrExit(deps: {
  env: RuntimeEnv;
  cfg: ServerConfig | null;
  dataDir: string;
  identityKeypair: Keypair;
  custodian: KeyCustodianLike;
  reportStatus: StatusReporter;
  /** No bundle is not an error: return null (never ask the phone for one, never exit). */
  optional?: boolean;
}): Promise<EntitlementBundle | null> {
  const { env, cfg, dataDir, identityKeypair, custodian, reportStatus, optional = false } = deps;
  const entitlementBundlePath =
    process.env.FLAGSHIP_ENTITLEMENTS_PATH ?? defaultEntitlementBundlePath(dataDir);
  try {
    let loaded = await loadEntitlementBundle(entitlementBundlePath);

    // Self-heal: an on-disk bundle is only usable if its RootEntitlement is
    // signed by the OWNER IRK — the production hub verifies exactly this at
    // tunnel HELLO (irkLookup) and rejects anything else. A self-signed/stale
    // bundle would otherwise crash-loop forever with no recovery on a
    // shell-less production box. We hold the owner IRK (cfg.irkPublicKey), so
    // run the hub's check locally: if it fails, DISCARD the bundle and fall
    // through to the phone relay below to fetch a real IRK-signed one. (When
    // cfg is absent — demo/gym — we can't verify, so we present as-is, the
    // legacy behavior.)
    // A bundle for another name or key is just as useless: a box that took
    // over a migrated server's name restarts holding the bundle for its OLD
    // name, and kept crash-looping on the check below.
    if (loaded && cfg && !bundleFitsBox(loaded, { serverFqdn: env.serverFqdn, identityPub: identityKeypair.publicKey })) {
      console.warn(
        `[daemon] on-disk entitlement names ${loaded.rootEntitlement.podCanonical}, not this server (${env.serverFqdn}) and its key; discarding and requesting one from the phone`,
      );
      loaded = null;
    }
    if (
      loaded &&
      cfg &&
      !authorizeSensitiveOrder({
        order: loaded.rootEntitlement,
        signature: loaded.rootEntitlementSig,
        verify: verifyRootEntitlement,
        ownerIrkPub: cfg.irkPublicKey,
        // Slice D — the entitlement anchor is the admin master root when pinned;
        // absent ⇒ legacy owner-IRK (a strict no-op on pre-wipe boxes).
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
      })
    ) {
      console.warn(
        "[daemon] on-disk entitlement is not authorized (admin root / owner IRK; the hub would reject it at HELLO); discarding and requesting one from the phone",
      );
      loaded = null;
    }

    // Entitlement-via-relay (docs/security-phone-as-unlock-endpoint.md §4).
    // If no bundle is on disk, ask the user's phone — through `.com`'s blind
    // mailbox — to IRK-sign a RootEntitlement for this freshly-burned box,
    // instead of relying on a self-signed credential. We can only do this
    // when we know the owner IRK (baked into FLAGSHIP_CONFIG); without it we
    // can't verify the relay reply, so we skip straight to the fallback.
    // ANY relay failure (timeout, no reply, forged/mismatched carrier) falls
    // through to whatever already exists on disk — never a brick.
    if (!loaded && cfg && !optional) {
      // FIRST, claim a phone-DEPOSITED entitlement. The phone pre-deposits an
      // IRK-signed entitlement for this box's STK at the moment it approves the
      // first-boot unlock, so an encrypted box comes online with a SINGLE owner
      // approval. Only if there is no deposit do we issue a relay request.
      const deposited = await restarts.guard(() => claimEntitlementDeposit({
        serverDomain: env.serverFqdn,
        ownerIrkPub: cfg.irkPublicKey,
        ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
        username: cfg.userId,
        stkPub: identityKeypair.publicKey,
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        entitlementBundlePath,
        fetchImpl: ownDepositFetch(
          new BoxReadToken({
            comBaseUrl: env.controlPlaneBaseUrl,
            username: cfg.userId,
            serverFqdn: env.serverFqdn,
            boxPublicKey: () => identityKeypair.publicKey,
            signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
          }),
        ),
        onLog: (m) => console.log(m),
      }));
      if (deposited) {
        loaded = deposited;
      } else {
        console.log(
          `[daemon] no deposited entitlement; requesting one from the phone via ${env.controlPlaneBaseUrl} (awaiting-entitlement)`,
        );
        // The awaiting-entitlement handoff is covered by the `pairing` status
        // report fired once the bundle loads below — no separate UI phase.
        const enrollmentBlob = process.env.FLAGSHIP_INSTALL_BLOB ?? "/var/flagship/install-blob.json";
        const deviceInfo = await enrollmentDeviceInfo({ blobPath: enrollmentBlob, serverDomain: env.serverFqdn, stkPubHex: bytesToHexLocal(identityKeypair.publicKey) });
        const relayed = await restarts.guard(() => fetchEntitlementViaRelay({
          deviceInfo,
          serverDomain: env.serverFqdn,
          signer: custodian,
          ownerIrkPub: cfg.irkPublicKey,
          ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
          username: cfg.userId,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          entitlementBundlePath,
          onLog: (m) => console.log(m),
        }));
        if (relayed) {
          loaded = relayed;
          await forgetEnrollmentSecret(enrollmentBlob);
        } else {
          // Re-read in case a concurrent provisioner (a phone PhoneOrders
          // delivery) wrote one while we waited.
          loaded = await loadEntitlementBundle(entitlementBundlePath);
        }
      }
    }

    if (!loaded && optional) {
      console.log("[daemon] no entitlement bundle; the box speaks the hybrid hello only");
      void reportStatus("pairing");
      return null;
    }
    if (!loaded) {
      throw new Error(
        `entitlement bundle not found at ${entitlementBundlePath}; ` +
          `the provisioner (phone relay / demo cloud-init bootstrap) must mint + write it before the daemon can serve`,
      );
    }
    // Defense-in-depth: the bundle's podCanonical must be this server,
    // and its podPubKey must equal our identity pubkey — otherwise the
    // hub will reject the HELLO ("STK pubkey mismatches podPubKey") and
    // we'd crash-loop with a confusing error. Catch it here instead.
    if (loaded.rootEntitlement.podCanonical.toLowerCase() !== env.serverFqdn.toLowerCase()) {
      throw new Error(
        `entitlement bundle podCanonical (${loaded.rootEntitlement.podCanonical}) does not match FLAGSHIP_SUBDOMAIN (${env.serverFqdn})`,
      );
    }
    const ourPubHex = bytesToHexLocal(identityKeypair.publicKey);
    const bundlePubHex = bytesToHexLocal(loaded.rootEntitlement.podPubKey);
    if (ourPubHex !== bundlePubHex) {
      throw new Error(
        `entitlement bundle podPubKey (${bundlePubHex.slice(0, 16)}…) does not match server identity (${ourPubHex.slice(0, 16)}…)`,
      );
    }
    // A key holder pinned to the name this box was built with learns the name the owner gave it since (Migrate): from the
    // owner's own signed entitlement, which it verifies itself.
    try {
      (custodian as { moveToName?: (e: { username: string; podCanonical: string; issuedAt: number }, sig: Uint8Array) => void }).moveToName?.(
        { username: loaded.rootEntitlement.username, podCanonical: loaded.rootEntitlement.podCanonical, issuedAt: loaded.rootEntitlement.issuedAt },
        loaded.rootEntitlementSig,
      );
    } catch (e) {
      console.warn(`[daemon] the key holder did not take the box's name from the owner's entitlement: ${(e as Error).message}`);
    }
    console.log(
      `[daemon] loaded entitlement bundle for ${loaded.rootEntitlement.podCanonical} ` +
        `(${loaded.serviceEntitlement ? `${loaded.serviceEntitlement.canonicals.length} service canonicals` : "root-only"})`,
    );
    // Pairing handoff complete — the box now holds the phone's IRK-signed
    // entitlement, so it's paired. Tell the per-order status channel so the
    // phone's timeline advances past `sealing`. Best-effort.
    void reportStatus("pairing");
    return loaded;
  } catch (e) {
    const msg = (e as Error).message ?? String(e);
    if (optional) {
      console.warn(`[daemon] entitlement bundle unusable (${msg}); the box speaks the hybrid hello only`);
      void reportStatus("pairing");
      return null;
    }
    console.error(`[daemon] entitlement bundle load failed: ${msg}`);
    await reportStatus("error", `entitlements: ${msg}`.slice(0, 280));
    process.exit(1);
  }
}

/**
 * Wire vibe-code + build-modes + the /api/screens/* BFF + the J.3/J.4 re-pair
 * watcher onto the live runtime, and start the update-pack scheduler. These
 * share a dense web of locals (the vibe registry, build journal, BYOK
 * harness/credentials, the deploy session)
 * so they live as ONE cohesive builder rather than threading ~15 values through
 * separate functions. Construction order + side effects are identical to the
 * original inline block.
 */
/**
 * Archive keys in flagship-keyd when it runs and answers the archive operations (plan G6); null
 * keeps them in this process, as on a box without keyd.
 */
async function archiveKeyCustody(): Promise<ArchiveKeyCustody | null> {
  const socket = process.env.FLAGSHIP_KEYD_SOCKET;
  if (!socket || !existsSync(socket)) return null;
  const caller = keydCallerFor(socket);
  try {
    await caller.call("archive.close", { handle: "00000000000000000000000000000000" });
    console.log("[server-archive] backup keys are held by flagship-keyd");
    return keydCustody(caller);
  } catch (e) {
    console.warn(`[server-archive] flagship-keyd does not hold backup keys (${(e as Error).message}); they stay in this process`);
    return null;
  }
}

/** This box's account and server ids from its verified head (a restore envelope binds both). */
function archiveOwnIds(fqdn: string, own: { current: OwnServerKeys | null }): { accountId: string; serverId: string } | null {
  const head = authStateRef.current?.holder.head() ?? null;
  const serverId = serverIdForDomain(head, fqdn, own.current);
  return head && serverId ? { accountId: head.body.accountId, serverId } : null;
}

/** Who a new backup is for: the account recipient and the credentials holding backup-open for this server (§31.3). */
async function archiveWrapSource(fqdn: string, own: { current: OwnServerKeys | null }) {
  const holder = authStateRef.current?.holder;
  if (!holder) return { refused: "this server has not verified its account state yet" };
  let f = holder.freshness();
  if (f === "needs-fetch") {
    await holder.sync().catch(() => false);
    f = holder.freshness();
  }
  if (f !== "fresh") return { refused: `this server's account state is not current (${f}): try again in a minute` };
  const head = holder.head();
  const ids = archiveOwnIds(fqdn, own);
  if (!head || !ids) return { refused: "this server is not in its account's verified server list" };
  return backupRecipientsFromHead(head, ids.serverId, Date.now());
}

/** Whether a build is being staged or going live (set once the build orchestrator exists; read by the Rust cut-over). */
const buildBusyRef: { current: (() => boolean) | null } = { current: null };

async function wireRuntimeSurfaces(deps: {
  directAccess: DirectAccessController | null;
  strangerDirect: StrangerDirectController | null;
  servingStore: ServingStore | null;
  wildcardGrants: ServerWildcardGrantStore | null;
  frontPage: FrontPageStore;
  activityLog: ActivityLog;
  restoreWait: RestoreWait | null;
  backupPolicy: BackupPolicyStore | null;
  migratePause: MigratePause | null;
  peerEngine: PeerBackupEngine | null;
  peerCapRef: { current: { reservedForPeersBytes(): number | null } | null };
  serviceAccessRef: { current: ServiceAccessStore | null };
  accessPrincipals: AccessPrincipals;
  coManagerCapSourceRef: { current: CoManagerCapSource | null };
  accessSyncRef: { current: AccessSync | null };
  siblingFetchRef: SiblingFetchRef;
  /** The account's live servers and which apps each runs (live sync's copies). */
  podsPeersRef: { current: PodsPeers | null };
  listScopeRef: ListScopeRef;
  serverOrder: ServerOrderHolder | null;
  runtime: DaemonRuntime;
  cfg: ServerConfig | null;
  env: RuntimeEnv;
  dataDir: string;
  swkHex: string | null;
  /** The workload key for consumers that take raw bytes (an opaque stand-in under keyd). */
  swkBytes: Uint8Array | null;
  identityKeypair: Keypair;
  custodian: KeyCustodianLike;
  pairedSessions: FilePairedSessionStore;
  authorityHub: AuthorityHub;
  restoredAccess: RestoredAccessDrafts;
  accessPeersRef: { current: AccessPeers | null };
  delegations: CompanionDelegations;
  publisherPins: PublisherPins;
  securitySliver: SecuritySliver;
  browserBundle: BrowserBundle | null;
  alertInbox: InMemoryAlertInbox;
  backupLoop: BackupLoop | null;
  repairAccumulator: RepairStatsAccumulator;
  companionTicketStore: InMemoryCompanionTicketStore;
  companionWriteRequestStore: InMemoryCompanionWriteRequestStore;
  pullStateStore: FileAppPullStateStore;
  updateClient: UpdateClient;
  updateScheduler: UpdateScheduler;
  liveCertInfoRef: {
    current: { notAfter?: number; notBefore?: number; sans?: string[] } | null;
  };
  liveCertPemRef: { current: string | null };
  /** Restart or power off the machine (offline control). */
  hostPowerRunner: HostPowerRunner;
  /** The STK's hybrid signer where keyd holds an ML-DSA key (the rescue hello's PQ half). */
  stkHybridSigner: ((msg: Uint8Array) => Uint8Array) | null;
  /** A claimed retail box (retailClaim/): the reset window and "Release this box". */
  retail: { image: RetailImage } | null;
}): Promise<void> {
  const {
    runtime,
    cfg,
    env,
    dataDir,
    swkHex,
    swkBytes,
    identityKeypair,
    custodian,
    pairedSessions,
    authorityHub,
    restoredAccess,
    delegations,
    publisherPins,
    securitySliver,
    browserBundle,
    alertInbox,
    backupLoop,
    repairAccumulator,
    companionTicketStore,
    companionWriteRequestStore,
    pullStateStore,
    updateClient,
    updateScheduler,
    liveCertInfoRef,
    liveCertPemRef,
  } = deps;

  // Wire vibe-code (legacy /api/llm/sessions) + the BFF /api/screens/*
  // surface now that runtime.servicePlatform / appBackup / urlController
  // are populated. Both surfaces are paired-session gated.
  // Saved under the data dir so an update or reboot doesn't end open builds.
  const vibeRegistry = new VibeCodeSessionRegistry(
    fileVibeCodeSessionStore(join(dataDir, "vibe-sessions")),
    {
      onLog: (m) => console.warn(m),
      onDelete: (id) => void llmCredentials.forget(id).catch(() => {}),
    },
  );
  process.on("exit", () => vibeRegistry.flush());
  deps.delegations.buildSessionService = (id) => vibeRegistry.get(id)?.meta.editsServiceId ?? null;
  // Names are held by open AI chats and by git imports not yet deployed;
  // every name check reads both. The build orchestrator is made further down.
  const buildNameHoldersRef: { current: NameHolders | null } = { current: null };
  // The services open IDE / git builds are changing (their "Editing" pill).
  const buildEditingRef: { current: (() => string[]) | null } = { current: null };
  const nameHolders = combineNameHolders(vibeRegistry, {
    holderOf: (name, exceptId) => buildNameHoldersRef.current?.holderOf(name, exceptId),
  });
  const forgejoBaseUrl = process.env.FLAGSHIP_FORGEJO_BASE_URL;
  const forgejoToken = process.env.FLAGSHIP_FORGEJO_TOKEN;
  const forgejoOrg =
    process.env.FLAGSHIP_FORGEJO_ORG ?? `${cfg?.userId ?? "user"}-flagship`;
  const forgejoAdmin =
    forgejoBaseUrl && forgejoToken
      ? new ForgejoAppAdmin({
          baseUrl: forgejoBaseUrl,
          orgName: forgejoOrg,
          serviceToken: forgejoToken,
        })
      : null;
  const vibeAppDir = join(dataDir, "data", "app-clones");
  // An installed service's current code, when it can be edited here: built on
  // this box (the owner is its creator) and still installed.
  const editableService = async (serviceId: string): Promise<EditableService> => {
    const app = runtime.servicePlatform?.byServiceId(serviceId);
    if (!app) return { ok: false, status: 404, reason: "That service isn't installed." };
    if (app.creator !== username) {
      return { ok: false, status: 403, reason: "Only services made on this server can be edited here." };
    }
    const src = await readServiceSource(vibeAppDir, serviceId);
    if (!src.ok) return { ok: false, status: 422, reason: src.reason };
    return { ok: true, serviceId, slug: app.slug, files: src.files, bytes: src.bytes };
  };
  const username = cfg?.userId ?? env.serverFqdn.split(".")[1] ?? "user";

  // The shared build journal — written by every mode (scratch / git /
  // mcp). Hoisted above the vibe-code wiring so scratch chat turns +
  // attachments land in the SAME journal the git/mcp paths use (buildId
  // = the vibe sessionId). Value-free: a short text preview + per-
  // attachment NAME/kind/size summaries, never the content/base64.
  const buildJournal = new FileBuildJournal(join(dataDir, "build-journals"));
  const recordScratchTurn = (a: {
    sessionId: string;
    text: string;
    attachmentSummaries: string[];
    name?: string;
  }): void => {
    const preview = a.text.length > 120 ? `${a.text.slice(0, 117)}…` : a.text;
    void buildJournal
      .append(a.sessionId, {
        mode: "scratch",
        kind: "user-message",
        actor: "owner",
        summary: preview.length > 0 ? preview : "(no text)",
        ...(a.name ? { name: a.name } : {}),
      })
      .catch(() => {});
    for (const summary of a.attachmentSummaries) {
      void buildJournal
        .append(a.sessionId, {
          mode: "scratch",
          kind: "attachment-added",
          actor: "owner",
          summary,
        })
        .catch(() => {});
    }
  };
  // ---- Live BYOK LLM wiring (scratch streaming + git-adapt) ----------
  //
  // The harness holds NO key — it opens a transient, sealed-at-rest
  // credential just-in-time for each provider call. The credential
  // arrives over the paired-session-gated pinned pipe (the box
  // terminates TLS) and NEVER leaves the box; flagshipserver.com is not
  // in this path. The credential store survives a daemon restart so an
  // in-flight build continues while the phone is locked (the owner's
  // endorsed "transient key on the box" posture). The strict default
  // baseUrlGuard (https + public only) applies; an explicit `baseUrl`
  // for an OpenAI-compatible / proxy endpoint is allowed by the guard's
  // normal public-host rules. (LAN baseUrl override is a future
  // self-host item, not enabled here.)
  // Both take the custodian's SwkOps slice (never the raw SWK). Construction is
  // safe even on a platform-less box (no SWK provisioned) — the ops only throw
  // if actually invoked, and the build surfaces that would invoke them are
  // themselves gated on an SWK-backed ServicePlatform.
  // Relay-on keys (the default) reach providers through the Flagship hub
  // over the tunnel, TLS end to end: the provider sees Flagship's address.
  // AI01: the box-local model ("On this server"), filled once local AI starts below.
  const localAiRef: { current: LocalAi | null } = { current: null };
  const llmHarness = new LlmHarness({
    swk: custodian.asSwkOps(),
    relay: providerRelay({ connector: runtime.outboundRelay }),
    // Architecture v2: an AI provider the owner blocked while this server is strict.
    connectorGate: (id) => connectorGateRef.current?.(id) ?? null,
    localInference: localInferenceFor(localAiRef),
  });
  const llmCredentials = new FileBuildCredentialStore(
    join(dataDir, "llm-credentials"),
    custodian.asSwkOps(),
  );
  await llmCredentials.load();
  vibeRegistry.sweep();
  setInterval(() => vibeRegistry.sweep(), 60 * 60_000).unref();
  const defaultLlmModels = defaultModelsFromEnv(process.env);
  // What any AI (the box's own, or an IDE) may read back: nothing that
  // names the owner, the box or its other apps.
  const modelRedactor = buildModelRedactor(() => ({
    username,
    serverFqdn: env.serverFqdn,
    extra: (runtime.servicePlatform?.list() ?? []).map((a) => a.serviceId),
    hostname: osHostname(),
  }));
  // The tool-calling model call an AI build's staged loop drives, with the
  // build's (or chat session's) transient BYOK key opened just-in-time.
  // Model names, context sizes and capabilities, from .com's public catalog.
  const modelCatalog = new ModelCatalog({ baseUrl: env.controlPlaneBaseUrl ?? "https://flagshipserver.com" });
  // A chat session's chosen model and effort carry into its staged fix loop.
  const sessionChoice = (buildId: string): { model?: string; effort?: string } => {
    const meta = vibeRegistry.get(buildId)?.meta;
    return { ...(meta?.model ? { model: meta.model } : {}), ...(meta?.effort ? { effort: meta.effort } : {}) };
  };
  const agentModel = (provider: string, buildId: string, requested?: string): string =>
    modelForProvider(provider, requested && requested.length > 0 ? requested : sessionChoice(buildId).model, defaultLlmModels);
  const buildAgentRunner: AgentRunner = Object.assign(
    async (buildId: string, req: ChatRequest) => {
      const credential = await llmCredentials.get(buildId);
      if (!credential) throw new Error("AI adapt not configured");
      const effort = req.reasoningEffort ?? sessionChoice(buildId).effort;
      return llmHarness.chatWithCredential(credential, {
        ...req,
        model: agentModel(credential.provider, buildId, req.model),
        ...(effort ? { reasoningEffort: effort } : {}),
      });
    },
    {
      contextTokens: async (buildId: string) => {
        const credential = await llmCredentials.get(buildId);
        if (!credential) return undefined;
        return modelCatalog.contextTokens(credential.provider, agentModel(credential.provider, buildId));
      },
    },
  );
  const serviceRunnerMod = await import("./serviceRunner.js");
  // The status pill (docs/app-placement.md §6): one `docker ps` for every app. Shared by the
  // owner's screens and the offline rescue status.
  const rescueAppStatus = buildAppStatusReader({
    cmd: serviceRunnerMod.realCommandRunner,
    containerName: (id) => `flagship-${id}`,
  });
  const rescueStartedAt = Date.now();
  // The private copy every AI build deploys to and tests before it goes
  // live (docs/ai-privacy-and-staging.md §2). Never routed from the internet.
  const stagingRunner = new StagingRunner({
    cmd: serviceRunnerMod.realCommandRunner,
    workingDir: vibeAppDir,
    dataProvisioner: runtime.dataProvisioner,
    runSql: runtime.dataProvisioner ? sandboxedRunSql(serviceRunnerMod.realCommandRunner) : null,
    sql: runtime.dataProvisioner ? appSqlRunner() : null,
    startCheck: serviceRunnerMod.buildStartCheck(serviceRunnerMod.realCommandRunner),
    fenced: () => runtime.egress.status().enforced,
    unfencedBecause: () => runtime.egress.status().reason,
  });
  void stagingRunner.sweep();
  const ownerEnvNames = async (serviceId: string): Promise<string[]> =>
    runtime.envStore ? runtime.envStore.names(serviceId).catch(() => []) : [];

  const directDeploySession = runtime.servicePlatform
    ? buildDeploySession({
        servicePlatform: runtime.servicePlatform,
        signer: custodian,
        hostUsername: username,
        workingDir: vibeAppDir,
        cmd: (await import("./serviceRunner.js")).realCommandRunner,
        forgejoAdmin,
        registry: nameHolders,
        activity: runtime.serviceActivity,
        restrictToInvited: async (serviceId) => {
          const accessStore = deps.serviceAccessRef.current;
          if (!accessStore?.knowsOwner()) {
            console.warn(`[vibe] ${serviceId} stays open: no owner key pinned to let the owner through an invite-only gate`);
            return false;
          }
          await accessStore.setMode(serviceId, "restricted");
          return true;
        },
      })
    : undefined;
  // The owner's Deploy of an AI chat: staged first (the session's AI may fix
  // a copy that won't start), sealed, then the tested image goes live.
  const deploySession = directDeploySession
    ? buildStagedChatDeploy({
        deploy: directDeploySession,
        staging: stagingRunner,
        journal: buildJournal,
        agentRunner: buildAgentRunner,
        hasCredential: (id) => llmCredentials.has(id),
        forgetCredential: (id) => llmCredentials.forget(id),
        redact: modelRedactor,
        envNames: ownerEnvNames,
        hostUsername: username,
      })
    : undefined;
  const vibeCodeHandle = buildVibeCodeHttpHandlers({
    registry: vibeRegistry,
    gate: ownerOnlyGate(pairedSessions, pairedSessions),
    username,
    serverFqdn: env.serverFqdn,
    deploySession,
    recordScratchTurn,
    credentials: llmCredentials,
    onCredentialReplaced: ({ sessionId, provider, relay }) => {
      void buildJournal
        .append(sessionId, {
          mode: "scratch",
          kind: "build-phase",
          actor: "owner",
          summary: `the deploy uses a new AI key (${provider}, relay ${relay ? "on" : "off"})`,
        })
        .catch(() => {});
    },
    // Resume-after-reply is wired below where the streaming thunks are built
    // (the screens BFF reply path carries it); see `vibeCode.resumeStreaming`.
    // The legacy /api/llm/sessions surface is not the phone's path.
  });
  runtime.addHandler(vibeCodeHandle);

  // W10 — whenever a build needs the owner (a vibe-code session waiting on
  // a tool response, an IDE build asking for an env var), wake the phone
  // through .com's push relay. Content-free (ownerWake.ts): category
  // `generic`, a marker body, nothing about which build or what it asks.
  const wakeOwnerForBuild = buildOwnerWake({
    owner: () => cfg?.userId ?? null,
    signer: custodian,
    controlPlaneBaseUrl: env.controlPlaneBaseUrl,
    log: (l) => console.log(l),
  });
  vibeRegistry.setNotifyOwner(({ sessionId, kind, toolUseId }) => {
    // eslint-disable-next-line no-console
    console.log(`[vibecode] session=${sessionId} tool=${kind} toolUseId=${toolUseId} → waking the owner`);
    // #91 — queue a value-free AI-chat alert on the SAME phone-pollable
    // AlertInbox the rest of the daemon→phone events ride. The phone's
    // foreground long-poll (GET /api/phone/alerts) drains it, raises a
    // LOCAL notification, and surfaces the session in the operations sliver
    // with a deep link into the chat. The push opens the app to drain it.
    alertInbox.emit({
      kind: "ai-chat-needs-you",
      serviceId: sessionId,
      request: kind,
      toolUseId,
    });
    void wakeOwnerForBuild();
  });

  // ---- Build modes: git import + MCP (the two new create-service
  // sources beyond scratch). They share ONE journal with scratch so the
  // "your builds" list + the journal viewer span every mode. The deploy
  // path is the same artifact deployer (harness-only Forgejo push,
  // docker build, signed install) all modes funnel through.
  // Anonymous, and read from the public store: see adapterIndex.ts.
  // FLAGSHIP_ADAPTER_INDEX=off keeps every import and adapt on the box.
  const adapterIndex =
    process.env.FLAGSHIP_ADAPTER_INDEX === "off"
      ? undefined
      : httpAdapterIndex({
          ...(process.env.FLAGSHIP_ADAPTER_STORE ? { store: process.env.FLAGSHIP_ADAPTER_STORE } : {}),
          submitTo: env.controlPlaneBaseUrl ?? "https://flagshipserver.com",
        });
  const adapterOrigins = new FileAdapterOrigins(join(dataDir, "data", "adapter-origins.json"));
  await adapterOrigins.load().catch((e) => console.warn(`[adapters] origins unreadable: ${(e as Error).message}`));
  let marketplaceDeploy: ReturnType<typeof buildArtifactPipeline>["deploy"] | null = null;
  if (runtime.servicePlatform) {
    const mcpSwk = swkHex ? custodian.asSwkOps() : new Uint8Array(32);
    const mcpKeys = new FileMcpKeyStore(join(dataDir, "mcp-keys"), mcpSwk);
    await mcpKeys.load();
    await mcpKeys.attachAuthority({ family: new TokenFamily(authorityHub, "mcp-key", "account"), parentOf: () => [AUTHORITY_ROOT] });
    const realCmd = (await import("./serviceRunner.js")).realCommandRunner;
    const gitImporter = new GitImporter({
      cmd: realCmd,
      workingDir: join(dataDir, "data", "git-imports"),
      journal: buildJournal,
    });
    const artifacts = buildArtifactPipeline({
      servicePlatform: runtime.servicePlatform,
      signer: custodian,
      hostUsername: username,
      workingDir: vibeAppDir,
      cmd: realCmd,
      forgejoAdmin,
      journal: buildJournal,
      registry: nameHolders,
      activity: runtime.serviceActivity,
    });
    marketplaceDeploy = artifacts.deploy;
    const buildOrchestratorRef: { current: BuildOrchestrator | null } = { current: null };
    const importProvenance = new ImportProvenanceStore(join(dataDir, "data", "app-provenance"));
    const buildOrchestrator = new BuildOrchestrator({
      // Git and IDE builds survive a restart (an update causes one).
      store: fileBuildStore(join(dataDir, "data", "builds")),
      provenance: importProvenance,
      modelRedactor,
      // AI01: the build's provider key is cut from anything a tool hands the model.
      sessionSecrets: async (buildId: string) => {
        const c = await llmCredentials.get(buildId).catch(() => null);
        return c ? [c.apiKey] : [];
      },
      journal: buildJournal,
      gitImporter,
      mcpKeys,
      editableService,
      deployArtifact: artifacts.deploy,
      // AI builds deploy to a private staging copy, and go live with the
      // image they tested once sealed (their AI key forgotten).
      installArtifact: artifacts.install,
      staging: stagingRunner,
      forgetCredential: (buildId) => llmCredentials.forget(buildId),
      ownerEnvNames,
      names: () => ({ registry: nameHolders, hostUsername: username, installed: runtime.servicePlatform ?? null }),
      ...(adapterIndex ? { adapterIndex } : {}),
      recordAdapterOrigin: (serviceId, origin) => adapterOrigins.set(serviceId, origin),
      serverFqdn: env.serverFqdn,
      mcpBaseUrl: `https://${env.serverFqdn}`,
      // AI "adapt" pass for non-fit git imports — LIVE. One non-streaming
      // provider chat call (the harness opens the build's transient,
      // sealed BYOK credential just-in-time, applies the SSRF baseUrl
      // guard, and returns the raw assistant text in the emit-format the
      // VibeCodeStreamParser reads). The credential is keyed by buildId
      // in the same store the scratch path uses; the owner delivers it
      // over the pinned pipe. When NO credential is stored for the build,
      // this resolves to undefined-equivalent: the runner throws and the
      // orchestrator surfaces the clean "AI adapt not configured" 503 —
      // exactly the genuine no-credential case the contract calls for.
      // flagshipserver.com is never in this path.
      adaptRunner: async ({ buildId, systemPrompt, userPrompt, model }) => {
        const credential = await llmCredentials.get(buildId);
        if (!credential) {
          // Defensive — adaptCredentialAvailable below already
          // short-circuits this case into the clean 503.
          throw new Error("AI adapt not configured");
        }
        const resp = await llmHarness.chatWithCredential(credential, {
          model: modelForProvider(credential.provider, model, defaultLlmModels),
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt },
          ],
        });
        return resp.content;
      },
      // ⭐ The AGENTIC adapt path (the product bar). A provider-agnostic
      // tool-calling chat runner the loop drives over the SHARED build tool
      // surface (read_file → write_file → validate → deploy) until the app
      // deploys. The build's transient sealed BYOK credential is opened
      // just-in-time per call (same store the scratch path uses); the
      // request carries the tool specs, and the credential's provider must
      // support tool-calling (anthropic / openai / google / openrouter do —
      // ollama degrades to the legacy single-shot pass it can't tool-drive).
      // flagshipserver.com is never in this path. `adaptCredentialAvailable`
      // above already gates the genuine no-credential case to the clean 503.
      agentRunner: buildAgentRunner,
      // The genuine no-credential case: a build for which the owner
      // never delivered a BYOK key degrades to the same clean 503 as
      // the provider-not-wired case.
      adaptCredentialAvailable: (buildId) => llmCredentials.has(buildId),
      // Per-operation consent: no AI run that spends the owner's key or credits starts without the
      // owner's signed `flagship/ai-repair-consent/v1` after the estimate was shown (adaptConsent.ts).
      ...(cfg
        ? {
            adaptConsent: new AdaptConsentGate({
              serverDomain: env.serverFqdn,
              authority: () => ({
                ownerIrkPub: cfg.irkPublicKey,
                ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
                username: cfg.userId,
                activeGrants: deps.accessPrincipals.book?.adminGrants() ?? [],
              }),
              costOf: (buildId) => {
                const provider = llmCredentials.providerName(buildId);
                // On this server: nothing to pay and nothing leaves the box, so no cost consent.
                if (provider === "flagship-local") return null;
                return provider ? { provider, source: llmCredentials.costSource(buildId) ?? "byok" } : null;
              },
              workspaceBytes: (buildId) => {
                const ws = buildOrchestratorRef.current?.workspace(buildId);
                return ws ? Object.values(ws.snapshot()).reduce((n, t) => n + t.length, 0) : 0;
              },
            }),
          }
        : {}),
      // An external IDE / the AI can ask the owner to set a secret env var
      // VALUE-FREE (request_env_var). Journal it (names not values) so the
      // "your IDE asked for STRIPE_KEY" signal is durable + reviewable.
      recordEnvRequest: async ({ buildId, name, why }) => {
        await buildJournal.append(buildId, {
          mode: "mcp",
          kind: "env-requested",
          actor: "ide",
          summary: `requested env var ${name}`,
          ...(why != null ? { detail: why } : {}),
        });
      },
      // Same content-free wake as the vibe-code hook above. The callback
      // only ever sees the build id + the env NAME; neither leaves the box.
      notifyOwner: ({ buildId, name }) => {
        // eslint-disable-next-line no-console
        console.log(`[build] build=${buildId} env-requested=${name} → waking the owner`);
        void wakeOwnerForBuild();
      },
    });
    buildOrchestratorRef.current = buildOrchestrator;
    const restoredBuilds = await buildOrchestrator.restore().catch((e: Error) => {
      console.warn(`[build] could not read the saved builds: ${e.message}`);
      return 0;
    });
    if (restoredBuilds > 0) console.log(`[build] brought back ${restoredBuilds} git/IDE build(s)`);
    process.once("SIGTERM", () => void buildOrchestrator.flush());
    buildNameHoldersRef.current = buildOrchestrator;
    buildEditingRef.current = () => buildOrchestrator.editingServiceIds();
    buildBusyRef.current = () => buildOrchestrator.busy();
    runtime.addHandler(
      buildBuildModesHttpHandlers({
        orchestrator: buildOrchestrator,
        gate: ownerOnlyGate(pairedSessions, pairedSessions),
        credentials: llmCredentials,
      }),
    );

    // Bridge scratch (vibe-code) into the same journal so all three
    // modes appear together. Value-free: only the session id + tool
    // kind, mirroring the notify hook's contract. This replaces the
    // log-only hook above with log + journal.
    vibeRegistry.setNotifyOwner(({ sessionId, kind, toolUseId }) => {
      // eslint-disable-next-line no-console
      console.log(
        `[vibecode] session=${sessionId} tool=${kind} toolUseId=${toolUseId} ` +
          `→ owner-notify hook fired`,
      );
      // #91 — this hook REPLACES the baseline above (setNotifyOwner is
      // last-writer-wins), so re-emit the value-free AI-chat alert onto the
      // phone-pollable AlertInbox here too, alongside the journal entry.
      alertInbox.emit({
        kind: "ai-chat-needs-you",
        serviceId: sessionId,
        request: kind,
        toolUseId,
      });
      void buildJournal
        .append(sessionId, {
          mode: "scratch",
          kind: kind === "requestEnvVar" ? "env-requested" : "question",
          actor: "ai",
          summary: kind === "requestEnvVar" ? "AI requested an env var" : "AI asked a question",
        })
        .catch(() => {});
    });
  }

  const lineageResolver = buildLineageResolverAdapter({
    store: pullStateStore,
    client: updateClient,
    // Production uninstall walks the ServicePlatform path which already
    // drops pull state + container + data stores + tabs. The BFF's
    // paired-session gate has already authenticated the caller, so
    // this is the trust equivalent of a host-IRK-signed uninstall.
    uninstall: async (serviceId) => {
      try {
        const ap = runtime.servicePlatform;
        const app = ap?.byServiceId(serviceId);
        if (!app) return { ok: true };
        // Drop pull state so the scheduler stops pestering the canonical
        // home, even if container-stop is best-effort and may fail in
        // ways we don't surface here.
        if (pullStateStore.delete) {
          await pullStateStore.delete(serviceId).catch(() => {});
        }
        return { ok: true };
      } catch (e) {
        return { ok: false, reason: (e as Error).message };
      }
    },
  });
  // Forward ref the screens handler reads on each /post-recovery/status
  // request. The watcher constructed later assigns itself here so the
  // status endpoint returns the live snapshot.

  // Resolve a session's editing serviceId from its pending manifest —
  // shared by startStreaming + the screens `resolveSessionAppId`.
  const resolveSessionServiceId = (sessionId: string): string | null => {
    const session = vibeRegistry.get(sessionId);
    return session ? serviceIdForSession(session) : null;
  };
  // The service a session builds or changes: `<creator>--<slug>`, the same id
  // the env store and the platform key it by.
  function serviceIdForSession(session: VibeCodeSession): string | null {
    if (session.meta.editsServiceId) return session.meta.editsServiceId;
    if (session.meta.name) return `${username}--${session.meta.name}`;
    const mj = session.manifestJson();
    if (!mj) return null;
    try {
      const m = JSON.parse(mj) as { name?: unknown };
      if (typeof m.name === "string" && m.name.length > 0) {
        return `${username}--${m.name.toLowerCase()}`;
      }
    } catch {
      // ignore malformed mid-stream JSON
    }
    return null;
  }

  // The live scratch-streaming thunk: resolves the session's transient
  // BYOK credential, assembles the system prompt from env-var NAMES
  // only, and streams the model reply through the harness. Only wired
  // when a deploy session exists (otherwise there's no app surface to
  // build into).
  const vibeStreamArgs = deploySession && runtime.envStore
    ? {
        registry: vibeRegistry,
        harness: llmHarness,
        credentials: llmCredentials,
        resolveAppId: resolveSessionServiceId,
        appEnvStore: runtime.envStore,
        defaultModels: defaultLlmModels,
        contextTokens: (provider: string, model: string) => modelCatalog.contextTokens(provider, model),
        modelEfforts: (provider: string, model: string) => modelCatalog.efforts(provider, model),
        redact: modelRedactor,
      }
    : undefined;
  const vibeStartStreaming = vibeStreamArgs
    ? buildVibeCodeStartStreaming(vibeStreamArgs)
    : undefined;
  // Resume the model after a talkToUser reply / requestEnvVar ack so a
  // chat-guided build actually continues (the reply alone never re-invokes
  // the LLM).
  const vibeResumeStreaming = vibeStreamArgs
    ? buildVibeCodeResumeStreaming(vibeStreamArgs)
    : undefined;

  // Access requests (docs/ai-privacy-and-staging.md §3a): a new one reaches
  // an open owner app on the screens socket, and wakes the phone through
  // .com's push relay with nothing about which app or host, unless the owner
  // turned alerts off (then nothing leaves the box).
  const screensEvents = new ScreensEventBus();
  const accessAlertSetting = await AccessAlertSetting.load(
    join(dataDir, "data", "access-alerts.json"),
    (m) => console.warn(m),
  );
  const accessPushCfg = cfg;
  runtime.egress.setAccessAlerts({
    emit: (e) => screensEvents.publish(e),
    alertsEnabled: () => accessAlertSetting.enabled(),
    ...(accessPushCfg
      ? {
          push: () =>
            sendPushRelay({
              category: "generic",
              targetUsername: accessPushCfg.userId,
              signer: custodian,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
              logTag: "[egress] access alert push",
              log: (l) => console.log(l),
            }),
        }
      : {}),
  });

  // Browser grant requests (browser/grantAlerts.ts): the same socket and content-free wake.
  browserGrantAlertRef.current = buildBrowserGrantAlerts({
    sinks: () => ({
      emit: (e) => screensEvents.publish(e),
      alertsEnabled: () => accessAlertSetting.enabled(),
      ...(accessPushCfg
        ? {
            push: () =>
              sendPushRelay({
                category: "generic",
                targetUsername: accessPushCfg.userId,
                signer: custodian,
                controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
                logTag: "[browser] grant request push",
                log: (l) => console.log(l),
              }),
          }
        : {}),
    }),
    log: (m) => console.warn(m),
  });
  // A GPU approval waiting for the owner: the same socket and content-free wake; a grant restarts the app onto its GPU.
  gpuApprovals()?.setSinks(() => ({
    emit: (e) => screensEvents.publish(e),
    alertsEnabled: () => accessAlertSetting.enabled(),
    ...(accessPushCfg
      ? {
          push: () =>
            sendPushRelay({
              category: "generic",
              targetUsername: accessPushCfg.userId,
              signer: custodian,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
              logTag: "[gpu] approval request push",
              log: (l) => console.log(l),
            }),
        }
      : {}),
  }));
  gpuApprovals()?.setEffects({ granted: (id) => void runtime.servicePlatform?.restartService(id).catch(() => {}) });

  // App chat: a held request reaches an open owner app on the screens socket and wakes the phone
  // through the push relay, content-free, like an internet-access request. The admin's answer is
  // an `app.chat-approval` command (chat/approvalCommands.ts).
  runtime.chat?.setNotifier({
    approval: (r) => {
      screensEvents.publish({ type: "chat-request", kind: r.kind });
      if (accessPushCfg && accessAlertSetting.enabled()) {
        void sendPushRelay({
          category: "generic",
          targetUsername: accessPushCfg.userId,
          signer: custodian,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
          logTag: "[chat] request push",
          log: (l) => console.log(l),
        });
      }
    },
  });

  // The backup policy's size limit: measured like a backup sizes itself,
  // refreshed every 10 minutes and after app changes, and checked before any
  // new app, copy or import comes onto this server.
  const backupCap = (() => {
    const platform = runtime.servicePlatform;
    if (!deps.backupPolicy || !platform) return null;
    const ops = realAppCopyOps();
    const cap = new BackupCap({
      policy: deps.backupPolicy,
      // The quota manager's own numbers where it has them (statfs of each
      // files image, pg_database_size), so the budgets and their enforcement
      // count the same bytes.
      measure: async () =>
        withQuotaUsage(
          await measureAppArchiveBytes({ apps: () => platform.list(), ops, sourceDir: vibeAppDir, log: (m) => console.log(m) }),
          runtime.appQuota.measured(),
        ),
      diskBytes: async () => {
        const s = await statfs(join(dataDir, "data")).catch(() => statfs(dataDir));
        return Number(s.blocks) * Number(s.bsize);
      },
      note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok: ok ?? true }),
      log: (m) => console.log(m),
    });
    platform.setAdmitNewApp(() => cap.admit());
    void cap.refresh();
    setInterval(() => void cap.refresh(), 10 * 60_000).unref();
    // A new limit holds at once: re-measure, then re-apply every app's share.
    deps.backupPolicy.onChange(() => void cap.refresh().then(() => runtime.appQuota.kick()));
    runtime.appQuota.setBudgets(
      () => cap.appBudgets(),
      () => {
        const limit = cap.limitBytes();
        const used = cap.usedBytes();
        return limit === null || used === null ? null : limit - used;
      },
    );
    return cap;
  })();
  const backupPolicyHttp =
    deps.backupPolicy && backupCap
      ? buildBackupPolicyHttp({
          policy: deps.backupPolicy,
          cap: backupCap,
          // Peer backup stays off until a live cross-account restore has passed (docs/peer-backup.md).
          peerAllowed: () => process.env.FLAGSHIP_PEER_BACKUP === "on",
          note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok: ok ?? true }),
        })
      : null;
  deps.peerCapRef.current = backupCap;
  if (backupPolicyHttp) commandRouterRef.current?.register("server.backup-policy", async (cmd) => ({ outcome: await backupPolicyHttp.apply(cmd) }));
  const peerEngine = deps.peerEngine;
  if (peerEngine) backupPolicyHttp?.setPeerStatus(() => peerEngine.policyStatus());
  // Per-app disk limits (docs/app-runtimes.md §5.3): an app that fills up
  // is an Activity entry, a phone alert and a content-free wake.
  runtime.appQuota.setEvents(
    quotaNotices({
      note: (kind, detail, o) => deps.activityLog.note(kind, detail, o),
      alert: (a) => void deps.alertInbox.emit(a),
      ...(accessPushCfg
        ? {
            wake: () =>
              sendPushRelay({
                category: "generic",
                targetUsername: accessPushCfg.userId,
                signer: custodian,
                controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
                logTag: "[app-quota] storage push",
                log: (l) => console.log(l),
              }),
          }
        : {}),
    }),
  );

  // Copying an app between the account's servers (docs/app-placement.md §5):
  // this box as source (the public export endpoint) and as target (the
  // screens endpoints + the apps-list rows while a copy runs).
  const appCopyTarget = await (async () => {
    const platform = runtime.servicePlatform;
    if (!cfg || !platform || !env.controlPlaneBaseUrl) return null;
    const ops = realAppCopyOps();
    const envKey = custodian.hasCgk ? (info: Uint8Array) => custodian.deriveAppCopyEnvKey(info) : null;
    const source = buildAppCopySource({
      serverFqdn: env.serverFqdn,
      verifyCommand: (command) => commandRouterRef.current?.verifyCopyAsSource(command) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
      app: (id) => runtime.servicePlatform?.byServiceId(id),
      containerName: (id) => `flagship-${id}`,
      ops,
      resolveCallerKey: buildComStkResolver({ controlPlaneBaseUrl: env.controlPlaneBaseUrl }),
      workDir: join(dataDir, "data", "app-copy-out"),
      sourceDir: vibeAppDir,
      envKey,
      envStore: runtime.envStore,
      access: { exportEntry: (id) => deps.serviceAccessRef.current?.exportEntry(id) ?? null },
      accessList: (id) => runtime.egress.exportList(id),
      ledger: new DbWriteLedger(join(dataDir, "data", "app-copy-exports.json"), undefined, 60 * 60_000),
      lanEndpoints: () => runtime.lan?.endpoints() ?? [],
      directEndpoints: () => deps.directAccess?.endpoints() ?? [],
      // The target is the box the owner's signed order names (one of the account's own servers).
      answerPunch: async (offer) => (runtime.overlayUdp ? await runtime.overlayUdp.answerPunch(offer, "own") : null),
      log: (m) => console.log(m),
    });
    await source.init();
    runtime.addHandler(source.handle);
    const store = new AppCopyStore(join(dataDir, "data", "app-copies.json"));
    const interrupted = await store.load();
    const target = buildAppCopyTarget({
      serverFqdn: env.serverFqdn,
      serverDomainOf: (sid) => commandRouterRef.current?.serverDomainOf(sid) ?? null,
      platform,
      ...(backupCap ? { admitIncoming: (bytes: number) => backupCap.admit(bytes) } : {}),
      dataProvisioner: runtime.dataProvisioner,
      store,
      ops,
      signAsBox: (msg) => custodian.signAsBox(msg),
      signInstall: (req) => custodian.signInstallService(req),
      workDir: join(dataDir, "data", "app-copy-in"),
      sourceDir: vibeAppDir,
      envKey,
      envStore: runtime.envStore,
      access: {
        importEntry: async (id, e) => {
          await deps.serviceAccessRef.current?.importEntry(id, e);
          // A copy starts from the source's list; the app's leader has the latest.
          void deps.accessSyncRef.current?.catchUp(id).catch(() => {});
        },
      },
      egress: { noteCopied: (id, list, declared) => runtime.egress.noteCopied(id, list, declared) },
      // While strict the source takes the owner's order only over the PQ channel (pqAuthority.ts),
      // which runs through the relay: a copy then skips the local network.
      fetch: (u, i) => (deps.siblingFetchRef.current?.fetch ?? fetch)(u, i),
      // A box kept relay-only (FLAGSHIP_LAN_DIRECT=0) fetches through the relay too.
      ...(runtime.lan
        ? {
            ownLanAddresses: () => [...(runtime.lan?.endpoints().map((e) => e.address) ?? []), ...hostAddresses()],
            lanFetch: strictAwareLanFetch(() => deps.siblingFetchRef.current?.strict() ?? false),
          }
        : { lanFetch: null }),
      overlay: runtime.overlayUdp,
      resolveSourceKey: buildComStkResolver({ controlPlaneBaseUrl: env.controlPlaneBaseUrl }),
      log: (m) => console.log(m),
    });
    void target.recover(interrupted).catch((e: Error) => console.warn(`[app-copy] recovery failed: ${e.message}`));
    commandRouterRef.current?.register("app.copy", (cmd) => target.execute(cmd));
    return target;
  })();

  // Live app sync (docs/app-sync-and-failover.md): the app's data kept live on the account's other servers, the
  // holder of its main name being the primary. Built before the screens wiring reads appSyncRef.
  if (cfg && env.serverFqdn && env.controlPlaneBaseUrl && runtime.servicePlatform) {
    const platform = runtime.servicePlatform;
    const dedicated = runtime.appRuntimes.dedicated;
    const apex = apexFromBoxFqdn(env.serverFqdn) ?? "flagship.services";
    const mainName = (serviceId: string) => {
      const a = platform.byServiceId(serviceId);
      return a ? `${deriveUrlFragment(composeServiceId(a.creator, a.slug), cfg.userId)}.${cfg.userId}.${apex}`.toLowerCase() : null;
    };
    const { buildAppSyncService } = await import("./appSync/service.js");
    const { sandboxGateway } = await import("./egress/sandboxNetworking.js");
    const appSync = buildAppSyncService({
      self: env.serverFqdn,
      dataDir,
      username: cfg.userId,
      ownerIrkPub: cfg.irkPublicKey,
      ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
      holdsRoute: (id) => {
        const n = mainName(id);
        return !!n && runtime.urlController.list().some((f) => f.toLowerCase() === n);
      },
      signHybridAsBox: deps.stkHybridSigner,
      // The caller's keys come from the account's own head (both halves, bound by the serverId), never from `.com`.
      resolveCallerHybridKey: async (serverId) => {
        const s = authStateRef.current?.holder.head()?.body.servers.find((x) => x.domain.toLowerCase() === serverId.toLowerCase());
        return s ? Buffer.from(s.stkEd + s.stkMldsa, "hex") : null;
      },
      fetch: (u, i) => (deps.siblingFetchRef.current?.fetch ?? fetch)(u, i as never) as Promise<Response>,
      instance: async (id) => {
        const a = platform.byServiceId(id);
        return a && dedicated ? await dedicated.entryFor(a.creator, a.slug) : null;
      },
      ensureInstance: async (id) => {
        const a = platform.byServiceId(id);
        if (!a || !dedicated) throw new Error("this server can't give the app its own database");
        await dedicated.forApp(a.creator, a.slug);
      },
      credentials: (id) => platform.byServiceId(id)?.data ?? null,
      installed: (id) => !!platform.byServiceId(id),
      members: (id) => deps.podsPeersRef.current?.inOrder(id) ?? [],
      appSwitch: (id) => platform.byServiceId(id)?.manifest.data?.sync === true,
      installedApps: () => platform.list().map((a) => a.serviceId),
      stopApp: async (id) => {
        const r = await platform.stopService(id);
        if (!r.ok && r.reason !== "not installed") throw new Error(r.reason);
      },
      startApp: async (id) => {
        const r = await platform.restartService(id);
        if (!r.ok) throw new Error(r.reason);
      },
      network: "flagship-apps",
      gateway: () => sandboxGateway("flagship-apps"),
      portFor: (k) => runtime.appRuntimes.ports.portFor(k),
      // The signed `sync.apps` right (rightsCheck.ts): fresh to turn sync on, held until runningUntil to keep it on.
      syncApps: () => featureRightsRef.current?.limit("sync.apps") ?? null,
      syncAppsRunning: () => {
        const r = featureRightsRef.current;
        if (!r) return null;
        const v = r.runningLimit("sync.apps");
        return v === null && r.runningEnded() ? "ended" : v;
      },
      refreshPlan: async () => {
        await featureRightsRef.current?.refreshSoon(60_000);
      },
      note: (kind, detail, o) => deps.activityLog.note(kind, detail, o),
      cmd: realCommandRunnerStatic,
      log: (m) => console.log(m),
      // The crown (docs/app-sync-and-failover.md §10): asked of `.com` with the box's signed hello, checked through the
      // CA chain the plan attestation uses.
      ...(env.controlPlaneBaseUrl
        ? {
            crown: {
              host: new URL(env.controlPlaneBaseUrl).hostname,
              // Hybrid only (keyd `sign.hybrid`, `flagship/app-sync-crown-request/v1`): no ML-DSA key, no crown.
              signHybrid: deps.stkHybridSigner,
              post: (path: string, body: string) =>
                fetch(`${env.controlPlaneBaseUrl!.replace(/\/+$/, "")}${path}`, {
                  method: "POST",
                  headers: { "content-type": "application/json" },
                  body,
                  signal: AbortSignal.timeout(20_000),
                }),
              verify: (c: import("@flagship/protocol").AppSyncCrown) => {
                let chain = null;
                try {
                  chain = caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
                } catch {
                  chain = null;
                }
                const repo = process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship";
                return verifyCaSignedAppSyncCrown(c, chain, Date.now(), { holderBindings: caHolderBindingsFromFolder(repo) }).ok;
              },
            },
          }
        : {}),
    });
    await appSync.start();
    runtime.addHandler((req) => appSync.peerHandle(req));
    runtime.addUpgradeHandler((req) => appSync.upgrade(req));
    appSyncRef.current = appSync;
  }

  // "Backup/clone server": one sealed archive of every app, downloadable, and
  // importable onto any server of the account under any name.
  // Every copy of the server's data that leaves it is told to the admin devices:
  // an alert for the ones that poll, a content-free wake for the rest.
  const exportAlert = exportNotice({
    alert: (a) => void deps.alertInbox.emit(a),
    ...(accessPushCfg
      ? {
          wake: () =>
            sendPushRelay({
              category: "generic",
              targetUsername: accessPushCfg.userId,
              signer: custodian,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
              logTag: "[export] push",
              log: (l) => console.log(l),
            }),
        }
      : {}),
  });
  const serverArchiveService = await (async () => {
    const platform = runtime.servicePlatform;
    if (!cfg || !platform || !env.serverFqdn) return null;
    const ops = realAppCopyOps();
    const archiveKeys = await archiveKeyCustody();
    const service = buildServerArchiveService({
      ...(archiveKeys ? { keys: archiveKeys } : {}),
      wraps: () => archiveWrapSource(env.serverFqdn!, ownStkRef),
      restoreIds: () => archiveOwnIds(env.serverFqdn!, ownStkRef),
      restoreAuth: restoreAuthorizations,
      // Q01 P27 (pq-suites.md §33.2 step 4): a rotation's per-archive rewrap, answered with the box's STK-signed statement.
      exposure: {
        signAsBox: (m) => custodian.signAsBox(m),
        onRewrapped: (migrationId, archiveId, recipientKeyId) => umkMigrationRef.current?.archiveRewrapped(migrationId, archiveId, recipientKeyId),
      },
      filesThroughBroker: brokerFilesActive,
      dir: join(dataDir, "archives"),
      uploadDir: join(dataDir, "restore-upload"),
      wait: deps.restoreWait,
      serverSettings: installSettingsFromInstallBlob,
      build: {
        serverFqdn: env.serverFqdn,
        apps: () => platform.list(),
        liveCopy: (id) => appSyncRef.current?.holdStopped(id) ?? false,
        containerName: (id) => `flagship-${id}`,
        ops,
        envStore: runtime.envStore,
        access: { exportEntry: (id) => deps.serviceAccessRef.current?.exportEntry(id) ?? null },
        accessList: (id) => runtime.egress.exportList(id),
        sourceDir: vibeAppDir,
        apiKeys: runtime.appApiKeyStore,
        frontPage: () => deps.frontPage.get(),
        log: (m) => console.log(m),
      },
      restore: {
        serverFqdn: env.serverFqdn,
        platform,
        dataProvisioner: runtime.dataProvisioner,
        ops,
        signInstall: (req) => custodian.signInstallService(req),
        envStore: runtime.envStore,
        access: {
          // A restore never applies a backup's permissions: they wait as a draft for an admin.
          importDraft: async (id, e) => {
            await restoredAccess.put(id, e as never);
            await deps.serviceAccessRef.current?.importEntry(id, { mode: "restricted", allow: [], groups: {} });
          },
        },
        egress: { noteCopied: (id, list, declared) => runtime.egress.noteCopied(id, list, declared) },
        sourceDir: vibeAppDir,
        // No image travels in a backup: rebuild here with this box's runtime
        // catalog, exactly as a deploy builds (the same sandboxed docker build).
        buildImage: async (a) => {
          await ensureDocker();
          return buildAppImage(serviceRunnerMod.realCommandRunner, { ...a, keepBinaries: false });
        },
        pullImage: async (image) => {
          await ensureDocker();
          await serviceRunnerMod.realCommandRunner.run("docker", ["pull", image]);
        },
        frontPage: {
          get: () => deps.frontPage.get(),
          set: (label: string) => deps.frontPage.set(label),
          installed: (label: string) => platform.byLabel(label) !== undefined,
        },
        log: (m) => console.log(m),
      },
      note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok: ok ?? true }),
      onExport: (e) => exportAlert(e),
      // A browser download needs the owner's signed approval (QR + Face ID).
      authorizeDownload: (approval, sig) =>
        authorizeSensitiveOrder({
          ownerIrkPub: cfg.irkPublicKey,
          ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
          username: cfg.userId,
          order: approval,
          signature: sig,
          verify: verifyArchiveDownloadApproval,
        }),
      // Saved and scheduled backups: each one's content key is wrapped for the account and the granted devices.
      saved: {
        dir: join(dataDir, "server-backups"),
        // The schedule runs unless the policy is "No backups": the phone fetches its backups,
        // and the peer engine builds its bricks from them.
        scheduleActive: () => {
          const p = deps.backupPolicy?.current().policy ?? "unset";
          return p !== "none";
        },
      },
      ...(backupCap ? { admitIncoming: (bytes: number) => backupCap.admit(bytes) } : {}),
      ...(deps.migratePause ? { migrate: { pause: deps.migratePause } } : {}),
      ...(env.controlPlaneBaseUrl ? { appLinkBase: env.controlPlaneBaseUrl } : {}),
      log: (m) => console.log(m),
    });
    await service.init();
    // While a move has the apps paused, every app URL says so instead of a 502.
    const pause = deps.migratePause;
    if (pause) {
      runtime.addAppGate(async (req) => (pause.paused() ? movingPage(languageFor(req.headers)) : null));
      setInterval(() => void pause.sweep().catch(() => {}), 10 * 60_000).unref();
    }
    service.startSchedule(
      (() => {
        const raw = Number(process.env.FLAGSHIP_BACKUP_SCHEDULE_TICK_MS);
        return Number.isFinite(raw) && raw >= 1_000 ? raw : 5 * 60_000;
      })(),
    );
    // The backup's download link carries its own token (no session), so a
    // browser or download manager can fetch it straight to disk.
    runtime.addHandler((req) => service.handleDownload(req));
    return service;
  })();
  // Restore a backup into this running server, app by app (docs/restore-into-server.md).
  const restoreMergeService = await (async () => {
    const platform = runtime.servicePlatform;
    if (!cfg || !platform || !env.serverFqdn || !serverArchiveService) return null;
    const ops = realAppCopyOps();
    const archiveKeys = await archiveKeyCustody();
    const savedBackups = new SavedBackups(join(dataDir, "server-backups"));
    const activity = buildActivityResolver({ tracker: runtime.serviceActivity, chats: () => vibeRegistry.list(), builds: () => buildEditingRef.current?.() ?? [] });
    const restoreDeps = {
      serverFqdn: env.serverFqdn,
      platform,
      dataProvisioner: runtime.dataProvisioner,
      ops,
      signInstall: (r: Parameters<typeof custodian.signInstallService>[0]) => custodian.signInstallService(r),
      envStore: runtime.envStore,
      access: {
        importDraft: async (id: string, e: unknown) => {
          await restoredAccess.put(id, e as never);
          await deps.serviceAccessRef.current?.importEntry(id, { mode: "restricted", allow: [], groups: {} });
        },
      },
      egress: { noteCopied: (id: string, list: string, declared: Parameters<typeof runtime.egress.noteCopied>[2]) => runtime.egress.noteCopied(id, list, declared) },
      sourceDir: vibeAppDir,
      workDir: join(dataDir, "restore-merge"),
      buildImage: async (a: { contextDir: string; files: Record<string, string>; binaries: Record<string, Buffer>; image: string }) => {
        await ensureDocker();
        return buildAppImage(serviceRunnerMod.realCommandRunner, { ...a, keepBinaries: false });
      },
      pullImage: async (image: string) => {
        await ensureDocker();
        await serviceRunnerMod.realCommandRunner.run("docker", ["pull", image]);
      },
      log: (m: string) => console.log(m),
    };
    const svc = buildRestoreMergeService({
      serverFqdn: env.serverFqdn,
      ...(archiveKeys ? { keys: archiveKeys } : {}),
      restoreIds: () => archiveOwnIds(env.serverFqdn!, ownStkRef),
      restoreAuth: restoreAuthorizations,
      restore: restoreDeps,
      platform,
      runsDir: join(dataDir, "restore-merge"),
      undoDir: join(dataDir, "restore-undo"),
      clearUninstalled: async (sid, meta) => {
        const id = parseServiceIdForMerge(sid);
        const stores = (JSON.parse(meta.manifestJson) as { data?: { stores?: Record<string, unknown> } }).data?.stores ?? {};
        if (id && runtime.dataProvisioner) await runtime.dataProvisioner.deprovisionApp({ creator: id.creator, slug: id.slug, stores });
      },
      ...(archiveKeys ? { keys: archiveKeys } : {}),
      authorize: (canonical, signature, pq) =>
        authorizeRestoreOrder(
          {
            ownerIrkPub: cfg.irkPublicKey,
            ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
            username: cfg.userId,
            verify: (c: Uint8Array, sig: Uint8Array, pub: Uint8Array) => {
              try {
                return ed.verify(sig, c, pub);
              } catch {
                return false;
              }
            },
          },
          canonical,
          signature,
          pq,
        ),
      busy: () =>
        serverArchiveService.busy()
          ? "A backup or restore is already running on this server."
          : deps.restoreWait?.current()
            ? "This server is waiting for a whole server's backup."
            : deps.migratePause?.paused()
              ? "This server is moving to another machine."
              : null,
      apps: async () => {
        const ids = platform.list().map((a) => a.serviceId);
        const busy = activity(ids);
        const measured = runtime.appQuota.measured();
        return platform.list().map((a) => {
          const m = measured.get(a.serviceId);
          return {
            serviceId: a.serviceId,
            name: a.manifest.name,
            version: a.manifest.version,
            manifestJson: a.manifestSource ?? JSON.stringify(a.manifest),
            origin: a.origin ?? legacyOrigin(a.serviceId),
            codeHistory: a.codeHistory ?? [],
            appliedMigrations: a.appliedMigrations ?? [],
            dataGeneration: a.dataGeneration ?? 0,
            installedAt: a.installedAt,
            postgresStores: Object.keys(a.data?.postgres ?? {}),
            files: !!a.data?.files,
            bytes: m && (m.filesBytes !== null || m.postgresBytes !== null) ? (m.filesBytes ?? 0) + (m.postgresBytes ?? 0) : null,
            busy: busy.get(a.serviceId) ?? null,
          };
        });
      },
      // The account's other servers are asked box to box (accessPeers); .com never learns which apps.
      accountApps: async (ids) => {
        const peers = deps.accessPeersRef.current as PodsPeers | null;
        if (!peers?.probeAll) return new Map();
        const found = await peers.probeAll(ids);
        return new Map([...found].map(([id, ds]) => [id, ds.map((d) => d.split(".")[0] ?? d)]));
      },
      addressMoves: (runners) => {
        const peers = deps.accessPeersRef.current as PodsPeers | null;
        return runners.length > 0 && !!peers?.wouldLead?.(runners.map((r) => `${r}.${env.serverFqdn!.split(".").slice(1).join(".")}`));
      },
      savedDataFile: async (archiveId) => {
        const p = join(savedBackups.entryDir(archiveId), SAVED_DATA_FILE);
        return (await statfsExists(p)) ? p : null;
      },
      freeBytes: (dir) => freeBytesAt(dir),
      ...(backupCap ? { admitIncoming: (bytes: number) => backupCap.admit(bytes) } : {}),
      note: (kind, detail, ok, params) => deps.activityLog.note(kind, detail, { ok: ok ?? true, ...(params ? { params } : {}) }),
      log: (m) => console.log(m),
    });
    serverArchiveService.setOtherJob(() => svc.active());
    // The seconds an app's restored copy is swapped in: its address says so instead of failing.
    runtime.addAppGate(async (req, ref) => (ref && svc.isRestoring(ref) ? restoringPage(languageFor(req.headers)) : null));
    await svc.resume().catch((e: Error) => console.warn(`[restore-merge] couldn't resume: ${e.message}`));
    setInterval(() => void svc.expireUndo().catch(() => {}), 60 * 60_000).unref();
    return svc;
  })();
  if (serverArchiveService) {
    restoreAuthorizations.setHolds((signer) => {
      const head = authStateRef.current?.holder.head() ?? null;
      const sid = serverIdForDomain(head, env.serverFqdn!, ownStkRef.current);
      const c = head?.body.credentials.find((x) => x.id === signer && (x.expiresAt === undefined || trustedNow() <= x.expiresAt));
      return !!sid && !!c && (c.permissions.includes(`restore-to:${sid}`) || c.permissions.includes("restore-to:*"));
    });
    // A server made to restore a backup waits for exactly the archive this command names (pq-suites.md §31.8); a whole
    // server's backup goes only to a server with no apps yet.
    commandRouterRef.current?.register("server.restore", async (cmd) => {
      // `running-server`: a restore-merge's key envelope (the plan is its own signed message); only the authorization is kept.
      if ((cmd.payload as { into: string }).into === "new-server") {
        const refused = await deps.restoreWait?.adoptCommand(cmd);
        if (refused) throw new CommandEffectError("restore-refused", refused);
      }
      return restoreAuthorizations.note(cmd);
    });
    // The old server of a migration: the owner's `server.migrate` pauses its apps and makes the move's backup (the target
    // is checked by the gate against the account's servers; the new box checks it again as the target).
    commandRouterRef.current?.register("server.migrate", async (cmd) => {
      const r = await serverArchiveService.startMoveBackup();
      const body = JSON.parse(String(r.body)) as { error?: string; code?: string; archiveId?: string };
      if (r.status >= 300) throw new CommandEffectError(body.code ?? "move-not-started", body.error ?? "the move's backup didn't start");
      deps.activityLog.note("server.migration.started", "This server's apps are paused and its backup for the move is being made.");
      return { outcome: { started: true, target: (cmd.payload as { target: string }).target, ...(body.archiveId ? { archiveId: body.archiveId } : {}) } };
    });
    commandRouterRef.current?.register("server.backup-now", async () => {
      const r = await serverArchiveService.backupNow();
      const body = JSON.parse(String(r.body)) as { error?: string; code?: string; archiveId?: string };
      if (r.status >= 300) throw new CommandEffectError(body.code ?? "backup-busy", body.error ?? "the backup didn't start");
      return { outcome: { started: true, ...(body.archiveId ? { archiveId: body.archiveId } : {}) } };
    });
  }
  if (peerEngine && serverArchiveService) {
    serverArchiveService.setSavedHooks({
      onArchiveSaved: (meta, files) => peerEngine.onArchiveSaved(meta, files),
      pinnedArchiveIds: () => peerEngine.pinnedArchiveIds(),
    });
    // A new server restoring a lost one from its pieces on other servers.
    serverArchiveService.setPeerFetcher((w) =>
      peerEngine.fetchArchive({ ...w, ...(w.onProgress ? { onProgress: (done: number) => w.onProgress!(done) } : {}) }),
    );
  }
  peerEngine?.start();

  // Cluster backup and Flagship Vault (docs/plans-and-backup-offer.md §10): the newest saved backup, sealed under the
  // account's keys, to a sibling of this account and to the vault.
  if (serverArchiveService && env.serverFqdn && deps.backupPolicy) {
    const policy = deps.backupPolicy;
    const self = env.serverFqdn;
    const note = (kind: string, detail: string, ok?: boolean) => deps.activityLog.note(kind, detail, { ok: ok ?? true });
    const holder = buildClusterHolder({
      dir: join(dataDir, "cluster-backup", "held"),
      self,
      siblingKey: (d) => clusterPeersRef.current?.keyOf(d) ?? null,
      freeBytes: () => freeBytesAt(dataDir),
      diskBytes: async () => {
        const s = await statfs(dataDir);
        return Number(s.blocks) * Number(s.bsize);
      },
      lanEndpoints: () => runtime.lan?.endpoints() ?? [],
      directEndpoints: () => deps.directAccess?.endpoints() ?? [],
      note,
      log: (m) => console.log(m),
    });
    runtime.addHandler(holder.handle);
    runtime.addHandler(buildClusterBackupHttp({ holder, gate: ownerOnlyGate(pairedSessions, pairedSessions) }));
    setInterval(() => void holder.sweep().catch(() => {}), 24 * 60 * 60_000).unref();
    const cluster = buildClusterSource({
      statePath: join(dataDir, "cluster-backup", "source.json"),
      self,
      enabled: () => policy.current().policy === "cluster",
      // The signed `cluster-backup.servers` right (the first N servers in server order) when known.
      clusterServers: () => featureRightsRef.current?.limit("cluster-backup.servers") ?? null,
      // Sending already under way keeps the held rights until their runningUntil (offline, owner 2026-12-04).
      clusterServersRunning: () => featureRightsRef.current?.runningLimit("cluster-backup.servers") ?? null,
      refreshPlan: async () => {
        await featureRightsRef.current?.refreshSoon(60_000);
      },
      servers: () => clusterPeersRef.current?.allInOrder() ?? null,
      newestBundle: () => serverArchiveService.newestSavedBundle(),
      signAsBox: (m) => custodian.signAsBox(m),
      relayFetch: (url, init) => fetch(url, init),
      endpointFetch: strictAwareLanFetch(() => deps.siblingFetchRef.current?.strict() ?? false),
      ownAddresses: () => (runtime.lan?.endpoints() ?? []).map((e) => e.address),
      note,
      log: (m) => console.log(m),
    });
    const vaultKeyd = custodian instanceof KeydCustodian ? custodian : null;
    const vault = env.controlPlaneBaseUrl && vaultKeyd
      ? buildVaultClient({
          dir: join(dataDir, "vault"),
          comBaseUrl: env.controlPlaneBaseUrl,
          enabled: () => policy.current().vault,
          writerPublicKey: () => vaultKeyd.vaultWriterPublicKey(),
          signWriterRequest: (request) => vaultKeyd.signVaultWriterRequest(request),
          newestBundle: () => serverArchiveService.newestSavedBundle(),
          note,
          log: (m) => console.log(m),
        })
      : null;
    serverArchiveService.addSavedHooks({
      onArchiveSaved: () => {
        void cluster.tick().catch(() => {});
        void vault?.tick().catch(() => {});
      },
      pinnedArchiveIds: () => new Set([...cluster.pinnedArchiveIds(), ...(vault?.pinnedArchiveIds() ?? [])]),
    });
    policy.onChange(() => {
      void cluster.tick().catch(() => {});
      void vault?.tick().catch(() => {});
    });
    backupPolicyHttp?.setClusterStatus(async () => ({ ...(await cluster.status()), held: (await holder.list()).map((c) => ({ source: c.source, archiveId: c.archiveId, createdAt: c.createdAt, bytes: c.bytes })) }));
    if (vault) {
      backupPolicyHttp?.setVaultStatus(() => vault.status());
      runtime.addHandler(vault.http(ownerOnlyGate(pairedSessions, pairedSessions)));
      vault.start();
    }
    cluster.start();
  }

  // Share this server (docs/share-a-server.md): another account's per-share
  // sessions, gated by level on every screens route, and the activity log.
  const sharesBundle = await (async () => {
    if (!cfg || !env.serverFqdn) return null;
    const authority = {
      ownerIrkPub: cfg.irkPublicKey,
      ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
      username: cfg.userId,
    };
    const store: ShareStore = new ShareStore(defaultShareStorePath(dataDir), {
      serverDomain: env.serverFqdn,
      verifyOwnerGrant: (g, sig) =>
        authorizeSensitiveOrder({ ...authority, order: g, signature: sig, verify: verifyServerShareGrant }),
      // Only an admin device of the joining account accepts: its proof is
      // checked against the maintainer CA chain this box ships with.
      verifyAcceptAdmin: (accept, proof) => {
        let chain = null;
        try {
          chain = caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
        } catch {
          chain = null;
        }
        return checkShareAcceptAdmin({ accept, proof, chain, now: trustedNow() });
      },
      admitNew: () => coManagers.admit(),
    });
    const coManagers: CoManagerCap = new CoManagerCap({
      path: join(dataDir, "share-cap-peers.json"),
      localCount: () => store.list().length,
      source: () => deps.coManagerCapSourceRef.current,
      log: (m) => console.log(m),
    });
    await coManagers.load();
    const { dropped } = await store.load();
    if (dropped > 0) console.warn(`[shares] dropped ${dropped} share(s) that no longer verify`);
    // A co-manager's devices are Manager in every app by default.
    deps.accessPrincipals.shares = () =>
      store.list().map((h) => ({ shareId: h.grant.shareId, memberPubHex: memberKey(h), label: h.grant.label, level: h.grant.level }));
    const sessions = new ShareSessionStore(defaultShareSessionPath(dataDir));
    await sessions.load();
    const activity = deps.activityLog;
    const verifyOwnerRevoke = (r: ServerShareRevoke, sig: Uint8Array) =>
      authorizeSensitiveOrder({ ...authority, order: r, signature: sig, verify: verifyServerShareRevoke });
    // A co-manager's invites to the apps (shares/shareInvites.ts).
    const inviteStore = new ShareInviteStore(defaultShareInviteStorePath(dataDir));
    await inviteStore.load();
    const invites = env.controlPlaneBaseUrl
      ? buildShareInvites({
          serverDomain: env.serverFqdn,
          username: cfg.userId,
          ownerAidHex: cfg.ownerAidPub ? bytesToHexStr(cfg.ownerAidPub) : null,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          stk: identityKeypair,
          store: inviteStore,
          access: () => deps.serviceAccessRef.current,
          installed: (ref) => (runtime.servicePlatform?.list() ?? []).some((a) => a.serviceId === ref),
          record: (ref, e) => deps.accessSyncRef.current?.record(ref, e),
          activity,
          log: (m) => console.log(m),
        })
      : null;
    const shares = buildShares({
      serverDomain: env.serverFqdn,
      store,
      sessions,
      activity,
      verifyOwnerRevoke,
      verifyRolloverAttestation: (x) => verifyRolloverAttestation(x, readCaChain(), trustedNow()),
      isCompanion: (req) => pairedSessions.isCompanionRequest(req),
      invites,
      coManagers,
    });
    runtime.addHandler(shares.handlePublic);
    if (env.controlPlaneBaseUrl) {
      const poller = startShareEndsPoller({
        serverDomain: env.serverFqdn,
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        store,
        shares,
        verifyOwnerRevoke,
      });
      process.once("SIGTERM", () => poller.stop());
      process.once("SIGINT", () => poller.stop());
    }
    console.log(`[shares] ${store.list().length} active share(s)`);
    return { shares, gate: shares.gate(pairedSessions) };
  })();

  // Owner debug access (docs/recipe-delivery-and-remote-install.md "Debug
  // access"): an admin-signed SSH key let in as `debug` until it ends. Takes
  // the recipe's grant once at first boot, then grants from the server page.
  const debugAccess = cfg
    ? new DebugAccessController({
        serverDomain: env.serverFqdn,
        authority: () => ({
          ownerIrkPub: cfg.irkPublicKey,
          ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
          username: cfg.userId,
          activeGrants: deps.accessPrincipals.book?.adminGrants() ?? [],
        }),
        statePath: join(dataDir, "debug-access.json"),
        legacyMarkerPath: join(dataDir, "debug-access-done.json"),
        system: runsUnprivileged() ? privdDebugSystem() : buildDebugSystem({ runner: realDebugCommandRunner, log: (m) => console.log(m) }),
        installGrant: () => debugGrantFromInstallBlob(),
        activity: (kind, detail) => deps.activityLog.note(kind, detail),
        log: (m) => console.log(m),
      })
    : null;
  void debugAccess?.start();
  // Q01 P29: `debug.grant` / `debug.revoke` commands; a refusal is recorded as the operation's outcome with its sentence.
  if (debugAccess) {
    const debugOutcome = (r: Awaited<ReturnType<DebugAccessController["grantCommand"]>>) => {
      if (!r.ok) throw new CommandEffectError(r.status === 409 ? "debug-stale" : "debug-refused", r.error);
      return { outcome: { change: r.change, debugAccess: r.view } };
    };
    commandRouterRef.current?.register("debug.grant", async (cmd) => debugOutcome(await debugAccess.grantCommand(cmd)));
    commandRouterRef.current?.register("debug.revoke", async (cmd) => debugOutcome(await debugAccess.revokeCommand(cmd)));
  }

  // A claimed retail box (docs/retail-box-setup.md §7.5, §8.2): 5 presses open the reset window (the
  // owner hears of it), and the admin root's "Release this box" wipes it back to unclaimed.
  const boxRelease = await (async () => {
    const retail = deps.retail;
    if (!retail) return null;
    const notify = retailNotices({
      note: (kind, detail, o) => deps.activityLog.note(kind, detail, o),
      alert: (a) => void deps.alertInbox.emit(a),
      ...(cfg
        ? {
            wake: () =>
              sendPushRelay({
                category: "generic",
                targetUsername: cfg.userId,
                signer: custodian,
                controlPlaneBaseUrl: env.controlPlaneBaseUrl!,
                logTag: "[retail] reset window push",
                log: (l) => console.log(l),
              }),
          }
        : {}),
    });
    const claim = await startRetailClaim({
      image: retail.image,
      controlPlaneBaseUrl: env.controlPlaneBaseUrl ?? "https://flagshipserver.com",
      identity: () => freshKeydIdentity(() => new KeydCustodian({ socketPath: process.env.FLAGSHIP_KEYD_SOCKET ?? KEYD_SOCKET_DEFAULT, component: "retail-claim" })),
      restart: () => deps.hostPowerRunner.power("restart"),
      notify,
    });
    process.once("SIGTERM", () => void claim.stop());
    return new BoxReleaseConsumer({
      serverDomain: env.serverFqdn,
      stkPubHex: () => Buffer.from(custodian.boxPublicKey()).toString("hex"),
      adminRootPub: () => cfg?.adminRootPub ?? null,
      statePath: retailPaths(RETAIL_STATE_DIR).release,
      release: () => claim.release(),
      afterRelease: () => void deps.hostPowerRunner.power("restart").catch((e: Error) => console.error(`[retail] restart after release: ${e.message}`)),
      log: (m) => console.log(m),
    });
  })().catch((e: Error) => {
    console.error(`[retail] claim service did not start: ${e.message}`);
    return null;
  });

  const upgradeTickets = new UpgradeTicketStore();
  const trackWork = buildTrackWork(deps.authorityHub, (r) =>
    pairedSessions.isCompanionRequest({ method: "GET", path: r.path, headers: r.headers, body: Buffer.alloc(0) }),
  );
  // A large download (a backup) runs on the requesting session's authority: ending the session stops it.
  runtime.setDownloadTracker((req, cancel, label) => trackWork(req, label, () => cancel("session ended")));
  // The owner's way in when `.com` is gone (docs/data-sovereignty.md): a `server.rescue` command checked by the box's own
  // gate on its last confirmed head, bound to this box's own certificate, no call to anyone (Q01 P29c).
  const rescueFirstSeen = new CredentialFirstSeen({ dataDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", now: () => trustedNow(), log: (m) => console.warn(m) });
  await rescueFirstSeen.load();
  rescueFirstSeenRef.current = rescueFirstSeen;
  const rescue =
    cfg && env.serverFqdn
      ? buildRescue({
        serverFqdn: env.serverFqdn,
        signAsBox: (msg) => custodian.signAsBox(msg),
        signHybridAsBox: deps.stkHybridSigner,
        certSha256: () => (liveCertPemRef.current ? leafCertSha256(liveCertPemRef.current) : null),
        submit: (command) => commandRouterRef.current?.submit(command) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
        firstSeenAt: (id) => {
          const h = authStateRef.current?.holder.head();
          if (h) void rescueFirstSeen.observe(h);
          return rescueFirstSeen.firstSeenAt(id);
        },
        history: (after, limit) => {
          const h = authStateRef.current?.holder;
          const chain = h?.chain();
          const head = h?.head();
          if (!chain || !head) return null;
          return { headVersion: head.body.version, after, entries: chain.slice(after, after + limit), more: chain.length > after + limit };
        },
        verifyRequester: (payload, sig) => {
          const st = authStateRef.current?.holder.commandState();
          if (!st) return false;
          const id = (sig as { cred?: unknown } | null)?.cred;
          const entry = st.head.body.credentials.find((c) => c.id === id && (c.expiresAt === undefined || trustedNow() <= c.expiresAt));
          const keys = entry ? st.records[entry.recordHash] : undefined;
          return keys !== undefined && verifyCredentialSignature(keys, TAG_RESCUE_HISTORY, payload, sig) === "ok";
        },
        archive: serverArchiveService,
        apps: () => (runtime.servicePlatform?.list() ?? []).map((a) => ({ serviceId: a.serviceId, name: a.manifest.name })),
        appStates: (ids) => rescueAppStatus.statuses(ids),
        status: async () => {
          const m = await collectServerMetrics({ provider: null, now: () => Date.now() }).catch(() => null);
          return {
            version: process.env.FLAGSHIP_DAEMON_VERSION ?? "0.0.0",
            startedAt: rescueStartedAt,
            certValidUntil: liveCertInfoRef.current?.notAfter ?? null,
            ...(m ? { cpuPercent: m.cpuPercent, memUsedBytes: m.memUsedBytes, memTotalBytes: m.memTotalBytes, diskUsedBytes: m.diskUsedBytes, diskTotalBytes: m.diskTotalBytes } : {}),
          };
        },
        control: runtime.servicePlatform
          ? {
              app: (action, serviceId) => {
                const p = runtime.servicePlatform!;
                return action === "app-stop" ? p.stopService(serviceId) : p.restartService(serviceId);
              },
              // A plain restart or power-off: the box unlocks again as it always does (through
              // .com), so with .com gone a restarted server stays locked until it is back.
              power: (mode) => deps.hostPowerRunner.power(mode),
            }
          : null,
        note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok: ok ?? true }),
        onExport: (e) => exportAlert(e),
        log: (m) => console.log(m),
      })

      : null;
  if (rescue) {
    commandRouterRef.current?.register("server.rescue", (cmd) => rescue.executeRescue(cmd));
    commandRouterRef.current?.register("server.offline-control", (cmd) => rescue.executeControl(cmd));
  }
  const screensHandle = buildScreensHttp({
    delegations: deps.delegations,
    restoredAccess: deps.restoredAccess,
    trackWork,
    upgradeTickets,
    authorityHub: deps.authorityHub,
    securitySliver,
    publisherPins,
    // The owner's admin root when the account pins one, else its account key: the same rule as
    // every other sensitive order.
    publisherTrustKeys: () => (cfg ? [...(cfg.adminRootPub ? [cfg.adminRootPub] : [cfg.irkPublicKey])] : []),
    debugAccess,
    boxRelease,
    accelerators: startAccelerators({ dataDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", pairedSessions }).http,
    // AI02: models, the job queue, fine-tuning and app grants (docs/architecture-v2/local-ai.md).
    localAi: (() => {
      const started = startLocalAi({
        dataDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship",
        serverDomain: env.serverFqdn,
        authority: () => ({
          ownerIrkPub: cfg?.irkPublicKey ?? new Uint8Array(32),
          ...(cfg?.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
          username,
          activeGrants: deps.accessPrincipals.book?.adminGrants() ?? [],
        }),
        platform: () => runtime.servicePlatform ?? null,
        sessions: {
          samplesFor: (serviceId) => {
            const out: Record<string, string> = {};
            for (const m of vibeRegistry.list()) {
              if (m.serviceId !== serviceId && m.editsServiceId !== serviceId) continue;
              Object.assign(out, vibeRegistry.get(m.sessionId)?.sampleFiles() ?? {});
            }
            return out;
          },
        },
        broker: startAccelerators({ dataDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", pairedSessions }).broker,
        ownedPorts: () => (runtime.egress.ownedPorts.gateway() ? runtime.egress.ownedPorts : null),
        portFor: (k) => runtime.appRuntimes.ports.portFor(k),
        denyCompanion: (r) => denyCompanionWrite(pairedSessions, r),
      });
      localAiRef.current = started.ai;
      return started.http;
    })(),
    gate: sharesBundle?.gate ?? pairedSessions,
    outboundProxy: outboundProxy
      ? {
          handle: outboundProxy.http(() => hostPortOf(resolvedTunnelHub)),
          summary: () => outboundProxy!.summary(),
        }
      : null,
    shares: sharesBundle?.shares ?? null,
    // An unreadable access state leaves every app members-only (the store's own default).
    accessMode: (serviceId) => {
      const store = deps.serviceAccessRef.current;
      if (!store) return null;
      return store.mode(serviceId) === "open" ? "open" : "members-only";
    },
    appEgress: runtime.egress.appEgress,
    serverWildcardGrant: deps.wildcardGrants
      ? buildServerWildcardGrantHttp({
          store: deps.wildcardGrants,
          // The issuer reads the grant live, so the wider certificate is ordered in this run: a restart here dropped
          // the order in flight on a new box's first boot.
          onFirstGrant: () => runtime.renewCertificates?.(),
        })
      : null,
    chatApprovals: runtime.chat ? (await import("./chat/approvals.js")).buildChatApprovalsHttp({ harness: runtime.chat }) : null,
    appCopy: appCopyTarget,
    appSync: appSyncRef.current,
    serverArchive: serverArchiveService,
    restoreMerge: restoreMergeService,
    rescue,
    backupPolicy: backupPolicyHttp,
    // The status pill (docs/app-placement.md §6): one `docker ps` for every
    // app, and what's deploying or being edited here.
    appStatus: rescueAppStatus,
    appActivity: buildActivityResolver({
      tracker: runtime.serviceActivity,
      chats: () => vibeRegistry.list(),
      builds: () => buildEditingRef.current?.() ?? [],
    }),
    appDb:
      cfg && runtime.servicePlatform && runtime.dataProvisioner
        ? {
            handle: buildOwnerDbHttp({
              app: (id) => {
                const a = runtime.servicePlatform?.byServiceId(id);
                return a ? { data: a.data } : null;
              },
              sql: appSqlRunner(),
              handOver: dbWriteHandOver,
              submit: (command, beside) => commandRouterRef.current?.submit(command, beside) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
            }),
          }
        : null,
    memberRoles: cfg
      ? {
          handle: (path, method, req) => {
            const store = deps.serviceAccessRef.current;
            if (!store) {
              return Promise.resolve({
                status: 503,
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ error: "access control isn't ready yet" }),
              });
            }
            return buildMemberRolesHttp({
              serverDomain: env.serverFqdn,
              linkChanged: (id, aid) => renamedMembersRef.current?.linkChanged(id, aid) ?? false,
              store,
              app: (id) => {
                const a = runtime.servicePlatform?.byServiceId(id);
                return a ? { manifest: a.manifest } : null;
              },
              log: (m) => console.log(m),
            })(path, method, req);
          },
        }
      : null,
    listScope: {
      handle: (path, method, req) =>
        deps.listScopeRef.current
          ? deps.listScopeRef.current(path, method, req)
          : Promise.resolve({
              status: 503,
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ error: "access control isn't ready yet" }),
            }),
    },
    appApiKeys: runtime.appApiKeys,
    accessAlerts: accessAlertSetting,
    serverFqdn: env.serverFqdn,
    username,
    daemonVersion: process.env.FLAGSHIP_DAEMON_VERSION ?? "0.0.0",
    // The applied-commit truth the self-update consumer enforces
    // `fromCommit` against — same checkout the consumer updates. (Its own
    // cached provider; the /api/leads one lives in the outer scope.)
    currentCommit: buildCurrentCommitProvider(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship"),
    releaseCatalog: readInstalledReleaseSync(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship") !== null
      ? buildArtifactCatalog({
          stateDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship",
          onLog: (m) => console.log(m),
        })
      : null,
    lastUpdate: (() => {
      const store = fileUpdateOutcomeStore(
        `${process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship"}/update-outcome.json`,
      );
      return () => store.readSync();
    })(),
    serving: deps.servingStore,
    runtimeVerification: (() => {
      const rv = RuntimeVerification.open({
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        dataDir: process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship",
        controlBaseUrl: env.controlPlaneBaseUrl ?? "https://flagshipserver.com",
        log: (m) => console.log(m),
      });
      rv?.start();
      return rv;
    })(),
    startedAt: Date.now(),
    servicePlatform: runtime.servicePlatform,
    filesBytes: runtime.dataProvisioner ? (v: string) => runtime.dataProvisioner!.filesBytes(v) : null,
    storage: {
      app: (id: string) => runtime.appQuota.appView(id),
      server: () => runtime.appQuota.serverView(),
    },
    pairedSessions,
    importedFrom: (() => {
      const store = new ImportProvenanceStore(join(dataDir, "data", "app-provenance"));
      return (serviceId: string) => store.importedFrom(serviceId);
    })(),
    ...(adapterIndex
      ? {
          adapterReports: {
            originOf: (serviceId: string) => {
              const o = adapterOrigins.get(serviceId);
              return o ? { repo: o.repo } : null;
            },
            report: async (serviceId: string, detail: string) => {
              const o = adapterOrigins.get(serviceId);
              if (!o) return false;
              await adapterIndex.complain({ repo: o.repo, file: o.file, stage: "report", detail });
              return true;
            },
          },
        }
      : {}),
    certInfo: () => liveCertInfoRef.current,
    lanHint: () =>
      buildSignedLanHint({
        serverDomain: env.serverFqdn!,
        certPem: liveCertPemRef.current,
        endpoints: runtime.lan?.endpoints() ?? [],
        sign: (msg) => custodian.signAsBox(msg),
      }),
    strangerDirect: deps.strangerDirect,
    overlayPunch: () => runtime.overlayUdp,
    ...(deps.directAccess
      ? {
          directAccess: {
            controller: deps.directAccess,
            sign: (msg: Uint8Array) => custodian.signAsBox(msg),
            lanHintV2: () =>
              buildSignedLanHintV2({
                serverDomain: env.serverFqdn!,
                certPem: liveCertPemRef.current,
                lan: runtime.lan?.endpoints() ?? [],
                direct: deps.directAccess,
                sign: (msg) => custodian.signAsBox(msg),
              }),
          },
        }
      : {}),
    tabRegistry: browserBundle?.tabRegistry ?? null,
    appBackup: runtime.appBackup,
    urlController: runtime.urlController,
    vibeCode: deploySession
      ? {
          registry: vibeRegistry,
          nameHolders,
          username,
          serverFqdn: env.serverFqdn,
          recordScratchTurn,
          credentials: llmCredentials,
          editableService,
          canEdit: (serviceId: string) =>
            runtime.servicePlatform?.byServiceId(serviceId)?.creator === username &&
            /^[a-z0-9-]+$/.test(serviceId) &&
            existsSync(join(vibeAppDir, serviceId, "flagship.app.json")),
          ...(vibeStartStreaming ? { startStreaming: vibeStartStreaming } : {}),
          ...(vibeResumeStreaming ? { resumeStreaming: vibeResumeStreaming } : {}),
          onProviderSwitched: ({ sessionId, provider }: { sessionId: string; provider: string }) => {
            void buildJournal
              .append(sessionId, {
                mode: "scratch",
                kind: "build-phase",
                actor: "owner",
                summary: `the chat switched to another AI provider (${provider})`,
              })
              .catch(() => {});
          },
          aiModels: (credential: LlmCredential) =>
            modelCatalog.menu(
              credential.provider,
              () => llmHarness.listModels(credential),
              defaultLlmModels[credential.provider],
            ),
        }
      : null,
    controlPlaneBaseUrl: env.controlPlaneBaseUrl ?? null,
    // The marketplace (docs/marketplace.md): publish signs with the box key through keyd; an install takes the
    // owner's order signed by the account key (or the admin root), as any install does.
    marketplace: env.controlPlaneBaseUrl && env.serverFqdn
      ? {
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          username,
          serverFqdn: env.serverFqdn,
          workingDir: vibeAppDir,
          signAsBox: (m: Uint8Array) => custodian.signAsBox(m),
          ownerAuthorityPubs: () => (cfg ? [cfg.irkPublicKey, ...(cfg.adminRootPub ? [cfg.adminRootPub] : [])] : []),
          deploy: () => marketplaceDeploy,
          installed: () => runtime.servicePlatform?.list() ?? [],
          originsFile: join(dataDir, "data", "marketplace-installs.json"),
          fetchImpl: globalThis.fetch as unknown as MarketplaceBoxDeps["fetchImpl"],
          now: () => Date.now(),
        }
      : null,
    lineageResolver,
    updateMode: {
      get: (id) => deps.updateClient.policyOf(id),
      set: (id, policy) => deps.updateClient.setPolicy({ serviceId: id, policy }),
    },
    // P9 — peer-backup management surface. BackupLoop is the
    // authoritative participation toggle. The shard registry is not
    // yet bolted into the production boot path (no upstream shard
    // upload mechanism in src/ today — the BFF still surfaces an
    // empty shard/peer view in that case). B4 wires the
    // RepairStatsAccumulator + RepairScheduler so the BFF's
    // `repair` block surfaces accumulator state instead of the
    // null-provider default; today the scheduler is constructed
    // with `daemon=null` so its snapshot is idle/zero — same
    // observable behavior as before, but the plumbing is ready for
    // the daemon to be late-bound once the upstream lands.
    peerBackup: {
      backupLoop,
      repairStats: repairAccumulator,
    },
    peerNet: peerEngine,
    // P14 — companion-browser dock. Owner-gated mint/list/revoke +
    // public redeem. Companions land in the same `pairedSessions`
    // store (flagged `companion: true` + 4h `expiresAt`); the gate
    // rejects expired companion tokens and the BFF's write-scope
    // guard returns 403 for companion-initiated mutations.
    companion: {
      ticketStore: companionTicketStore,
      pairedSessions,
      serverFqdn: env.serverFqdn,
      username,
      // P14 Phase 2 — write-relay queue.
      writeRequestStore: companionWriteRequestStore,
      // The browser extension's signed certificate fingerprint (docs/browser-extension.md).
      certPin: () =>
        liveCertPemRef.current
          ? buildSignedCertStatus({
              serverDomain: env.serverFqdn!,
              certPem: liveCertPemRef.current,
              certValidUntil: liveCertInfoRef.current?.notAfter ?? null,
              sign: (msg) => custodian.signAsBox(msg),
            })
          : null,
    },
    accountKeyStatus: () => accountKeyGate.status(),
    installEventLog: {
      recent: () =>
        deps.activityLog
          .recent(200)
          .flatMap((e) => {
            const kind =
              e.kind === "app.installed" ? "installed" : e.kind === "app.removed" ? "uninstalled" : e.kind === "app.updated" ? "deploy" : null;
            return kind && e.target ? [{ at: e.ts, kind, serviceId: e.target, ...(e.detail ? { detail: e.detail } : {}) } as const] : [];
          })
          .slice(0, 20),
    },
    // W10 — per-app env-var KV editor + vibe-code session BFF deps.
    appEnvStore: runtime.envStore,
    // The session's app id (`<creator>--<slug>`): the edited service, else
    // the owner's chosen name, else the manifest's once the AI writes it.
    resolveSessionAppId: (session) => serviceIdForSession(session),
  });
  runtime.addHandler(sharesBundle ? sharesBundle.shares.withActivity(screensHandle) : screensHandle);
  // The archive app-backup/start names; without this every client's fetch 404'd.
  if (runtime.appBackup) {
    runtime.addHandler(
      buildAppBackupHttpHandlers({
        backups: runtime.appBackup,
        gate: ownerOnlyGate(sharesBundle?.gate ?? pairedSessions, pairedSessions),
      }),
    );
  }
  // WASI module uploads and how an app runs (P04/P05, appRuntimeHttp.ts): the owner's own sessions only.
  if (runtime.appRunner instanceof RuntimeRouter) {
    runtime.addHandler(
      buildAppRuntimeHttp({
        gate: ownerOnlyGate(pairedSessions, pairedSessions),
        modules: runtime.appRuntimes.wasiModules,
        wasi: () => runtime.appRuntimes.wasiStatus(),
        platform: () => runtime.servicePlatform,
        router: runtime.appRunner,
        cmd: realCommandRunnerStatic,
        dedicated: runtime.appRuntimes.dedicated,
      }),
    );
  }
  // The owner's choice to share content-free update receipts (canary/updateReceipts.ts).
  if (updateReceiptsRef.current) {
    runtime.addHandler(
      buildUpdateReportsHttp({ reporter: updateReceiptsRef.current, gate: ownerOnlyGate(sharesBundle?.gate ?? pairedSessions, pairedSessions) }),
    );
  }
  runtime.addUpgradeHandler(
    buildScreensUpgradeHandler({
      gate: sharesBundle?.gate ?? pairedSessions,
      isCompanion: (req) => pairedSessions.isCompanionRequest(req),
      vibeCodeRegistry: deploySession ? vibeRegistry : null,
      browser: browserBundle?.browser ?? null,
      tabRegistry: browserBundle?.tabRegistry ?? null,
      events: screensEvents,
      tickets: upgradeTickets,
      trackWork,
    }),
  );
  console.log(`[daemon] /api/screens/* + /api/llm/sessions handlers mounted`);

  // Start the pull scheduler now that the cert is up + tunnel reachable.
  updateScheduler.start();
  console.log(`[daemon] update-pack scheduler started (6h jittered)`);

  // ---- Post-recovery journal pruning (production only) ----
  if (cfg) {
    const irkHexFromCfg = bytesToHexStr(cfg.irkPublicKey);
    const reissuerJournalSwk = swkBytes ?? new Uint8Array(32);   // no SWK yet → journal can't be decrypted
    const journalStore = new FileJournalStore(defaultJournalPath(dataDir));
    const journalPruner = startJournalPruner({
      store: journalStore,
      onPrune: (n) => {
        if (n > 0) console.log(`[daemon] pruned ${n} post-recovery journal rows`);
      },
    });
    process.once("SIGTERM", () => journalPruner.stop());
    process.once("SIGINT", () => journalPruner.stop());

    // ---- Account master-key rotation (docs/account-key-rotation.md) ----
    // Armed on a box that pins an admin root: replays the account's lane under the root it pins and,
    // on a verified hop, adopts the new account key without a re-pair, then restarts under it.
    if (cfg.adminRootPub && accountKeySeedRef.adminRootSeedHex && env.controlPlaneBaseUrl && env.serverFqdn) {
      const laneReader = new BoxReadToken({
        comBaseUrl: env.controlPlaneBaseUrl,
        username: cfg.userId,
        serverFqdn: env.serverFqdn,
        boxPublicKey: () => identityKeypair.publicKey,
        signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
      });
      const laneFetch: typeof fetch = async (url, init) => {
        try {
          return await laneReader.fetch(String(url instanceof Request ? url.url : url), init ?? {});
        } catch {
          return await fetch(url, init);
        }
      };
      // A box whose root is encrypted holds a disk passphrase a removed device may have kept (diskRekey.ts).
      const rootLuks = await rootIsEncrypted();
      const keyPoller = buildAccountKeyRotationPoller({
        username: cfg.userId,
        configIrkPubHex: irkHexFromCfg,
        configAidPubHex: cfg.ownerAidPub ? bytesToHexStr(cfg.ownerAidPub) : null,
        adminRootSeedHex: accountKeySeedRef.adminRootSeedHex,
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        fetchImpl: laneFetch,
        pinStore: fileAccountKeyPinStore(defaultAccountKeyPinPath(dataDir)),
        gate: accountKeyGate,
        pq: () => {
          const p = rotationPq();
          return p ? { policy: p.policy, bindingFor: p.bindingFor, now: p.now } : null;
        },
        hooks: {
          reissueStableIds: async (oldHex, newHex) =>
            runtime.servicePlatform
              ? (await reissueStableIds({
                  deps: { servicePlatform: runtime.servicePlatform, swk: reissuerJournalSwk, journal: journalStore },
                  oldIrkPubHex: oldHex,
                  newIrkPubHex: newHex,
                })).totalRewritten
              : 0,
          persistIrk: async (newHex) => {
            await syncOwnerKeyFile(newHex).catch((e) => console.warn(`[daemon] owner key on /boot not updated: ${(e as Error).message}`));
            const configPath = process.env.FLAGSHIP_CONFIG;
            if (configPath) await persistRotatedIrk(configPath, newHex);
          },
          // The sessions' parent is the account itself (parentOf), so a removed device's own cannot be
          // picked out: every owner and companion session ends and browsers approve again.
          clearOwnerSessions: async () => {
            // Each kept device pairs itself again with an order under the new account key.
            await writeFileDurable(pairingReopenPath(dataDir), JSON.stringify({ until: Date.now() + PAIRING_REOPEN_MS }));
            return pairedSessions.removeAll();
          },
          note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok }),
          restart: (reason) => restarts.request(reason),
          // An org box's gossip key comes from the org's key ring, and a box with no SWK gets one by deposit.
          rekeyFamilies: () => [...(cfg.orgId ? [] : ["cgk"]), ...(swkHex ? ["swk"] : []), ...(rootLuks ? ["disk"] : [])],
          ...(custodian instanceof KeydCustodian ? { followOwnerKey: (events) => void custodian.followOwnerKey(events) } : {}),
        },
        log: (m) => console.log(m),
      });
      keyPoller.start();
      // The keys this box holds from the old UMK, replaced by an admin device (serverRekeyConsumer.ts).
      const rekeyPoller = buildServerRekeyPoller({
        serverDomain: env.serverFqdn,
        username: cfg.userId,
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        fetchImpl: laneFetch,
        pinStore: fileAccountKeyPinStore(defaultAccountKeyPinPath(dataDir)),
        gate: accountKeyGate,
        adminRootPub: () => cfg.adminRootPub ?? null,
        ownerIrkPub: () => cfg.irkPublicKey,
        pendingPath: join(dataDir, "server-rekey-pending.json"),
        applier: withDiskRekey(
          custodian instanceof KeydCustodian
            ? {
                apply: async (c) =>
                  custodian.rekey(
                    c.kind === "swk-rekey" ? "swk" : "cgk",
                    c.kind === "swk-rekey"
                      ? { serverDomain: c.rekey.serverDomain, toEpoch: c.rekey.toEpoch, oldSwkCommit: c.rekey.oldSwkCommitHex, sealed: c.rekey.sealedHex, issuedAt: c.rekey.issuedAt, signature: c.signatureHex }
                      : { serverDomain: c.rekey.serverDomain, toEpoch: c.rekey.toEpoch, sealed: c.rekey.sealedHex, issuedAt: c.rekey.issuedAt, signature: c.signatureHex },
                  ),
              }
            : inProcessRekeyApplier(
                {
                  currentSwk: () => (swkBytes ? swkBytes.slice() : null),
                  currentCgk: () => {
                    const t = existsSync(CGK_HEX_PATH) ? readFileSync(CGK_HEX_PATH, "utf8").trim() : "";
                    return /^[0-9a-f]{64}$/.test(t) ? hexToBytes(t) : null;
                  },
                  openRekey: () => {
                    throw new Error("a box without keyd holds no receive key (pq-suites.md §23)");
                  },
                  replaceSwk: async (oldSwk, newSwk) => {
                    const retired = await readRetiredSwks(SWK_RETIRED_PATH);
                    if (!retired.some((k) => Buffer.from(k).equals(Buffer.from(oldSwk)))) retired.push(oldSwk);
                    await writeFileDurable(SWK_RETIRED_PATH, retired.map((k) => Buffer.from(k).toString("hex")).join("") + "\n");
                    await persistSwkHex("/var/flagship/swk.hex", Buffer.from(newSwk).toString("hex"));
                  },
                  replaceCgk: async (newCgk) => persistCgkHex(CGK_HEX_PATH, Buffer.from(newCgk).toString("hex")),
                },
                swkCommitHex,
              ),
          {
            serverDomain: env.serverFqdn,
            openSealed: (blob) => {
              if (!custodian.unsealDiskRekeyKey) throw new Error("this key holder cannot open a disk re-key");
              return custodian.unsealDiskRekeyKey(blob);
            },
            change: (req) =>
              changeDiskKeyslot(
                {
                  journalPath: defaultDiskRekeyJournalPath(dataDir),
                  runner: hostDiskKeyslotRunner,
                  serverFqdn: env.serverFqdn!,
                  // Q01 P23: sealed to the account backup recipient of the box's verified head (authStateRef).
                  backupTarget: async () => diskBackupTarget(authStateRef.current?.holder.head() ?? null, env.serverFqdn!),
                  // §31.2 R2: keyd signs the manifest (keyslot generation, commitment) and moves P after the kill.
                  signManifest: async (backup, next) => {
                    if (!(custodian instanceof KeydCustodian)) throw new Error("a disk-key backup needs flagship-keyd (it holds P and signs the manifest)");
                    return custodian.signDiskBackupManifest(backup, next);
                  },
                  // S = P xor K_boot changes with P: every holder's wrap is made under the new passphrase and stored at
                  // .com before the old keyslot goes, so no boot finds a wrap that opens nothing.
                  rewrap: async (current, next) => {
                    if (!(custodian instanceof KeydCustodian)) throw new Error("a keyslot change needs flagship-keyd");
                    custodian.stageKeyslot(current, next);
                    await rewrapForKeyslot(authStateRef.current);
                  },
                  advance: async (current, next) => {
                    if (!(custodian instanceof KeydCustodian)) throw new Error("a keyslot change needs flagship-keyd");
                    custodian.advanceKeyslot(current, next);
                  },
                  deposit: (copy) => depositSealedDiskKey({ controlPlaneBaseUrl: env.controlPlaneBaseUrl!, serverFqdn: env.serverFqdn!, copy, signAsBox: (m) => custodian.signAsBox(m) }),
                  log: (m) => console.log(m),
                },
                req,
              ),
          },
        ),
        note: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok }),
        restart: (reason) => restarts.request(reason),
        guard: (f) => restarts.guard(f),
        log: (m) => console.log(m),
      });
      rekeyPoller.start();
      onRing("rekey", () => rekeyPoller.pollOnce());
      process.once("SIGTERM", () => rekeyPoller.stop());
      process.once("SIGINT", () => rekeyPoller.stop());
      // Q01 P27 (pq-suites.md §33.2 step 4): this server's part of a UMK rotation, from its journal; resumed at start-up and
      // every few minutes (a step waits for the committed state, a holder's verification or `.com`'s acknowledgement).
      if (custodian instanceof KeydCustodian && rootLuks) {
        const umkMigration = new UmkMigrationDriver({
          journalPath: defaultUmkMigrationJournalPath(dataDir),
          runner: hostDiskKeyslotRunner,
          serverFqdn: env.serverFqdn!,
          head: () => authStateRef.current?.holder.head() ?? null,
          signManifest: async (backup, passphrase) => custodian.signDiskBackupManifest(backup, passphrase),
          deposit: (copy) => depositSealedDiskKey({ controlPlaneBaseUrl: env.controlPlaneBaseUrl!, serverFqdn: env.serverFqdn!, copy, signAsBox: (m) => custodian.signAsBox(m) }),
          advance: async (current, next) => custodian.advanceKeyslot(current, next),
          wrapsCommitted: async () => {
            const run = authStateRef.current;
            const head = run?.holder.head();
            if (!run?.shares || !head) return false;
            try {
              await run.shares.onHead(head);
              return true;
            } catch {
              return false;
            }
          },
          keyslotGen: async () => custodian.bootShareStatus().keyslotGen ?? 1,
          archiveIds: async () => {
            if (!serverArchiveService) throw new Error("saved backup inventory is unavailable");
            return serverArchiveService.savedArchiveIds();
          },
          onCompromise: async (at) => {
            if (!serverArchiveService) throw new Error("saved backup exposure tracking is unavailable");
            await serverArchiveService.markCompromise(at);
          },
          log: (m) => console.log(m),
        });
        umkMigrationRef.current = umkMigration;
        // Q01 P29: the rotation's box ops arrive as commands through the box command gate (`server.umk-migrate` carries
        // the current disk passphrase sealed to keyd's disk-rekey purpose beside it, bound by `keyDigest`).
        const migrationCtx = {
          serverFqdn: env.serverFqdn!,
          openSealedKey: (blob: Uint8Array) => {
            if (!custodian.unsealDiskRekeyKey) throw new Error("this key holder cannot open a disk passphrase");
            return custodian.unsealDiskRekeyKey(blob);
          },
          parseKey: (plain: Uint8Array, fqdn: string, toEpoch: number) => parseDiskRekeyKeyPlain(plain, fqdn, toEpoch),
        };
        for (const op of ["server.umk-migrate", "server.disk-backup-verified", "server.reencrypt"]) {
          commandRouterRef.current?.register(op, async (cmd, beside) => ({
            outcome: await executeUmkMigrationOp(umkMigration, cmd, { ...migrationCtx, ...(beside.attachment !== undefined ? { attachment: beside.attachment } : {}) }),
          }));
        }
        const tick = () => void umkMigration.step().catch((e: Error) => console.warn(`[umk-migration] ${e.message}`));
        void umkMigration.view().then(tick);
        const timer = setInterval(tick, 5 * 60_000);
        timer.unref?.();
      }
      onRing("keyRotations", () => keyPoller.pollOnce());
      doorbellRef.current?.onKeyEpoch(() => {
        if (accountKeyGate.ownerKeyHeld()) void keyPoller.pollOnce();
      });
      process.once("SIGTERM", () => keyPoller.stop());
      process.once("SIGINT", () => keyPoller.stop());
      console.log("[daemon] account-key-rotation consumer armed (replays the lane under the pinned admin root)");
    }
  }
}

/**
 * Owner-IRK handlers (production-only — needs cfg.irkPublicKey): dead-man +
 * power-off + owner-assignable apex (front-page 302) + owner-only journal
 * diagnostics. Mounts each onto the live runtime and arms the dead-man
 * SIGTERM/SIGINT stop hooks. No-op (and no behavior change) when cfg is null.
 */
async function wireOwnerHandlers(deps: {
  /** Live paired browser sessions, for the strict gate's browser exception. */
  pairedSessions: FilePairedSessionStore;
  servingStore: ServingStore | null;
  servingLockRef: { current: ServingLockController | null };
  publisherPins: PublisherPins;
  appRemovedHooks: Array<(serviceId: string) => Promise<void>>;
  /** The STK's hybrid signer once `.com` holds its binding (architecture v2), else null. */
  readStkHybrid: () => ((msg: Uint8Array) => Uint8Array) | null;
  readStkPqIdentity: () => PqSessionIdentity | null;
  authorityHub: AuthorityHub;
  restoredAccess: RestoredAccessDrafts;
  frontPage: FrontPageStore;
  activityLog: ActivityLog;
  serviceAccessRef: { current: ServiceAccessStore | null };
  accessPrincipals: AccessPrincipals;
  coManagerCapSourceRef: { current: CoManagerCapSource | null };
  accessSyncRef: { current: AccessSync | null };
  siblingFetchRef: SiblingFetchRef;
  accessPeersRef: { current: AccessPeers | null };
  runtime: DaemonRuntime;
  cfg: ServerConfig | null;
  env: RuntimeEnv;
  autoUnlockSuppressor: AutoUnlockSuppressor;
  hostPowerRunner: HostPowerRunner;
  servicePlatformRef: ServicePlatformRef;
  /** The box's STK (identity) keypair — signs the gating-v2 revocation poll. */
  identityKeypair: Keypair;
  /** Signs the box's set-only boot suspension (it never holds the raw key itself). */
  custodian: KeyCustodianLike;
  /** Peer-backup loop (null when no SWK) — flushed on a finalBackup decommission. */
  backupLoop: BackupLoop | null;
  /** Migrate's pause: a move on the archive path needs no final flush. */
  migratePause: MigratePause | null;
  /** The owner's server order as this box verified it: the account's word for its siblings. */
  serverOrder: ServerOrderHolder | null;
  listScopeRef: ListScopeRef;
  /** The content-free push when Pro ended and apps went back to one list. */
  notifyListsMerged: (() => void) | null;
}): Promise<void> {
  const { runtime, cfg, env, autoUnlockSuppressor, hostPowerRunner, identityKeypair, authorityHub, restoredAccess } = deps;
  if (!cfg) return;

  // The box can lock itself out at the boot worker, never unlock (SEC-LOCK-001).
  const suspender: BootSuspender | null = env.controlPlaneBaseUrl
    ? new BootSuspensionClient({
        serverDomain: env.serverFqdn,
        bootBase: bootBaseFromControl(env.controlPlaneBaseUrl),
        signer: deps.custodian,
      })
    : null;
  // The owner's one dead-man setting (servingLock.ts): under a verified lock-server policy whose lease lapsed, the
  // box restarts with its disk locked. Runs every minute and on every store change.
  const servingLock = deps.servingStore
    ? new ServingLockController({
        store: deps.servingStore,
        suppressor: autoUnlockSuppressor,
        runner: hostPowerRunner,
        suspender,
        markerPath: `${process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship"}/serving-lock.json`,
        note: async (kind, detail) => {
          deps.activityLog.note(kind, detail, { ok: false });
          await deps.activityLog.flush();
        },
      })
    : null;
  deps.servingLockRef.current = servingLock;
  await servingLock?.start();
  // `server.power` (Q01 P29): lock, then power off or restart, once the command's outcome is recorded.
  commandRouterRef.current?.register("server.power", (cmd) =>
    executePowerCommand({ suppressor: autoUnlockSuppressor, runner: hostPowerRunner, suspender, onLog: (m) => console.log(m) }, cmd),
  );
  // Owner-assignable apex: GET /api/front-page + the 302 itself; setting it is the `server.front-page` command.
  const frontPage = deps.frontPage;
  const resolveFrontLabel = (l: string) => deps.servicePlatformRef.current?.byLabel(l) !== undefined;
  runtime.addHandler(buildFrontPageHttp({ serverId: env.serverFqdn, store: frontPage, resolveLabel: resolveFrontLabel }));
  commandRouterRef.current?.register("server.front-page", frontPageExecutor({ store: frontPage, resolveLabel: resolveFrontLabel }));
  // Owner-only diagnostics: POST /api/journal carries the `server.journal-read` command (an admin credential, a fresh
  // head receipt) and answers with the trailing lines of one flagship unit's journal.
  {
    const journalReader = new JournalctlReader();
    commandRouterRef.current?.register("server.journal-read", journalReadExecutor({ reader: journalReader }));
    runtime.addHandler(
      buildJournalHttp({
        reader: journalReader,
        submit: (command, beside) => commandRouterRef.current?.submit(command, beside) ?? Promise.resolve({ ok: false as const, code: "auth-state-unknown" }),
      }),
    );
  }
  // The owner's app commands: install or update, uninstall, one env variable (appCommands.ts).
  {
    const appOpts = { platform: () => deps.servicePlatformRef.current ?? undefined, serverFqdn: env.serverFqdn };
    commandRouterRef.current?.register("app.install", appInstallExecutor(appOpts));
    commandRouterRef.current?.register("app.uninstall", appUninstallExecutor(appOpts));
    commandRouterRef.current?.register("app.env", appEnvExecutor(appOpts));
    const keyOpts = { store: runtime.appApiKeyStore, serverDomain: env.serverFqdn, installed: (id: string) => deps.servicePlatformRef.current?.byServiceId(id) !== undefined, handOver: runtime.apiKeyHandOver };
    commandRouterRef.current?.register("app.api-key-create", appApiKeyCreateExecutor(keyOpts));
    commandRouterRef.current?.register("app.api-key-revoke", appApiKeyRevokeExecutor(keyOpts));
    const accessCmds = runtime.egress.appEgress?.commands;
    if (accessCmds) {
      commandRouterRef.current?.register("app.access-list", appAccessListExecutor(accessCmds));
      commandRouterRef.current?.register("app.egress", appEgressExecutor(accessCmds));
    }
    commandRouterRef.current?.register("app.db-write", appDbWriteExecutor({
      app: (id) => {
        const a = runtime.servicePlatform?.byServiceId(id);
        return a ? { data: a.data } : null;
      },
      sql: appSqlRunner(),
      handOver: dbWriteHandOver,
      signerIsShare: (signer) => commandRouterRef.current?.credentialKind(signer) === "share",
      log: (m) => console.log(m),
    }));
    commandRouterRef.current?.register("app.chat-approval", chatApprovalExecutor({ harness: () => runtime.chat ?? undefined }));
  }
  // Routes 0.3 retired that a 0.2 app still calls: a sentence telling it to update (F9).
  runtime.addHandler(buildLegacyClientRoutes());
  // Per-service access gating (docs/service-access-gating.md): the owner-IRK
  // set-mode endpoint + the friend redeem endpoint + the serve-path enforcement.
  // The household key (for the invite-bundle decrypt) is provisioned to the box
  // over its pinned pipe like the SWK; absent ⇒ bundle decrypt is unavailable
  // (the gating itself still works). Default mode is OPEN, so existing services
  // are unaffected until the owner restricts one.
  // M4: if the access-state file is present but unreadable, every app is
  // members-only until an admin opens it again (kept across restarts), the
  // file is set aside and the owner sees it in Activity.
  // The account's devices, verified here (docs/service-access-gating.md
  // "Account members"): refreshed every 5 minutes, and when an unknown key signs.
  const accessDataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
  const deviceBookReader = new BoxReadToken({
    comBaseUrl: env.controlPlaneBaseUrl,
    username: cfg.userId,
    serverFqdn: env.serverFqdn,
    boxPublicKey: () => identityKeypair.publicKey,
    signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
  });
  const deviceBookPeriodicReader = new BoxReadToken({
    comBaseUrl: env.controlPlaneBaseUrl,
    username: cfg.userId,
    serverFqdn: env.serverFqdn,
    boxPublicKey: () => identityKeypair.publicKey,
    signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
    ...bellFetch(),
  });
  // Q01 (P05): the account's authorization state, held and verified here from the recipe's genesis, and the /boot
  // unlock projection keyd signs from it. Runs only when the config carries the pin; the legacy device book below
  // stays until every order moves onto command v1 (P29-P33).
  // Q01 (P17): the install left the LUKS passphrase for keyd when keyd was not running yet; keyd takes it with the
  // boot ceremony's token and makes the first boot share for /boot.
  if (deps.custodian instanceof KeydCustodian) {
    const kd = deps.custodian;
    await (async () => {
      const ceremonyToken = (await tryReadFile(process.env.FLAGSHIP_KEYD_CEREMONY_TOKEN ?? KEYD_CEREMONY_TOKEN_PATH))?.trim() ?? "";
      const tpm = await tpmAvailable().catch(() => false);
      const r = await provisionStagedDisk({ dataDir: accessDataDir, keyd: kd, ceremonyToken, custody: bootShareCustody("/boot", tpm) });
      if (r === "provisioned") console.log("[daemon] the disk passphrase moved into flagship-keyd; the boot share is on /boot");
    })().catch((e: Error) => console.warn(`[daemon] flagship-keyd did not take the disk passphrase (${e.message})`));
  }
  const authStateRun = cfg.authState
    ? await startAuthState({
        dataDir: accessDataDir,
        pin: cfg.authState,
        controlOrigin: env.controlPlaneBaseUrl,
        readFetch: (url, init) => deviceBookPeriodicReader.fetch(url, init ?? {}),
        repoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship",
        keyd: deps.custodian instanceof KeydCustodian ? deps.custodian : null,
        onAcceptedHead: (st) => void rescueFirstSeenRef.current?.observe(st),
        stkHybridPub: () => {
          if (!(deps.custodian instanceof KeydCustodian)) return null;
          const ml = deps.custodian.pqPublicKeyHex();
          return ml ? Buffer.from(deps.custodian.identityKeypair().publicKey).toString("hex") + ml : null;
        },
        note: (kind, detail, ok) => deps.activityLog?.note(kind, detail, ok ? {} : { ok: false }),
        // O-11 STUB (pq-suites.md §30.7): a rotation invalidates every unattended lease, and only an app holding
        // `lease:<serverId>` can sign a new one. Until the apps re-deposit on their own (the client half, P17 report),
        // the box records it so the owner sees the box will ask for one approval at its next start.
        onShareRotated: (shareGen) =>
          deps.activityLog?.note("server.boot-share.rotated", `The boot share moved to generation ${shareGen}; an unattended start needs a fresh lease from an app.`, {}),
      }).catch((e: Error) => {
        console.warn(`[auth-state] did not start: ${e.message}`);
        return null;
      })
    : null;
  authStateRef.current = authStateRun;
  runtime.addHandler(async (req) => (commandRouterRef.current ? commandRouterRef.current.handle(req) : null));
  if (authStateRun && cfg.authState) {
    void commandRouterRef.current?.reconcileAtStart().catch((e: Error) => console.warn(`[command] start-up reconciliation: ${e.message}`));
    // Deposited orders (window D) and account-wide ones wait in `.com`'s lane (boxCommandLane.ts) until they expire.
    const accountId = cfg.authState.accountId;
    // The doorbell answers a poll of an unchanged lane on the box (a real read at least hourly), so the
    // 5-minute tick costs `.com` nothing while nothing new waits.
    const pollCommands = () =>
      void commandRouterRef.current
        ?.pollLane({ controlOrigin: env.controlPlaneBaseUrl, accountId, ...(doorbellRef.current ? { fetchImpl: doorbellRef.current.fetch } : {}) })
        .catch((e: Error) => console.warn(`[command] lane: ${e.message}`));
    doorbellRef.current?.onRing("commands", pollCommands);
    setTimeout(pollCommands, 15_000).unref?.();
    setInterval(pollCommands, 5 * 60_000).unref?.();
    commandLanePollRef.current = pollCommands;
  }
  const adminRootPin = await fileAdminRootPinStore(`${accessDataDir}/admin-root-pin.json`).read().catch(() => null);
  const deviceBook = new AccountDeviceBook({
    path: `${accessDataDir}/account-devices.json`,
    username: cfg.userId,
    ownerIrkPub: () => cfg.irkPublicKey,
    adminRootPub: () => cfg.adminRootPub,
    policy: () => pqAuthority()?.policy() ?? null,
    ...(adminRootPin?.pqBinding ? { adminRootPqBinding: () => adminRootPin.pqBinding } : {}),
    isRevoked: (grantId) => deps.accessPrincipals.revocations?.has(grantId) ?? false,
    ...(cfg.ownerAidPub ? { ownerAidHex: bytesToHexStr(cfg.ownerAidPub) } : {}),
    // The periodic refresh may be answered by the doorbell; one a person is
    // waiting on (an unknown key signed, the members screen) always asks `.com`.
    fetchGrants: async ({ live }) => {
      const base = env.controlPlaneBaseUrl.replace(/\/+$/, "");
      const reader = live ? deviceBookReader : deviceBookPeriodicReader;
      const r = await reader.fetch(`${base}/api/users/${encodeURIComponent(cfg.userId)}/device-grants`);
      return r.ok ? await r.json() : null;
    },
    // keyd signs master only while it holds a recent `.com` revocation list (keydCaKeys.ts).
    onRevocationList: (list) => {
      if (deps.custodian instanceof KeydCustodian) deps.custodian.noteRevocationList(list);
    },
    log: (m) => console.warn(m),
  });
  await deviceBook.load();
  deps.accessPrincipals.book = deviceBook;
  setAdminGrantSource(() => deviceBook.adminGrants());
  if (deps.custodian instanceof KeydCustodian) {
    // Root rewrites keyd's CA keys, then a live read (never the doorbell's replay) brings a fresh list.
    const freshenRevocations = async () => {
      try {
        if (runsUnprivileged()) await runSetupStep("keyd-ca-keys");
        else await writeKeydCaKeys({ keydState: KEYD_STATE_DIR, chain: () => caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" }) });
      } catch (e) {
        console.warn(`[keyd] CA keys for revocation lists not written: ${(e as Error).message}`);
      }
      await deviceBook.refresh({ live: true });
    };
    void freshenRevocations();
    const t = setInterval(() => void freshenRevocations(), 12 * 60 * 60_000);
    if (typeof t.unref === "function") t.unref();
  }
  // Architecture v2 (docs/architecture-v2/pq-suites.md §11): replay the owner's assurance
  // policy chain for this installation and apply it to every sensitive order.
  // A chain carried from an earlier name of the account names the owner's rename order; the box follows it only
  // when the order verifies under the authority it pins (the same gate as its own re-home, accountRenameRehome.ts).
  const verifyRenameOrder = (o: { request: NameChange; signatureHex: string }) =>
    authorizeSensitiveOrder({
      order: o.request,
      signature: Uint8Array.from(Buffer.from(o.signatureHex, "hex")),
      verify: verifyNameChange,
      ownerIrkPub: cfg.irkPublicKey,
      ...(cfg.adminRootPub && cfg.adminRootPub.length === 32 ? { adminRootPub: cfg.adminRootPub } : {}),
      username: o.request.oldUsername.toLowerCase(),
    });
  const assurance = new AssurancePolicySync({
    path: `${accessDataDir}/assurance-policy.json`,
    verifyRenameOrder,
    account: cfg.userId,
    serverDomain: env.serverFqdn,
    fetchChain: async () => {
      const base = env.controlPlaneBaseUrl.replace(/\/+$/, "");
      const r = await deviceBookReader.fetch(
        `${base}/api/accounts/${encodeURIComponent(cfg.userId)}/assurance-policy/installation/${encodeURIComponent(env.serverFqdn.toLowerCase())}`,
      );
      return r.ok ? await r.json() : null;
    },
    adminRootHex: () => (cfg.adminRootPub && cfg.adminRootPub.length === 32 ? bytesToHexStr(cfg.adminRootPub) : null),
    isAdminDevice: (pub) => deviceBook.classify(pub)?.tier === "admin" && !!cfg.adminRootPub,
    bindingFor: (pub) => deviceBook.pqBindingFor(pub),
    ownEvidence: () => ({ stkBound: deps.readStkHybrid() !== null, bootKeyHybrid: deps.readStkHybrid() !== null && hasBootKey() }),
    log: (m) => console.warn(m),
  });
  await assurance.load();
  setPqAuthority({ policy: () => assurance.policy(), bindingFor: (pub) => deviceBook.pqBindingFor(pub) });
  // /boot mirrors what the box verified: the owner's hybrid key and whether strict is in force,
  // so the next boot refuses a classical unlock exactly when the box would (pq-suites.md §19).
  if (hasBootKey()) {
    const bootPaths = bootPqPaths(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship");
    const syncBoot = () =>
      syncBootUnlockFiles(bootPaths, {
        ownerHybridPub: deviceBook.pqBindingFor(Buffer.from(cfg.irkPublicKey).toString("hex"))?.hybridPublicKey ?? null,
        strict: strictInForce(assurance.policy()),
      }).catch((e) => console.warn(`[boot-pq] /boot unlock files not written: ${(e as Error).message}`));
    void syncBoot();
    const t = setInterval(() => void syncBoot(), 10 * 60_000);
    if (typeof t.unref === "function") t.unref();
  }
  // The PQ channel (pq-suites.md §13): phones from the device book, the account's other servers
  // from keys pinned on first sight; while strict is in force, private requests take no other way.
  const comBase = env.controlPlaneBaseUrl.replace(/\/+$/, "");
  const siblingPins = new SiblingPqPins({
    path: `${accessDataDir}/pq-sibling-pins.json`,
    // The account vouches for each sibling through its authorization state's server list (Q01 P29: the server set
    // lives in the state; the server order no longer names keys).
    chain: (stk, keyId) =>
      siblingChainRefusal({ head: () => authStateRef.current?.holder.head() ?? null, strict: () => strictInForce(assurance.policy()) }, stk, keyId),
    fetchBinding: async (d) => {
      const r = await fetch(`${comBase}/api/server/${encodeURIComponent(d)}/pq-key-binding`, { headers: { accept: "application/json" } });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    },
    log: (m) => console.warn(m),
  });
  await siblingPins.load();
  siblingAdmitRef.current = (stk) => {
    if (!strictInForce(assurance.policy())) return null;
    const listed = authStateRef.current?.holder.head()?.body.servers?.some((x) => x.stkEd === stk.toLowerCase());
    return listed ? null : "not-in-auth-state";
  };
  let podsCache: { at: number; pods: Array<{ serverDomain: string; identityPubKey: string; revokedAt?: number | null }> } | null = null;
  const siblingPods = async () => {
    if (podsCache && Date.now() - podsCache.at < 5 * 60_000) return podsCache.pods;
    const r = await deviceBookReader.fetch(`${comBase}/api/users/${encodeURIComponent(cfg.userId)}/pods`).catch(() => null);
    const body = r && r.ok ? ((await r.json()) as { pods?: unknown }) : null;
    const pods = Array.isArray(body?.pods) ? (body!.pods as NonNullable<typeof podsCache>["pods"]).filter((p) => !p.revokedAt) : (podsCache?.pods ?? []);
    podsCache = { at: Date.now(), pods };
    return pods;
  };
  const siblingBinding = async (host: string) => {
    const p = (await siblingPods()).find((x) => x.serverDomain.toLowerCase() === host.toLowerCase());
    return p && host.toLowerCase() !== env.serverFqdn.toLowerCase() ? siblingPins.bindingFor(host, p.identityPubKey) : null;
  };
  const primeSiblings = async () => {
    for (const p of await siblingPods()) if (p.serverDomain.toLowerCase() !== env.serverFqdn.toLowerCase()) await siblingPins.bindingFor(p.serverDomain, p.identityPubKey);
  };
  const pqServer = new PqChannelServer({
    self: () => deps.readStkPqIdentity(),
    lookup: (role, subject, kid) => (role === "device" ? deviceBook.pqBindingForDevice(subject, kid) : siblingPins.known(subject, kid)),
    dispatch: (req) => runtime.dispatchHttp(req),
    log: (m) => console.log(m),
  });
  // How each request reached the box (pqAuthority.ts `TransportAuthority`): an order a device sends
  // over the channel is carried hybrid by its handshake; a sibling's over its own; a browser's only
  // under the owner's browser exception, and only on a live paired session.
  const irkHex = bytesToHexStr(cfg.irkPublicKey).toLowerCase();
  runtime.setTransportAuthority((req) => {
    const peer = pqServer.channelOf(req);
    if (peer?.role === "box-stk") return { kind: "sibling" };
    if (peer?.role === "device") {
      const b = deviceBook.pqBindingForDevice(peer.subject, peer.keyIdHex);
      const d = b ? deviceBook.classify(b.ed25519PubHex) : null;
      if (!b || !d) return null;
      const root = cfg.adminRootPub && cfg.adminRootPub.length === 32 ? bytesToHexStr(cfg.adminRootPub).toLowerCase() : null;
      return { kind: "device", actsFor: new Set([b.ed25519PubHex.toLowerCase(), irkHex, ...(d.tier === "admin" && root ? [root] : [])]) };
    }
    if (!peer && extractPairedSessionToken(req) && assurance.browsersAllowed() && deps.pairedSessions.check(req) === null) return { kind: "browser" };
    return null;
  });
  runtime.addGuard(pqStrictGuard({ strict: () => strictInForce(assurance.policy()), browsersAllowed: () => assurance.browsersAllowed(), channelOf: (r) => pqServer.channelOf(r) }));
  runtime.addGuard((req) => pqServer.handle(req));
  const pqBoxFetch = pqSessionFetch({ identity: () => deps.readStkPqIdentity(), responder: siblingBinding });
  // The owner's per-app and per-connector choices (pq-suites.md §13.6), replayed like the installation's.
  const scoped = new ScopedPolicies({
    dir: accessDataDir,
    verifyRenameOrder,
    account: cfg.userId,
    serverDomain: env.serverFqdn,
    fetchScope: async (scope) => {
      const r = await deviceBookReader.fetch(
        `${comBase}/api/accounts/${encodeURIComponent(cfg.userId)}/assurance-policy/${scope.kind}/${encodeURIComponent(scope.id)}`,
      );
      return r.ok ? await r.json() : null;
    },
    adminRootHex: () => (cfg.adminRootPub && cfg.adminRootPub.length === 32 ? bytesToHexStr(cfg.adminRootPub) : null),
    isAdminDevice: (pub) => deviceBook.classify(pub)?.tier === "admin" && !!cfg.adminRootPub,
    bindingFor: (pub) => deviceBook.pqBindingFor(pub),
    ownEvidence: () => ({ stkBound: deps.readStkHybrid() !== null, bootKeyHybrid: deps.readStkHybrid() !== null && hasBootKey() }),
    log: (m) => console.warn(m),
  });
  for (const id of ["ai-flagship-inference", "ai-anthropic", "ai-openai", "ai-google", "ai-openrouter", "ai-deepinfra"]) scoped.for("connector", id);
  connectorGateRef.current = (id) =>
    strictInForce(assurance.policy()) && strictInForce(scoped.for("connector", id).policy())
      ? "The owner blocked this AI provider on this server while it is quantum-safe. Change it in the Flagship app, Settings, Quantum-safe protection."
      : null;
  // An app whose own strict change said "only the Flagship app" refuses browsers.
  runtime.addAppGate(async (_req, ref) => {
    if (!ref) return null;
    const p = scoped.for("service", ref);
    if (!strictInForce(p.policy()) || p.browsersAllowed()) return null;
    return { status: 403, headers: { "content-type": "text/plain; charset=utf-8" }, body: "This app only accepts quantum-safe connections from the Flagship app." };
  });
  const accessSyncFetch: typeof fetch = (input, init) => (strictInForce(assurance.policy()) ? pqBoxFetch(input, init) : fetch(input, init));
  deps.siblingFetchRef.current = { fetch: accessSyncFetch, strict: () => strictInForce(assurance.policy()) };
  void primeSiblings().catch(() => {});
  void deviceBook.refresh().then(() => assurance.refresh());
  {
    const t = setInterval(() => {
      void assurance.refresh();
      void scoped.refreshAll();
      void primeSiblings().catch(() => {});
    }, 15 * 60_000);
    if (typeof t.unref === "function") t.unref();
  }
  void deviceBook.refresh();
  {
    const t = setInterval(() => void deviceBook.refresh(), 5 * 60_000);
    if (typeof t.unref === "function") t.unref();
    onRing("grants", () => deviceBook.refresh());
  }
  // N07: authenticated time, and the freshness a guest's access needs. External (guest) sessions
  // are honoured only on a current checkpoint; the owner's own devices are never asked.
  const authClock = new AuthClock({ mono: () => Number(process.hrtime.bigint() / 1_000_000n) });
  authClockRef.current = authClock;
  const freshnessOn = process.env.FLAGSHIP_EXTERNAL_FRESH !== "0";
  let externalFresh: ((app: { serviceId: string }) => boolean) | undefined;
  let revocationAnsweredAt: number | null = null;
  const accessStore = new ServiceAccessStore(`${accessDataDir}/data/flagship-access/service-access.json`, {
    legacyPath: "/var/flagship/service-access.json",
    principals: deps.accessPrincipals,
    serverDomain: env.serverFqdn,
    ...(cfg.ownerAidPub ? { ownerAidHex: bytesToHexStr(cfg.ownerAidPub) } : {}),
    onCorrupt: ({ error }) =>
      console.error(
        `[daemon] service-access state corrupt (${error}); every app is members-only until an admin opens it again`,
      ),
  });
  await accessStore.load();
  deps.serviceAccessRef.current = accessStore;
  // Members who joined before an account rename (renamedMembers.ts), beside the access state.
  const renamedMembers = new RenamedMembers(`${accessDataDir}/data/flagship-access/renamed-members.json`, (m) => console.log(m));
  await renamedMembers.load();
  renamedMembersRef.current = renamedMembers;
  // The Rust access authority (release plan R4): with FLAGSHIP_ACCESS_AUTHORITY=rust (the arch-v2 default once its
  // socket is up) it classifies the account people from the box's own files, verifies and applies handed-over
  // entries and is the only writer of the access state and journal; in shadow it is asked and compared.
  const accessAuthority = accessAuthorityMode();
  const accessAnchors = (): AccessAnchors => ({
    username: cfg.userId,
    ownerIrkHex: bytesToHexStr(cfg.irkPublicKey),
    ...(cfg.adminRootPub && cfg.adminRootPub.length === 32 ? { adminRootHex: bytesToHexStr(cfg.adminRootPub) } : {}),
    ...(cfg.ownerAidPub ? { ownerAidHex: bytesToHexStr(cfg.ownerAidPub) } : {}),
    serverDomain: env.serverFqdn.toLowerCase(),
    strict: strictInForce(assurance.policy()),
    ...(cfg.authState ? { authState: cfg.authState } : {}),
  });
  const accessWrites = accessAuthority === "ts" ? null : new AccessWrites(accessAuthority, accessAnchors);
  accessAuthorityStatus.mode = accessAuthority;
  accessAuthorityStatus.writes = accessWrites ? () => accessWrites.stats() : null;
  accessStore.setWrites(accessWrites);
  if (accessWrites) {
    // Classification in shadow: the people both sides verified, every ten minutes (and once at boot).
    const comparePeople = () =>
      void accessWrites
        .comparePeople({
          devices: deps.accessPrincipals.devices().map((d) => ({ pub: d.pub, deviceId: d.deviceId, tier: d.tier })),
          coManagers: deps.accessPrincipals.coManagers().map((c) => ({ pub: c.pub, shareId: c.shareId, label: c.label, level: c.level })),
        })
        .catch(() => {});
    setTimeout(comparePeople, 30_000).unref?.();
    const t = setInterval(comparePeople, 10 * 60_000);
    if (typeof t.unref === "function") t.unref();
  }
  // Browser-session cookie store: lets a redeemed friend reach a restricted
  // service's WEBSITE in a plain browser (which can't sign the visit header).
  const sessionStore = new ServiceSessionStore();
  await sessionStore.load();
  deps.appRemovedHooks.push(async (id) => void (await sessionStore.closeAllForService(id)));
  deps.appRemovedHooks.push(async (id) => void (await runtime.appApiKeyStore.dropService(id)));
  // A device removed from the account (docs/revocation-ui.md): its app sign-ins and quantum-safe sessions end here.
  deviceBook.onDropped(async (dropped) => {
    for (const d of dropped) {
      const apps = await sessionStore.closeAllForAid(d.pub);
      const pq = pqServer.closeForDevice(d.deviceId);
      console.log(`[device-book] device ${d.deviceId.slice(0, 8)} left the account: ended ${apps} app sign-in(s), ${pq} quantum-safe session(s)`);
    }
  });
  const householdHex =
    process.env.FLAGSHIP_HOUSEHOLD_KEY_HEX ??
    (await tryReadFile("/var/flagship/household-key.hex"));
  const verifyBoxCommandEntry = (command: unknown, receipt: unknown) => {
    const r = authStateRef.current?.holder.verifyRelayedBoxCommand(command, receipt);
    return r?.ok ? r.cmd : null;
  };
  const recordAccessExecution = (command: AccessOrderEntry["command"]) => {
    const run = authStateRef.current;
    const chain = run?.holder.chain();
    const receipt = run?.holder.newestReceipt() as { sig?: { key?: string } } | null | undefined;
    const keyId = receipt?.sig?.key;
    const cert = keyId && run?.receiptKeys.certificate(keyId);
    if (!chain || !cert || !(deps.custodian instanceof KeydCustodian)) {
      throw new CommandEffectError("auth-state-stale", "access change needs a fresh account head in keyd");
    }
    return deps.custodian.recordAccessExecution(chain, command, receipt, cert);
  };
  const recordAccessEntry = async (ref: string, entry: AccessEntry): Promise<void> => {
    const sync = deps.accessSyncRef.current;
    if (!sync) throw new CommandEffectError("access-unavailable", "the access journal is unavailable");
    await sync.recordDurable(ref, entry);
  };
  const inviteRevokes = buildInviteRevokeRelay({
    path: `${accessDataDir}/data/flagship-access/pending-invite-revokes.json`,
    controlPlaneBaseUrl: env.controlPlaneBaseUrl,
    username: cfg.userId,
    serverDomain: env.serverFqdn,
    stk: identityKeypair,
    log: (m) => console.warn(m),
  });
  inviteRevokes.start();
  process.once("SIGTERM", () => inviteRevokes.stop());
  process.once("SIGINT", () => inviteRevokes.stop());
  const access = buildServiceAccessHttp({
    onWithdrawn: (_ref, inviteId) => inviteRevokes.add(inviteId),
    verifyCommand: verifyBoxCommandEntry,
    recordExecution: recordAccessExecution,
    onOrderEntry: recordAccessEntry,
    drafts: restoredAccess,
    serverId: env.serverFqdn,
    verifyRolloverAttestation: (x) => verifyRolloverAttestation(x, readCaChain(), trustedNow()),
    ownerIrkPub: cfg.irkPublicKey,
    // gating v2 box-as-authority: verify the .com-relayed signed create against
    // the config-pinned owner AID (preferred) OR the owner IRK (transition).
    ...(cfg.ownerAidPub ? { ownerAidPub: cfg.ownerAidPub } : {}),
    ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
    adminGrants: () => deviceBook.adminGrants(),
    onEntry: (ref, e) => deps.accessSyncRef.current?.record(ref, e),
    onJoined: (ref) => deps.activityLog.note("app.member.joined", `Someone joined ${ref} through an invite.`, { target: ref }),
    store: accessStore,
    sessions: sessionStore,
    serviceInstalled: (ref) =>
      (deps.servicePlatformRef.current?.list() ?? []).some((a) => a.serviceId === ref),
    controlPlaneBaseUrl: env.controlPlaneBaseUrl,
    // gating v2 ANY-DEVICE manual-finalize: the box fetches the owner's signed
    // create from `.com` by inviteId at /api/service-access/accept (STK-signed),
    // so the author needn't carry it on the creating device. The box holds no
    // owner key — it authenticates the fetch with its STK against its server record.
    username: cfg.userId,
    serverDomain: env.serverFqdn,
    stk: identityKeypair,
    householdKey: householdHex ? hexToBytes(householdHex.trim()) : undefined,
  });
  runtime.addHandler(access.handle);
  {
    // One access list per app across the account's servers (box to box only).
    const journal = new AccessJournal(`${accessDataDir}/data/flagship-access/access-journal.json`);
    await journal.load();
    const installedIds = () => (deps.servicePlatformRef.current?.list() ?? []).map((a) => a.serviceId);
    const appFacts = (ref: string) => ({
      installed: installedIds().includes(ref),
      catchingUp: installedIds().filter((id) => accessStore.isCatchingUp(id)),
    });
    if (accessWrites) journal.setWrites({ writes: accessWrites, facts: appFacts, stateText: () => accessStore.snapshotText() });
    const rankOpts = {
      store: accessStore,
      app: (id: string) => {
        const a = deps.servicePlatformRef.current?.byServiceId(id);
        return a ? { manifest: a.manifest } : null;
      },
      log: (m: string) => console.log(m),
    };
    const applyRank = buildRankEntryApplier({ ...rankOpts, verify: verifyBoxCommandEntry });
    // The admin's access commands (Q01 P30): the box command gate judged each one; these are their effects. They also
    // go to the app's other servers as journal entries, which each of them checks against the account history itself.
    commandRouterRef.current?.register("members.rank", rankCommandExecutor({ ...rankOpts, recordExecution: recordAccessExecution, onEntry: recordAccessEntry }));
    commandRouterRef.current?.register("members.access-mode", (cmd) => access.executeMode(cmd));
    commandRouterRef.current?.register("members.remove", (cmd) => access.executeRemove(cmd));
    commandRouterRef.current?.register("members.invite-withdraw", (cmd) => access.executeWithdraw(cmd));
    // Separate lists per server (feat/marketplace): honoured only while the
    // box holds a CA-signed attestation that the account is Pro.
    const selfRepo = process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship";
    const planReader = new BoxReadToken({
      comBaseUrl: env.controlPlaneBaseUrl,
      username: cfg.userId,
      serverFqdn: env.serverFqdn,
      boxPublicKey: () => identityKeypair.publicKey,
      signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
    });
    const plan = new PlanCheck({
      path: `${accessDataDir}/data/flagship-access/plan-attestation.json`,
      username: cfg.userId,
      chain: () => {
        try {
          return caTrustChainFromFolder({ gitRepoPath: selfRepo });
        } catch {
          return null;
        }
      },
      fetchAttestation: async () => {
        const base = env.controlPlaneBaseUrl.replace(/\/+$/, "");
        const r = await planReader.fetch(`${base}/api/users/${encodeURIComponent(cfg.userId)}/plan-attestation`);
        return r.ok ? await r.json() : null;
      },
      log: (m) => console.warn(m),
    });
    await plan.load();
    // The account's signed feature rights (rightsCheck.ts), issued to this box only; an org box has its org's.
    if (!cfg.orgId && env.serverFqdn) {
      const rights = new RightsCheck({
        path: `${accessDataDir}/data/flagship-access/feature-rights.json`,
        subjectKind: "account",
        subjectId: cfg.userId,
        audience: `s:${env.serverFqdn.toLowerCase()}`,
        chain: () => {
          try {
            return caTrustChainFromFolder({ gitRepoPath: selfRepo });
          } catch {
            return null;
          }
        },
        holderBindings: () => caHolderBindingsFromFolder(selfRepo),
        fetchRights: async () => {
          const base = env.controlPlaneBaseUrl.replace(/\/+$/, "");
          const r = await planReader.fetch(`${base}/api/users/${encodeURIComponent(cfg.userId)}/feature-rights`);
          return r.ok ? await r.json() : null;
        },
        log: (m) => console.warn(m),
      });
      await rights.load();
      rights.start();
      featureRightsRef.current = rights;
    }
    // The signed right gates new proxy settings. The persisted proxy can still be used to reach .com.
    const proxyState = (): "pro" | "free" | "unknown" => {
      const f = featureRightsRef.current?.flag("outbound-proxy");
      return f == null ? "unknown" : f ? "pro" : "free";
    };
    outboundProxy?.setPlan({
      state: proxyState,
      refresh: async () => {
        await featureRightsRef.current?.refresh();
        return proxyState();
      },
    });
    const scopeAuthority = {
      ownerIrkPub: cfg.irkPublicKey,
      ...(cfg.adminRootPub ? { adminRootPub: cfg.adminRootPub } : {}),
      username: cfg.userId,
    };
    const listPlan = signedListPlan(() => featureRightsRef.current);
    const listPlanState = () => listPlan.state();
    const scopes = new AccessScopes({
      path: `${accessDataDir}/data/flagship-access/access-scope.json`,
      plan: listPlan,
      verify: (order, sigHex) => {
        let sig: Uint8Array;
        try {
          sig = hexToBytes(sigHex);
        } catch {
          return false;
        }
        return authorizeSensitiveOrder({
          order,
          signature: sig,
          verify: verifyAppListScope,
          ...scopeAuthority,
          activeGrants: deviceBook.adminGrants(),
          now: Date.now(),
        });
      },
      log: (m) => console.warn(m),
    });
    await scopes.load();
    const sync = buildAccessSync({
      selfFqdn: env.serverFqdn,
      journal,
      store: accessStore,
      retired: new RetiredAccessOrders(`${accessDataDir}/data/flagship-access/retired-orders.json`),
      verifyRecordedOrder: (ref, entry) => {
        const command = verifyBoxCommandEntry(entry.command, entry.receipt);
        return !!command && command.payload.ref === ref;
      },
      // Entries the account's other servers relayed (over the PQ channel while strict), each admitted
      // once by the box that took it from the owner: carried as a sibling's (pqAuthority.ts).
      apply: async (ref, e) => withTransportAuthority({ kind: "sibling" }, async () => {
        // `.com`'s word on each rollover key, at the rollover's own time (the access authority checks the signatures).
        if (!journalRolloversAttested(e, readCaChain())) return "refused";
        const ts = () => (e.kind === "rank" ? applyRank(ref, e) : access.applyEntry(ref, e));
        if (!accessWrites) return ts();
        return accessWrites.apply(ref, e, appFacts(ref), accessStore, ts, () => accessStore.refreshAccountPeople());
      }),
      peers: () => deps.accessPeersRef.current,
      key: deps.custodian.hasCgk ? accessSyncKeyFromOps(deps.custodian) : null,
      installed: (ref) => installedIds().includes(ref),
      apps: installedIds,
      fetchImpl: accessSyncFetch,
      scopes,
      planRefresh: () => void listPlan.refreshSoon().catch(() => {}),
      shareCount: () => deps.accessPrincipals.shares?.().length ?? 0,
      log: (m) => console.log(m),
    });
    deps.coManagerCapSourceRef.current = {
      tier: () => plan.tier(),
      signedCap: () => {
        const v = featureRightsRef.current?.limit("co-manager.shares");
        return v === null || v === undefined ? undefined : v === "unlimited" ? null : v;
      },
      refreshPlan: async () => {
        await featureRightsRef.current?.refreshSoon(60_000);
        return plan.refreshSoon(60_000);
      },
      servers: () => deps.accessPeersRef.current?.servers?.() ?? [],
      sharesOn: (peer) => sync.sharesOn(peer),
    };
    scopes.onTransition((ref, change) => sync.onScopeChange(ref, change));
    // Pro ended (verifiably): every app with separate lists goes back to one.
    // The app's lead server tells the owner, with nothing about which app.
    const onPlan = (state: ProState) => {
      void scopes.planChanged(state).then((merged) => {
        if (merged.length === 0) return;
        const self = env.serverFqdn.toLowerCase();
        const leads = merged.some((ref) => (deps.accessPeersRef.current?.leaderFor(ref)?.toLowerCase() ?? self) === self);
        if (!leads) return;
        deps.activityLog.note(
          "access.lists.merged",
          "Pro ended, so apps that had a separate access list on each server went back to one list.",
        );
        deps.notifyListsMerged?.();
      });
    };
    featureRightsRef.current?.onChange(() => onPlan(listPlanState()));
    // What the box already knew at boot (a lapse it saw before a restart).
    onPlan(listPlanState());
    plan.start();
    deps.accessSyncRef.current = sync;
    deps.listScopeRef.current = buildListScopeHttp({
      selfFqdn: env.serverFqdn,
      scopes,
      plan: listPlan,
      sync: () => deps.accessSyncRef.current,
      peers: () => deps.accessPeersRef.current as (AccessPeers & { inOrder?(r: string): string[] }) | null,
      installed: (ref) => installedIds().includes(ref),
    });
    runtime.addHandler(sync.handle);
    sync.start();
    process.once("SIGTERM", () => {
      sync.stop();
      plan.stop();
    });
    if (freshnessOn) {
      const authDir = join(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", "authority");
      const leases = new FreshnessLeases(join(authDir, "freshness.json"), authClock);
      await leases.load();
      const timeSource = new AuthTimeSource({
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        clock: authClock,
        chain: () => {
          try {
            return caTrustChainFromFolder({ gitRepoPath: process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship" });
          } catch {
            return null;
          }
        },
        holderBindings: () => caHolderBindingsFromFolder(process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship"),
        mono: () => Number(process.hrtime.bigint() / 1_000_000n),
        log: (m) => console.log(m),
      });
      const checkpoints = new LocalCheckpoints(leases, authClock, {
        apps: installedIds,
        digestOf: (app) => journal.digest(app),
        state: (app) => sync.freshnessState(app),
        // With no owner AID there is no revocation feed to hear, so there is nothing to be late on.
        revocationAnsweredAt: () => (cfg.ownerAidPub ? revocationAnsweredAt : Date.now()),
        authorityEpoch: () => deps.authorityHub.grants.epoch,
        wallNow: () => Date.now(),
      });
      timeSource.start();
      // The first renewal waits for time; afterwards every minute.
      checkpoints.start();
      void timeSource.refresh().then(() => checkpoints.renewAll()).catch(() => {});
      externalFresh = (app) => leases.externalAccessAllowed(app.serviceId, 0);
      renewFreshnessRef.current = async () => {
        await checkpoints.renewAll();
      };
      process.once("SIGTERM", () => { timeSource.stop(); checkpoints.stop(); });
    }
  }
  // gating v2 revocation convergence: poll `.com` revoked-since on the
  // daemon-status heartbeat cadence + self-prune (the instant owner-prune stays
  // the primary path). Needs the owner AID (the authorAID the invites are scoped
  // to) — only runs when it's pinned; the box STK-signs the poll.
  if (cfg.ownerAidPub) {
    const poller = buildRevocationPoller({
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      username: cfg.userId,
      authorAidHex: bytesToHexStr(cfg.ownerAidPub),
      serverDomain: env.serverFqdn,
      stk: identityKeypair,
      store: accessStore,
      verifyRevoke: access.verifyWithdraw,
      onAnswered: (at) => { revocationAnsweredAt = at; },
    });
    poller.start();
    process.once("SIGTERM", () => poller.stop());
    process.once("SIGINT", () => poller.stop());
  }
  // Account-death content wipe (docs/account-deletion-and-name-reclaim.md §5): a `server.self-delete` command v1
  // (Q01 P29) from `.com`'s box command lane, verified by the box command gate on this box's own head; an order
  // signed before this server was created is refused. The marker makes it idempotent across reboots.
  {
    const dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
    const notBefore = installBlobIssuedAt();
    commandRouterRef.current?.register("server.self-delete", (cmd) =>
      executeSelfDeleteCommand(
        {
          ...(notBefore !== undefined ? { notBefore } : {}),
          markerStore: fileMarkerStore(`${dataDir}/self-delete-done.json`),
          wipeContent: realWipeContent,
          onLog: (m) => console.log(m),
        },
        cmd,
      ),
    );
  }
  // Graceful-decommission (docs/server-replacement-graceful-decommission.md
  // §10 + §9) as a `server.decommission` command v1 (Q01 P29) through the box command gate: the closeout runs once
  // the outcome is recorded; a closeout that timed out waiting for the hand-off finishes at the next start.
  {
    const dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
    const myStkHex = bytesToHexLocal(identityKeypair.publicKey);
    const decommissionOpts: DecommissionOptions = {
      serverDomain: env.serverFqdn,
      myStkHex,
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      markerStore: decommissionMarkerStore(`${dataDir}/decommissioned`),
      onEvent: (kind, detail, ok) => deps.activityLog.note(kind, detail, { ok: ok ?? true }),
      // Final-flush (the migration/replacement FINAL DELTA): DUMP the data
      // stores (consistent dumps, services still LIVE — pg_dumpall / sqlite
      // .backup can't run against a stopped container), THEN quiesce the data services (write-freeze — now a REAL
      // stop, see quiesceDataServices), THEN walk the real data tree skipping
      // the raw mounts (only the `_dumps/**` ride). The dumps captured the
      // consistent state before the freeze; the freeze is the clean final point
      // for any non-store files under data/. The epoch is recorded by the §9
      // epoch-complete report the consumer POSTs after this resolves.
      backupFlush: async (_epoch) => {
        // A move on the archive path already carried the data and paused the apps.
        if (deps.migratePause?.paused()) return;
        if (!deps.backupLoop) return;
        const dataRoot = `${dataDir}/data`;
        const walkOpts = await dumpVolumesBeforeWalk(dataRoot, (m) => console.log(m), runtime.appRuntimes.dedicated);
        await quiesceDataServices((m) => console.log(m));
        const files = await walkDataDir(dataRoot, {
          onLog: (m) => console.log(m),
          exclude: walkOpts.exclude,
          raiseCapFor: walkOpts.raiseCapFor,
        });
        console.log(`[decommission] final flush: ${files.length} files from ${dataRoot}`);
        await deps.backupLoop.runOnce(files);
      },
      // Release routing = drop the tunnel + stop serving (runtime.close()).
      releaseRouting: () => runtime.close(),
      // Reuse the account-deletion content-wipe machinery (stop data-services +
      // `docker compose down -v` + prune + drop the app-data tree).
      wipeContent: realWipeContent,
      // Converge on the shared lock-and-poweroff latch — suppress auto-unlock,
      // then power off (the same primitive the dead-man + manual power-off use).
      lockAndPower: async () => {
        await executeLockAndPower({ mode: "off", suppressor: autoUnlockSuppressor, runner: hostPowerRunner, suspender, reason: "manual-lock" });
      },
      // wipe-after-handoff: MIGRATION-AWARE bounded confirm. When a migration
      // session exists for this box, only its `taken-over` phase confirms (and
      // `aborted` denies immediately — data preserved); with no session it
      // falls back to the plain replacement-restored eviction-chain heuristic.
      // On timeout the consumer powers off WITHOUT wiping (fail-safe).
      awaitHandoffConfirm: () =>
        pollMigrationAwareHandoffConfirm({
          serverDomain: env.serverFqdn,
          myStkHex,
          controlPlaneBaseUrl: env.controlPlaneBaseUrl,
          maxAttempts: 24, // ~2h at the default interval — generous for a restore
          intervalMs: 5 * 60_000,
          fallback: () =>
            pollReplacementRestored({
              serverDomain: env.serverFqdn,
              myStkHex,
              controlPlaneBaseUrl: env.controlPlaneBaseUrl,
              maxAttempts: 24,
              intervalMs: 5 * 60_000,
              onLog: (m) => console.log(m),
            }),
          onLog: (m) => console.log(m),
        }),
      onLog: (m) => console.log(m),
    };
    commandRouterRef.current?.register("server.decommission", (cmd) => executeDecommissionCommand(decommissionOpts, cmd));
    void resumeDecommissionAtStart(decommissionOpts).catch((e: Error) => console.warn(`[decommission] resume: ${e.message}`));
  }
  // Phone-ordered, dual-signed in-place self-update
  // (docs/server-update-mechanism.md): poll the `.com` update lane on the
  // heartbeat cadence. The 2-of-2 gate is enforced ON-BOX, independently:
  // the order re-verifies under the Slice-D master-admin authority (pinned
  // admin root ⇒ NEVER the bare owner IRK — the same gate as self-delete /
  // decommission), AND the target commit must be maintainer-ENDORSED via the
  // ReleaseGate (verify-forward from the baked pin, offline). Armed only when
  // the box actually runs from a git checkout (production /opt/flagship; dev
  // runs without one simply never poll). Code swap only; the boot health gate
  // in main() commits or rolls back after the restart.
  {
    const dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
    const repoPath = process.env.FLAGSHIP_SELF_REPO ?? "/opt/flagship";
    if (readInstalledReleaseSync(dataDir) !== null) {
      const artifactSwapper = buildArtifactSwapper({ repoPath, runner: realUpdateCommandRunner, onLog: (m) => console.log(m) });
      // `server.update` and a co-manager's `share.update` (Q01 P29): commands v1 through the box command gate, from an
      // app or `.com`'s lane; the swap waits until the outcome is recorded, then the box restarts into it.
      const updateDeps = {
        swapper: artifactSwapper,
        currentCommit: buildCurrentCommitProvider(dataDir),
        pendingStore: filePendingVerifyStore(`${dataDir}/update-pending.json`),
        outcomeStore: fileUpdateOutcomeStore(`${dataDir}/update-outcome.json`),
        requestExit: () => {
          console.log("[self-update] restarting into the staged update");
          process.exit(0);
        },
        onLog: (m: string) => console.log(m),
        releaseAllowed: releaseAllowedByCatalog,
      };
      commandRouterRef.current?.register("server.update", (cmd) => executeUpdateCommand(updateDeps, cmd, "owner"));
      commandRouterRef.current?.register("share.update", (cmd) => executeUpdateCommand(updateDeps, cmd, "co-manager"));
      console.log("[daemon] self-update executor registered");
      // A new box starts on whatever its image baked in; it moves to the
      // newest signed release once, before it holds any apps.
      const firstBootPending = filePendingVerifyStore(`${dataDir}/update-pending.json`);
      setTimeout(() => {
        void runFirstBootUpdate({
          markerPath: `${dataDir}/first-boot-update.json`,
          hasUpdateHistory: async () =>
            existsSync(`${dataDir}/update-outcome.json`) || (await firstBootPending.read().catch(() => null)) !== null,
          appCount: () => runtime.servicePlatform?.list().length ?? 0,
          catalog: buildArtifactCatalog({ stateDir: dataDir, onLog: (m) => console.log(m) }),
          apply: (from, target) =>
            applyEndorsedUpdate(
              {
                swapper: artifactSwapper,
                pendingStore: firstBootPending,
                requestExit: () => {
                  console.log("[first-boot-update] restarting into the newest release");
                  process.exit(0);
                },
                onLog: (m) => console.log(m),
                releaseAllowed: releaseAllowedByCatalog,
              },
              from,
              target,
              "first-boot, release-signed",
            ),
          log: (m) => console.log(m),
        }).catch((e: Error) => console.warn(`[first-boot-update] ${e.message}`));
      }, 30_000).unref?.();
    } else {
      console.log(
        `[daemon] self-update consumer NOT armed (this box was not installed from a signed release)`,
      );
    }
  }
  // Transfer-a-box re-home (docs/account-deletion-and-name-reclaim.md §4, Layer
  // A): poll `.com` for "did my owner change?". On a completed transfer the
  // poller persists a marker; the box re-homes (new FQDN + owner IRK ⇒ cert
  // re-issue + fresh acquirer entitlement) on its NEXT restart. Best-effort; a
  // box that was never transferred just 404s cheaply on every poll. Slice D
  // §9.8: a box with a pinned admin root passes it here (cfg.adminRootPub is
  // already the EFFECTIVE pinned root — main resolved admin-root-pin.json
  // before wiring us) so the poller refuses to record a re-home until the
  // giver-root-signed admin handoff verifies against that pin.
  {
    const dataDir = process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship";
    const rehomePoller = buildRehomePoller({
      serverDomain: env.serverFqdn,
      controlPlaneBaseUrl: env.controlPlaneBaseUrl,
      markerPath:
        process.env.FLAGSHIP_REHOME_MARKER ?? `${dataDir}/transfer-rehome.json`,
      ...bellFetch(),
      pinnedAdminRootPubHex: cfg.adminRootPub ? bytesToHexLocal(cfg.adminRootPub) : null,
      // v1-sec GAP 3 — on the legacy (no-admin-root) path the re-home is written
      // only against a giver-owner-IRK-signed authorization verified under THIS
      // pinned IRK, never `.com`'s unsigned word.
      pinnedOwnerIrkPubHex: bytesToHexLocal(cfg.irkPublicKey),
      onLog: (m) => console.log(m),
    });
    rehomePoller.start();
    onRing("rehome", () => rehomePoller.pollOnce());
    process.once("SIGTERM", () => rehomePoller.stop());
    process.once("SIGINT", () => rehomePoller.stop());
    console.log("[daemon] transfer re-home poller armed");

    // The account was renamed (accountRenameRehome.ts): asked at start-up and whenever `.com` first says the account
    // is gone, since a renamed account and a deleted one get the same answer. On the owner's verified orders the
    // marker above names the new canonical and the daemon restarts into it.
    const apex = apexFromBoxFqdn(env.serverFqdn);
    if (apex) {
      const renames = buildRenameWatcher({
        serverDomain: env.serverFqdn,
        dataApex: apex,
        controlPlaneBaseUrl: env.controlPlaneBaseUrl,
        markerPath: process.env.FLAGSHIP_REHOME_MARKER ?? `${dataDir}/transfer-rehome.json`,
        boxPublicKey: () => identityKeypair.publicKey,
        signAsBox: (msg) => ed.sign(msg, identityKeypair.privateKey),
        ownerIrkPub: cfg.irkPublicKey,
        verifyCommand: () => {
          const holder = authStateRef.current?.holder;
          return holder?.head() ? (c: unknown) => holder.verifyRelayedComCommand(c) : null;
        },
        onLog: (m) => console.log(m),
        // Before the restart: the members each app holds now joined under the old name (new invites, naming doc §5).
        onMoved: (m) => {
          void renamedMembers
            .note(Date.now(), m.oldServerDomain ?? env.serverFqdn, m.newServerDomain, accessStore.allowLists())
            .catch((e) => console.error(`[rename] couldn't note the apps' members: ${(e as Error).message}`))
            .finally(() => restarts.request("account-renamed"));
        },
      });
      const stopListening = accountGoneGate.onGone((u) => {
        if (u === cfg.userId.toLowerCase()) void renames.check();
      });
      process.once("SIGTERM", stopListening);
      void renames.check();
    }
  }
  // Web-experience gating (docs "Web-experience gating"): QR-login for a
  // restricted service's WEBSITE (a browser can't AID-sign). Shares the access +
  // session stores. Its endpoints (knock poll / phone authorize / session
  // status+close) are registered BEFORE enforcement so they're never gated.
  const accessWeb = buildServiceAccessWeb({
    serverId: env.serverFqdn,
    store: accessStore,
    sessions: sessionStore,
    controlBaseUrl: env.controlPlaneBaseUrl,
  });
  runtime.addHandler(accessWeb.handle);
  runtime.addHandler(buildInvitePage({ serverId: env.serverFqdn, controlBaseUrl: env.controlPlaneBaseUrl }));
  // Enforcement: a restricted service's per-label reverse proxy is fronted by
  // this guard. A request to `<urlLabel>.<serverFqdn>` resolves to its
  // installed `<creator>-<slug>`; OPEN services + unknown labels fall through.
  // On a DENY, a top-level browser navigation gets the QR-login knock page.
  const accessEnforcement = buildAccessEnforcementHandler(
    access,
    (req, appServiceRef) => {
      // On the SNI-routed per-app proxy path the router already resolved the
      // service that selected the container — enforce on THAT, never on the
      // client-supplied Host (a tier-2 leader-routed share URL or a spoofed
      // `curl --resolve` Host would otherwise skip the gate). v1-sec GAP 1.
      if (appServiceRef) return appServiceRef;
      // Daemon's own chain (no SNI-selected app): Host-based lookup, which is
      // the only signal available there.
      const host = (req.headers.host ?? "").split(":")[0]!.toLowerCase();
      const suffix = `.${env.serverFqdn.toLowerCase()}`;
      if (!host.endsWith(suffix) || host.length === suffix.length) return null;
      const label = host.slice(0, host.length - suffix.length);
      // Only the leftmost single label is a service label (no nested dots).
      if (label.includes(".")) return null;
      const svc = deps.servicePlatformRef.current?.byLabel(label);
      return svc ? svc.serviceId : null;
    },
    accessWeb.maybeServeKnock,
    // An owner's API key reaches a restricted app, and so does an anonymous
    // visitor on the app's declared public routes; the proxy decides both.
    (req, serviceRef) =>
      carriesAppApiKey(req) ||
      matchesPublicRoute(
        req.path,
        deps.servicePlatformRef.current?.byServiceId(serviceRef)?.manifest.access.public_routes ?? [],
      ),
  );
  runtime.addHandler(accessEnforcement);
  // The SNI-routed per-app proxy path does NOT run the daemon handler chain
  // (an app owns its URL space), so the enforcement must ALSO front it as an
  // app gate — otherwise a restricted service still serves on a real box
  // (live-gating-e2e catch). The knock endpoints go first (ungated by
  // design): the knock page polls `/__flagship/knock/<pageId>/status`
  // same-origin on the SERVICE subdomain.
  // Before the access gates: a returning visitor whose browser holds data from a previous author of
  // this address drops it once (appGeneration.ts). Without the owner's stable account key there is no
  // generation to compare, and the gate stays out of the way.
  const hostAccountKeyHex = cfg.ownerAidPub ? bytesToHexLocal(cfg.ownerAidPub) : null;
  runtime.addAppGate(
    buildGenerationGate({
      boxCookies: [SESSION_COOKIE, KNOCK_HOLDER_COOKIE],
      generationOf: (ref) => {
        const app = hostAccountKeyHex ? deps.servicePlatformRef.current?.byServiceId(ref) : undefined;
        if (!app || !hostAccountKeyHex) return null;
        const own = app.creator.toLowerCase() === cfg.userId.toLowerCase();
        return originGeneration({
          hostAccountKeyHex,
          app: ref,
          identityGeneration: own ? 0 : deps.publisherPins.get(ref)?.identityGeneration ?? 0,
          authorChanges: own ? 0 : deps.publisherPins.authorChanges(ref),
        });
      },
    }),
  );
  runtime.addAppGate(accessWeb.handle);
  runtime.addAppGate(accessEnforcement);
  // Member sessions on the app path (docs/app-apis.md §5): the session cookie
  // the knock flow issued names the owner or an invited person to the app,
  // and a denied browser navigation gets the knock page to sign in.
  // The Rust access decision (release plan R4): shadow by default once its socket is up, authoritative
  // with FLAGSHIP_ACCESS_AUTHORITY=rust, off with =ts (accessAuthority.ts).
  const authorityMode = accessAuthority;
  const authority =
    authorityMode === "ts"
      ? null
      : buildAccessAuthority({
          mode: authorityMode,
          // With the anchors, Rust classifies the people from the box's files itself and ignores the list below.
          anchors: accessAnchors,
          context: (ref) => {
            const ownerAid = deps.accessPrincipals.ownerAidHex();
            // The account's legacy id signs in as a device too (an admin one only on a box with no admin root).
            const legacy = ownerAid ? deps.accessPrincipals.classify(ownerAid) : null;
            return {
              principals: [
                ...deps.accessPrincipals.devices().map((d) => ({ kind: "device", pub: d.pub, tier: d.tier })),
                ...(legacy?.kind === "device" && legacy.legacy ? [{ kind: "device", pub: legacy.pub, tier: legacy.tier }] : []),
                ...deps.accessPrincipals.coManagers().map((c) => ({ kind: "co-manager", pub: c.pub, shareId: c.shareId })),
              ],
              ownerAid,
              catchingUp: accessStore.isCatchingUp(ref),
            };
          },
        });
  if (authority) {
    accessAuthorityStatus.decisions = () => authority.stats();
    console.log(`[daemon] access decisions and writes: ${authorityMode === "rust" ? "Rust decides and writes" : "Rust in shadow"}`);
  }
  runtime.setAppIdentity({
    ...(authority ? { authority } : {}),
    resolveSession: buildAppSessionResolver({ sessions: sessionStore, access: accessStore }),
    ...(externalFresh ? { externalFresh } : {}),
    deniedPage: accessWeb.maybeServeKnock,
    // Fail closed: a state file that couldn't be read leaves every app
    // members-only until an admin opens it again (ServiceAccessStore.load).
    accessMode: (serviceId) => (accessStore.mode(serviceId) === "open" ? "open" : "members-only"),
  });
  process.once("SIGTERM", () => servingLock?.stop());
  process.once("SIGINT", () => servingLock?.stop());
  const servingPolicy = deps.servingStore?.policy()?.record;
  console.log(
    `[daemon] serving time limit: ${servingPolicy ? `${servingPolicy.grace}, ${servingPolicy.onLapse} (policy ${servingPolicy.policyGen})` : "none (indefinitely)"}`,
  );
}

/**
 * Bring up the daemon-local HTTP API (phone/loopback only, 127.0.0.1).
 * Production-only — skipped (with a log line) when cfg is null.
 */
async function wireLocalHttpApi(deps: { cfg: ServerConfig | null }): Promise<void> {
  const { cfg } = deps;
  if (!cfg) {
    console.log(`[daemon] FLAGSHIP_CONFIG not provided; skipping local HTTP API`);
    return;
  }
  const apps = new Map<string, AppMembership>();
  const injectors = new Map<string, IdentityInjector>();
  const sessions = new Map<string, Uint8Array>();
  const ctx: DaemonContext = {
    serverId: cfg.serverId,
    userId: cfg.userId,
    apps,
    resolveSession: (t) => (t ? sessions.get(t) ?? null : null),
    injectors,
  };
  const httpApp = buildDaemonHttp(ctx);
  const port = Number(process.env.FLAGSHIP_DAEMON_PORT) || 9090;
  await httpApp.listen({ port, host: "127.0.0.1" });
  console.log(`[daemon] local HTTP API listening on 127.0.0.1:${port}`);
}

/**
 * Graceful-shutdown hooks: tear the browser bundle down (so Chromium isn't
 * left holding the singleton lock on a restart) + stop the schedulers. Same
 * SIGTERM/SIGINT registrations as the original inline block.
 */
function wireShutdownHooks(deps: {
  browserBundle: BrowserBundle | null;
  updateScheduler: UpdateScheduler;
  repairScheduler: RepairScheduler;
  gossipLoop: GossipLoop | null;
}): void {
  if (deps.browserBundle) {
    const bundle = deps.browserBundle;
    process.once("SIGTERM", () => void bundle.close().catch(() => {}));
    process.once("SIGINT", () => void bundle.close().catch(() => {}));
  }
  process.once("SIGTERM", () => deps.updateScheduler.stop());
  process.once("SIGINT", () => deps.updateScheduler.stop());
  process.once("SIGTERM", () => deps.repairScheduler.stop());
  process.once("SIGINT", () => deps.repairScheduler.stop());
  if (deps.gossipLoop) {
    process.once("SIGTERM", () => deps.gossipLoop!.stop());
    process.once("SIGINT", () => deps.gossipLoop!.stop());
  }
  // A listener on SIGTERM replaces Node's default exit, and the servers keep the loop alive: without this the daemon
  // ignored systemd's stop for its whole 90 s and was killed, so every restart and update was a hard kill.
  const exitSoon = () => {
    setTimeout(() => process.exit(0), 2000);
  };
  process.once("SIGTERM", exitSoon);
  process.once("SIGINT", exitSoon);
}

async function tryReadFile(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

interface ExecutorDeps {
  backupLoop: BackupLoop | null;
  identity: Keypair;
  serverFqdn: string;
  controlPlaneBaseUrl: string;
  /** Where deliver-bak writes the BAK pubkey hex. Default `/var/flagship/bak.pub.hex`. */
  bakPubPath?: string;
  /** Where rotate-server-identity reads the pending priv-hex. Default `/var/flagship/identity/identity.pending.priv.hex`. */
  pendingIdentityPrivPath?: string;
  /** Active identity priv-hex. Default `/var/flagship/identity/identity.priv.hex`. */
  activeIdentityPrivPath?: string;
  /** Active identity pub-hex. Default `/var/flagship/identity/identity.pub.hex`. */
  activeIdentityPubPath?: string;
  /** Boot-stage PEM the unsealed identity is consumed from at boot. Default `/boot/identity.pem`. */
  bootIdentityPemPath?: string;
  /**
   * When the browser bundle is up, the orders dispatcher routes
   * `browser-input-response` here so the typed value reaches the
   * focused field via CDP `Input.insertText`.
   */
  phonePipe?: PhonePipe | null;
  /** Subscriber registry for add/remove-subscriber phone orders. */
  subscriberRegistry?: FileSubscriberRegistry;
  /** Paired-session store for add/remove-paired-session phone orders. */
  pairedSessions?: FilePairedSessionStore;
}

function defaultExecutor(deps: ExecutorDeps): OrderExecutor {
  return {
    noop: () => {
      console.log(`[daemon] order: noop`);
    },
    setBackupPolicy: ({ enabled }) => {
      if (!deps.backupLoop) {
        console.log(
          `[daemon] order: set-backup-policy enabled=${enabled} — but no backup loop ` +
            `(missing FLAGSHIP_SWK_HEX); persisting policy intent only.`,
        );
        return;
      }
      deps.backupLoop.setEnabled(enabled);
      console.log(`[daemon] order: set-backup-policy → BackupLoop.setEnabled(${enabled})`);
    },
    shutDown: () => {
      console.log(`[daemon] order: shut-down — exiting in 1s`);
      setTimeout(() => process.exit(0), 1000);
    },
    revokeSelf: async ({ reason }) => {
      console.log(`[daemon] order: revoke-self reason=${JSON.stringify(reason)}`);
      try {
        await postSelfRevoke(deps, reason);
        console.log(`[daemon] revoke-self acknowledged by .com — exiting in 1s`);
      } catch (e) {
        console.error(
          `[daemon] revoke-self failed to reach .com: ${(e as Error).message}; exiting anyway`,
        );
      }
      setTimeout(() => process.exit(0), 1000);
    },
    rotateServerIdentity: async ({ newIdentityPubKey }) => {
      console.log(
        `[daemon] order: rotate-server-identity → swapping to pubkey ${bytesToHexLocal(newIdentityPubKey).slice(0, 16)}…`,
      );
      try {
        await rotateIdentity(deps, newIdentityPubKey);
        console.log(`[daemon] rotate complete; exiting in 1s so OpenRC respawns with new identity`);
        setTimeout(() => process.exit(0), 1000);
      } catch (e) {
        console.error(`[daemon] rotate-server-identity failed: ${(e as Error).message}`);
        throw e; // surfaces as 500 to phone
      }
    },
    deliverBak: async ({ bakPubKey }) => {
      const path = deps.bakPubPath ?? "/var/flagship/bak.pub.hex";
      try {
        await persistBakPubKey(path, bakPubKey);
        console.log(
          `[daemon] order: deliver-bak — wrote ${bakPubKey.length}B BAK pubkey to ${path}`,
        );
      } catch (e) {
        console.error(`[daemon] order: deliver-bak failed to persist: ${(e as Error).message}`);
        throw e; // surfaces as 500 to the phone
      }
    },
    browserInputResponse: deps.phonePipe
      ? async (args) => {
          await deps.phonePipe!.applyInputResponse(args);
        }
      : undefined,
    addSubscriber: deps.subscriberRegistry
      ? async ({ serviceId, fqdn }) => {
          await deps.subscriberRegistry!.add(serviceId, fqdn);
          console.log(`[daemon] order: add-subscriber serviceId=${serviceId} fqdn=${fqdn}`);
        }
      : undefined,
    removeSubscriber: deps.subscriberRegistry
      ? async ({ serviceId, fqdn }) => {
          await deps.subscriberRegistry!.remove(serviceId, fqdn);
          console.log(`[daemon] order: remove-subscriber serviceId=${serviceId} fqdn=${fqdn}`);
        }
      : undefined,
    addPairedSession: deps.pairedSessions
      ? async ({ token }) => {
          await deps.pairedSessions!.add(token);
          console.log(`[daemon] order: add-paired-session tokenPrefix=${token.slice(0, 12)}`);
        }
      : undefined,
    removePairedSession: deps.pairedSessions
      ? async ({ token }) => {
          await deps.pairedSessions!.remove(token);
          console.log(`[daemon] order: remove-paired-session`);
        }
      : undefined,
  };
}

async function persistBakPubKey(path: string, bakPubKey: Uint8Array): Promise<void> {
  await writeFileDurable(path, bytesToHexLocal(bakPubKey) + "\n");
}

/**
 * Rotate the daemon's server-identity keypair. The phone-issued order
 * carries the NEW pubkey; the matching priv must already be on disk
 * under `pendingIdentityPrivPath` (the daemon writes that file via a
 * prior phone-paired-session HTTP call to `/api/identity/pending`).
 *
 * Flow:
 *   1. Verify the pending priv-hex on disk derives to the order's pubkey
 *      — defends against a phone signing the wrong key.
 *   2. Atomically replace `active.priv.hex` + `active.pub.hex` + boot
 *      PEM with the new material (write tmp → rename, original priv
 *      kept as `.previous` for one cycle in case the next start fails).
 *   3. Best-effort revoke the old identity at .com so the routing
 *      table updates. Failure is logged but doesn't abort — the new
 *      identity is already on disk and will take over on next boot.
 *   4. Caller exits the process (OpenRC respawns the daemon, which
 *      reads the rotated files at startup).
 *
 * Tests inject all four paths through ExecutorDeps; production uses
 * the defaults documented in the interface.
 */
async function rotateIdentity(
  deps: ExecutorDeps,
  newIdentityPubKey: Uint8Array,
): Promise<void> {
  const pendingPath =
    deps.pendingIdentityPrivPath ?? "/var/flagship/identity/identity.pending.priv.hex";
  const activePrivPath =
    deps.activeIdentityPrivPath ?? "/var/flagship/identity/identity.priv.hex";
  const activePubPath =
    deps.activeIdentityPubPath ?? "/var/flagship/identity/identity.pub.hex";
  const bootPemPath = deps.bootIdentityPemPath ?? "/boot/identity.pem";

  let pendingHex: string;
  try {
    pendingHex = (await readFile(pendingPath, "utf8")).trim();
  } catch (e) {
    throw new Error(
      `pending identity not on disk at ${pendingPath} — phone must POST /api/identity/pending first; ${(e as Error).message}`,
    );
  }
  const pendingPriv = hexToBytes(pendingHex);
  const derivedPub = ed.getPublicKey(pendingPriv);
  if (!bytesEqualLocal(derivedPub, newIdentityPubKey)) {
    throw new Error("pending identity priv on disk does not derive to the order's newIdentityPubKey");
  }

  // 1. Snapshot the current active priv as `.previous` so a rotation
  //    that fails post-restart can be rolled back manually.
  try {
    const prev = await readFile(activePrivPath);
    await writeFileDurable(`${activePrivPath}.previous`, prev);
  } catch {
    // no prior identity — fresh-box rotation is unusual but not fatal
  }

  // 2. Atomically swap active = pending, plus the boot PEM.
  await writeFileDurable(activePrivPath, pendingHex + "\n");
  const newPubHex = bytesToHexLocal(newIdentityPubKey);
  await writeFileDurable(activePubPath, newPubHex + "\n", 0o644);
  if (hasBootKey()) {
    // The STK never goes on /boot; the new STK vouches for the same boot key.
    try {
      await rebindBootKey({
        serverDomain: deps.serverFqdn,
        stk: { publicKey: derivedPub, privateKey: pendingPriv },
        controlPlaneBaseUrl: deps.controlPlaneBaseUrl,
      });
    } catch (e) {
      console.warn(`[daemon] rotate: boot key binding not updated (the next unlock needs it): ${(e as Error).message}`);
    }
  } else {
    // A box without a boot key (demo, unencrypted) still signs health with this PEM.
    await writeFileDurable(bootPemPath, pkcs8PemFromRaw(pendingPriv));
  }

  // 3. Drop the pending file so the next rotate has to start fresh.
  try {
    await rm(pendingPath, { force: true });
  } catch {
    // best-effort
  }

  // 4. Revoke the old identity at .com so routing lookups stop accepting
  //    HELLOs signed by it. The daemon's tunnel will reconnect on next
  //    start with the new identity.
  try {
    await postSelfRevoke(deps, "rotated-by-phone");
  } catch (e) {
    // Non-fatal: the new identity is already on disk; we'll re-attempt
    // revocation manually if needed.
    console.warn(`[daemon] rotate: .com revoke best-effort failed: ${(e as Error).message}`);
  }
}

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04,
  0x22, 0x04, 0x20,
]);

function pkcs8PemFromRaw(raw32: Uint8Array): string {
  if (raw32.length !== 32) throw new Error("Ed25519 priv must be exactly 32 bytes");
  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  der.set(PKCS8_ED25519_PREFIX, 0);
  der.set(raw32, PKCS8_ED25519_PREFIX.length);
  const b64 = Buffer.from(der).toString("base64");
  const wrapped = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----\n`;
}

function bytesEqualLocal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * The provisioning-status phases the daemon emits on the per-order
 * channel (POST /api/order/<serial>/status). Mirrors the control-plane
 * allowlist (`PROVISION_STATUS_PHASES`) but kept as a local literal here
 * so the daemon doesn't depend on the control-plane package — the box
 * bootstrap reports the earlier phases (installing/registering/sealing),
 * the daemon reports `pairing` + `live`.
 */
export type ProvisionStatusPhase =
  | "booting"
  | "downloading"
  | "partitioning"
  | "installing"
  | "registering"
  | "sealing"
  | "pairing"
  | "live"
  | "error";

/**
 * Trim + validate a baked order serial. Returns null for an absent or
 * malformed value (which disables the daemon-side status reporter — a
 * missing serial is never fatal). Matches the control-plane SERIAL_RE.
 */
export function normalizeOrderSerial(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const s = raw.trim();
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(s)) return null;
  return s;
}

/**
 * Provisioning-status reporter — POST /api/order/<serial>/status. The
 * phone polls this per-order channel to render the install timeline; the
 * box bootstrap already reports the install-time phases, and the daemon
 * adds the two phases only it can know (`pairing`, `live`). Unsigned —
 * keyed by the order serial (a capability the phone + installer share).
 *
 * ALWAYS fail-open: a failed POST is swallowed so a status report can
 * never crash or block the daemon. The phone falls back to polling +
 * the prior phase until the next report lands.
 */
export async function reportProvisionStatus(args: {
  serial: string;
  controlPlaneBaseUrl: string;
  phase: ProvisionStatusPhase;
  detail?: string;
  fetchImpl?: typeof fetch;
}): Promise<void> {
  try {
    const doFetch = args.fetchImpl ?? fetch;
    const url = `${args.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/order/${encodeURIComponent(args.serial)}/status`;
    await doFetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        phase: args.phase,
        ...(args.detail !== undefined ? { detail: args.detail } : {}),
      }),
    });
  } catch {
    // Status reporting is best-effort; never let it break the daemon.
  }
}

async function postSelfRevoke(deps: ExecutorDeps, reason: string): Promise<void> {
  const issuedAt = Date.now();
  const claim: ServerRevokeBySelf = { serverId: deps.serverFqdn, reason, issuedAt };
  const sig = signServerRevokeBySelf(claim, deps.identity);
  const url = `${deps.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/by-domain/${encodeURIComponent(deps.serverFqdn)}/revoke`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      request: { serverId: deps.serverFqdn, reason, issuedAt },
      signature: bytesToHexLocal(sig),
    }),
  });
  if (!res.ok) {
    throw new Error(`revoke-self HTTP ${res.status} ${await res.text()}`);
  }
}

function bytesToHexLocal(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error("hex must have even length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHexStr(b: Uint8Array): string {
  return bytesToHexLocal(b);
}

/**
 * Atomically replace the `irkPublicKey` field of the on-disk config so
 * a daemon restart picks up the rotated user IRK. The rest of the file
 * is preserved as-is. Write-then-rename keeps the file readable if we
 * crash mid-update.
 */
/**
 * Where the unprivileged daemon keeps a rotated account key: the config is root's (the broker's root
 * steps check grants against it), so the daemon records the rotation beside its own state and reads
 * it over the config at start.
 */
const ROTATED_IRK_FILE = "rotated-irk.json";

async function persistRotatedIrk(configPath: string, newIrkHex: string): Promise<void> {
  if (runsUnprivileged()) {
    await writeFileDurable(join(process.env.FLAGSHIP_DATA_DIR ?? "/var/flagship", ROTATED_IRK_FILE), JSON.stringify({ irkPublicKey: newIrkHex }));
    return;
  }
  await withFileLock(configPath, async (write) => {
    const raw = await readFile(configPath, "utf8");
    const obj = JSON.parse(raw) as Record<string, unknown>;
    obj.irkPublicKey = newIrkHex;
    const mode = (await stat(configPath)).mode & 0o777;
    await write(JSON.stringify(obj, null, 2), mode);
  });
}

const invokedDirectly = import.meta.url === `file://${process.argv[1]}`;
if (invokedDirectly) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}

export { BackupLoop } from "./backupLoop.js";
export { AppRunner } from "./serviceRunner.js";
export { loadConfig, parseConfig } from "./config.js";
export type { ServerConfig } from "./config.js";
export {
  startTunnelClient,
  superviseTunnelClient,
  defaultWebSocketFactory,
} from "./tunnel/tunnelClient.js";
export type {
  TunnelClient,
  TunnelClientOptions,
  BackendTarget,
  BackendResolver,
  SupervisedTunnelClient,
  SupervisorOptions,
  SuperviseTunnelClientOptions,
  TunnelWebSocketLike,
  WebSocketFactory,
} from "./tunnel/tunnelClient.js";
export { providerRelay } from "./tunnel/relayFetch.js";
export type { OutboundConnector, ProviderRelay, RelayFetchOptions } from "./tunnel/relayFetch.js";
export { RelayError, RELAY_UNAVAILABLE_MESSAGE } from "./tunnel/outboundStream.js";
export {
  RelayTrustVerifier,
} from "./relayTrustVerifier.js";
export type {
  RelayTrustVerdict,
  RelayTrustVerdictReason,
  RelayTrustVerifierOptions,
  MaintainerChainMaterial,
} from "./relayTrustVerifier.js";
export {
  RelayLockdownController,
  relayTrustEnforceFromEnv,
} from "./relayLockdown.js";
export type {
  RelayLockdownState,
  RelayLockdownOptions,
  RelaySosEvent,
} from "./relayLockdown.js";
export { shouldRelayThroughHub } from "./relayBlessing.js";
export type { RelayGateResult, RelayGateReason } from "./relayBlessing.js";
export { MembershipStore, InviteStore, AppMembership } from "./membership.js";
export type {
  MembershipEntry,
  ApplyResult,
  MembershipStoreOptions,
  RedeemResult,
} from "./membership.js";
export { IdentityInjector, verifyIdentityHeaders } from "./identityInjector.js";
export type { IdentityInjectorOptions, Decision, InboundRequest } from "./identityInjector.js";
export { buildDaemonHttp } from "./httpApi.js";
export type { DaemonContext } from "./httpApi.js";
export {
  EncryptedCertStore,
  deriveTlsKey,
  alpnChallengeDigest,
} from "./acme.js";
export type { AcmeIssuer, StoredCert } from "./acme.js";
export { LetsEncryptIssuer } from "./acme/letsEncryptIssuer.js";
export type {
  LetsEncryptIssuerOptions,
  LeEnvironment,
  AlpnChallengeServer,
  DnsChallengeWriter,
  MinimalAcmeClient,
} from "./acme/letsEncryptIssuer.js";
export { buildAlpnChallengeCert } from "./acme/alpnChallengeCert.js";
export { RemoteDnsChallengeWriter } from "./acme/remoteDnsChallengeWriter.js";
export type { RemoteDnsChallengeWriterOptions } from "./acme/remoteDnsChallengeWriter.js";
export { CertManager } from "./certManager.js";
export type { CertMaterial } from "./certManager.js";
export { buildServiceCertHandlers, rehydrateServiceCerts } from "./serviceCertHttp.js";
export type {
  ServiceCertHttpDeps,
  ServiceCertIssuer,
  ServiceCertPersistence,
} from "./serviceCertHttp.js";
export {
  CustomDomainCertStore,
  customCertStoreKey,
  ensureLeadCustomDomainCert,
  exportCustomDomainCert,
  importCustomDomainCert,
  receiveCustomDomainCert,
} from "./acme/customDomainCert.js";
export type {
  CustomCertPersistence,
  SiblingCertSender,
  EnsureLeadCustomCertDeps,
  ReceiveCustomCertDeps,
} from "./acme/customDomainCert.js";
export { CustomDomainServing, bareDomainRedirect, bareOfWww, lazyCustomDomainIssuer } from "./customDomains.js";
export type { CustomDomainApp, CustomDomainEntry, CustomDomainServingOptions } from "./customDomains.js";
export {
  defaultEntitlementBundlePath,
  loadEntitlementBundle,
  parseEntitlementBundle,
  serializeEntitlementBundle,
  writeEntitlementBundle,
} from "./entitlementBundleStore.js";
export type { EntitlementBundleFile } from "./entitlementBundleStore.js";
export { startDaemonRuntime, renewIfNeeded, resolveAccountKey } from "./runtime.js";
export { KeyCustodian } from "./keyCustodian.js";
export type { BoxSigner, SwkOps, GossipOps } from "./keyCustodian.js";
export type {
  DaemonRuntime,
  DaemonRuntimeOptions,
  HttpRequest as DaemonHttpRequest,
  HttpResponse as DaemonHttpResponse,
} from "./runtime.js";
export {
  PersistentAcmeStore,
  isCertFresh,
  sansEqual,
  shouldReuseCert,
} from "./acme/persistentStore.js";
export type { PersistedCert } from "./acme/persistentStore.js";
export { buildOrdersHandler } from "./orders.js";
export {
  BootUnlockModeSuppressor,
  SystemctlPowerRunner,
  executeLockAndPower,
} from "./hostPower.js";
export type { AutoUnlockSuppressor, HostPowerRunner } from "./hostPower.js";
export { ServingStore, scopeSha256Of, type ServingView } from "./servingStore.js";
export { ServingLockController, SERVING_LOCK_KIND } from "./servingLock.js";
export { buildFrontPageHttp, FrontPageStore } from "./frontPage.js";
export { buildJournalHttp, JournalctlReader, type JournalReader } from "./journalHttp.js";
export {
  buildServiceAccessHttp,
  buildAccessEnforcementHandler,
  decideServiceAccess,
  ServiceAccessStore,
  ServiceSessionStore,
  VISIT_PROOF_HEADER,
  SESSION_COOKIE,
  type ServiceAccessHttp,
  type ServiceAccessHttpOptions,
  type AccessDecision,
  type SessionView,
} from "./serviceAccess.js";
export {
  buildServiceAccessWeb,
  PendingKnockStore,
  KNOCK_HOLDER_COOKIE,
  type ServiceAccessWeb,
  type ServiceAccessWebOptions,
} from "./serviceAccessWeb.js";
export type { OrderExecutor, OrdersHandlerOptions } from "./orders.js";
export {
  buildInviteHandler,
  canonicalIssueInvite,
  canonicalRevokeAccess,
  InMemoryAppInviteStore,
  invitePage,
  signIssueInvite,
  signRevokeAccess,
} from "./inviteHandler.js";
export {
  InMemoryCompanionTicketStore,
  sha256HexOfHex as companionSha256HexOfHex,
} from "./companion/companionTicketStore.js";
export type {
  CompanionTicketRow,
  CompanionTicketStore,
} from "./companion/companionTicketStore.js";
export {
  COMPANION_WRITE_REQUEST_KINDS,
  InMemoryCompanionWriteRequestStore,
  isSupportedWriteRequestKind,
} from "./companion/companionWriteRequestStore.js";
export type {
  CompanionWriteRequestKind,
  CompanionWriteRequestRow,
  CompanionWriteRequestStatus,
  CompanionWriteRequestStore,
} from "./companion/companionWriteRequestStore.js";
export type {
  AppAccessRow,
  AppInviteRow,
  AppInviteStore,
  InviteHandlerDeps,
} from "./inviteHandler.js";
export {
  addLabel,
  appIds as labelBookAppIds,
  deserialize as deserializeLabelBook,
  emptyLabelBook,
  entriesForApp,
  lookup as lookupLabel,
  removeLabel,
  serialize as serializeLabelBook,
} from "./labelBook.js";
export type { LabelBook, LabelEntry } from "./labelBook.js";
export {
  buildAccessModeHandler,
  canonicalAccessMode,
  denialResponse,
  evaluateAccess,
  InMemoryAccessModeStore,
  signAccessMode,
} from "./serviceAccessGate.js";
export type {
  AccessGateDecision,
  AccessGateDeps,
  AccessModeStore,
} from "./serviceAccessGate.js";
export {
  resolveServicesEndpoints,
  parseServicesEndpoints,
  defaultEndpointsCachePath,
} from "./servicesEndpoints.js";
export type {
  ServicesEndpoints,
  ResolveOptions as EndpointsResolveOptions,
  ResolveResult as EndpointsResolveResult,
} from "./servicesEndpoints.js";
export { LlmHarness } from "./llmHarness.js";
export type { LlmHarnessOptions } from "./llmHarness.js";
export { bootstrapBrowserBundle } from "./browser/bootstrap.js";
export type {
  BootstrapBrowserOptions,
  BrowserBundle,
} from "./browser/bootstrap.js";
export { InMemoryAlertInbox } from "./alertInbox.js";
export type { AlertInbox, AlertEnvelope } from "./alertInbox.js";
export {
  FileAppPullStateStore,
  InMemoryAppPullStateStore,
  UpdateClient,
} from "./updateClient.js";
export type {
  AppPullState,
  AppPullStateStore,
  PhoneUpdateAlert,
  PullResult,
  UpdateClientDeps,
  UpdatePolicy,
} from "./updateClient.js";
export { UpdateServer } from "./updateServer.js";
export type {
  AppDistributionInfo,
  UpdateServerDeps,
} from "./updateServer.js";
export { UpdateScheduler } from "./updateScheduler.js";
export type { UpdateSchedulerDeps } from "./updateScheduler.js";
export {
  FileSubscriberRegistry,
  InMemorySubscriberRegistry,
  buildAppDistribution,
} from "./subscriberRegistry.js";
export type {
  SubscriberRegistry,
  BuildAppDistributionDeps,
} from "./subscriberRegistry.js";
export { buildRunMigration } from "./runMigration.js";
export type { RunMigrationDeps } from "./runMigration.js";
export {
  TokenSetSessionGate,
  buildAlertInboxHandlers,
} from "./alertInboxHttp.js";
export type {
  AlertInboxHttpDeps,
  PairedSessionGate,
} from "./alertInboxHttp.js";
export {
  InMemoryAppGrantStore,
  memorySyncTransportPair,
  mintTestBinding,
  startSyncConnection,
  wrapWsAsSyncTransport,
} from "./sibling/syncConnection.js";
export type {
  AppGrantStore,
  IrkPubKeyLookup,
  SyncConnection,
  SyncConnectionOptions,
  SyncRevocationLookup,
  SyncTransport,
} from "./sibling/syncConnection.js";
export {
  SiblingClientManager,
  startPersistentSiblingClient,
} from "./sibling/siblingClient.js";
export type {
  PersistentSiblingClient,
  PersistentSiblingClientOptions,
  SiblingClientManagerOptions,
  WsLike as SiblingWsLike,
} from "./sibling/siblingClient.js";
export {
  SiblingHandshakeClientManager,
  startPersistentSiblingHandshakeClient,
} from "./sibling/siblingHandshakeClient.js";
export type {
  PersistentSiblingHandshakeClient,
  PersistentSiblingHandshakeClientOptions,
  SiblingHandshakeClientManagerOptions,
  SiblingOpenFn,
} from "./sibling/siblingHandshakeClient.js";

/** Renews the app freshness checkpoints now (set once the authority clock runs). */
const renewFreshnessRef: { current: (() => Promise<void>) | null } = { current: null };
export { acceptSyncUpgrade } from "./sibling/siblingServer.js";
export type { AcceptSyncUpgradeArgs } from "./sibling/siblingServer.js";

// V5 — voi.ci-aware alias reconciler.
export { AliasReconciler } from "./aliasReconciler.js";
export type { AliasReconcilerDeps } from "./aliasReconciler.js";

async function statfsExists(path: string): Promise<boolean> {
  try {
    await (await import("node:fs/promises")).stat(path);
    return true;
  } catch {
    return false;
  }
}
