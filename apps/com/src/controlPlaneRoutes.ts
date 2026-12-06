/**
 * Worker-side routing for the .com control-plane endpoints.
 *
 * These used to live on the Fly app behind Fastify. After the
 * .com (identity, persistent state) / .services (transient, runtime)
 * split they're now served directly by the Worker, with D1 as the
 * persistence layer. The handlers themselves live in
 * @flagship/control-plane and are runtime-agnostic.
 */

import { handleVaultRoute, isVaultPath, vaultIncludedKeys, vaultOn, vaultRedeemDeps, type VaultEnv } from "./vaultRoutes.js";
import { appRunningCheck } from "./voiciNamesCron.js";
import { ohttpPublicConfigWithCommunity } from "./ohttpRoutes.js";
import { clientIp } from "./rateLimit.js";
import { MARKETPLACE_BUNDLE_MAX_BYTES } from "@flagship/protocol";
import {
  authorizeAdmin,
  handleSchemaStatus,
  handleStampSchemaVersion,
  handleCaLeaseStatus,
  removeAccountDns,
  removeBoxDns,
  type AccountDnsDeps,
  type RelayAddress,
  caKeypairFromEnv,
  CloudflareDnsClient,
  handleAuthCodeIssue,
  handleAuthCodeLookup,
  handleAuthCodeRevoke,
  handleCaCert,
  handleMaintainerBlessing,
  handleHubBlessing,
  handleStoreTrustException,
  handleListTrustExceptions,
  handleCreateServiceInvite,
  buildNotifyAdminDevices,
  handleCreateServerShare,
  handleListServerShares,
  handleRevokeServerShare,
  handleServerShareUnlock,
  handleGetServerShare,
  handleAcceptServerShare,
  handleLeaveServerShare,
  handleServerSharePush,
  handleServerShareEnds,
  handleShareInbox,
  handleFetchServiceInviteCreate,
  handleRedeemServiceInvite,
  handleRevokeServiceInvite,
  handleListServiceInvites,
  handleRevokedSinceServiceInvites,
  handleCleanupApex,
  handleCompleteRePair,
  handleGetRePair,
  handleInitiateRePair,
  handlePostSecretRequest,
  handleGetSecretRequests,
  handleRecoveryChallenge,
  recoveryPasskeyPolicy,
  handleReadSecretRequests,
  handlePostSecretResponse,
  handleGetSecretResponse,
  handlePostBoxSealedLease,
  handleReleaseBoxSealedLease,
  handleRevokeBoxSealedLease,
  handleListBoxSealedLeases,
  handlePostPairingDeposit,
  handleConsumePairingDeposit,
  handlePbRequestPeers,
  handlePeerStkLookup,
  handlePutBackupManifest,
  handleGetBackupManifest,
  handlePostEntitlementDeposit,
  handleConsumeEntitlementDeposit,
  handlePostSwkDeposit,
  handleConsumeSwkDeposit,
  handlePostCgkDeposit,
  handleConsumeCgkDeposit,
  handleConsumeRekeyDeposits,
  handlePostRekeyDeposit,
  recordDecommissionCommand,
  handleGetEvictionChain,
  handlePostEpochComplete,
  handlePostAckOld,
  handlePostAckNew,
  handlePostMigrationStart,
  handleGetMigration,
  handleGetMigrationAssignment,
  handlePostMigrationAttach,
  handlePostMigrationPreSeeded,
  handlePostMigrationConfirmReady,
  handlePostMigrationFreeze,
  handlePostMigrationTakeOver,
  handlePostMigrationAbort,
  handlePostTransferOffer,
  handlePostTransferClaim,
  handleGetTransferClaim,
  handleGetTransferRehome,
  handlePostTransferRehomeAuth,
  handlePostTransferDiskKey,
  handleGetTransferDiskKey,
  handlePostTransferAdminHandoff,
  handleDepositAcmeAccountKey,
  handleReleaseAcmeAccountKey,
  handleRevokeAcmeAccountKeyDelivery,
  handleNotifyOwner,
  handleObjectRePair,
  handleVetoRePair,
  handleStartAdminRootRecovery,
  handleGetAdminRootRecovery,
  handleVetoAdminRootRecovery,
  handleCancelAdminRootRecovery,
  handleReleaseAdminRootRecovery,
  handleTotpDisable,
  handleTotpEnrollBegin,
  handleTotpEnrollConfirm,
  handleTotpVerify,
  handleWipeRestart,
  handleServiceRename,
  handleGetAppLinks,
  handleListAppAliases,
  handleSetCustomDomain,
  handleGetCustomDomain,
  handleActiveRedirections,
  handleRedirectionLookup,
  pushRedirection,
  bearer,
  voiciCodeLength,
  handleGetInstallEvents,
  handleIsoManifest,
  handleGetSealedLuksKey,
  handleGetBootKey,
  handlePutBootKey,
  handleGetPqKeyBinding,
  handlePutPqKeyBinding,
  handleGetBoxKem,
  handlePutBoxKem,
  handleGetAssurancePolicy,
  handleGetAssurancePolicyCarries,
  handlePostAssurancePolicyChange,
  handlePutSealedLuksKey,
  handleDiskKeyslotReport,
  handlePostInstallEvent,
  handlePostProvisionStatus,
  handleGetProvisionStatus,
  handlePostServerSeen,
  handleRegisterRck,
  handleRoutingLookup,
  handleServerLookup,
  handleServerRegister,
  handleBoxClaimKey,
  handleBoxClaimMailboxPost,
  handleBoxClaimMailboxRead,
  handleRevokeServer,
  handleUnrevokeServer,
  handleServerReleaseName,
  handleAccountDeletionBundle,
  handlePostBoxCommand,
  handleGetBoxCommands,
  recordServerOrderCommand,
  handleGetDirectAccess,
  handlePostDirectAccessOrder,
  handlePostDirectAddress,
  handlePostDirectName,
  directCrownPreference,
  mayHoldClusterDirectName,
  handleProbeDirectName,
  handleAdminUsernameReclaim,
  handleServerRevokeBySelf,
  handleSetRoutingTarget,
  handleSuggestUsername,
  handleNameDibsWindow,
  handleVoiciNameCheck,
  handleVoiciNameSet,
  handleListVoiciNames,
  handleNameChange,
  handleAccountRenamed,
  handleServerRename,
  handleNameChangeQuote,
  handleNameDibsInitiate,
  handleNameDibsVerify,
  parseDibsWindow,
  type DibsFetch,
  handleUsernameClaim,
  handleAccountBootstrap,
  handleUsersCheck,
  handleUsernameLookup,
  handleGetUserPods,
  handleGetOverlayDiscovery,
  handleMintAccountReadToken,
  handleMintOrgReadToken,
  requireOrgRead,
  type OrgReadScope,
  handleGetOrderHealth,
  requireAccountRead,
  ACCOUNT_KEY_HOLDERS_ONLY,
  requireServerRead,
  handleSignedTime,
  peekAccountReadToken,
  buildBoxDoorbell,
  issueHeadReceipt,
  checkAccountExists,
  ACCOUNT_READ_HEADERS,
  handleUserStream,
  handleListOutstandingOrders,
  handleAccountResolve,
  handleGetAccountDirectory,
  handlePutDeviceSelfProfile,
  handlePutAccountDirectoryKeyGrant,
  handleGetAuditEvents,
  handlePostDaemonStatus,
  handlePostServerHealth,
  handleUserPubKeyCert,
  handleShareKeyAttestation,
  appUpdateRequired,
  handleAuthTime,
  handleMarketplaceList,
  handleMarketplaceGet,
  handleMarketplaceSearch,
  handleMarketplaceRemove,
  handleMarketplaceBundleUpload,
  resolveMarketplaceBundle,
  handleMarketplaceReport,
  handleMarketplaceAdmin,
  handleMarketplaceAdminReports,
  parseBlockedInstallGrades,
  handleMarketplaceScanResult,
  handleMarketplaceScanQueue,
  buildPushForwarder,
  buildDeviceRemovedNotifier,
  buildAccountKeyRotatedNotifier,
  handleApplyAccountKeyRotation,
  handleListAccountKeyRotations,
  handleGetUmkRotationDeliveries,
  handleAckUmkRotationDeliveries,
  handleRolloverKeyAttestation,
  handleRotateDeviceKey,
  handlePutDeviceReceiveKey,
  wrapForwarderAsV12Fanout,
  handleGetEntitlementRevocations,
  handleListRevocations,
  handlePostEntitlementRevocations,
  handlePushRegister,
  resolvePushEndpointHost,
  type FetchLike,
  type PushEndpointPolicy,
  handlePushRelay,
  handlePushRevoke,
  handleUsageReport,
  handleUsageStatus,
  handleUserAllowance,
  handlePlanAttestation,
  handleAppSyncCrown,
  handlePostProxyOrder,
  handleGetProxyOrder,
  handlePostProxyAlert,
  handleAdminTierGrant,
  handleRedeemVoucher,
  handleIssueVoucher,
  handlePaymentsConfig,
  vaultIncludedPublicKeys,
  handleVoucherIssue,
  handleVoucherRedeem,
  handleIssueNameGrant,
  handleVoucherExchange,
  handleVoucherSupplyReport,
  handleRightsPolicyAdminRead,
  handleRightsPolicyPublish,
  handleRightsPolicyPublic,
  handlePersonalFeatureRights,
  handleOrgFeatureRights,
  caHybridFromEnv,
  rightsAudienceOf,
  accountLimit,
  handleOrgPlanGet,
  handleOrgPlanAttestation,
  handleOrgWalletGet,
  handleOrgWalletPut,
  orgEgressBytesFor,
  handleVoucherWalletGet,
  handleVoucherWalletPut,
  handlePaidIssue,
  handleStripeVoucherCheckout,
  handleStripeBatchCheckout,
  handleBatchIssue,
  handleStripeVoucherWebhook,
  handleAppleNotification,
  isVoucherStripeEvent,
  railsSummary,
  stripeRailFromEnv,
  appleRailFromEnv,
  googleServiceAccountFromEnv,
  googlePlayApi,
  type VoucherRailsDeps,
  type VoucherSigningKey,
  paymentsConfigFromEnv,
  voucherSigningKeysFromEnv,
  handleStripeWebhook,
  handleCreateCheckout,
  handleCreateAppCheckout,
  type StripeConfig,
  handleListUserPurchases,
  handleAdminSetAppPrice,
  handleCreatorSetAppPrice,
  handleAdminGrantPurchase,
  handleDeveloperSales,
  parseCutBps,
  handleLlmPromoIssue,
  handleLlmPromoStatus,
  handleLlmPromoUsage,
  handleFreeAiAllowance,
  handleFreeAiStatus,
  handleFreeAiToken,
  freeAiConfigFrom,
  inferenceLineup,
  recordFreeAiUsage,
  recordServiceUsage,
  isInferenceService,
  chargeMultiplier,
  type FreeAiDeps,
  parseBlessedInferenceEndpoint,
  mintScopedInferenceToken,
  verifyScopedInferenceToken,
  handleDeleteWebauthnRecovery,
  handleFetchWebauthnRecovery,
  handleRecoveryTotpBegin,
  handleRecoveryTotpChange,
  handleGatedRecoveryFetch,
  handleRecoverySignup,
  handleEscrowChallenge,
  handleEscrowFetch,
  grantRecipientV4,
  handleCreateDemoAccount,
  handleCleanupDemoAccount,
  handleGetDemoUser,
  handleListDemoUsers,
  handleOrderDemoUpdate,
  handleDemoVoiciExamplePage,
  handlePairDemoUser,
  demoShareKeyAttestationRequest,
  handleGymProvision,
  handleApplyAdminRootRotation,
  handleListAdminRootRotations,
  handlePutAdminRootAttestation,
  handleMintWatchDelegate,
  handleListWatchDelegates,
  handleRevokeWatchDelegate,
  handleMintAcmeAccountKeyGrant,
  handleListAcmeAccountKeyGrants,
  handleRevokeAcmeAccountKeyGrant,
  handleAcquireMintReservation,
  handleReleaseMintReservation,
  type CaIssuer,
  type CaGate,
  type HandlerResponse,
  type HandlerResponseWithHeaders,
  type IsoManifest,
  handleOrgAuthorityAppend,
  handleOrgAuthorityGet,
  handleOrgCeremonies,
  handleOrgCeremonyApprove,
  handleOrgCeremonyOpen,
  handleOrgCreate,
  handleOrgDirectoryGet,
  handleOrgConnectorsGet,
  handleOrgConnectorPut,
  handleOrgProposalsGet,
  handleOrgProposalPost,
  handleOrgProposalDecision,
  handleOrgDirectoryPut,
  handleOrgDirectorySlicesGet,
  handleOrgDirectorySlicePut,
  handleOrgFreeze,
  handleOrgInviteAccept,
  handleOrgInviteCreate,
  handleOrgInviteGet,
  handleOrgInviteWithdraw,
  handleOrgLog,
  handleOrgServerCode,
  handleOrgServerRegister,
  handleOrgServersList,
  handleOrgSeatKem,
  handleOrgBoxKem,
  handleOrgBoxLogHead,
  handleOrgKeysGet,
  handleOrgKeyRingPost,
  handleOrgExport,
  handleOrgOverturn,
  handleOrgRevoke,
  handleOrgSeatGrant,
  handleOrgSeatsGet,
  handleOrgVeto,
  voiciIndexKey,
  buildAuthStateNotifier,
  handleGetAuthState,
  handleGetAuthStateHead,
  handleGetDeliveries,
  handlePostGrantDelivery,
  handleStageUmkRotation,
  handleUmkRotationDone,
  handleGetRecoveryHistory,
  handleGetRecoveryPending,
  handlePostAuthState,
  handlePostUnlockWraps,
  handleReadUnlockWrap,
  handleRecoveryCancel,
  handleGetHeadReceipt,
  handleGetReceiptKeys,
  handleListEquivocation,
  handlePostEquivocation,
  resolveAccountId,
  handleGetProfile,
  handlePostProfile,
  handleGetDeviceLabels,
  handlePostDeviceLabel,
  handlePostPushToken,
  comAccountCommandState,
  type AuthStateServiceDeps,
  type BoxCommandLaneDeps,
  handlePostRequestV3,
  handlePostReplyV3,
  handleGetReplyV3,
  handlePutLeaseV3,
  handleGetLeasesV3,
  handleDeleteLeasesV3,
  type BootUnlockV3Deps,
} from "@flagship/control-plane";
import { D1BlindVoucherStorage, D1VoucherPaymentStorage, D1VoucherSupplyStorage, D1RightsPolicyStorage, D1VoucherSpendTxnStorage, D1Storage, D1DemoUsersStorage, D1MeterStorage, D1VoucherStorage, D1StripeEventStore, D1AppPurchaseStorage, D1AppSalesStorage, D1AuthStateStorage, D1CommandReplayStore, D1RecoveryRecordV4Storage, D1EquivocationProofStorage, D1CredentialDirectoryStorage, D1UmkRotationStorage, D1BoxCommandStorage, D1BootUnlockV3Storage, RequestD1, type D1Database } from "@flagship/storage";
import { CA_LEASE_PQ_PIN, hexToBytes } from "@flagship/protocol";
import committedReceiptKeys from "../../../release/head-receipt-keys.json";
import {
  routeBoot,
  AUTH_HEADER,
  D1NonceStore,
  type BootRouteDeps,
  type UnlockV3Port,
} from "@flagship/boot-core";
import { InProcessDirectoryClient, InProcessNotifyPipe } from "./bootInProcess.js";
import { buildPushUserDevices } from "./pushUserDevices.js";
import { deleteVoiciAccount, purgeVoiciFiles, voiciEnabled, voiciPagesDeps, type VoiciEnv } from "./voiciRoutes.js";
import {
  workerCaTrustChain,
  caEnforceFromEnv,
  activeCaLeaseNotAfterMs,
  caTrustChainPublicMaterial,
  workerCaKeysPq,
} from "./caTrustChainLoader.js";
import { createDemoCreateSettings, createDemoServerRouter, demoCreateMissingConfig } from "./demoCloud.js";
import { createUpCloudClient, parseUpCloudLabels } from "./upcloud.js";
import { handleGymTeardown, type GymTeardownBody } from "./gymCloud.js";
import { loadInferenceSettings } from "./inferenceModelRoutes.js";
import { protectedAccountsFrom } from "./prodReap.js";
import { SERVING_ACCOUNT_ROUTES, servingForBox, tryServingRoute, type ServingEnv } from "./servingAuthority.js";
import { PHONE_ROUTE_PREFIX, tryPhoneRouteRoute } from "./phoneRoute.js";
import { tryIssuanceRoute } from "./certificateIssuance.js";
import { outcomeOf, recordTotpOutcome, type TotpOutcomeEndpoint } from "./totpOutcomeLog.js";
import { directAccessDeps, directNameFollowsCrown, fetchProber, publishPendingNow, type DirectNamesEnv } from "./directNames.js";

export interface ControlPlaneEnv extends DirectNamesEnv, VaultEnv {
  /** The private relay (apps/com/src/ohttpRoutes.ts): gateway keys and the relays the apps are told about. */
  OHTTP_GATEWAY_KEYS?: string;
  OHTTP_RELAY_URL?: string;
  OHTTP_RELAY_OPERATOR?: string;
  OHTTP_RELAY_INTERIM?: string;
  OHTTP_RELAYS?: string;
  /** Community relays (ohttpCommunity.ts): "off" (default), "register" or "on". */
  OHTTP_COMMUNITY?: string;
  /** CODE_LENGTH for newly minted voi.ci codes (docs/voici-namespace-spec.md D3): 6 by default, can only grow. */
  VOICI_CODE_LENGTH?: string;
  /**
   * The one-year name-dibs window (docs/naming-recovery-and-name-change.md §7),
   * ISO dates or ms. Both unset (or unparseable) ⇒ dibs is off and every free
   * name is open to everyone. During the window a name whose `<name>.com` is
   * registered is reserved for that domain's holder.
   */
  DIBS_WINDOW_START?: string;
  DIBS_WINDOW_END?: string;
  DB?: D1Database;
  FLAGSHIP_CA_PRIV_HEX?: string;
  /** The CA's ML-DSA-65 seed (hex), the PQ half of its signing key (caKeyPq.ts). */
  FLAGSHIP_CA_MLDSA_SEED_HEX?: string;
  FLAGSHIP_CA_ISSUER?: string;
  /**
   * #30 maintainer→CA gate mode — the SINGLE documented switch.
   * Unset / anything other than the literal `"true"` ⇒ OBSERVE: the
   * gate runs the full pin→chain→endorsement verification and emits a
   * structured log line, but signing proceeds byte-for-byte as today
   * (DEPLOY-SAFE — there is no committed CaEndorsement until the human
   * YubiKey ceremony, so hard-enforcing would fail-close every live
   * directory attestation). `"true"` ⇒ ENFORCE: refuse to mint a
   * CA-signed artifact when the chain is unauthorized. A human flips
   * this to `"true"` ONLY after a valid CaEndorsement is committed and
   * verified — see docs/ca-operations.md. */
  CA_ENDORSEMENT_ENFORCE?: string;
  /** Shared bearer secret for the .com↔.services custom-domain
   *  control channel (#87). Also set as a Fly secret on .services. */
  SERVICES_CONTROL_SECRET?: string;
  /** Worker secret, 64 hex: the Ed25519 seed that signs the serving revocation log (servingAuthority.ts). */
  SERVING_REVOCATION_SEED?: string;
  /** Worker secret: the issuance service's ACME account key, PKCS#8 PEM ECDSA P-256 (certificateIssuance.ts). */
  ISSUANCE_ACME_ACCOUNT_KEY?: string;
  /** The issuance service's ACME directory; unset = Let's Encrypt production. */
  ISSUANCE_ACME_DIRECTORY?: string;
  ISSUANCE_ACME_CONTACT?: string;
  /** Base URL of the `.services` control channel (the :8443 TLS-term
   *  host). Needed to push the replace-time DELETE(old fqdn). */
  SERVICES_BASE_URL?: string;
  /**
   * Public URL of the standalone dns-broker Worker (see
   * `apps/dns-broker`). When set, the main Worker delegates ALL DNS
   * mutations to the broker via RPC and does NOT use a direct CF API
   * token. This is the production posture as of Task #13.
   */
  DNS_BROKER_URL?: string;
  /**
   * Legacy direct-CF mode. Kept only for the local-dev / test path
   * where running the broker is overkill. PRODUCTION MUST USE THE
   * BROKER: if `DNS_BROKER_URL` is set this secret is ignored even if
   * present, and a predeploy check should flag the duplicate.
   */
  CLOUDFLARE_DNS_API_TOKEN?: string;
  /** Zone ID for flagship.services. Only used in the legacy direct mode. */
  CLOUDFLARE_SERVICES_ZONE_ID?: string;
  /**
   * The data-plane apex this control plane manages — `flagship.services`
   * in prod, `gym.flagship.services` for the test env (docs/ui-test-gym.md
   * §6.5). Threaded into serverDomain validation, the user-zone CAA
   * anchor, the DNS-01 own-name fence, and apex cleanup. Unset ⇒ the prod
   * literal, so prod (and every canonical-byte / serverDomain vector) is
   * byte-identical; the `gym.` test Worker overrides it via [vars].
   */
  SERVICES_APEX?: string;
  /**
   * The identity-plane apex this control plane serves —
   * `flagshipserver.com` in prod, `gym.flagshipserver.com` for the test
   * env. Unset ⇒ the prod literal. (The `comBaseUrl` defaults elsewhere
   * are already parameterized; this var is the single source for the test
   * Worker to set its own identity apex.)
   */
  CONTROL_APEX?: string;
  /** IPv4 of the .services SNI passthrough listener (Fly anycast). */
  SERVICES_PASSTHROUGH_IPV4?: string;
  SERVICES_PASSTHROUGH_IPV6?: string;
  /** Domain Connect's signing key (PKCS#8 PEM, RSA); its public half is published at _dck1.domainconnect.flagshipserver.com. */
  DOMAIN_CONNECT_PRIVATE_KEY_PEM?: string;
  /** "on" opens the public marketplace and developer-sales routes; anything else (0.4 ships "off")
   *  answers them 404 `marketplace-off`, so no box can publish and no client can browse or install.
   *  The apps carry their own build-time switch (release/version.json "marketplace"). */
  MARKETPLACE?: string;
  /** Hex-encoded Ed25519 pubkey of the marketplace scanner (Flagship-operated). */
  MARKETPLACE_SCANNER_PUBKEY_HEX?: string;
  /** Comma list of scan grades that BLOCK install (require an explicit
   *  override). Absent ⇒ ["F"] (see DEFAULT_BLOCKED_INSTALL_GRADES). */
  MARKETPLACE_INSTALL_BLOCKED_GRADES?: string;
  /** Platform revenue cut in basis points (#15). Absent ⇒ 1500 (15%). */
  MARKETPLACE_CUT_BPS?: string;
  /** "on" opens paid apps (prices, checkout, purchases, the developer sales console). 0.5 opens the marketplace with
   *  free apps only (owner, 2026-11-30): anything else answers those routes 404 `marketplace-paid-off`. */
  MARKETPLACE_PAID?: string;
  /** R2 bucket holding listings' code bundles (docs/marketplace.md); absent ⇒ listing answers 503. */
  MARKETPLACE_BUNDLES?: MarketplaceBundleBucket;
  /** Secret: the nightly scanner's bearer for the scan queue (its own, so the scan job holds no other control
   *  secret); absent ⇒ the queue answers 503. */
  MARKETPLACE_SCAN_QUEUE_SECRET?: string;
  /** Secret: the HMAC key reporters' networks are hashed under; absent ⇒ reports answer 503. */
  MARKETPLACE_REPORT_SALT?: string;
  /** Distinct reporting networks that take a listing down until an admin looks (default 5). */
  MARKETPLACE_REPORT_THRESHOLD?: string;
  /** Shared secret gating /api/admin/* operational endpoints. */
  FLAGSHIP_ADMIN_SECRET?: string;
  /** Secret: the voucher signing keys, a JSON array of `{jwk, issueUntil?, acceptUntil?}` (scripts/voucher-key.mjs). */
  VOUCHER_SIGNING_KEYS?: string;
  /** JSON overrides of the payment numbers (protocol paymentsConfig.ts); absent = the defaults. */
  PAYMENTS_CONFIG?: string;
  /** "1" only in the gym: anyone may get up to 30 free test vouchers at POST /api/vouchers/test-issue. */
  VOUCHER_TEST_ISSUE?: string;
  /**
   * The voucher rails (docs/payments-privacy-and-rails.md §11, owner setup docs/runbooks/payments-setup.md). A rail
   * is on when its settings are present. Stripe: STRIPE_SECRET_KEY (a restricted `rk_` key; `_test_` in the gym) and
   * STRIPE_WEBHOOK_SECRET (below); optional STRIPE_VOUCHER_SUCCESS_URL / _CANCEL_URL (default the webapp),
   * STRIPE_TAX_BEHAVIOR ("inclusive" default | "exclusive"), STRIPE_TAX_CODE (default txcd_10000000).
   */
  STRIPE_VOUCHER_SUCCESS_URL?: string;
  STRIPE_VOUCHER_CANCEL_URL?: string;
  STRIPE_TAX_BEHAVIOR?: string;
  STRIPE_TAX_CODE?: string;
  /** "1": business batches may also be paid by bank transfer (owner turns bank transfers on in Stripe first). */
  STRIPE_BANK_TRANSFER?: string;
  /** Apple: accepted transaction environments, "Production" (prod) or "Sandbox" (gym); unset = rail off. */
  APPLE_IAP_ENVIRONMENTS?: string;
  /** Apple: the app's bundle id (default com.flagshipserver.app). */
  APPLE_BUNDLE_ID?: string;
  /** Google: secret, the service account's JSON key (Play Console API access, "View financial data"); unset = rail off. */
  GOOGLE_PLAY_SERVICE_ACCOUNT_JSON?: string;
  /** Google: the app's package name (default com.flagshipserver.app). */
  GOOGLE_PLAY_PACKAGE_NAME?: string;
  /** Google: "1" only in the gym: licence testers' purchases count. */
  GOOGLE_PLAY_ALLOW_TEST?: string;

  /**
   * The blessed Debian base-ISO manifest the desktop builder should hold,
   * as a JSON string of the `IsoManifest` shape:
   *   {"version","url","sha256","sizeBytes","attestation"}
   * Unset / unparseable / shape-invalid ⇒ treated as unconfigured, and
   * POST /api/iso-manifest responds `{ download: null }`. Changing this
   * value server-side IS the "ship a new release / hold an old one"
   * lever — there is no action/keep/urgent field on the wire. The
   * `sha256` MUST be pinned to Debian's official signed SHA256SUMS (the
   * `attestation` URL) so the builder can verify the download end-to-end.
   * Set via `wrangler secret put FLAGSHIP_ISO_MANIFEST` (or a [vars]
   * entry once values are public).
   */
  FLAGSHIP_ISO_MANIFEST?: string;

  /**
   * The blessed arm64 Debian base-ISO manifest, same JSON shape as
   * `FLAGSHIP_ISO_MANIFEST`. Served only to `arch: "arm64"` manifest
   * requests — the desktop apps' HOST-a-VM path on arm64 hardware
   * (Apple-silicon Macs, arm64 Linux/Chromebook KVM hosts), which can
   * only boot a native-arch guest. Burning stays amd64. Unset ⇒ arm64
   * requests get `{ download: null }` and the apps direct the user to
   * Advanced mode.
   */
  FLAGSHIP_ISO_MANIFEST_ARM64?: string;

  /**
   * The blessed pre-baked Flagship SEED manifest, same JSON shape as
   * `FLAGSHIP_ISO_MANIFEST`. Served ONLY to `platform: "android"` — on-device
   * (phone) burning appends a FAT partition to this pre-baked seed instead of
   * remastering a stock ISO. `url` MUST point at the transparent public
   * artifact (the GitHub release asset) and `sha256` at the reproducible seed
   * hash pinned in docs/iso-seed-and-on-device-burn.md
   * (54be17b4…f12aaff3 for the Debian 13.6.0 amd64 base). Unset ⇒ android
   * requests get `{ download: null }`. OWNER DEPLOY STEP: set this to the real
   * release url + pinned seed sha before deploy; leave it unset in dev.
   */
  FLAGSHIP_ISO_SEED?: string;

  /**
   * The blessed arm64 SEED manifest, same JSON shape (parity/future). Served
   * to android requests with `arch: "arm64"`. Unset ⇒ arm64 android requests
   * get `{ download: null }` (they do NOT fall back to the amd64 seed).
   */
  FLAGSHIP_ISO_SEED_ARM64?: string;

  /**
   * The blessed in-house inference endpoint that backs the free-credits
   * ("flagship") provider posture, as a JSON string of the
   * `InferenceEndpoint` shape: {"baseUrl","model"}. `baseUrl` is the
   * OpenAI-compatible RunPod/vLLM URL; `model` the served model id.
   * Unset / unparseable / non-https ⇒ treated as unconfigured, and a
   * `flagship` promo issue is refused (503) rather than minting a dead
   * key. Rotating the RunPod endpoint is purely a matter of changing this
   * value server-side — it never appears in a recipe or client build.
   * Set in wrangler.toml [vars] (not a secret: nothing in it is confidential).
   */
  FLAGSHIP_INFERENCE_ENDPOINT?: string;

  /**
   * HMAC-SHA256 secret used to sign the scoped inference tokens the promo
   * minter hands out for `provider:"flagship"`, and which the metering
   * shim in front of the RunPod endpoint verifies (and reports usage back
   * under, to POST /api/llm-promo/usage). Unset ⇒ a `flagship` issue is
   * refused (503). NOT in git — `wrangler secret put
   * FLAGSHIP_INFERENCE_TOKEN_SECRET`.
   */
  FLAGSHIP_INFERENCE_TOKEN_SECRET?: string;

  /**
   * The free AI promotion's numbers (plain vars, all optional; see
   * `freeAiConfigFromEnv`): starter reserve, weekly top-up and the
   * all-accounts daily cap in weighted tokens, the input/output weights, and
   * an end date (ISO 8601 or epoch ms) after which free AI stops. The
   * server-side settings (`/api/admin/inference-settings`) override them.
   */
  AI_PROMO_STARTER_TOKENS?: string;
  AI_PROMO_WEEKLY_TOKENS?: string;
  AI_PROMO_DAILY_CAP_TOKENS?: string;
  AI_PROMO_INPUT_WEIGHT?: string;
  AI_PROMO_OUTPUT_WEIGHT?: string;
  AI_PROMO_ENDS_AT?: string;

  /**
   * Shared bearer secret for the dedicated boot worker's NOTIFY PIPE
   * (apps/boot → POST /api/internal/notify-owner). The boot worker holds
   * no push secrets; it calls this endpoint server-to-server so the
   * identity plane (which holds APNs/FCM/VAPID) fans out the push. Set
   * the SAME value as the boot worker's NOTIFY_SHARED_SECRET. When unset,
   * /api/internal/notify-owner returns 503 (the legacy direct
   * /api/server/:host/secret-request path is unaffected). NOT in git —
   * set via `wrangler secret put BOOT_NOTIFY_SECRET`.
   */
  BOOT_NOTIFY_SECRET?: string;

  /**
   * Shared bearer secret for the `.services` relay's usage-metering report
   * pipe (relay → POST /api/usage/report). Presented as `x-usage-secret`.
   * When unset, /api/usage/* return 503 (metering off). Set the SAME value as
   * the relay's USAGE_REPORT_SECRET. NOT in git — `wrangler secret put`.
   */
  USAGE_REPORT_SECRET?: string;

  /**
   * Stripe (#11 — the "convenient lane"). All optional: with none set, the
   * Stripe checkout + webhook routes 503 (feature ships dark). NOT in git —
   * `wrangler secret put` for the secrets; price ids + URLs may live in [vars].
   *   STRIPE_SECRET_KEY      `sk_…`   authorizes outbound Checkout creation
   *   STRIPE_WEBHOOK_SECRET  `whsec_…` verifies inbound webhooks
   *   STRIPE_PRICE_HOBBY/_MAKER        price ids → tier
   *   STRIPE_SUCCESS_URL / _CANCEL_URL post-checkout redirects
   */
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_HOBBY?: string;
  STRIPE_PRICE_MAKER?: string;
  STRIPE_SUCCESS_URL?: string;
  STRIPE_CANCEL_URL?: string;

  /** APNs HTTP/2 token-auth credentials. Set together to enable APNs. */
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  APNS_PRIVATE_KEY_PEM?: string;
  APNS_BUNDLE_ID?: string;
  /** ES256 PKCS8 private key the Worker uses to sign VAPID JWTs. */
  WEBPUSH_VAPID_PRIVATE_KEY_PEM?: string;
  /** Uncompressed P-256 public key (65 bytes), base64url. Public — webapp fetches it. */
  WEBPUSH_VAPID_PUBLIC_KEY_B64URL?: string;
  /** Required `mailto:` for the VAPID `sub` claim (operator contact). */
  WEBPUSH_CONTACT?: string;
  /** Default api.push.apple.com; set to api.sandbox.push.apple.com for dev. */
  APNS_HOST?: string;

  /** FCM HTTP v1 service-account JSON (full file content). */
  FCM_SERVICE_ACCOUNT_JSON?: string;
  FCM_PROJECT_ID?: string;

  /**
   * Hetzner Cloud API token (Plan A — sample-user / on-connect VPS).
   * Worker uses it to provision / destroy demo-user servers from
   * pre-baked snapshots. NOT in git — set via `wrangler secret put
   * HCLOUD_TOKEN`. Scope to a dedicated Hetzner project so demo
   * provisioning can never reach unrelated infra. See
   * docs/sample-users.md §9.1.
   */
  HCLOUD_TOKEN?: string;

  /** Where NEW demo servers are created: `hetzner` (default) | `upcloud`.
   *  Existing servers route by id shape regardless. See
   *  docs/sample-users.md "UpCloud provider". */
  DEMO_CLOUD_PROVIDER?: string;
  /** UpCloud API token (`ucat_…`), `wrangler secret put UPCLOUD_TOKEN`. */
  UPCLOUD_TOKEN?: string;
  /** UpCloud zone for new demos; default `de-fra1`. */
  UPCLOUD_ZONE?: string;
  /** UpCloud plan name for new demos (required when the provider is upcloud). */
  UPCLOUD_PLAN?: string;
  /** UpCloud Debian template UUID to clone (required when the provider is upcloud). */
  UPCLOUD_TEMPLATE?: string;
  /** Root disk size in GB for UpCloud demos; default 20. */
  UPCLOUD_STORAGE_GB?: string;
  /** `k=v[,k=v]` labels added to every UpCloud server this Worker creates.
   *  The gym sets `flagship-env=gym`; /api/gym/teardown reaps only those. */
  UPCLOUD_EXTRA_LABELS?: string;
  /** The git ref new demo boxes clone (default `main`). The gym sets it to
   *  try unlanded box code end to end; prod leaves it unset. */
  DEMO_INSTALLER_GIT_REF?: string;

  /**
   * Public-half SSH key Hetzner attaches to demo servers. Operator's
   * laptop holds the private half (used by the rescue+dd path during
   * create-sample-user). Set via `wrangler secret put
   * DEMO_PUBLIC_SSH_KEY < ~/.ssh/flagship-demo-ssh.pub`. See
   * docs/sample-users.md §9.2. */
  DEMO_PUBLIC_SSH_KEY?: string;

  /**
   * Numeric Hetzner SSH key id (captured at first create-sample-user
   * run, recorded under [vars] in wrangler.toml). Not sensitive — the
   * id is the Hetzner-side handle for the public key above. See
   * docs/sample-users.md §9.3.
   */
  DEMO_PUBLIC_SSH_KEY_ID?: string;

  /**
   * v1.2 Plan B Phase 3 — 32-byte hex Worker secret used as the KEK
   * for `usernames.totp_secret_encrypted` (AES-GCM). When unset, the
   * four `/api/users/:u/totp/*` endpoints return 503
   * `{ error: "TOTP not configured" }` and the re-pair handler falls
   * back to its Phase 2 structural-only `totpProof` gate. Once set
   * via `wrangler secret put FLAGSHIP_TOTP_KEK`, all TOTP paths run
   * the real verification + atomic recovery-code consumption.
   */
  FLAGSHIP_TOTP_KEK?: string;

  /**
   * Secret the passphrase-gated wrapped-UMK fetch MACs its
   * recovery-session proof with, and that `handleInitiateRePair`
   * verifies it against (`control-plane/src/recoveryProof.ts`). It is
   * what makes a single-device account's recovery credential-gated
   * rather than open to anyone who knows the handle.
   *
   * Set it with `wrangler secret put FLAGSHIP_RECOVERY_PROOF_SECRET`.
   * While it is UNSET, a single-device re-pair initiate returns 503
   * instead of starting a grace clock: this dep fails CLOSED on
   * purpose (degrading it is the vulnerability it closes), so recovery
   * is unavailable rather than unauthenticated.
   */
  FLAGSHIP_RECOVERY_PROOF_SECRET?: string;
  /**
   * The head-receipt key (pq-suites.md §26.7.1): hex of its Ed25519 seed (32) ‖ ML-DSA-65 seed (32). Signs head
   * receipts and recovery decisions only. `wrangler secret put HEAD_RECEIPT_KEY`; its certificate goes in
   * `release/head-receipt-keys.json` (`scripts/head-receipt-key.mjs`). Unset: `.com` issues no receipts.
   */
  HEAD_RECEIPT_KEY?: string;
  /** Gym only: extra receipt-key certificates (JSON array) under the gym CA. */
  HEAD_RECEIPT_KEY_CERTS?: string;
  /** "1" only in the gym: auth-state genesis may carry a recoveryDelaySec other than 3 days (pq-suites.md §28.1). */
  AUTH_STATE_GYM?: string;

  /** Worker-only KEK for deterministic demo key custody. Demo accounts use
   * the standard encrypted profile and account-scoped device protocols. */
  DEMO_IRK_KEK?: string;
  /** HMAC key for account read tokens (docs/account-read-token.md). Unset ⇒
   *  only demo accounts' servers, devices and apps can be read. */
  ACCOUNT_READ_TOKEN_SECRET?: string;

  /** Base installer ISO bucket used by the build relay. */
  ISO_BUCKET?: ProvisioningBaseBucket;
}

// Structural R2 shapes kept inline so control-plane remains decoupled from
// @cloudflare/workers-types.
interface ProvisioningBaseBucket {
  get(key: string): Promise<{
    body: ReadableStream<Uint8Array> | null;
    size: number;
  } | null>;
}

/** The relay's address, when this deployment has one configured. */
function relayAddressOf(env: { SERVICES_PASSTHROUGH_IPV4?: string; SERVICES_PASSTHROUGH_IPV6?: string }): RelayAddress | undefined {
  return env.SERVICES_PASSTHROUGH_IPV4
    ? {
        servicesIpv4: env.SERVICES_PASSTHROUGH_IPV4,
        ...(env.SERVICES_PASSTHROUGH_IPV6 ? { servicesIpv6: env.SERVICES_PASSTHROUGH_IPV6 } : {}),
      }
    : undefined;
}

/**
 * The zone dependency (docs/wildcard-dns.md) for a handler that cleans up
 * after the older DNS layouts: the direct Cloudflare client (the broker has no
 * list/delete RPC) and the relay address the root wildcard must point at. Nothing
 * here writes an address or CAA record. Undefined when there is no relay
 * address or no token.
 */
function accountDnsDepsOf(
  env: {
    SERVICES_PASSTHROUGH_IPV4?: string;
    SERVICES_PASSTHROUGH_IPV6?: string;
    CLOUDFLARE_DNS_API_TOKEN?: string;
    CLOUDFLARE_SERVICES_ZONE_ID?: string;
  },
): AccountDnsDeps | undefined {
  const relay = relayAddressOf(env);
  if (!relay) return undefined;
  if (!env.CLOUDFLARE_DNS_API_TOKEN || !env.CLOUDFLARE_SERVICES_ZONE_ID) return undefined;
  const client = new CloudflareDnsClient({
    apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
    zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
  });
  return { client, ...relay };
}

const ROUTE_RE = {
  USAGE_REPORT: /^\/api\/usage\/report$/,
  USAGE_STATUS: /^\/api\/usage\/status$/,
  USER_ALLOWANCE: /^\/api\/users\/([^/]+)\/allowance$/,
  USER_PLAN_ATTESTATION: /^\/api\/users\/([^/]+)\/plan-attestation$/,
  USER_FEATURE_RIGHTS: /^\/api\/users\/([^/]+)\/feature-rights$/,
  // Overlay discovery (docs/overlay-network.md §5): the account's servers' current endpoints.
  USER_OVERLAY: /^\/api\/users\/([^/]+)\/overlay$/,
  USER_PURCHASES: /^\/api\/users\/([^/]+)\/purchases$/,
  ADMIN_APP_PRICE: /^\/api\/admin\/marketplace\/([^/]+)\/([^/]+)\/price$/,
  ADMIN_APP_GRANT_PURCHASE: /^\/api\/admin\/marketplace\/([^/]+)\/([^/]+)\/grant-purchase$/,
  USERNAME_CLAIM: /^\/api\/username\/claim$/,
  ACCOUNT_BOOTSTRAP: /^\/api\/accounts$/,
  USERNAME_SUGGEST: /^\/api\/username\/suggest$/,
  NAME_DIBS_WINDOW: /^\/api\/name-dibs\/window$/,
  NAME_DIBS_INITIATE: /^\/api\/name-dibs\/initiate$/,
  NAME_DIBS_VERIFY: /^\/api\/name-dibs\/verify$/,
  NAME_CHANGE_QUOTE: /^\/api\/account\/name-change\/quote$/,
  NAME_CHANGE: /^\/api\/account\/name-change$/,
  ACCOUNT_RENAMED: /^\/api\/accounts\/([^/]+)\/renamed$/,
  SERVER_RENAME: /^\/api\/server\/([^/]+)\/rename$/,
  USERS_CHECK: /^\/api\/users\/check$/,
  ACCOUNT_RESOLVE: /^\/api\/account\/resolve\/([^/]+)$/,
  USERNAME_LOOKUP: /^\/api\/username\/([^/]+)$/,
  AUTH_CODE_ISSUE: /^\/api\/auth-code\/issue$/,
  AUTH_CODE_REVOKE: /^\/api\/auth-code\/([^/]+)\/revoke$/,
  AUTH_CODE_LOOKUP: /^\/api\/auth-code\/([^/]+)$/,
  SERVER_REGISTER: /^\/api\/server\/register$/,
  BOX_CLAIM_KEY: /^\/api\/box-claim\/key$/,
  ORGS: /^\/api\/orgs$/,
  ORG_SUB: /^\/api\/orgs\/([0-9a-f]{32})\/(authority|invites|seats|revokes|freezes|overturns|vetoes|ceremonies|log|servers|servers\/code|servers\/register|seat-kems|box-kems|box-log-heads|keys|export|directory|directory\/slices|connectors|proposals|proposals\/decisions|plan|plan-attestation|voucher-wallet|read-token)$/,
  ORG_INVITE: /^\/api\/orgs\/([0-9a-f]{32})\/invites\/([0-9a-f]{32})(?:\/(accept|withdraw))?$/,
  ORG_CEREMONY_APPROVE: /^\/api\/orgs\/([0-9a-f]{32})\/ceremonies\/([0-9a-f]{64})\/approvals$/,
  BOX_CLAIM_MAILBOX: /^\/api\/box-claim\/mailbox\/([0-9a-f]{64})\/(to-box|to-phone)$/,
  SERVER_RELEASE: /^\/api\/server\/release$/,
  SERVER_LOOKUP: /^\/api\/server\/by-domain\/([^/]+)$/,
  SERVER_REVOKE_BY_SELF: /^\/api\/server\/by-domain\/([^/]+)\/revoke$/,
  // P13 — IRK-signed user-initiated server revocation (lost / stolen /
  // decommissioned). Cascades through the boot-unlock leases so the
  // box bricks on its next reboot.
  SERVER_REGISTRY_REVOKE: /^\/api\/server-registry\/revoke$/,
  SERVER_REGISTRY_UNREVOKE: /^\/api\/server-registry\/unrevoke$/,
  PUBKEY_CERT: /^\/api\/users\/([^/]+)\/pubkey-cert$/,
  SHARE_KEY_ATTESTATION: /^\/api\/users\/([^/]+)\/share-key-attestation$/,
  /** 0.2's share-accept read, retired for share-key-attestation: answered with an update sentence. */
  LEGACY_ACCOUNT_KEY_ATTESTATION: /^\/api\/users\/[^/]+\/account-key-attestation$/,
  AUTH_TIME: /^\/api\/auth-time$/,
  CA_CERT: /^\/api\/ca\/cert$/,
  MAINTAINER_BLESSING: /^\/api\/maintainer-blessing$/,
  // Architecture v2: the CA-signed time a box checks its clock against at boot (signedTime.ts).
  SIGNED_TIME: /^\/api\/time$/,
  // Relay blessing — the `.services` hub asks `.com` to bless its
  // self-generated key (docs/maintainer-trust-enforcement.md). ~daily.
  HUB_BLESSING: /^\/api\/services\/hub-blessing$/,
  // Owner-signed, per-cert maintainer-trust exceptions, synced via `.com`.
  TRUST_EXCEPTIONS: /^\/api\/users\/([^/]+)\/trust-exceptions$/,
  // Service-access capability invites (docs/service-access-gating.md).
  // create (POST) + list (GET) on the base path; revoke is a distinct sub-path
  // checked first; redeem is account-agnostic (the friend may be a stranger).
  SERVICE_INVITE_REVOKE: /^\/api\/users\/([^/]+)\/service-invites\/revoke$/,
  SERVICE_INVITE_REVOKED_SINCE: /^\/api\/users\/([^/]+)\/service-invites\/revoked-since$/,
  SERVICE_INVITE_CREATE_FETCH: /^\/api\/users\/([^/]+)\/service-invites\/([^/]+)\/create$/,
  SERVICE_INVITES: /^\/api\/users\/([^/]+)\/service-invites$/,
  SERVICE_INVITE_REDEEM: /^\/api\/service-invites\/redeem$/,
  // Share this server (docs/share-a-server.md §6.2).
  SERVER_SHARES: /^\/api\/users\/([^/]+)\/server-shares$/,
  SERVER_SHARES_LIST: /^\/api\/users\/([^/]+)\/server-shares\/list$/,
  SERVER_SHARE_REVOKE: /^\/api\/users\/([^/]+)\/server-shares\/([0-9a-f]{32})\/revoke$/,
  SERVER_SHARE_UNLOCK: /^\/api\/users\/([^/]+)\/server-shares\/([0-9a-f]{32})\/unlock$/,
  SERVER_SHARE: /^\/api\/server-shares\/([0-9a-f]{32})$/,
  SERVER_SHARE_ACCEPT: /^\/api\/server-shares\/([0-9a-f]{32})\/accept$/,
  SERVER_SHARE_LEAVE: /^\/api\/server-shares\/([0-9a-f]{32})\/leave$/,
  SERVER_SHARE_PUSH: /^\/api\/server-shares\/([0-9a-f]{32})\/push$/,
  SERVER_SHARE_ENDS: /^\/api\/server\/([^/]+)\/share-ends$/,
  SHARE_INBOX: /^\/api\/share-inbox$/,
  RCK_REGISTER: /^\/api\/routing\/register-rck$/,
  RCK_SET_TARGET: /^\/api\/routing\/set-target$/,
  ROUTING_LOOKUP: /^\/api\/routing\/lookup$/,
  INSTALL_EVENTS: /^\/api\/install-events\/([^/]+)$/,
  // Desktop-builder base-ISO manifest channel. The builder POSTs what it
  // currently holds on every launch; the server decides whether/where to
  // fetch the blessed Debian base ISO. Unauthenticated, rate-limited.
  ISO_MANIFEST: /^\/api\/iso-manifest$/,
  // Provisioning-status channel — per-order install progress keyed by the
  // auth-code serial. The box POSTs a named phase; the phone polls it.
  PROVISION_STATUS: /^\/api\/order\/([^/]+)\/status$/,
  SERVER_SEEN: /^\/api\/order\/([^/]+)\/server-seen$/,
  // The outbound proxy's fallback lane (docs/outbound-proxy.md "Failure handling").
  BOX_PROXY_ORDER: /^\/api\/server\/([a-z0-9.-]{1,253})\/proxy-order$/,
  BOX_PROXY_ALERT: /^\/api\/server\/([a-z0-9.-]{1,253})\/proxy-alert$/,
  ORDER_HEALTH: /^\/api\/order\/([^/]+)\/health$/,
  DNS01_PUBLISH: /^\/api\/dns-01\/publish$/,
  DNS01_DELETE: /^\/api\/dns-01\/delete$/,
  LUKS_SEALED: /^\/api\/server\/([^/]+)\/sealed-luks-key$/,
  BOOT_KEY: /^\/api\/server\/([^/]+)\/boot-key$/,
  PQ_KEY_BINDING: /^\/api\/server\/([^/]+)\/pq-key-binding$/,
  BOX_KEM: /^\/api\/server\/([^/]+)\/box-kem$/,
  // Architecture v2 milestone 2: the account's phone-held identities' key bindings and its
  // owner-signed assurance policy chain per scope (docs/architecture-v2/pq-suites.md §11).
  ASSURANCE_POLICY: /^\/api\/accounts\/([^/]+)\/assurance-policy$/,
  ASSURANCE_POLICY_SCOPE: /^\/api\/accounts\/([^/]+)\/assurance-policy\/([a-z]+)\/([^/]+)$/,
  // After a rename: the scopes whose chain the renaming device carries to the new name (assurancePolicyCarry.ts).
  ASSURANCE_POLICY_CARRIES: /^\/api\/accounts\/([^/]+)\/assurance-policy-carries$/,
  // Phone-as-unlock-endpoint RELAY (docs/security-phone-as-unlock-
  // endpoint.md). The box POSTs an STK-signed SecretRequest to its
  // mailbox; the phone GETs pending + POSTs the sealed reply; the box
  // polls for it. The lease-v2 quartet is the box-sealed lease (the
  // `-v2` literals keep them clear of the legacy `/lease` matchers
  // above; the `/leases-v2` list literal can't collide with
  // `/lease-v2/:id` since it has no trailing path segment). Box-sealed
  // lease list must be tested BEFORE the bare lease-v2 GET in dispatch.
  SECRET_REQUEST_POST: /^\/api\/server\/([^/]+)\/secret-request$/,
  SECRET_RESPONSE_GET: /^\/api\/server\/([^/]+)\/secret-response$/,
  SECRET_REQUESTS_LIST: /^\/api\/secret-requests$/,
  SECRET_RESPONSE_POST: /^\/api\/secret-response$/,
  // Identity-plane half of the dedicated boot worker's NOTIFY PIPE
  // (apps/boot calls this server-to-server; shared-secret auth).
  INTERNAL_NOTIFY_OWNER: /^\/api\/internal\/notify-owner$/,
  LEASE_V2_DEPOSIT: /^\/api\/server\/([^/]+)\/unlock-key\/lease-v2$/,
  LEASE_V2_REVOKE: /^\/api\/server\/([^/]+)\/unlock-key\/lease-v2\/([^/]+)$/,
  LEASE_V2_LIST: /^\/api\/server\/([^/]+)\/unlock-key\/leases-v2$/,
  // Deposit-on-unlock pairing. ONE path discriminated by method:
  //   POST  phone deposit (IRK mailbox-auth, sealed for the box STK)
  //   GET   box consume-once read (public — sealed blob only)
  PAIRING_DEPOSIT: /^\/api\/server\/([^/]+)\/pairing-deposit$/,
  // Entitlement deposit-on-unlock: POST phone deposit (IRK mailbox-auth, the
  // PUBLIC IRK-signed entitlement) / GET box consume-once read.
  ENTITLEMENT_DEPOSIT: /^\/api\/server\/([^/]+)\/entitlement-deposit$/,
  // Secret-free-recipe SWK delivery: POST phone deposit (IRK mailbox-auth, the
  // SEALED SWK-delivery carrier) / GET box consume-once read (sealed only).
  SWK_DEPOSIT: /^\/api\/server\/([^/]+)\/swk-deposit$/,
  // Post-boot CGK delivery (Phase 6): POST phone deposit (IRK mailbox-auth, the
  // SEALED CGK-delivery carrier) / GET box consume-once read (sealed only).
  CGK_DEPOSIT: /^\/api\/server\/([^/]+)\/cgk-deposit$/,
  // Re-keys after an account-key change: POST admin-root-signed, GET the box's own read token.
  REKEY_DEPOSIT: /^\/api\/server\/([^/]+)\/rekey-deposit$/,
  // Peer-backup (server-migration Layer 0). request-peers is the STK-signed
  // matchmaker (same-account pods, v0); stk is the exact-match directory
  // lookup a receiving peer resolves a shard-caller's STK with; the
  // backup-manifest path is method-discriminated:
  //   PUT  box deposits its SWK-sealed shard-placement manifest (STK-signed,
  //        monotonic generation — latest-wins)
  //   GET  public non-consuming read (ciphertext only; a fresh replacement
  //        box re-derives the SWK and opens it)
  PB_REQUEST_PEERS: /^\/api\/peer-backup\/request-peers$/,
  PB_STK_LOOKUP: /^\/api\/peer-backup\/stk\/([^/]+)$/,
  BACKUP_MANIFEST: /^\/api\/server\/([^/]+)\/backup-manifest$/,
  // Graceful server-replacement decommission (docs/server-replacement-graceful-
  // decommission.md). The bare `decommission` path is method-discriminated:
  //   POST  owner deposits the IRK-signed ServerDecommission order (mailbox-auth)
  //   GET   the retiring box fetches its own order by ?stk= (PUBLIC, revoke-tolerant)
  // The sub-path literals (epoch-complete / ack-old / ack-new) are anchored with
  // `$` so they can't collide with the bare matcher; the eviction-chain is the
  // successor's full-chain read.
  DECOMMISSION_EPOCH_COMPLETE: /^\/api\/server\/([^/]+)\/decommission\/epoch-complete$/,
  DECOMMISSION_ACK_OLD: /^\/api\/server\/([^/]+)\/decommission\/ack-old$/,
  DECOMMISSION_ACK_NEW: /^\/api\/server\/([^/]+)\/decommission\/ack-new$/,
  EVICTION_CHAIN: /^\/api\/server\/([^/]+)\/eviction-chain$/,
  // Server-migration orchestration (docs/server-migration.md). The bare
  // `migration` path is method-discriminated (POST admin-signed initiate /
  // GET public phase state); the sub-path literals are anchored with `$` and
  // matched BEFORE the bare path. `migration-assignment` is the NEW box's
  // discovery read, keyed by ITS OWN registered pod FQDN.
  MIGRATION_ATTACH: /^\/api\/server\/([^/]+)\/migration\/attach$/,
  MIGRATION_PRE_SEEDED: /^\/api\/server\/([^/]+)\/migration\/pre-seeded$/,
  MIGRATION_CONFIRM_READY: /^\/api\/server\/([^/]+)\/migration\/confirm-ready$/,
  MIGRATION_FREEZE: /^\/api\/server\/([^/]+)\/migration\/freeze$/,
  MIGRATION_TAKE_OVER: /^\/api\/server\/([^/]+)\/migration\/take-over$/,
  MIGRATION_ABORT: /^\/api\/server\/([^/]+)\/migration\/abort$/,
  MIGRATION: /^\/api\/server\/([^/]+)\/migration$/,
  MIGRATION_ASSIGNMENT: /^\/api\/server\/([^/]+)\/migration-assignment$/,
  // Transfer-a-box broker (docs/account-deletion-and-name-reclaim.md §4). ONE
  // path discriminated by method:
  //   POST .../transfer/offer       giver deposit (IRK mailbox-auth, signed offer)
  //   POST .../transfer/claim       acquirer claim (signed ServerTransferClaim)
  //   POST .../transfer/claim-poll  giver claim-poll (IRK mailbox-auth → acquirer
  //                                 IRK for the disk-key re-seal). POST (not GET)
  //                                 because the IRK mailbox-auth rides the body
  //                                 (a GET-with-body is non-portable) — mirrors
  //                                 the secret-requests listing's POST alias.
  TRANSFER_OFFER: /^\/api\/server\/([^/]+)\/transfer\/offer$/,
  TRANSFER_CLAIM: /^\/api\/server\/([^/]+)\/transfer\/claim$/,
  TRANSFER_CLAIM_POLL: /^\/api\/server\/([^/]+)\/transfer\/claim-poll$/,
  // Box-side re-home read (Layer A): the BOX polls its OLD canonical to learn
  // "did my owner change?". PUBLIC (the payload is already-public identity); the
  // box re-verifies the fresh acquirer-IRK entitlement + the giver-signed
  // re-sealed lease before serving. 404 when never transferred.
  TRANSFER_REHOME: /^\/api\/server\/([^/]+)\/transfer\/rehome$/,
  // Layer B disk-key handoff: giver deposits the re-sealed-to-acquirer-IRK disk
  // key (POST, giver IRK mailbox-auth); acquirer reads it (POST, acquirer IRK
  // mailbox-auth — the auth rides the body, mirroring claim-poll).
  TRANSFER_DISK_KEY: /^\/api\/server\/([^/]+)\/transfer\/disk-key$/,
  TRANSFER_DISK_KEY_CLAIM: /^\/api\/server\/([^/]+)\/transfer\/disk-key-claim$/,
  // Slice D §9.8 — the giver deposits the admin-root handoff proof (the
  // giver-admin-root SIGNATURE is the auth; the box re-verifies vs its pin).
  TRANSFER_ADMIN_HANDOFF: /^\/api\/server\/([^/]+)\/transfer\/admin-handoff$/,
  // v1-sec GAP 3 — the LEGACY (no-admin-root) sibling: the giver deposits the
  // giver-owner-IRK-signed re-home authorization (the SIGNATURE is the auth; a
  // box with no pinned admin root re-verifies it vs its pinned owner IRK).
  TRANSFER_REHOME_AUTH: /^\/api\/server\/([^/]+)\/transfer\/rehome-auth$/,
  // #28 Option B — seal-to-box ACME account-key delivery. ONE path
  // (singular `acme-account-key`) discriminated by method:
  //   POST   deposit (IRK-signed grant, sealed to the box STK)
  //   GET    release (public box poll — sealed blob only)
  //   DELETE delivery-revoke (IRK-signed)
  ACME_ACCOUNT_KEY_DELIVERY: /^\/api\/server\/([^/]+)\/acme-account-key$/,
  USER_PODS: /^\/api\/users\/([^/]+)\/pods$/,
  USER_SECRET_REQUESTS: /^\/api\/users\/([^/]+)\/secret-requests$/,
  // Unified live-update channel — a single foreground long-poll that returns
  // the same payload as /pods PLUS a change-detection `cursor`, holding until
  // the user's meaningful state changes (or ~25s). Unauthenticated, like /pods.
  USER_STREAM: /^\/api\/users\/([^/]+)\/stream$/,
  // #43 — IRK-signed list of the account's IN-FLIGHT install orders, the
  // authority the phone reconciles its local pending-server cache against.
  USER_OUTSTANDING_ORDERS: /^\/api\/users\/([^/]+)\/outstanding-orders$/,
  // Phase 3b — vouched cross-device admit. The admin signs a
  // DeviceAdmit (under the account IRK) binding the incoming device's
  // fresh pubkey; the incoming device presents it here on register and
  // is admitted QUARANTINED. The `/admit` literal can't collide with
  // the disconnect matcher (which requires a trailing `/disconnect`).
  // v1.2 Phase 2 — IRK-signed disconnect-a-sibling. Quarantine-gated
  // on the caller's push_token row.
  USER_AUDIT: /^\/api\/users\/([^/]+)\/audit$/,
  DAEMON_STATUS: /^\/api\/daemon-status$/,
  SERVER_HEALTH: /^\/api\/server\/([^/]+)\/health$/,
  RE_PAIR_INITIATE: /^\/api\/users\/([^/]+)\/re-pair$/,
  RE_PAIR_OBJECT: /^\/api\/users\/([^/]+)\/re-pair\/object$/,
  RE_PAIR_COMPLETE: /^\/api\/users\/([^/]+)\/re-pair\/complete$/,
  RE_PAIR_VETO: /^\/api\/users\/([^/]+)\/re-pair\/veto$/,
  RE_PAIR_GET: /^\/api\/users\/([^/]+)\/re-pair$/,
  // Recovering the admin key after its device is lost (docs/account-key-rotation.md).
  ADMIN_ROOT_RECOVERY: /^\/api\/users\/([^/]+)\/admin-root-recovery$/,
  ADMIN_ROOT_RECOVERY_ACT: /^\/api\/users\/([^/]+)\/admin-root-recovery\/(veto|cancel|release)$/,
  // v1.2 Plan B Phase 3 — TOTP 2FA enrollment + verification.
  TOTP_ENROLL_BEGIN: /^\/api\/users\/([^/]+)\/totp\/enroll-begin$/,
  TOTP_ENROLL_CONFIRM: /^\/api\/users\/([^/]+)\/totp\/enroll-confirm$/,
  TOTP_VERIFY: /^\/api\/users\/([^/]+)\/totp\/verify$/,
  TOTP_DISABLE: /^\/api\/users\/([^/]+)\/totp\/disable$/,
  WIPE_RESTART: /^\/api\/users\/([^/]+)\/wipe-restart$/,
  APP_RENAME: /^\/api\/users\/([^/]+)\/apps\/([^/]+)\/rename$/,
  APP_LINKS: /^\/api\/users\/([^/]+)\/apps\/([^/]+)\/links$/,
  VOICI_NAME_SET: /^\/api\/users\/([^/]+)\/apps\/([^/]+)\/voici-name$/,
  VOICI_NAME_CHECK: /^\/api\/users\/([^/]+)\/voici-name-check$/,
  VOICI_NAMES_LIST: /^\/api\/users\/([^/]+)\/voici-names$/,
  CUSTOM_DOMAIN: /^\/api\/users\/([^/]+)\/apps\/([^/]+)\/custom-domain$/,
  CUSTOM_DOMAIN_CONNECT: /^\/api\/users\/([^/]+)\/apps\/([^/]+)\/custom-domain\/domain-connect$/,
  APP_ALIASES: /^\/api\/users\/([^/]+)\/apps\/aliases$/,
  ADMIN_CLEANUP_APEX: /^\/api\/admin\/cleanup-apex$/,
  ADMIN_DNS_CHALLENGE_GC: /^\/api\/admin\/dns-challenge-gc$/,
  ADMIN_DNS_ROUTE_GC: /^\/api\/admin\/dns-route-gc$/,
  ADMIN_SCHEMA_STATUS: /^\/api\/admin\/schema-status$/,
  ADMIN_SCHEMA_STAMP: /^\/api\/admin\/schema-version\/([^/]+)$/,
  ADMIN_CA_LEASE_STATUS: /^\/api\/admin\/ca-lease-status$/,
  ADMIN_USERNAME_RECLAIM: /^\/api\/admin\/username\/([^/]+)\/reclaim$/,
  ACCOUNT_SELF_DELETE: /^\/api\/account\/self-delete$/,
  ADMIN_TIER_GRANT: /^\/api\/admin\/tier-grant$/,
  ADMIN_VOUCHER_ISSUE: /^\/api\/admin\/voucher\/issue$/,
  ADMIN_NAME_GRANT: /^\/api\/admin\/name-grant$/,
  VOUCHER_REDEEM: /^\/api\/voucher\/redeem$/,
  PAYMENTS_CONFIG: /^\/api\/payments\/config$/,
  VOUCHERS_REDEEM: /^\/api\/vouchers\/redeem$/,
  VOUCHERS_ISSUE_ADMIN: /^\/api\/admin\/vouchers\/issue$/,
  VOUCHERS_SUPPLY_ADMIN: /^\/api\/admin\/vouchers\/supply$/,
  RIGHTS_POLICY_ADMIN: /^\/api\/admin\/rights-policy$/,
  RIGHTS_POLICY_PUBLIC: /^\/api\/rights\/policy$/,
  VOUCHERS_TEST_ISSUE: /^\/api\/vouchers\/test-issue$/,
  VOUCHER_WALLET: /^\/api\/accounts\/([^/]+)\/voucher-wallet$/,
  VOUCHERS_PAID_ISSUE: /^\/api\/vouchers\/paid-issue$/,
  VOUCHERS_STRIPE_CHECKOUT: /^\/api\/vouchers\/stripe\/checkout$/,
  VOUCHERS_EXCHANGE: /^\/api\/vouchers\/exchange$/,
  VOUCHERS_BATCH_CHECKOUT: /^\/api\/vouchers\/stripe\/batch-checkout$/,
  VOUCHERS_BATCH_ISSUE: /^\/api\/vouchers\/batch-issue$/,
  VOUCHERS_APPLE_NOTIFICATIONS: /^\/api\/vouchers\/apple\/notifications$/,
  STRIPE_WEBHOOK: /^\/api\/stripe\/webhook$/,
  STRIPE_CHECKOUT: /^\/api\/stripe\/checkout$/,
  STRIPE_APP_CHECKOUT: /^\/api\/stripe\/app-checkout$/,
  MARKETPLACE_LIST: /^\/api\/marketplace\/list$/,
  MARKETPLACE_SEARCH: /^\/api\/marketplace\/search$/,
  MARKETPLACE_GET: /^\/api\/marketplace\/([^/]+)\/([^/]+)$/,
  MARKETPLACE_BUNDLE: /^\/api\/marketplace\/([^/]+)\/([^/]+)\/bundle$/,
  MARKETPLACE_REPORT: /^\/api\/marketplace\/([^/]+)\/([^/]+)\/report$/,
  ADMIN_MARKETPLACE_REPORTS: /^\/api\/admin\/marketplace\/reports$/,
  ADMIN_MARKETPLACE_ACTION: /^\/api\/admin\/marketplace\/(takedown|restore|dismiss)$/,
  MARKETPLACE_SCAN_RESULT: /^\/api\/marketplace\/([^/]+)\/([^/]+)\/scan$/,
  MARKETPLACE_SET_PRICE: /^\/api\/marketplace\/([^/]+)\/([^/]+)\/price$/,
  DEVELOPER_SALES: /^\/api\/developer\/sales\/([^/]+)$/,
  PUSH_REGISTER: /^\/api\/push\/register$/,
  PUSH_RELAY: /^\/api\/push\/relay$/,
  PUSH_VAPID_KEY: /^\/api\/push\/vapid-public-key$/,
  PUSH_REVOKE: /^\/api\/push\/([^/]+)$/,
  LLM_PROMO_ISSUE: /^\/api\/llm-promo\/issue$/,
  LLM_PROMO_STATUS: /^\/api\/llm-promo\/status\/([^/]+)$/,
  LLM_PROMO_USAGE: /^\/api\/llm-promo\/usage$/,
  FREE_AI_TOKEN: /^\/api\/free-ai\/token$/,
  FREE_AI_STATUS: /^\/api\/free-ai\/status$/,
  FREE_AI_ALLOWANCE: /^\/api\/free-ai\/allowance$/,
  CERT_REVOCATIONS_POST: /^\/api\/cert-revocations$/,
  CERT_REVOCATIONS_GET: /^\/api\/cert-revocations\/([^/]+)$/,
  REVOCATIONS_LIST: /^\/api\/revocations$/,
  RECOVERY_TOTP: /^\/api\/users\/([^/]+)\/recovery-totp(\/begin)?$/,
  RECOVERY_FETCH_GATED: /^\/api\/recovery\/by-username\/([^/]+)\/fetch$/,
  RECOVERY_CHALLENGE: /^\/api\/recovery\/by-username\/([^/]+)\/challenge$/,
  RECOVERY_BY_USERNAME: /^\/api\/recovery\/by-username\/([^/]+)$/,
  INTERNAL_ACTIVE_REDIRECTIONS: /^\/api\/internal\/active-redirections$/,
  INTERNAL_REDIRECTION_LOOKUP: /^\/api\/internal\/redirection-lookup$/,
  INTERNAL_MARKETPLACE_SCAN_QUEUE: /^\/api\/internal\/marketplace-scan-queue$/,
  // Idempotent demo creation, exact-ID cleanup, and admin status reads.
  DEMO_USER_CREATE: /^\/api\/dev\/sample-user\/create$/,
  DEMO_USER_CLEANUP: /^\/api\/dev\/sample-user\/cleanup$/,
  DEMO_USER_PAIR: /^\/api\/dev\/sample-user\/([^/]+)\/pair$/,
  DEMO_USER_SHARE_KEY_ATTESTATION: /^\/api\/dev\/sample-user\/([^/]+)\/share-key-attestation$/,
  DEMO_USER_ORDER_UPDATE: /^\/api\/dev\/sample-user\/([^/]+)\/order-update$/,
  DEMO_USER_VOICI_EXAMPLE_PAGE: /^\/api\/dev\/sample-user\/([^/]+)\/voici-example-page$/,
  DEMO_USER_GET: /^\/api\/dev\/sample-user\/([^/]+)$/,
  DEMO_USER_LIST: /^\/api\/dev\/sample-user$/,
  // Phase 1 of the gym recipe→Hetzner pipeline. GYM-ONLY: provisions a box
  // from an app-signed recipe + the app's TEST IRK priv. Gated on the gym env
  // in the dispatcher below — must never run on prod.
  GYM_PROVISION: /^\/api\/gym\/provision$/,
  GYM_TEARDOWN: /^\/api\/gym\/teardown$/,
  // v2 device-addressing public endpoints (S3.3).
  // The authorization state (pq-suites.md §28, Q01 P04); `:id` is the accountId or the account's name.
  AUTH_STATE: /^\/api\/accounts\/([^/]+)\/auth-state$/,
  AUTH_STATE_HEAD: /^\/api\/accounts\/([^/]+)\/auth-state\/head$/,
  UMK_ROTATION: /^\/api\/accounts\/([^/]+)\/umk-rotation$/,
  UMK_ROTATION_DONE: /^\/api\/accounts\/([^/]+)\/umk-rotation\/([0-9a-f]{32})\/done$/,
  SECRET_DELIVERIES: /^\/api\/accounts\/([^/]+)\/deliveries$/,
  AUTH_RECOVERY_HISTORY: /^\/api\/accounts\/([^/]+)\/recovery-history$/,
  HEAD_RECEIPT: /^\/api\/accounts\/([^/]+)\/head-receipt$/,
  AUTH_RECOVERY_PENDING: /^\/api\/accounts\/([^/]+)\/recovery-pending$/,
  // Disk-unlock wraps (pq-suites.md §30.2, Q01 P17): a box deposits its set; a credential reads its own.
  UNLOCK_WRAPS: /^\/api\/server\/([0-9a-f]{64})\/unlock-wraps$/,
  UNLOCK_WRAP_READ: /^\/api\/accounts\/([^/]+)\/unlock-wrap$/,
  ACCOUNT_PROFILE: /^\/api\/accounts\/([^/]+)\/profile$/,
  ACCOUNT_DEVICE_LABELS: /^\/api\/accounts\/([^/]+)\/device-labels$/,
  ACCOUNT_DEVICE_LABEL: /^\/api\/accounts\/([^/]+)\/device-label$/,
  ACCOUNT_PUSH_TOKEN: /^\/api\/accounts\/([^/]+)\/push-token$/,
  ACCOUNT_READ_TOKEN: /^\/api\/accounts\/([^/]+)\/read-token$/,
  // The owner's server order (docs/server-order.md): POST the signed order.
  BOX_COMMANDS_POST: /^\/api\/accounts\/([0-9a-f]{32})\/box-commands$/,
  BOX_COMMANDS_GET: /^\/api\/box-commands\/([0-9a-f]{32})\/([0-9a-f]{64})$/,
  // Direct access (docs/direct-access-and-domains.md §6): owner orders, the box's address update, fshp.app names.
  DIRECT_ACCESS: /^\/api\/accounts\/([^/]+)\/direct-access$/,
  DIRECT_NAMES: /^\/api\/accounts\/([^/]+)\/direct-names$/,
  DIRECT_NAME_PROBE: /^\/api\/accounts\/([^/]+)\/direct-names\/([a-z0-9-]{1,63})\/probe$/,
  ACCOUNT_DIRECTORY: /^\/api\/accounts\/([^/]+)\/directory$/,
  DEVICE_SELF_PROFILE: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/profile$/,
  DEVICE_DIRECTORY_KEY_GRANT: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/directory-key-grant$/,
  // Slice D §5 — admin master-root recovery rotation.
  ADMIN_ROOT_ROTATION_APPLY: /^\/api\/users\/([^/]+)\/admin-root-rotation$/,
  ADMIN_ROOT_ROTATIONS_LIST: /^\/api\/users\/([^/]+)\/admin-root-rotations$/,
  // Account master-key rotation (docs/account-key-rotation.md).
  ACCOUNT_KEY_ROTATION_APPLY: /^\/api\/users\/([^/]+)\/account-key-rotation$/,
  ACCOUNT_KEY_ROTATIONS_LIST: /^\/api\/users\/([^/]+)\/account-key-rotations$/,
  UMK_ROTATION: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/umk-rotation$/,
  UMK_ROTATION_ACK: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/umk-rotation\/ack$/,
  ROLLOVER_KEY_ATTESTATION: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/rollover-key-attestation$/,
  DEVICE_KEY_ROTATE: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/key$/,
  DEVICE_RECEIVE_KEY: /^\/api\/accounts\/([^/]+)\/devices\/([^/]+)\/receive-key$/,
  ADMIN_ROOT_ATTESTATION: /^\/api\/users\/([^/]+)\/admin-root-attestation$/,
  // Watch delegate keys (Phase 2c) — opt-in quick-approve from the Watch.
  WATCH_DELEGATES_LIST: /^\/api\/users\/([^/]+)\/watch-delegates$/,
  WATCH_DELEGATES_REVOKE: /^\/api\/users\/([^/]+)\/watch-delegates\/revoke$/,
  // Per-user-cert ACME account-key grants — distribute the (sealed) minting
  // authority to admin devices; revoke-by-accountKeyId rotates a retired key.
  ACME_ACCOUNT_KEYS_LIST: /^\/api\/users\/([^/]+)\/acme-account-keys$/,
  ACME_ACCOUNT_KEYS_REVOKE: /^\/api\/users\/([^/]+)\/acme-account-keys\/revoke$/,
  // Per-user-cert mint-reservation lease — the dead-lead-safe CAS lock that
  // serializes who re-mints the per-user cert this cycle.
  MINT_RESERVATION: /^\/api\/users\/([^/]+)\/mint-reservation$/,
  MINT_RESERVATION_RELEASE: /^\/api\/users\/([^/]+)\/mint-reservation\/release$/,
};

/**
 * The routes a signed-in client calls for ITS OWN account (docs/account-gone.md).
 * For an account that does not exist each answers `404 account-not-found`
 * before any auth check, so a client whose account was deleted learns so in
 * one stable shape. Deliberately absent: lookups other accounts make about a
 * name (pubkey-cert, share unlock/revoke, invite
 * create-fetch/revoked-since) and the recovery, TOTP and admit ceremonies,
 * which keep their own answers.
 */
/** Responses that were the account-not-found answer, so the Worker entry can
 *  count each one against the sign-in lookup budget (route.ts). */
const ACCOUNT_GONE_RESPONSES = new WeakSet<Response>();
export function isAccountGoneResponse(r: Response): boolean {
  return ACCOUNT_GONE_RESPONSES.has(r);
}

const ACCOUNT_GONE_ROUTES: { re: RegExp; methods?: readonly string[] }[] = [
  { re: ROUTE_RE.USER_PODS },
  { re: ROUTE_RE.USER_OVERLAY },
  { re: ROUTE_RE.USER_STREAM },
  { re: ROUTE_RE.USER_AUDIT },
  { re: ROUTE_RE.USER_OUTSTANDING_ORDERS },
  { re: ROUTE_RE.APP_ALIASES },
  { re: ROUTE_RE.APP_LINKS },
  { re: ROUTE_RE.APP_RENAME },
  { re: ROUTE_RE.VOICI_NAME_SET },
  { re: ROUTE_RE.VOICI_NAME_CHECK },
  { re: ROUTE_RE.VOICI_NAMES_LIST },
  { re: ROUTE_RE.ASSURANCE_POLICY },
  { re: ROUTE_RE.ASSURANCE_POLICY_SCOPE, methods: ["GET"] },
  { re: ROUTE_RE.ASSURANCE_POLICY_CARRIES, methods: ["GET"] },
  { re: ROUTE_RE.ACCOUNT_READ_TOKEN },
  { re: ROUTE_RE.ACCOUNT_PROFILE },
  { re: ROUTE_RE.ACCOUNT_DEVICE_LABELS },
  { re: ROUTE_RE.ACCOUNT_DEVICE_LABEL },
  { re: ROUTE_RE.ACCOUNT_PUSH_TOKEN },
  { re: ROUTE_RE.ACCOUNT_DIRECTORY },
  { re: ROUTE_RE.DEVICE_SELF_PROFILE },
  { re: ROUTE_RE.DEVICE_DIRECTORY_KEY_GRANT },
  { re: ROUTE_RE.TRUST_EXCEPTIONS },
  { re: ROUTE_RE.SERVICE_INVITES },
  { re: ROUTE_RE.SERVER_SHARES },
  { re: ROUTE_RE.SERVER_SHARES_LIST },
  { re: ROUTE_RE.WATCH_DELEGATES_LIST },
  { re: ROUTE_RE.WATCH_DELEGATES_REVOKE },
  { re: ROUTE_RE.ACME_ACCOUNT_KEYS_LIST },
  { re: ROUTE_RE.ADMIN_ROOT_ROTATIONS_LIST },
  { re: ROUTE_RE.ACCOUNT_KEY_ROTATION_APPLY },
  { re: ROUTE_RE.ACCOUNT_KEY_ROTATIONS_LIST },
  { re: ROUTE_RE.UMK_ROTATION },
  { re: ROUTE_RE.UMK_ROTATION_ACK },
  { re: ROUTE_RE.ROLLOVER_KEY_ATTESTATION },
  { re: ROUTE_RE.DEVICE_KEY_ROTATE },
  { re: ROUTE_RE.DEVICE_RECEIVE_KEY },
  { re: ROUTE_RE.ADMIN_ROOT_ATTESTATION },
  { re: ROUTE_RE.RE_PAIR_GET, methods: ["GET"] },
  { re: /^\/api\/users\/([^/]+)$/, methods: ["GET"] },
  ...SERVING_ACCOUNT_ROUTES.map((re) => ({ re })),
];

/**
 * Serve the `/api/boot/*` contract on the identity plane itself
 * (boot.flagshipserver.com collapsed onto flagship-com — see
 * docs/boot-worker-consolidation.md). The hostname + every path/shape is
 * byte-identical to the standalone `apps/boot` worker, so the box, the
 * builder, and the phone are wire-transparent; only the backing changes:
 *
 *   - storage → `flagship-state` (the `secret_mailbox` / `box_sealed_leases`
 *     / `boot_nonces` tables — the SAME D1 the rest of `.com` uses).
 *   - directory → resolved IN-PROCESS from that storage (no self-fetch).
 *   - notify → the owner push fires IN-PROCESS via the local forwarder (no
 *     cross-worker `/api/internal/notify-owner` call, no shared secret).
 *
 * The box's request is self-authenticating: the gate re-verifies its
 * Ed25519 STK signature against the directory-bound STK before the router
 * parks it, so dropping the shared secret removes no real security — it
 * only removes the fragile two-mailbox sync that silently 401'd in prod.
 *
 * Returns null for any non-boot path on this host (the caller 404s).
 */
export async function tryBootHost(
  request: Request,
  env: ControlPlaneEnv,
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/health") {
    return bootJson({ ok: true, service: "flagship-com", surface: "boot" }, 200);
  }
  // The CA-signed time (signedTime.ts), here too: the premount only knows the boot host, and its expiry checks read
  // bootNow = max(clock, floor, this time once its own CA chain verifies it) (pq-suites.md §30).
  if (request.method === "POST" && ROUTE_RE.SIGNED_TIME.test(path)) {
    const ca: CaIssuer = caKeypairFromEnv({ FLAGSHIP_CA_PRIV_HEX: env.FLAGSHIP_CA_PRIV_HEX, FLAGSHIP_CA_ISSUER: env.FLAGSHIP_CA_ISSUER });
    const r = handleSignedTime({ ca, caHybrid: caHybridFromEnv(env, workerCaKeysPq()) }, await readJson(request));
    return bootJson(r.body, r.status);
  }
  if (!path.startsWith("/api/boot/")) {
    return bootJson({ error: "not found" }, 404);
  }
  if (!env.DB) {
    return bootJson({ error: "boot operations not configured (DB)" }, 503);
  }

  const storage = new D1Storage(env.DB);
  const forwarder = buildOptionalPushForwarder(env);
  const directory = new InProcessDirectoryClient({
    servers: storage.servers,
    usernames: storage.usernames,
    watchDelegates: storage.watchDelegates,
    serverShares: storage.serverShares,
    serverBootKeys: storage.serverBootKeys,
    // The owner IRK is found from the account label under the services apex; without it a gym box
    // (`<server>.<user>.gym.flagship.services`) parsed as user "gym" and every owner answer was "unknown server".
    ...(env.SERVICES_APEX ? { apex: env.SERVICES_APEX } : {}),
    // A box that was off through its account's rename still boots with its old name (server_renames).
    renames: storage.nameChanges,
  });
  const notify = new InProcessNotifyPipe({
    servers: storage.servers,
    renames: storage.nameChanges,
    ...(forwarder
      ? {
          pushUserDevices: buildPushUserDevices(storage.pushTokens, forwarder, env.CONTROL_APEX),
          shareStartup: { shares: storage.serverShares, forward: forwarder },
        }
      : {}),
  });

  const deps: BootRouteDeps = {
    boxSealedLeases: storage.boxSealedLeases,
    watchBootKeys: storage.watchBootKeys,
    bootSuspensions: storage.bootSuspensions,
    secretMailbox: storage.secretMailbox,
    directory,
    notify,
    gate: { directory, nonces: new D1NonceStore(env.DB) },
    canonicalDomain: (d: string) => directory.canonicalDomain(d),
    ...(storage.pqTrust ? { unlockV3: bootUnlockV3Port({ env, storage, directory, notify }) } : {}),
    ...(storage.pqTrust?.putRequestPq
      ? { requestPq: { put: (d: string, n: string, j: string, e: number) => storage.pqTrust!.putRequestPq!(d, n, j, e) } }
      : {}),
  };

  const authHeader = request.headers.get(AUTH_HEADER);
  const body = await readJson(request);
  const result = await routeBoot(deps, request.method, path, authHeader, body);
  if (!result) return bootJson({ error: "not found" }, 404);
  return bootJson(result.body, result.status);
}

/** The boot unlock v3 mailbox (pq-suites.md §30; D1 0192) behind `/api/boot/unlock/*` on the boot host. */
function bootUnlockV3Port(x: {
  env: ControlPlaneEnv;
  storage: D1Storage;
  directory: InProcessDirectoryClient;
  notify: InProcessNotifyPipe;
}): UnlockV3Port {
  const authStates = new D1AuthStateStorage(x.env.DB as D1Database);
  const deps: BootUnlockV3Deps = {
    mailbox: new D1BootUnlockV3Storage(x.env.DB as D1Database),
    authStates,
    servers: x.storage.servers,
    serverBootKeys: x.storage.serverBootKeys,
    pqTrust: x.storage.pqTrust,
    accountForDomain: async (domain) => {
      const user = await x.directory.usernameForDomain(domain);
      return user ? authStates.accountIdFor(user) : null;
    },
    isSuspended: async (domain) => (await x.storage.bootSuspensions.get(await x.directory.canonicalDomain(domain)))?.suspended === true,
    notify: async (n) => {
      await x.notify.notifyOwner({ serverDomain: n.serverDomain, purpose: "unlock-key", signedRequest: { request: { serverDomain: n.serverDomain, nonce: n.nonce } } });
    },
  };
  return {
    postRequest: (b) => handlePostRequestV3(deps, b),
    postReply: (b) => handlePostReplyV3(deps, b),
    getReply: (d, n) => handleGetReplyV3(deps, d, n),
    putLease: (d, b) => handlePutLeaseV3(deps, d, b),
    getLeases: (d) => handleGetLeasesV3(deps, d),
    deleteLeases: (d, id) => handleDeleteLeasesV3(deps, d, id),
  };
}

/** Boot responses are single-use + account-scoped — never cache (rule 5). */
function bootJson(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

/** The voucher rails from env: each is on only when its settings are present (docs/runbooks/payments-setup.md). */
function voucherRailsDeps(env: ControlPlaneEnv, keys: VoucherSigningKey[], config: VoucherRailsDeps["config"]): VoucherRailsDeps {
  const stripe = stripeRailFromEnv(env);
  const apple = appleRailFromEnv(env);
  const account = googleServiceAccountFromEnv(env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON);
  const packageName = env.GOOGLE_PLAY_PACKAGE_NAME || "com.flagshipserver.app";
  return {
    keys,
    config,
    payments: new D1VoucherPaymentStorage(env.DB),
    ...(stripe ? { stripe } : {}),
    ...(apple ? { apple } : {}),
    ...(account ? { google: { packageName, allowTest: env.GOOGLE_PLAY_ALLOW_TEST === "1", api: googlePlayApi({ account, packageName }) } } : {}),
  };
}

/** Assemble the Stripe config from env (#11). Every field optional — the
 *  handlers 503 when the field they need is absent, so the feature ships dark
 *  until the owner sets the keys. */
function stripeConfigFromEnv(env: ControlPlaneEnv): StripeConfig {
  return {
    ...(env.STRIPE_WEBHOOK_SECRET ? { webhookSecret: env.STRIPE_WEBHOOK_SECRET } : {}),
    ...(env.STRIPE_SECRET_KEY ? { secretKey: env.STRIPE_SECRET_KEY } : {}),
    ...(env.STRIPE_PRICE_HOBBY ? { priceHobby: env.STRIPE_PRICE_HOBBY } : {}),
    ...(env.STRIPE_PRICE_MAKER ? { priceMaker: env.STRIPE_PRICE_MAKER } : {}),
    ...(env.STRIPE_SUCCESS_URL ? { successUrl: env.STRIPE_SUCCESS_URL } : {}),
    ...(env.STRIPE_CANCEL_URL ? { cancelUrl: env.STRIPE_CANCEL_URL } : {}),
  };
}

/** Test seams for time-dependent handlers (the CPU harness holds a 25 s
 *  stream on a virtual clock). Production passes nothing. */
export interface ControlPlaneOptions {
  stream?: { now?: () => number; sleep?: (ms: number) => Promise<void> };
  /** The Worker's `ctx.waitUntil`, for work that may finish after the answer (feed pokes). */
  waitUntil?: (p: Promise<unknown>) => void;
}

/** The marketplace switch (owner, 2026-11-19: off in 0.4, 0.5 turns it on). */
export function marketplaceOn(env: Pick<ControlPlaneEnv, "MARKETPLACE">): boolean {
  return env.MARKETPLACE === "on";
}

/** The routes the marketplace switch closes: browse, list, get, remove, install, scan, creator
 *  price, the developer sales console and a paid app's checkout. Admin and internal routes stay. */
export function isMarketplaceRoute(method: string, path: string): boolean {
  if (path.startsWith("/api/marketplace/") || path.startsWith("/api/developer/sales/")) return true;
  return method === "POST" && ROUTE_RE.STRIPE_APP_CHECKOUT.test(path);
}

/** Paid apps' routes: closed unless MARKETPLACE_PAID is "on" (0.5 opens with free apps only). */
export function isPaidMarketplaceRoute(method: string, path: string): boolean {
  if (path.startsWith("/api/developer/sales/")) return true;
  if (method === "POST" && (ROUTE_RE.STRIPE_APP_CHECKOUT.test(path) || ROUTE_RE.MARKETPLACE_SET_PRICE.test(path))) return true;
  if (method === "GET" && ROUTE_RE.USER_PURCHASES.test(path)) return true;
  return method === "POST" && (ROUTE_RE.ADMIN_APP_PRICE.test(path) || ROUTE_RE.ADMIN_APP_GRANT_PURCHASE.test(path));
}

/** The R2 surface the bundle routes use. */
export interface MarketplaceBundleBucket {
  put(key: string, value: Uint8Array, options?: { httpMetadata?: { contentType?: string } }): Promise<unknown>;
  head(key: string): Promise<{ size: number } | null>;
  get(key: string): Promise<{ body: ReadableStream<Uint8Array> | null; size: number } | null>;
  delete(key: string): Promise<void>;
}

function bundleStore(bucket: MarketplaceBundleBucket | undefined) {
  if (!bucket) return undefined;
  return {
    put: async (key: string, bytes: Uint8Array) => {
      await bucket.put(key, bytes, { httpMetadata: { contentType: "application/gzip" } });
    },
    head: async (key: string) => {
      const h = await bucket.head(key);
      return h ? { size: h.size } : null;
    },
    delete: (key: string) => bucket.delete(key),
  };
}

export async function tryControlPlane(
  request: Request,
  env: ControlPlaneEnv,
  options: ControlPlaneOptions = {},
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  if (!env.DB) return null;
  // One RequestD1 per request: reads issued together leave as one D1 batch and a
  // read answered once is not asked again until something writes (D1 calls cost
  // the Free plan's 10 ms CPU budget about half a millisecond each).
  const rawDb = env.DB;
  const requestDb = new RequestD1(rawDb);
  env = { ...env, DB: requestDb };
  const storage = new D1Storage(requestDb);
  const ca: CaIssuer = caKeypairFromEnv({
    FLAGSHIP_CA_PRIV_HEX: env.FLAGSHIP_CA_PRIV_HEX,
    FLAGSHIP_CA_ISSUER: env.FLAGSHIP_CA_ISSUER,
  });
  // #30 maintainer→CA gate. The trust chain is the REAL forward
  // verifier over the committed ca-track mandate chain + endorsement
  // bundle (see caTrustChainLoader). `enforce` is the single
  // documented switch — unset ⇒ OBSERVE ⇒ identical-to-today signing
  // plus a structured log line. Built once per request; the chain's
  // lease resolution re-runs at the handler's `now`.
  const caGate: CaGate = {
    caTrustChain: workerCaTrustChain(),
    enforce: caEnforceFromEnv({
      CA_ENDORSEMENT_ENFORCE: env.CA_ENDORSEMENT_ENFORCE,
    }),
  };

  let m: RegExpMatchArray | null;

  if (!marketplaceOn(env) && isMarketplaceRoute(method, path)) {
    return finishPlain({ status: 404, body: { error: "not found", code: "marketplace-off" } });
  }
  if (env.MARKETPLACE_PAID !== "on" && isPaidMarketplaceRoute(method, path)) {
    return finishPlain({ status: 404, body: { error: "not found", code: "marketplace-paid-off" } });
  }

  if (path.startsWith("/api/users/") || path.startsWith("/api/accounts/")) {
    for (const route of ACCOUNT_GONE_ROUTES) {
      const hit = path.match(route.re);
      if (!hit || (route.methods && !route.methods.includes(method))) continue;
      let name: string;
      try {
        name = decodeURIComponent(hit[1]!);
      } catch {
        break;
      }
      if (name === "check") break;
      // A joined device knows its account by accountId (a rename keeps it): resolve it to the current name first.
      if (/^[0-9a-f]{32}$/.test(name.toLowerCase())) {
        const named = await new D1AuthStateStorage(env.DB as D1Database).usernameFor(name.toLowerCase());
        if (named) name = named;
      }
      await warmAccountReads(storage, env, request, name);
      const gone = await checkAccountExists({ usernames: storage.usernames, demoUsers: storage.demoUsers }, name);
      if (gone) {
        const answer = finishRead(gone);
        ACCOUNT_GONE_RESPONSES.add(answer);
        return answer;
      }
      break;
    }
  }

  // The phone's bare-name route (phoneRoute.ts): eligibility and the ledger, for the relays.
  if (path.startsWith(PHONE_ROUTE_PREFIX)) {
    const phone = await tryPhoneRouteRoute(request, env as ControlPlaneEnv & ServingEnv, {
      usernames: storage.usernames,
      grants: storage.deviceCapabilityGrants,
      identities: storage.deviceIdentities,
    });
    if (phone) return phone;
  }

  // The serving authority (docs/architecture-v2/serving-wiring.md §1).
  if (path.startsWith("/api/accounts/") || path.startsWith("/api/internal/serving") || path === "/api/serving/revocation-key") {
    // The feed binding is not a string, so it stays off ControlPlaneEnv (some helpers read it as a string map).
    const serving = await tryServingRoute(request, env as ControlPlaneEnv & ServingEnv, {
      usernames: storage.usernames,
      gateRead: (u) => gateAccountRead(storage, env, request, u),
      ...(options.waitUntil ? { waitUntil: options.waitUntil } : {}),
    });
    if (serving) return serving;
  }

  // The certificate issuance service (docs/architecture-v2/issuance-service.md).
  if (path.startsWith("/api/certificates/")) {
    const issued = await tryIssuanceRoute(request, env, {
      usernames: storage.usernames,
      grants: storage.deviceCapabilityGrants,
      // A direct-capable copy of an app in a cluster holds the name's certificate ahead of the crown.
      directCluster: (label, server, now) => mayHoldClusterDirectName(directAccessDeps(env, storage), label, server, now),
      ...(options.waitUntil ? { waitUntil: options.waitUntil } : {}),
    });
    if (issued) return issued;
  }

  // Usage metering (feat/metering) — the relay reports per-account egress
  // deltas and reads quota status. Shared-secret authed (x-usage-secret),
  // internal infra, not a user signature.
  if (method === "POST" && ROUTE_RE.USAGE_REPORT.test(path)) {
    return finishPlain(
      await handleUsageReport(
        { meter: new D1MeterStorage(env.DB), tiers: storage.tiers, rights: new D1RightsPolicyStorage(env.DB), orgEgressBytes: orgEgressBytesFor(storage.orgs, paymentsConfigFromEnv(env.PAYMENTS_CONFIG), new D1RightsPolicyStorage(env.DB)) },
        request.headers.get("x-usage-secret"),
        env.USAGE_REPORT_SECRET,
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.USAGE_STATUS.test(path)) {
    return finishPlain(
      await handleUsageStatus(
        { meter: new D1MeterStorage(env.DB), tiers: storage.tiers, rights: new D1RightsPolicyStorage(env.DB), orgEgressBytes: orgEgressBytesFor(storage.orgs, paymentsConfigFromEnv(env.PAYMENTS_CONFIG), new D1RightsPolicyStorage(env.DB)) },
        request.headers.get("x-usage-secret"),
        env.USAGE_REPORT_SECRET,
        url.searchParams.get("username"),
      ),
    );
  }
  // Per-user allowance read — the #6 dashboard + #7 alert data source. Account
  // metadata gated like /pods by the account's read token
  // (docs/account-read-token.md); the edge rate-limits it ("user-allowance").
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_ALLOWANCE))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleUserAllowance(
        { meter: new D1MeterStorage(env.DB), tiers: storage.tiers, rights: new D1RightsPolicyStorage(env.DB) },
        decodeURIComponent(m[1]!),
      ),
    );
  }

  // The account's feature rights (featureRightsIssuer.ts), hybrid-signed by the CA, for the token's signer only.
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_FEATURE_RIGHTS))) {
    const u = decodeURIComponent(m[1]!);
    const check = await requireAccountRead(accountReadTokenDeps(storage, env), u, request.headers.get("authorization"));
    if (!check.ok) return finish(check.response);
    return finishRead(
      await handlePersonalFeatureRights(
        { ca: caHybridFromEnv(env, workerCaKeysPq()), rights: new D1RightsPolicyStorage(env.DB), tiers: storage.tiers, usernames: storage.usernames },
        u,
        rightsAudienceOf(check.sub),
      ),
    );
  }

  // The account's plan, CA-signed, for its boxes (docs/service-access-gating.md
  // "Separate lists per server (Pro)"): gated like /pods by the read token.
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_PLAN_ATTESTATION))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handlePlanAttestation({ ca, tiers: storage.tiers, usernames: storage.usernames }, decodeURIComponent(m[1]!)),
    );
  }

  if (method === "POST" && ROUTE_RE.USERNAME_CLAIM.test(path)) {
    return finish(
      await handleUsernameClaim(
        { storage: storage.usernames, offers: storage.usernameOffers, orgs: storage.orgs },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.ACCOUNT_BOOTSTRAP.test(path)) {
    return finish(
      await handleAccountBootstrap(
        {
          provisioning: storage.accountProvisioning,
          usernames: storage.usernames,
          offers: storage.usernameOffers,
          orgs: storage.orgs,
          authState: authStateDeps(storage, env),
        },
        await readJson(request),
      ),
    );
  }
  // MUST precede USERNAME_LOOKUP (`/api/username/:u`) — "suggest" would otherwise
  // be read as a username lookup. Hands ONE random handle for sign-up, popped from
  // the pre-validated queue + escalating per-device throttle.
  if (method === "GET" && ROUTE_RE.NAME_DIBS_WINDOW.test(path)) {
    return finish(handleNameDibsWindow({ window: parseDibsWindow(env.DIBS_WINDOW_START, env.DIBS_WINDOW_END) }));
  }
  if (method === "POST" && (ROUTE_RE.NAME_DIBS_INITIATE.test(path) || ROUTE_RE.NAME_DIBS_VERIFY.test(path))) {
    const dibsDeps = {
      usernames: storage.usernames,
      claims: storage.nameDibsClaims,
      window: parseDibsWindow(env.DIBS_WINDOW_START, env.DIBS_WINDOW_END),
      fetch: (url: string, init?: Parameters<DibsFetch>[1]) => fetch(url, init),
    };
    const body = await readJson(request);
    return finish(
      ROUTE_RE.NAME_DIBS_INITIATE.test(path)
        ? await handleNameDibsInitiate(dibsDeps, body)
        : await handleNameDibsVerify(dibsDeps, body),
    );
  }
  if (method === "POST" && (ROUTE_RE.NAME_CHANGE.test(path) || ROUTE_RE.NAME_CHANGE_QUOTE.test(path))) {
    const nameChangeDeps = {
      usernames: storage.usernames,
      nameChanges: storage.nameChanges,
      vouchers: new D1VoucherStorage(env.DB),
      claims: storage.nameDibsClaims,
      servers: storage.servers,
      offers: storage.usernameOffers,
      aliases: storage.usernameAliases,
      names: storage.names,
      // Blind $1 vouchers pay too, through the redeem route's nullifier store (nameChange.ts header).
      blind: {
        keys: voucherSigningKeysFromEnv(env.VOUCHER_SIGNING_KEYS),
        config: paymentsConfigFromEnv(env.PAYMENTS_CONFIG),
        store: new D1BlindVoucherStorage(env.DB),
      },
      // A retried rename's stored reply (its payment commits in the rename's batch).
      spendOps: new D1VoucherSpendTxnStorage(env.DB),
      grants: storage.deviceCapabilityGrants,
      // A 0.5 account renames with a `com.account-rename` command by one of its credentials (Q01 P14).
      authState: authStateDeps(storage, env),
      auditEvents: storage.auditEvents,
      window: parseDibsWindow(env.DIBS_WINDOW_START, env.DIBS_WINDOW_END),
      fetch: (url: string, init?: Parameters<DibsFetch>[1]) => fetch(url, init),
      ...(env.SERVICES_APEX ? { apex: env.SERVICES_APEX } : {}),
      // voi.ci/<old> goes dark with the rename: its index leaves R2 and files.voi.ci; the renaming device publishes
      // the page again under the new name.
      afterRename: async (oldUsername: string) => {
        if (!env.VOICI) return;
        await env.VOICI.delete(voiciIndexKey(oldUsername));
        await purgeVoiciFiles(env, [voiciIndexKey(oldUsername)]);
      },
    };
    const body = await readJson(request);
    return finish(
      ROUTE_RE.NAME_CHANGE.test(path)
        ? await handleNameChange(nameChangeDeps, body)
        : await handleNameChangeQuote(nameChangeDeps, body),
    );
  }
  // After a rename: the account's other devices and its servers learn the new name, each signed with its own key for
  // the old name (accountRenamed.ts). Anyone else gets the unknown-name answer.
  if (method === "GET" && ROUTE_RE.ACCOUNT_RENAMED.test(path)) {
    const old = decodeURIComponent(path.match(ROUTE_RE.ACCOUNT_RENAMED)![1]!);
    return finish(
      await handleAccountRenamed(
        { usernames: storage.usernames, nameChanges: storage.nameChanges, identities: storage.deviceIdentities },
        old,
        directoryAuthorization(request, old, path),
        path,
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.SERVER_RENAME.test(path)) {
    const host = decodeURIComponent(path.match(ROUTE_RE.SERVER_RENAME)![1]!);
    return finish(
      await handleServerRename(
        {
          usernames: storage.usernames,
          nameChanges: storage.nameChanges,
          servers: storage.servers,
          ...(env.SERVICES_APEX ? { apex: env.SERVICES_APEX } : {}),
        },
        host,
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.USERNAME_SUGGEST.test(path)) {
    return finish(
      await handleSuggestUsername(
        {
          queue: storage.suggestionQueue,
          usernames: storage.usernames,
          names: storage.names,
          throttle: storage.suggestThrottle,
          offers: storage.usernameOffers,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.USERS_CHECK.test(path)) {
    return finish(
      await handleUsersCheck(
        {
          storage: storage.usernames,
          ca,
          caGate,
          // Plan A — when demo-user storage is wired, /users/check
          // embeds a `demoServer` block for matched usernames. The
          // storage call is cheap (PK lookup) so we don't gate it
          // behind HCLOUD_TOKEN presence.
          demoUsers: storage.demoUsers,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.USERNAME_LOOKUP))) {
    if (m[1] === "claim") return null;
    return finish(await handleUsernameLookup(storage.usernames, decodeURIComponent(m[1]!)));
  }

  if (method === "POST" && ROUTE_RE.AUTH_CODE_ISSUE.test(path)) {
    return finish(
      await handleAuthCodeIssue(
        {
          storage: storage.authCodes,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          apex: env.SERVICES_APEX,
          // The zone's root wildcard answers the new box's name; this only
          // clears the account's legacy records, which would stop it.
          ...(() => {
            const dns = accountDnsDepsOf(env);
            return dns ? { dns } : {};
          })(),
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.AUTH_CODE_REVOKE))) {
    return finish(
      await handleAuthCodeRevoke(
        { storage: storage.authCodes, usernames: storage.usernames },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.AUTH_CODE_LOOKUP))) {
    if (m[1] === "issue") return null;
    return finish(
      await handleAuthCodeLookup(
        { storage: storage.authCodes, usernames: storage.usernames },
        decodeURIComponent(m[1]!),
      ),
    );
  }

  // Build-ticket flow removed (QR-pipe is the only path). The phone
  // posts the signed blob directly to a per-session DO and the
  // desktop reads from it; .com no longer stores the blob at rest.

  if (method === "POST" && ROUTE_RE.SERVER_REGISTER.test(path)) {
    // Registration publishes no DNS (the zone's root wildcard answers the
    // box's names, docs/wildcard-dns.md); it only clears the account's legacy
    // records through the direct Cloudflare client.
    const dns = accountDnsDepsOf(env);
    const srForwarder = buildOptionalPushForwarder(env);
    return finish(
      await handleServerRegister(
        {
          authCodes: storage.authCodes,
          servers: storage.servers,
          boxClaims: storage.boxClaims,
          usernames: storage.usernames,
          routing: storage.routing,
          dns,
          // N0d-2: nudge the device family on a new registration.
          pushTokens: storage.pushTokens,
          installPolicyFanout: storage.installPolicyFanout,
          // Activity feed: record `server-created` on first registration.
          auditEvents: storage.auditEvents,
          ...(srForwarder ? { forwardToProviders: srForwarder } : {}),
          apex: env.SERVICES_APEX,
        },
        await readJson(request),
      ),
    );
  }
  // Enterprise orgs (docs/enterprise-accounts.md): every object verified against the org's chain.
  if (path.startsWith("/api/orgs")) {
    const od = { orgs: storage.orgs, usernames: storage.usernames, payments: paymentsConfigFromEnv(env.PAYMENTS_CONFIG), rights: new D1RightsPolicyStorage(env.DB) };
    const osd = { ...od, servers: storage.servers, authCodes: storage.authCodes, ...(env.SERVICES_APEX ? { apex: env.SERVICES_APEX } : {}) };
    if (method === "POST" && ROUTE_RE.ORGS.test(path)) return finish(await handleOrgCreate(od, await readJson(request)));
    if ((m = path.match(ROUTE_RE.ORG_CEREMONY_APPROVE)) && method === "POST") {
      return finish(await handleOrgCeremonyApprove(od, m[1]!, m[2]!, await readJson(request)));
    }
    if ((m = path.match(ROUTE_RE.ORG_INVITE))) {
      if (m[3] === "accept" && method === "POST") return finish(await handleOrgInviteAccept(od, m[1]!, m[2]!, await readJson(request)));
      if (m[3] === "withdraw" && method === "POST") return finish(await handleOrgInviteWithdraw(od, m[1]!, m[2]!, await readJson(request)));
      if (!m[3] && method === "GET") {
        const proof = { issuedAt: request.headers.get("x-flagship-issued-at"), signature: request.headers.get("x-flagship-signature") };
        return finish(await handleOrgInviteGet(od, m[1]!, m[2]!, proof));
      }
    }
    if ((m = path.match(ROUTE_RE.ORG_SUB))) {
      const [, orgId, sub] = m as unknown as [string, string, string];
      // Org read tokens (orgReadToken.ts): minted by a seat key or an org server's STK.
      const rtd = { ...osd, secret: env.ACCOUNT_READ_TOKEN_SECRET, nonces: new D1NonceStore(env.DB), views: new Map() };
      if (sub === "read-token" && method === "POST") return finish(await handleMintOrgReadToken(rtd, orgId, await readJson(request)));
      // The Business plan (orgPlan.ts) is public by design; every other org read takes a token
      // (docs/account-read-token.md "Org routes"), the sealed wallet and the boxes' plan attestation included.
      if (method === "GET" && sub === "plan") return finish(await handleOrgPlanGet(od, orgId));
      if (method === "GET") {
        const scope = orgReadScope(sub);
        const check = await requireOrgRead(rtd, orgId, request.headers.get("authorization"), scope);
        if (!check.ok) return finish(check.response);
        if (sub === "voucher-wallet") return finishRead(await handleOrgWalletGet({ ...od, wallets: new D1BlindVoucherStorage(env.DB) }, orgId));
        if (sub === "plan-attestation") return finishRead(await handleOrgPlanAttestation({ ...od, ca }, orgId));
        if (sub === "feature-rights") {
          return finishRead(
            await handleOrgFeatureRights(
              { ca: caHybridFromEnv(env, workerCaKeysPq()), rights: new D1RightsPolicyStorage(env.DB), orgs: storage.orgs, payments: paymentsConfigFromEnv(env.PAYMENTS_CONFIG) },
              orgId,
              rightsAudienceOf(check.claims.sub),
            ),
          );
        }
        if (sub === "authority") return finishRead(await handleOrgAuthorityGet(rtd, orgId));
        if (sub === "seats") return finishRead(await handleOrgSeatsGet(rtd, orgId));
        if (sub === "ceremonies") return finishRead(await handleOrgCeremonies(rtd, orgId));
        if (sub === "log") return finishRead(await handleOrgLog(rtd, orgId, Number(url.searchParams.get("after") ?? "0")));
        if (sub === "export") return finishRead(await handleOrgExport(rtd, orgId));
        if (sub === "servers") return finishRead(await handleOrgServersList({ ...osd, views: rtd.views }, orgId));
        if (sub === "keys") return finishRead(await handleOrgKeysGet({ ...osd, views: rtd.views }, orgId));
        if (sub === "directory") return finishRead(await handleOrgDirectoryGet(rtd, orgId));
        if (sub === "directory/slices") return finishRead(await handleOrgDirectorySlicesGet(rtd, orgId));
        if (sub === "connectors") return finishRead(await handleOrgConnectorsGet(rtd, orgId));
        if (sub === "proposals") return finishRead(await handleOrgProposalsGet(rtd, orgId));
      }
      if (sub === "voucher-wallet" && method === "PUT") {
        return finish(await handleOrgWalletPut({ ...od, wallets: new D1BlindVoucherStorage(env.DB) }, orgId, await request.text()));
      }
      if (method === "POST") {
        const body = await readJson(request);
        if (sub === "authority") return finish(await handleOrgAuthorityAppend(od, orgId, body));
        if (sub === "invites") return finish(await handleOrgInviteCreate(od, orgId, body));
        if (sub === "seats") return finish(await handleOrgSeatGrant(od, orgId, body));
        if (sub === "revokes") return finish(await handleOrgRevoke(od, orgId, body));
        if (sub === "freezes") return finish(await handleOrgFreeze(od, orgId, body));
        if (sub === "overturns") return finish(await handleOrgOverturn(od, orgId, body));
        if (sub === "vetoes") return finish(await handleOrgVeto(od, orgId, body));
        if (sub === "ceremonies") return finish(await handleOrgCeremonyOpen(od, orgId, body));
        if (sub === "servers/code") return finish(await handleOrgServerCode(osd, orgId, body));
        if (sub === "servers/register") return finish(await handleOrgServerRegister(osd, orgId, body));
        if (sub === "seat-kems") return finish(await handleOrgSeatKem(osd, orgId, body));
        if (sub === "box-kems") return finish(await handleOrgBoxKem(osd, orgId, body));
        if (sub === "box-log-heads") return finish(await handleOrgBoxLogHead(osd, orgId, body));
        if (sub === "keys") return finish(await handleOrgKeyRingPost(osd, orgId, body));
        if (sub === "directory") return finish(await handleOrgDirectoryPut(od, orgId, body));
        if (sub === "directory/slices") return finish(await handleOrgDirectorySlicePut(od, orgId, body));
        if (sub === "connectors") return finish(await handleOrgConnectorPut(od, orgId, body));
        if (sub === "proposals") return finish(await handleOrgProposalPost(od, orgId, body));
        if (sub === "proposals/decisions") return finish(await handleOrgProposalDecision(od, orgId, body));
      }
    }
  }
  // Retail box claims (docs/retail-box-setup.md §4 step 8, §15.1): the admin device's box-key
  // pre-registration, and the blind mailbox of a remote claim by setup code.
  if (method === "POST" && ROUTE_RE.BOX_CLAIM_KEY.test(path)) {
    return finish(
      await handleBoxClaimKey(
        { boxClaims: storage.boxClaims, authCodes: storage.authCodes, usernames: storage.usernames, grants: storage.deviceCapabilityGrants },
        await readJson(request),
      ),
    );
  }
  if ((m = path.match(ROUTE_RE.BOX_CLAIM_MAILBOX))) {
    if (method === "POST") return finish(await handleBoxClaimMailboxPost({ boxClaims: storage.boxClaims }, m[1]!, m[2]!, await readJson(request)));
    if (method === "GET") return finish(await handleBoxClaimMailboxRead({ boxClaims: storage.boxClaims }, m[1]!, m[2]!, url.searchParams.get("after")));
  }
  if (method === "POST" && ROUTE_RE.SERVER_RELEASE.test(path)) {
    // Owner-signed "cancel the server / free the name". Releases the RCK
    // routing record + any active auth-codes + the server record so a
    // failed install's name can be re-claimed. Auth = the IRK signature
    // verified against the username's registered key.
    return finish(
      await handleServerReleaseName(
        {
          usernames: storage.usernames,
          routing: storage.routing,
          authCodes: storage.authCodes,
          servers: storage.servers,
          luksKeys: storage.luksKeys,
          serverHealth: storage.serverHealth,
          acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery,
          grants: storage.deviceCapabilityGrants,
          apex: env.SERVICES_APEX,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.SERVER_LOOKUP))) {
    return finish(
      await handleServerLookup(
        { authCodes: storage.authCodes, servers: storage.servers },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_REVOKE_BY_SELF))) {
    return finishPlain(
      await handleServerRevokeBySelf(
        { servers: storage.servers, acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery, },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.SERVER_REGISTRY_REVOKE.test(path)) {
    // P13 — IRK-signed user-initiated server revocation. Marks the
    // server record revoked, tears down every active boot-unlock
    // lease (the "brick on next boot" effect), and appends a
    // `server-revoked` audit row.
    // DNS cleanup on revoke: delete the box's per-box A/AAAA records so
    // the zone doesn't accumulate orphans (a leak that already exhausted
    // the 200-record cap + broke cert issuance). Prefer the direct
    // CloudflareDnsClient (it has deleteByName); the broker has no delete
    // RPC. Omitted when the token isn't configured (the handler skips
    // cleanup but still revokes).
    const revokeDns =
      env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
        ? new CloudflareDnsClient({
            apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
            zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
          })
        : undefined;
    return finish(
      await handleRevokeServer(
        {
          usernames: storage.usernames,
          servers: storage.servers,
          auditEvents: storage.auditEvents,
          autoUnlockLeases: storage.autoUnlockLeases,
          boxSealedLeases: storage.boxSealedLeases,
          acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery,
          // Device-authorized revocation: a 2nd device holding a
          // `revoke-others`/`admin` DeviceCapabilityGrant may revoke a server
          // by passing `signerPubHex`. Same grant storage the device-grant
          // mint/list/revoke handlers use, so a revoked grant stops working
          // here immediately. Absent `signerPubHex` → owner-IRK path.
          grants: {
            storage: storage.deviceCapabilityGrants,
            identities: storage.deviceIdentities,
            usernames: storage.usernames,
          },
          ...(revokeDns ? { dns: revokeDns } : {}),
          ...(revokeDns && relayAddressOf(env)
            ? { accountDns: { client: revokeDns, ...relayAddressOf(env)! } }
            : {}),
        },
        await readJson(request),
      ),
    );
  }

  if (method === "POST" && ROUTE_RE.SERVER_REGISTRY_UNREVOKE.test(path)) {
    // Owner-signed undo of a lost/stolen/decommissioned revoke. Nothing to put
    // back in DNS (the root wildcard answers the box's names).
    return finish(
      await handleUnrevokeServer(
        {
          usernames: storage.usernames,
          servers: storage.servers,
          auditEvents: storage.auditEvents,
          grants: storage.deviceCapabilityGrants,
          ...(() => {
            const dns = accountDnsDepsOf(env);
            return dns ? { dns } : {};
          })(),
        },
        await readJson(request),
      ),
    );
  }

  // POST /api/account/self-delete — last-device account-death bundle-ingest.
  // Verifies the owner-IRK account-self-delete (+ enforces last-device: zero
  // active device grants), hard-deletes the username row (the name frees
  // immediately) and tears down every owned server. An optional bundled
  // servers-self-delete content-wipe order is accepted ONLY atomically with a
  // valid account-self-delete (§5 invariant) — a bad/absent companion or a
  // non-last-device caller rejects the WHOLE bundle.
  if (method === "POST" && ROUTE_RE.ACCOUNT_SELF_DELETE.test(path)) {
    const delDns =
      env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
        ? new CloudflareDnsClient({
            apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
            zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
          })
        : undefined;
    return finish(
      await handleAccountDeletionBundle(
        {
          usernames: storage.usernames,
          servers: storage.servers,
          routing: storage.routing,
          authCodes: storage.authCodes,
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          deviceIdentities: storage.deviceIdentities,
          auditEvents: storage.auditEvents,
          autoUnlockLeases: storage.autoUnlockLeases,
          boxSealedLeases: storage.boxSealedLeases,
          luksKeys: storage.luksKeys,
          serverHealth: storage.serverHealth,
          acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery,
          webauthnRecovery: storage.webauthnRecovery,
          recoveryTotp: storage.recoveryTotp,
          pushTokens: storage.pushTokens,
          serverOrders: storage.serverOrders,
          voici: { voiciLinks: storage.voiciLinks, voiciNames: storage.voiciNames },
          voiciPages: { deleteAccount: (u: string) => deleteAccountPagesAndWallet(env, storage, u) }, authStates: new D1AuthStateStorage(env.DB as D1Database), bootUnlockV3: new D1BootUnlockV3Storage(env.DB as D1Database), recoveryRecordsV4: new D1RecoveryRecordV4Storage(env.DB as D1Database),
          // §5 box-side delivery (Q01 P29): the `server.self-delete` command goes into the box command lane, which
          // outlives the account; every server reads and verifies it.
          depositSelfDelete: async (username: string, command: unknown) => {
            const lane = boxCommandLaneDeps(storage, env);
            const accountId = await new D1AuthStateStorage(env.DB as D1Database).accountIdFor(username);
            if (!accountId || (command as { accountId?: unknown }).accountId !== accountId) return { ok: false as const, code: "wrong-account" };
            const r = await handlePostBoxCommand(lane, accountId, { command });
            const code = (r.body as { code?: string }).code;
            return r.status === 200 ? { ok: true as const } : { ok: false as const, code: code ?? `HTTP ${r.status}` };
          },
          ...(delDns ? { dns: delDns } : {}),
        },
        await readJson(request),
      ),
    );
  }
  // POST /api/admin/username/:u/reclaim[?dryRun=1] — admin-gated reclaim of a
  // ≥90-day-inactive name (same teardown as account-self-delete). Never bulk.
  if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_USERNAME_RECLAIM))) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    const reclaimDns =
      env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
        ? new CloudflareDnsClient({
            apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
            zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
          })
        : undefined;
    const dryRun =
      url.searchParams.get("dryRun") === "1" ||
      url.searchParams.get("dryRun") === "true";
    return finish(
      await handleAdminUsernameReclaim(
        {
          usernames: storage.usernames,
          servers: storage.servers,
          routing: storage.routing,
          authCodes: storage.authCodes,
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          deviceIdentities: storage.deviceIdentities,
          auditEvents: storage.auditEvents,
          autoUnlockLeases: storage.autoUnlockLeases,
          boxSealedLeases: storage.boxSealedLeases,
          luksKeys: storage.luksKeys,
          serverHealth: storage.serverHealth,
          acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery,
          webauthnRecovery: storage.webauthnRecovery,
          recoveryTotp: storage.recoveryTotp,
          pushTokens: storage.pushTokens,
          serverOrders: storage.serverOrders,
          // The name is claimable again later: the account's voi.ci links, page, mailbox and state go first.
          voici: { voiciLinks: storage.voiciLinks, voiciNames: storage.voiciNames },
          voiciPages: { deleteAccount: (u: string) => deleteAccountPagesAndWallet(env, storage, u) }, authStates: new D1AuthStateStorage(env.DB as D1Database), recoveryRecordsV4: new D1RecoveryRecordV4Storage(env.DB as D1Database),
          ...(reclaimDns ? { dns: reclaimDns } : {}),
        },
        decodeURIComponent(m[1]!),
        { dryRun },
      ),
    );
  }

  if (method === "GET" && (m = path.match(ROUTE_RE.PUBKEY_CERT))) {
    return finish(
      await handleUserPubKeyCert(
        { ca, usernames: storage.usernames, caGate },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // An admin device has `.com` attest its per-share admin key and seals it into
  // a share acceptance, so the shared server can check that an admin device
  // accepted without learning any key `.com` serves by name, and `.com` never
  // learns the share (docs/share-a-server.md §5.1, AT-LNK-10).
  if (method === "GET" && ROUTE_RE.LEGACY_ACCOUNT_KEY_ATTESTATION.test(path)) {
    return finish(appUpdateRequired(410, "shareAccept"));
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SHARE_KEY_ATTESTATION))) {
    return finish(
      await handleShareKeyAttestation(
        { ca, usernames: storage.usernames, caGate, grants: storage.deviceCapabilityGrants },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  // The CA's signed "now" for one caller's nonce: a box's authenticated clock (N07).
  if (method === "GET" && ROUTE_RE.AUTH_TIME.test(path)) {
    return finish(await handleAuthTime({ ca, caGate, caHybrid: caHybridFromEnv(env, workerCaKeysPq()) }, url.searchParams.get("nonce")));
  }
  if (method === "GET" && ROUTE_RE.CA_CERT.test(path)) {
    return finish(handleCaCert({ ca, usernames: storage.usernames }));
  }
  // Clients fetch this and verify, against their OWN baked pin + clock,
  // that the served CA key is maintainer-authorized (the basis for the
  // app trust gate + the box relay blessing). Safe even if `.com` is the
  // suspected party — a rogue `.com` cannot forge a chain hashing to the
  // baked pin.
  if (method === "POST" && ROUTE_RE.SIGNED_TIME.test(path)) {
    return finishPlain(handleSignedTime({ ca, caHybrid: caHybridFromEnv(env, workerCaKeysPq()) }, await readJson(request)));
  }
  if (method === "GET" && ROUTE_RE.MAINTAINER_BLESSING.test(path)) {
    return finish(
      handleMaintainerBlessing({
        ca,
        material: caTrustChainPublicMaterial(),
        caTrustChain: caGate.caTrustChain,
      }),
    );
  }
  // The `.services` hub asks `.com` to bless its self-generated key. `.com`
  // signs a short-lived (~26h) ServiceBlessing with the live hot CA key; a
  // box verifies it through the maintainer chain before relaying. Only the
  // hub holding SERVICES_CONTROL_SECRET may ask, and only for the services
  // apex — so an operator evicts a rogue Fly by rotating that secret (its
  // blessing lapses within a day).
  if (method === "POST" && ROUTE_RE.HUB_BLESSING.test(path)) {
    return finish(
      handleHubBlessing(
        {
          ca,
          ...(env.SERVICES_CONTROL_SECRET ? { sharedSecret: env.SERVICES_CONTROL_SECRET } : {}),
          allowedHubHosts: [env.SERVICES_APEX ?? "flagship.services"],
        },
        await readJson(request),
        bearer(request.headers.get("authorization")),
      ),
    );
  }
  // Owner-signed, per-cert TrustException sync. `.com` is an untrusted
  // carrier: the envelope is device-key-signed + cert-hash-scoped, so it
  // can drop or replay but not forge it. The consuming box re-verifies
  // against its IRK-anchored device set.
  if (method === "POST" && (m = path.match(ROUTE_RE.TRUST_EXCEPTIONS))) {
    return finish(
      await handleStoreTrustException(
        {
          storage: storage.trustExceptions,
          // IRK-anchored roster: the account IRK (registered at claim, the
          // `registeredIrkPubHex` from the wrapped-UMK path) is the single
          // anchor — every one of the user's devices signs a TrustException
          // with the shared account IRK, so the roster is exactly that key.
          // Wiring it here rejects a granter outside the roster AT STORE TIME,
          // closing the directory's spam-surface fail-open (previously `.com`
          // stored any self-consistent envelope). The consuming box re-checks.
          resolveDeviceRoster: async (u) => {
            const rec = await storage.usernames.get(u);
            return rec?.irkPubHex ? [rec.irkPubHex] : null;
          },
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.TRUST_EXCEPTIONS))) {
    return finish(
      await handleListTrustExceptions(
        { storage: storage.trustExceptions },
        decodeURIComponent(m[1]!),
      ),
    );
  }

  // Service-access capability invites (docs/service-access-gating.md). create +
  // revoke are author-IRK-signed + gated on the registered IRK; redeem is
  // friend-AID-signed + account-agnostic. `.com` stores ciphertext + the
  // secretHash only; the box does the authoritative allow-list write at redeem.
  if (method === "POST" && ROUTE_RE.SERVICE_INVITE_REDEEM.test(path)) {
    return finish(
      await handleRedeemServiceInvite(
        { invites: storage.serviceInvites, usernames: storage.usernames },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SERVICE_INVITE_REVOKE))) {
    return finish(
      await handleRevokeServiceInvite(
        {
          invites: storage.serviceInvites,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          identities: storage.deviceIdentities,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SERVICE_INVITES))) {
    const forwarder = buildOptionalPushForwarder(env);
    return finish(
      await handleCreateServiceInvite(
        {
          invites: storage.serviceInvites,
          usernames: storage.usernames,
          servers: storage.servers,
          grants: storage.deviceCapabilityGrants,
          identities: storage.deviceIdentities,
          auditEvents: storage.auditEvents,
          ...(forwarder
            ? {
                notifyAdmins: buildNotifyAdminDevices({
                  usernames: storage.usernames,
                  grants: storage.deviceCapabilityGrants,
                  pushTokens: storage.pushTokens,
                  forward: forwarder,
                  apex: env.CONTROL_APEX,
                }),
              }
            : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  // revoked-since (GET) — the box revocation poller; owner-signed. Checked
  // BEFORE the base list path (it's a longer sub-path of the same prefix).
  if (method === "GET" && (m = path.match(ROUTE_RE.SERVICE_INVITE_REVOKED_SINCE))) {
    return finish(
      await handleRevokedSinceServiceInvites(
        { invites: storage.serviceInvites, usernames: storage.usernames, servers: storage.servers },
        decodeURIComponent(m[1]!),
        {
          authorAID: url.searchParams.get("authorAID"),
          scope: url.searchParams.get("scope"),
          cursor: url.searchParams.get("cursor"),
          issuedAt: url.searchParams.get("issuedAt"),
          sig: url.searchParams.get("sig"),
          serverDomain: url.searchParams.get("serverDomain"),
        },
      ),
    );
  }
  // create fetch (GET) — the author's box re-fetches the OWNER's signed create by
  // inviteId to verify it at manual-finalize (box-as-authority, any-device). Box
  // STK-signed; checked BEFORE the base list path (a longer sub-path of the same
  // prefix). The `[^/]+` inviteId segment can't collide with `revoke` /
  // `revoked-since` (those are exact sub-paths already matched above).
  if (method === "GET" && (m = path.match(ROUTE_RE.SERVICE_INVITE_CREATE_FETCH))) {
    return finish(
      await handleFetchServiceInviteCreate(
        { invites: storage.serviceInvites, usernames: storage.usernames, servers: storage.servers },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        {
          serverDomain: url.searchParams.get("serverDomain"),
          issuedAt: url.searchParams.get("issuedAt"),
          sig: url.searchParams.get("sig"),
        },
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.SERVICE_INVITES))) {
    return finish(
      await handleListServiceInvites(
        { invites: storage.serviceInvites, usernames: storage.usernames },
        decodeURIComponent(m[1]!),
        {
          authorAID: url.searchParams.get("authorAID"),
          scope: url.searchParams.get("scope"),
          cursor: url.searchParams.get("cursor"),
          issuedAt: url.searchParams.get("issuedAt"),
          sig: url.searchParams.get("sig"),
        },
      ),
    );
  }

  // Share this server (docs/share-a-server.md §6.2): the owner signs with the
  // sensitive key; the other account holds only the link token and its
  // per-share key. `.com` keeps an opaque id, a token hash and ciphertext.
  {
    const shareDeps = {
      shares: storage.serverShares,
      usernames: storage.usernames,
      servers: storage.servers,
      grants: storage.deviceCapabilityGrants,
      tiers: storage.tiers,
      rights: new D1RightsPolicyStorage(env.DB),
    };
    const shareToken = request.headers.get("x-flagship-share-token");
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARES))) {
      return finish(await handleCreateServerShare(shareDeps, decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARES_LIST))) {
      return finish(await handleListServerShares(shareDeps, decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARE_REVOKE))) {
      return finish(await handleRevokeServerShare(shareDeps, decodeURIComponent(m[1]!), m[2]!, await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARE_UNLOCK))) {
      return finish(await handleServerShareUnlock(shareDeps, decodeURIComponent(m[1]!), m[2]!, await readJson(request)));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.SERVER_SHARE))) {
      return finish(await handleGetServerShare(shareDeps, m[1]!, shareToken));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARE_ACCEPT))) {
      return finish(await handleAcceptServerShare(shareDeps, m[1]!, shareToken, await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARE_LEAVE))) {
      return finish(await handleLeaveServerShare(shareDeps, m[1]!, shareToken, await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SHARE_PUSH))) {
      return finish(await handleServerSharePush(shareDeps, m[1]!, shareToken, await readJson(request)));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.SERVER_SHARE_ENDS))) {
      const since = Number(url.searchParams.get("since") ?? "0");
      return finish(await handleServerShareEnds(shareDeps, decodeURIComponent(m[1]!), since));
    }
    if (method === "POST" && ROUTE_RE.SHARE_INBOX.test(path)) {
      return finish(await handleShareInbox(shareDeps, await readJson(request)));
    }
  }

  if (method === "POST" && ROUTE_RE.RCK_REGISTER.test(path)) {
    return finish(
      await handleRegisterRck(
        {
          routing: storage.routing,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          apex: env.SERVICES_APEX,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.RCK_SET_TARGET.test(path)) {
    return finish(
      await handleSetRoutingTarget(
        { routing: storage.routing, usernames: storage.usernames },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.ROUTING_LOOKUP.test(path)) {
    const host = url.searchParams.get("host");
    if (!host) return jsonResponse({ error: "host query param required" }, 400);
    return finish(
      await handleRoutingLookup(
        { routing: storage.routing, usernames: storage.usernames },
        host,
      ),
    );
  }

  if (method === "POST" && (ROUTE_RE.DNS01_PUBLISH.test(path) || ROUTE_RE.DNS01_DELETE.test(path))) {
    // No device writes a challenge record any more: the issuance service publishes only the records of the orders it
    // created (plan H1). A box that may write `_acme-challenge.<user>` could get the bare `<user>` name, the phone's.
    return jsonResponse(
      { error: "Certificates are issued by Flagship now. Update this server.", code: "dns01-retired" },
      410,
    );
  }

  if (method === "POST" && (m = path.match(ROUTE_RE.LUKS_SEALED))) {
    return finishPlain(
      await handlePutSealedLuksKey(
        {
          servers: storage.servers,
          usernames: storage.usernames,
          luksKeys: storage.luksKeys,
          authStates: new D1AuthStateStorage(env.DB as D1Database),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.LUKS_SEALED))) {
    return finish(
      await handleGetSealedLuksKey(
        {
          servers: storage.servers,
          luksKeys: storage.luksKeys,
          readTokens: accountReadTokenDeps(storage, env),
        },
        decodeURIComponent(m[1]!),
        request.headers.get("authorization"),
      ),
    );
  }
  if ((method === "PUT" || method === "GET") && (m = path.match(ROUTE_RE.BOOT_KEY))) {
    const bootKeyDeps = { servers: storage.servers, serverBootKeys: storage.serverBootKeys, pqTrust: storage.pqTrust };
    const host = decodeURIComponent(m[1]!);
    return finishPlain(
      method === "PUT"
        ? await handlePutBootKey(bootKeyDeps, host, await readJson(request))
        : await handleGetBootKey(bootKeyDeps, host),
    );
  }
  {
    const accountPqDeps = () => ({
      usernames: storage.usernames,
      identities: storage.deviceIdentities,
      grants: storage.deviceCapabilityGrants,
      servers: storage.servers,
      pqTrust: storage.pqTrust,
      recovery: storage.webauthnRecovery,
      nameChanges: storage.nameChanges,
    });
    if (method === "POST" && (m = path.match(ROUTE_RE.ASSURANCE_POLICY))) {
      return finishPlain(await handlePostAssurancePolicyChange(accountPqDeps(), decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.ASSURANCE_POLICY_SCOPE))) {
      const username = decodeURIComponent(m[1]!).toLowerCase();
      const refused = await gateAccountRead(storage, env, request, username);
      if (refused) return refused;
      return finishPlain(await handleGetAssurancePolicy(accountPqDeps(), username, m[2]!, decodeURIComponent(m[3]!)));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.ASSURANCE_POLICY_CARRIES))) {
      const username = decodeURIComponent(m[1]!).toLowerCase();
      const refused = await gateAccountRead(storage, env, request, username);
      if (refused) return refused;
      return finishPlain(await handleGetAssurancePolicyCarries(accountPqDeps(), username));
    }
  }
  if ((method === "PUT" || method === "GET") && (m = path.match(ROUTE_RE.PQ_KEY_BINDING))) {
    const deps = { servers: storage.servers, pqTrust: storage.pqTrust };
    const host = decodeURIComponent(m[1]!);
    return finishPlain(
      method === "PUT" ? await handlePutPqKeyBinding(deps, host, await readJson(request)) : await handleGetPqKeyBinding(deps, host),
    );
  }
  if ((method === "PUT" || method === "GET") && (m = path.match(ROUTE_RE.BOX_KEM))) {
    const deps = { servers: storage.servers, pqTrust: storage.pqTrust };
    const host = decodeURIComponent(m[1]!);
    return finishPlain(method === "PUT" ? await handlePutBoxKem(deps, host, await readJson(request)) : await handleGetBoxKem(deps, host));
  }
  // ── Phone-as-unlock-endpoint RELAY (sealed mailbox + box-sealed lease) ──
  {
    const buildSecretMailboxDeps = () => {
      const forwarder = buildOptionalPushForwarder(env);
      return {
        servers: storage.servers,
        usernames: storage.usernames,
        secretMailbox: storage.secretMailbox,
        boxSealedLeases: storage.boxSealedLeases,
        serverBootKeys: storage.serverBootKeys,
        grants: storage.deviceCapabilityGrants,
        readTokens: accountReadTokenDeps(storage, env),
        ...(storage.pqTrust ? { pqTrust: storage.pqTrust } : {}),
        ...(forwarder
          ? { pushUserDevices: buildPushUserDevices(storage.pushTokens, forwarder, env.CONTROL_APEX) }
          : {}),
      };
    };
    if (method === "POST" && (m = path.match(ROUTE_RE.SECRET_REQUEST_POST))) {
      return finishPlain(
        await handlePostSecretRequest(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.SECRET_RESPONSE_GET))) {
      return finishPlain(
        await handleGetSecretResponse(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          url.searchParams.get("nonce"),
        ),
      );
    }
    if (method === "GET" && ROUTE_RE.SECRET_REQUESTS_LIST.test(path)) {
      return finishPlain(
        await handleGetSecretRequests(buildSecretMailboxDeps(), await readJson(request)),
      );
    }
    if (method === "POST" && ROUTE_RE.SECRET_REQUESTS_LIST.test(path)) {
      // Phone mailbox-auth is IRK-signed in the body, so the listing is
      // exposed as POST as well as GET (a GET with a body is awkward for
      // some HTTP clients). Both share the handler.
      return finishPlain(
        await handleGetSecretRequests(buildSecretMailboxDeps(), await readJson(request)),
      );
    }
    if (method === "POST" && ROUTE_RE.SECRET_RESPONSE_POST.test(path)) {
      return finishPlain(
        await handlePostSecretResponse(buildSecretMailboxDeps(), await readJson(request)),
      );
    }
    // Box-sealed lease (v2). List must precede the bare lease-v2 GET; the
    // distinct `/leases-v2` literal makes the order-independence explicit.
    if (method === "GET" && (m = path.match(ROUTE_RE.LEASE_V2_LIST))) {
      return finishPlain(
        await handleListBoxSealedLeases(buildSecretMailboxDeps(), decodeURIComponent(m[1]!)),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.LEASE_V2_DEPOSIT))) {
      return finishPlain(
        await handlePostBoxSealedLease(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.LEASE_V2_DEPOSIT))) {
      // The disk key sealed to the box: only that box may take it (its own
      // STK read token). Boxes fetch leases from the boot worker, so this
      // read has no other caller, and an anonymous one also spent the uses.
      const host = decodeURIComponent(m[1]!).toLowerCase();
      const reg = await storage.servers.get(host);
      const check = await requireAccountRead(
        accountReadTokenDeps(storage, env),
        reg?.username ?? "",
        request.headers.get("authorization"),
        { allow: (sub) => sub === `s:${host}` },
      );
      if (!check.ok) return finish(check.response);
      return finishPlain(await handleReleaseBoxSealedLease(buildSecretMailboxDeps(), host));
    }
    if (method === "DELETE" && (m = path.match(ROUTE_RE.LEASE_V2_REVOKE))) {
      return finishPlain(
        await handleRevokeBoxSealedLease(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          decodeURIComponent(m[2]!),
          await readJson(request),
        ),
      );
    }
    // Peer-backup matchmaker + manifest lane (server-migration Layer 0).
    if (method === "POST" && path.match(ROUTE_RE.PB_REQUEST_PEERS)) {
      return finishPlain(
        await handlePbRequestPeers(
          { servers: storage.servers, daemonStatus: storage.daemonStatus },
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.PB_STK_LOOKUP))) {
      return finishPlain(
        await handlePeerStkLookup({ servers: storage.servers }, decodeURIComponent(m[1]!)),
      );
    }
    if (method === "PUT" && (m = path.match(ROUTE_RE.BACKUP_MANIFEST))) {
      return finishPlain(
        await handlePutBackupManifest(
          { servers: storage.servers, peerBackupManifests: storage.peerBackupManifests },
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.BACKUP_MANIFEST))) {
      return finishPlain(
        await handleGetBackupManifest(
          { peerBackupManifests: storage.peerBackupManifests },
          decodeURIComponent(m[1]!),
        ),
      );
    }
    // Deposit-on-unlock pairing — phone deposit (IRK mailbox-auth) +
    // box consume-once read (public, sealed-for-STK).
    if (method === "POST" && (m = path.match(ROUTE_RE.PAIRING_DEPOSIT))) {
      return finishPlain(
        await handlePostPairingDeposit(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.PAIRING_DEPOSIT))) {
      const host = decodeURIComponent(m[1]!);
      const refused = await gateServerRead(storage, env, request, host);
      if (refused) return refused;
      return finishPlain(await handleConsumePairingDeposit(buildSecretMailboxDeps(), host));
    }
    // Entitlement deposit-on-unlock — phone deposit (IRK mailbox-auth, the
    // PUBLIC IRK-signed entitlement) + box consume-once read.
    if (method === "POST" && (m = path.match(ROUTE_RE.ENTITLEMENT_DEPOSIT))) {
      return finishPlain(
        await handlePostEntitlementDeposit(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.ENTITLEMENT_DEPOSIT))) {
      const host = decodeURIComponent(m[1]!);
      const refused = await gateServerRead(storage, env, request, host);
      if (refused) return refused;
      return finishPlain(await handleConsumeEntitlementDeposit(buildSecretMailboxDeps(), host));
    }
    // Secret-free-recipe SWK delivery — phone deposit (IRK mailbox-auth, the
    // SEALED SWK-delivery carrier) + box consume-once read (sealed-only, public).
    if (method === "POST" && (m = path.match(ROUTE_RE.SWK_DEPOSIT))) {
      return finishPlain(
        await handlePostSwkDeposit(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.SWK_DEPOSIT))) {
      const host = decodeURIComponent(m[1]!);
      const refused = await gateServerRead(storage, env, request, host);
      if (refused) return refused;
      return finishPlain(await handleConsumeSwkDeposit(buildSecretMailboxDeps(), host));
    }
    // Post-boot CGK delivery (Phase 6) — phone deposit (IRK mailbox-auth, the
    // SEALED CGK-delivery carrier) + box consume-once read (sealed-only, public).
    if (method === "POST" && (m = path.match(ROUTE_RE.CGK_DEPOSIT))) {
      return finishPlain(
        await handlePostCgkDeposit(
          buildSecretMailboxDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.CGK_DEPOSIT))) {
      const host = decodeURIComponent(m[1]!);
      const refused = await gateServerRead(storage, env, request, host);
      if (refused) return refused;
      return finishPlain(await handleConsumeCgkDeposit(buildSecretMailboxDeps(), host));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.REKEY_DEPOSIT))) {
      return finishPlain(await handlePostRekeyDeposit(buildSecretMailboxDeps(), decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.REKEY_DEPOSIT))) {
      const host = decodeURIComponent(m[1]!);
      const refused = await gateServerRead(storage, env, request, host);
      if (refused) return refused;
      return finishPlain(await handleConsumeRekeyDeposits(buildSecretMailboxDeps(), host));
    }
    // Graceful server-replacement decommission (docs/server-replacement-graceful-decommission.md): the order is a
    // `server.decommission` command in the box command lane (Q01 P29), which records the eviction; the chain read and
    // the epoch/ack reports here are public and non-destructive.
    const buildDecommissionDeps = () => ({
      servers: storage.servers,
      usernames: storage.usernames,
      serverEvictions: storage.serverEvictions,
    });
    if (method === "POST" && (m = path.match(ROUTE_RE.DECOMMISSION_EPOCH_COMPLETE))) {
      return finishPlain(
        await handlePostEpochComplete(
          buildDecommissionDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.DECOMMISSION_ACK_OLD))) {
      return finishPlain(
        await handlePostAckOld(
          buildDecommissionDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.DECOMMISSION_ACK_NEW))) {
      return finishPlain(
        await handlePostAckNew(buildDecommissionDeps(), decodeURIComponent(m[1]!)),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.EVICTION_CHAIN))) {
      return finishPlain(
        await handleGetEvictionChain(buildDecommissionDeps(), decodeURIComponent(m[1]!)),
      );
    }
    // Server-migration orchestration (docs/server-migration.md). Initiate /
    // confirm-ready / abort are admin-signed + owner mailbox-authed (SENSITIVE);
    // attach / pre-seeded / take-over are the new box's STK-signed phase acks;
    // freeze delegates into the eviction lane after session validation. The
    // GETs are public — everything served is admin-signed or phase state, and
    // both boxes re-verify the order under their pinned authority.
    const buildMigrationDeps = () => ({
      servers: storage.servers,
      usernames: storage.usernames,
      serverMigrations: storage.serverMigrations,
      serverEvictions: storage.serverEvictions,
      mailbox: buildSecretMailboxDeps(),
      grants: storage.deviceCapabilityGrants,
      autoUnlockLeases: storage.autoUnlockLeases,
      boxSealedLeases: storage.boxSealedLeases,
      auditEvents: storage.auditEvents,
    });
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_ATTACH))) {
      return finishPlain(
        await handlePostMigrationAttach(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_PRE_SEEDED))) {
      return finishPlain(
        await handlePostMigrationPreSeeded(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_CONFIRM_READY))) {
      return finishPlain(
        await handlePostMigrationConfirmReady(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_FREEZE))) {
      return finishPlain(
        await handlePostMigrationFreeze(
          { ...buildMigrationDeps(), decommission: migrationDecommission(storage, env) },
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_TAKE_OVER))) {
      return finishPlain(
        await handlePostMigrationTakeOver(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION_ABORT))) {
      return finishPlain(
        await handlePostMigrationAbort(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.MIGRATION))) {
      return finishPlain(
        await handlePostMigrationStart(
          buildMigrationDeps(),
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.MIGRATION))) {
      return finishPlain(
        await handleGetMigration(buildMigrationDeps(), decodeURIComponent(m[1]!)),
      );
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.MIGRATION_ASSIGNMENT))) {
      return finishPlain(
        await handleGetMigrationAssignment(buildMigrationDeps(), decodeURIComponent(m[1]!)),
      );
    }
    // Box-side re-home read (Layer A) — the box polls its OLD canonical to
    // learn its new owner/namespace after a completed transfer. PUBLIC read; no
    // DNS deps needed (it only reads the transfer row + re-derives the FQDN).
    if (method === "GET" && (m = path.match(ROUTE_RE.TRANSFER_REHOME))) {
      return finishPlain(
        await handleGetTransferRehome(
          {
            servers: storage.servers,
            usernames: storage.usernames,
            routing: storage.routing,
            serverTransfers: storage.serverTransfers,
            apex: env.SERVICES_APEX,
          },
          decodeURIComponent(m[1]!),
        ),
      );
    }
    // Layer B disk-key handoff — the giver deposits the disk key re-sealed to
    // the acquirer IRK; the acquirer reads it. Both IRK mailbox-auth in the body;
    // no DNS deps needed (content-blind blob store on the transfer row).
    if (
      method === "POST" &&
      (m = path.match(ROUTE_RE.TRANSFER_DISK_KEY) || path.match(ROUTE_RE.TRANSFER_DISK_KEY_CLAIM))
    ) {
      const isClaim = ROUTE_RE.TRANSFER_DISK_KEY_CLAIM.test(path);
      const xferDeps = {
        servers: storage.servers,
        usernames: storage.usernames,
        routing: storage.routing,
        serverTransfers: storage.serverTransfers,
        apex: env.SERVICES_APEX,
      };
      const domain = decodeURIComponent(m[1]!);
      return finishPlain(
        isClaim
          ? await handleGetTransferDiskKey(xferDeps, domain, await readJson(request))
          : await handlePostTransferDiskKey(xferDeps, domain, await readJson(request)),
      );
    }
    // Slice D §9.8 — the giver deposits the admin-root handoff proof. No
    // mailbox-auth: the giver-admin-root signature IS the authorization (the
    // handler verifies it against the giver account's registered admin root as
    // a garbage filter; the box re-verifies against its PINNED root).
    if (method === "POST" && (m = path.match(ROUTE_RE.TRANSFER_ADMIN_HANDOFF))) {
      return finishPlain(
        await handlePostTransferAdminHandoff(
          {
            servers: storage.servers,
            usernames: storage.usernames,
            routing: storage.routing,
            serverTransfers: storage.serverTransfers,
            apex: env.SERVICES_APEX,
          },
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    // v1-sec GAP 3 — the giver deposits the LEGACY owner-IRK re-home
    // authorization. No mailbox-auth: the giver-owner-IRK signature IS the
    // authorization (the handler verifies it against the giver account's
    // registered owner IRK as a garbage filter; the box re-verifies against its
    // PINNED owner IRK). No DNS deps — a content-blind proof store on the row.
    if (method === "POST" && (m = path.match(ROUTE_RE.TRANSFER_REHOME_AUTH))) {
      return finishPlain(
        await handlePostTransferRehomeAuth(
          {
            servers: storage.servers,
            usernames: storage.usernames,
            routing: storage.routing,
            serverTransfers: storage.serverTransfers,
            apex: env.SERVICES_APEX,
          },
          decodeURIComponent(m[1]!),
          await readJson(request),
        ),
      );
    }
    // Transfer-a-box broker — the cross-account ownership handoff. The claim
    // handler does the .com-side NAMESPACE MIGRATION (servers + routing); its
    // DNS step only removes the legacy records of both accounts (the root
    // wildcard answers the moved box, docs/wildcard-dns.md).
    if (
      method &&
      (path.match(ROUTE_RE.TRANSFER_OFFER) ||
        path.match(ROUTE_RE.TRANSFER_CLAIM) ||
        path.match(ROUTE_RE.TRANSFER_CLAIM_POLL))
    ) {
      const xferM =
        path.match(ROUTE_RE.TRANSFER_OFFER) ??
        path.match(ROUTE_RE.TRANSFER_CLAIM) ??
        path.match(ROUTE_RE.TRANSFER_CLAIM_POLL);
      const isOffer = ROUTE_RE.TRANSFER_OFFER.test(path);
      const isPoll = ROUTE_RE.TRANSFER_CLAIM_POLL.test(path);
      const xferDns = accountDnsDepsOf(env);
      const xferCf =
        env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
          ? new CloudflareDnsClient({ apiToken: env.CLOUDFLARE_DNS_API_TOKEN, zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID })
          : undefined;
      const buildTransferDeps = () => ({
        servers: storage.servers,
        usernames: storage.usernames,
        routing: storage.routing,
        serverTransfers: storage.serverTransfers,
        auditEvents: storage.auditEvents,
        acmeAccountKeyDelivery: storage.acmeAccountKeyDelivery,
        grants: storage.deviceCapabilityGrants,
        ...(xferDns ? { dns: xferDns } : {}),
        ...(xferCf ? { dnsCleanup: xferCf } : {}),
        apex: env.SERVICES_APEX,
      });
      const domain = decodeURIComponent(xferM![1]!);
      if (method === "POST" && isOffer) {
        return finishPlain(
          await handlePostTransferOffer(buildTransferDeps(), domain, await readJson(request)),
        );
      }
      if (method === "POST" && isPoll) {
        // Giver re-seal discovery — IRK mailbox-auth in the body.
        return finishPlain(
          await handleGetTransferClaim(buildTransferDeps(), domain, await readJson(request)),
        );
      }
      if (method === "POST") {
        // The acquirer claim (TRANSFER_CLAIM).
        return finishPlain(
          await handlePostTransferClaim(buildTransferDeps(), domain, await readJson(request)),
        );
      }
    }
    // #28 Option B — seal-to-box ACME account-key delivery (deposit / release
    // / revoke). Same deposit-and-release shape as the box-sealed lease above;
    // the deposit ALSO records the grant (for audit + requireMinter) so the
    // rotation sweep + the mint-coordination path already cover the box's copy.
    {
      const buildAcmeDeliveryDeps = () => ({
        servers: storage.servers,
        usernames: storage.usernames,
        delivery: storage.acmeAccountKeyDelivery,
        acmeAccountKeyGrants: storage.acmeAccountKeyGrants,
      });
      if (method === "POST" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEY_DELIVERY))) {
        return finishPlain(
          await handleDepositAcmeAccountKey(
            buildAcmeDeliveryDeps(),
            decodeURIComponent(m[1]!),
            await readJson(request),
          ),
        );
      }
      if (method === "GET" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEY_DELIVERY))) {
        return finishPlain(
          await handleReleaseAcmeAccountKey(
            buildAcmeDeliveryDeps(),
            decodeURIComponent(m[1]!),
          ),
        );
      }
      if (method === "DELETE" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEY_DELIVERY))) {
        return finishPlain(
          await handleRevokeAcmeAccountKeyDelivery(
            buildAcmeDeliveryDeps(),
            decodeURIComponent(m[1]!),
            await readJson(request),
          ),
        );
      }
    }
    // Identity-plane half of the boot worker's NOTIFY PIPE. The boot
    // worker (apps/boot) calls this server-to-server with a shared
    // secret; we re-verify the box's SecretRequest against THIS
    // directory and fan out the push (the boot worker holds no push
    // secrets, so it cannot do this itself).
    if (method === "POST" && ROUTE_RE.INTERNAL_NOTIFY_OWNER.test(path)) {
      const forwarder = buildOptionalPushForwarder(env);
      return finishPlain(
        await handleNotifyOwner(
          {
            servers: storage.servers,
            usernames: storage.usernames,
            secretMailbox: storage.secretMailbox,
            serverBootKeys: storage.serverBootKeys,
            ...(env.BOOT_NOTIFY_SECRET ? { notifySharedSecret: env.BOOT_NOTIFY_SECRET } : {}),
            ...(forwarder
              ? { pushUserDevices: buildPushUserDevices(storage.pushTokens, forwarder, env.CONTROL_APEX) }
              : {}),
          },
          request.headers.get("x-boot-notify-secret"),
          await readJson(request),
        ),
      );
    }
  }

  // ---- Webapp cloud-shard recovery (WebAuthn PRF) ----
  // Account creation from the recovery surface (pq-suites.md §32.5, owner decision D1): genesis, the first browser
  // credential's enrolment and recovery record v4 in one call. Record v3 takes no new writes.
  if (method === "POST" && path === "/api/recovery/signup") {
    return finishPlain(
      await handleRecoverySignup(
        {
          usernames: storage.usernames,
          offers: storage.usernameOffers,
          orgs: storage.orgs,
          authState: authStateDeps(storage, env),
          records: new D1RecoveryRecordV4Storage(env.DB as D1Database),
          passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX),
        },
        await readJson(request),
      ),
    );
  }
  // Per-person recovery records v4 (pq-suites.md §32.1 R2, §32.7; P12R): the person's passkey gates the download.
  if (method === "POST" && (m = path.match(/^\/api\/recovery\/accounts\/([0-9a-f]{32})\/people\/([0-9a-f]{32})\/(challenge|fetch)$/))) {
    const secret = env.FLAGSHIP_RECOVERY_PROOF_SECRET;
    if (m[3] === "challenge") return finishPlain(await handleEscrowChallenge(secret ? { challengeSecret: secret } : {}, m[1]!, m[2]!));
    return finishPlain(
      await handleEscrowFetch(
        {
          records: new D1RecoveryRecordV4Storage(env.DB as D1Database),
          passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX),
          challenges: storage.webauthnRecovery,
          ...(secret ? { challengeSecret: secret, grantSecret: secret } : {}),
          totp: { secretFor: (accountId) => recoveryTotpSecretFor(storage, env, accountId), ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}) },
        },
        m[1]!,
        m[2]!,
        await readJson(request),
      ),
    );
  }
  // The passkey-gated fetch. The more-specific `/fetch` path
  // must precede the `/by-username/<u>` regex below or it would never
  // match (the catch-all regex would short-circuit first).
  // SEC-REPAIR-001 — the challenge the recovery passkey signs before the fetch below.
  if (method === "POST" && (m = path.match(ROUTE_RE.RECOVERY_CHALLENGE))) {
    return finishPlain(
      await handleRecoveryChallenge(
        env.FLAGSHIP_RECOVERY_PROOF_SECRET ? { recoveryProofSecret: env.FLAGSHIP_RECOVERY_PROOF_SECRET } : {},
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.RECOVERY_FETCH_GATED))) {
    return finishPlain(
      await handleGatedRecoveryFetch(
        {
          usernames: storage.usernames,
          webauthnRecovery: storage.webauthnRecovery,
          passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX),
          recoveryTotp: storage.recoveryTotp,
          ...(env.FLAGSHIP_TOTP_KEK ? { totpKekHex: env.FLAGSHIP_TOTP_KEK } : {}),
          // Mint the recovery-session proof alongside the ciphertext:
          // this call is where the recovery gate is actually passed,
          // so it is the only honest place to attest it. The follow-on
          // re-pair initiate requires that attestation.
          ...(env.FLAGSHIP_RECOVERY_PROOF_SECRET
            ? { recoveryProofSecret: env.FLAGSHIP_RECOVERY_PROOF_SECRET }
            : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.RECOVERY_BY_USERNAME))) {
    return finishPlain(
      await handleFetchWebauthnRecovery(
        {
          webauthnRecovery: storage.webauthnRecovery,
          recoveryTotp: storage.recoveryTotp,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "DELETE" && (m = path.match(ROUTE_RE.RECOVERY_BY_USERNAME))) {
    return finishPlain(
      await handleDeleteWebauthnRecovery(
        {
          usernames: storage.usernames,
          webauthnRecovery: storage.webauthnRecovery,
          grants: storage.deviceCapabilityGrants,
          auditEvents: storage.auditEvents,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }

  // ---- The admin's code check on the recovery download (recoveryTotp.ts) ----
  if (method === "POST" && (m = path.match(ROUTE_RE.RECOVERY_TOTP))) {
    const deps = {
      usernames: storage.usernames,
      recoveryTotp: storage.recoveryTotp,
      grants: storage.deviceCapabilityGrants,
      pqTrust: storage.pqTrust,
      identities: storage.deviceIdentities,
      auditEvents: storage.auditEvents,
      ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}),
    };
    const u = decodeURIComponent(m[1]!);
    return finishPlain(m[2] === "/begin" ? await handleRecoveryTotpBegin(deps, u) : await handleRecoveryTotpChange(deps, u, await readJson(request)));
  }

  // ---- Admin-key recovery (docs/account-key-rotation.md "Lost the device that held the admin key") ----
  if ((m = path.match(ROUTE_RE.ADMIN_ROOT_RECOVERY)) || (m = path.match(ROUTE_RE.ADMIN_ROOT_RECOVERY_ACT))) {
    const fanout = buildOptionalV12PushFanout(env);
    const deps = {
      usernames: storage.usernames,
      recoveries: storage.adminRootRecoveries,
      webauthnRecovery: storage.webauthnRecovery,
      grants: storage.deviceCapabilityGrants,
      pushTokens: storage.pushTokens,
      auditEvents: storage.auditEvents,
      ...(fanout ? { pushFanout: fanout } : {}),
      ...(env.FLAGSHIP_RECOVERY_PROOF_SECRET ? { recoveryProofSecret: env.FLAGSHIP_RECOVERY_PROOF_SECRET } : {}),
    };
    const u = decodeURIComponent(m[1]!);
    const act = m[2];
    if (!act && method === "GET") return finishPlain(await handleGetAdminRootRecovery(deps, u));
    if (method === "POST") {
      const body = await readJson(request);
      if (!act) return finishPlain(await handleStartAdminRootRecovery(deps, u, body));
      if (act === "veto") return finishPlain(await handleVetoAdminRootRecovery(deps, u, body));
      if (act === "cancel") return finishPlain(await handleCancelAdminRootRecovery(deps, u, body));
      return finishPlain(await handleReleaseAdminRootRecovery(deps, u, body));
    }
  }

  // ---- Recovery re-pair (J.3) ----
  // Order matters: /re-pair/object + /re-pair/complete must be matched
  // before /re-pair (the latter regex matches their paths' prefix).
  if (method === "POST" && (m = path.match(ROUTE_RE.RE_PAIR_OBJECT))) {
    return finishPlain(
      await handleObjectRePair(
        { usernames: storage.usernames, pendingRePairs: storage.pendingRePairs },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.RE_PAIR_VETO))) {
    const vetoFanout = buildOptionalV12PushFanout(env);
    return finishPlain(
      await handleVetoRePair(
        {
          usernames: storage.usernames,
          pendingRePairs: storage.pendingRePairs,
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          pushTokens: storage.pushTokens,
          auditEvents: storage.auditEvents,
          ...(vetoFanout ? { pushFanout: vetoFanout } : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.RE_PAIR_COMPLETE))) {
    // /complete is body-OPTIONAL: legacy clients POST with no body and
    // still get a 200; W6 clients POST `{ refreshedGrants }` so the
    // graceful path can re-sign the cloud's grants in one round-trip.
    // `readJson` returns null/undefined on an empty body — the handler
    // tolerates both shapes.
    let parsedBody: unknown = undefined;
    try {
      parsedBody = await readJson(request);
    } catch {
      parsedBody = undefined;
    }
    return finishPlain(
      await handleCompleteRePair(
        {
          usernames: storage.usernames,
          pendingRePairs: storage.pendingRePairs,
          // v1.2 Phase 2 — wired so completion stamps the 14-day
          // quarantine on every push_token row for the user.
          pushTokens: storage.pushTokens,
          // v1.2 Phase 5 — emits `device-replaced` + `device-added`
          // rows on a successful swap so the Activity feed shows the
          // takeover under the right account-type snapshot.
          auditEvents: storage.auditEvents,
          // v2.1 (W6) — honor the cloud's recovery_wipe_policy:
          // 'strict' revokes every grant; 'graceful' (default)
          // accepts the recovering device's re-signed grants in the
          // /complete body.
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          voiciCallKeys: storage.voiciCalls,
        },
        decodeURIComponent(m[1]!),
        (parsedBody ?? undefined) as
          | import("@flagship/control-plane").CompleteRePairBody
          | undefined,
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_PODS))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleGetUserPods(
        {
          daemonStatus: storage.daemonStatus,
          serverHealth: storage.serverHealth,
          servers: storage.servers,
          routing: storage.routing,
          authCodes: storage.authCodes,
          provisionStatus: storage.provisionStatus,
          secretMailbox: storage.secretMailbox,
          serverOrders: storage.serverOrders,
          demoUsers: storage.demoUsers,
          boxProxyLane: storage.boxProxyLane,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // Overlay discovery (docs/overlay-network.md §5): gated like /pods by the read token, which only the
  // account's own devices and servers hold. Nothing about shares, LAN addresses or devices' endpoints.
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_OVERLAY))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleGetOverlayDiscovery({ servers: storage.servers, directAccess: storage.directAccess }, decodeURIComponent(m[1]!)),
    );
  }
  // The box-signed pending requests for a device without the IRK (a locked phone answering for its watch).
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_SECRET_REQUESTS))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(await handleReadSecretRequests({ secretMailbox: storage.secretMailbox }, decodeURIComponent(m[1]!)));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_STREAM))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    // The held stream re-reads to see change, so it must never be answered from
    // memory: reads still leave together, but nothing is remembered.
    const live = new D1Storage(new RequestD1(rawDb, { cache: false }));
    return finishRead(
      await handleUserStream(
        {
          daemonStatus: live.daemonStatus,
          serverHealth: live.serverHealth,
          servers: live.servers,
          routing: live.routing,
          authCodes: live.authCodes,
          provisionStatus: live.provisionStatus,
          secretMailbox: live.secretMailbox,
          serverOrders: live.serverOrders,
          demoUsers: live.demoUsers,
          boxProxyLane: live.boxProxyLane,
          ...(options.stream ?? {}),
        },
        decodeURIComponent(m[1]!),
        url.searchParams.get("cursor"),
      ),
    );
  }
  if (
    method === "POST" &&
    (m = path.match(ROUTE_RE.USER_OUTSTANDING_ORDERS))
  ) {
    return finish(
      await handleListOutstandingOrders(
        {
          authCodes: storage.authCodes,
          usernames: storage.usernames,
          provisionStatus: storage.provisionStatus,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  // Login/join preflight — 200 always; a missing account is
  // kind:"unknown", never a 404. Drives the username-first login
  // state machine. See docs/login-and-account-redesign.md.
  if (method === "GET" && (m = path.match(ROUTE_RE.ACCOUNT_RESOLVE))) {
    return finish(
      await handleAccountResolve(
        {
          usernames: storage.usernames,
          webauthnRecovery: storage.webauthnRecovery,
          demoUsers: storage.demoUsers,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.ACCOUNT_READ_TOKEN))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handleMintAccountReadToken(
      accountReadTokenDeps(storage, env),
      accountId,
      { body: await readJson(request) },
    ));
  }
  // The display name, each credential's own device name and its push tokens (pq-suites.md §29.5, Q01 P15): writes are
  // credential commands, reads take a credential's read token.
  if (
    ((m = path.match(ROUTE_RE.ACCOUNT_PROFILE)) && (method === "GET" || method === "POST")) ||
    ((m = path.match(ROUTE_RE.ACCOUNT_DEVICE_LABELS)) && method === "GET") ||
    ((m = path.match(ROUTE_RE.ACCOUNT_DEVICE_LABEL)) && method === "POST") ||
    ((m = path.match(ROUTE_RE.ACCOUNT_PUSH_TOKEN)) && method === "POST")
  ) {
    const deps = { ...authStateDeps(storage, env), directory: new D1CredentialDirectoryStorage(env.DB as D1Database), pushTokens: storage.pushTokens, ...pushEndpointDeps(env) };
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    if (method === "GET") {
      const username = await deps.store.usernameFor(id);
      const check = await requireAccountRead(accountReadTokenDeps(storage, env), username ?? "", request.headers.get("authorization"), ACCOUNT_KEY_HOLDERS_ONLY);
      if (!check.ok) return finish(check.response);
      return finish(ROUTE_RE.ACCOUNT_PROFILE.test(path) ? await handleGetProfile(deps, id) : await handleGetDeviceLabels(deps, id));
    }
    const body = await readJson(request);
    if (ROUTE_RE.ACCOUNT_PROFILE.test(path)) return finish(await handlePostProfile(deps, id, body));
    if (ROUTE_RE.ACCOUNT_DEVICE_LABEL.test(path)) return finish(await handlePostDeviceLabel(deps, id, body));
    return finish(await handlePostPushToken(deps, id, body));
  }
  if ((m = path.match(ROUTE_RE.UNLOCK_WRAPS)) && method === "POST") {
    const deps = authStateDeps(storage, env);
    return finish(await handlePostUnlockWraps({ store: deps.store }, m[1]!, await readJson(request)));
  }
  if ((m = path.match(ROUTE_RE.UNLOCK_WRAP_READ)) && method === "POST") {
    const deps = authStateDeps(storage, env);
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    return finish(await handleReadUnlockWrap(deps, id, await readJson(request)));
  }
  // The account's authorization state (pq-suites.md §28, §32): head public, chain behind the read token, writes
  // verified hop by hop; recovery cancels go through the same holder.
  // Head receipts and the transparency inbox (pq-suites.md §26.7): receipts are public (a version and a hash).
  if ((m = path.match(ROUTE_RE.HEAD_RECEIPT)) && method === "GET") {
    const deps = authStateDeps(storage, env);
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    return finish(await handleGetHeadReceipt(deps, id));
  }
  if (path === "/api/receipt-keys" && method === "GET") return finish(handleGetReceiptKeys(receiptKeyCerts(env)));
  if (path === "/api/transparency/equivocation") {
    const proofs = new D1EquivocationProofStorage(env.DB as D1Database);
    if (method === "POST") {
      return finish(await handlePostEquivocation({ proofs, certs: receiptKeyCerts(env), caPin: { keyIds: CA_LEASE_PQ_PIN.keyIds } }, await readJson(request)));
    }
    if (method === "GET") return finish(await handleListEquivocation({ proofs }, new URL(request.url).searchParams.get("account")));
  }
  if ((m = path.match(ROUTE_RE.AUTH_STATE_HEAD)) && method === "GET") {
    const deps = authStateDeps(storage, env);
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    return finish(await handleGetAuthStateHead(deps, id));
  }
  if (
    (m = path.match(ROUTE_RE.AUTH_STATE)) ||
    (m = path.match(ROUTE_RE.AUTH_RECOVERY_HISTORY)) ||
    (m = path.match(ROUTE_RE.AUTH_RECOVERY_PENDING))
  ) {
    const deps = authStateDeps(storage, env);
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    // Every read here is behind the account's read token (a credential's, or one of its servers' STK token).
    if (method === "GET") {
      const username = await deps.store.usernameFor(id);
      if (!username) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
      const gate = await gateAccountRead(storage, env, request, username);
      if (gate) return gate;
      if (ROUTE_RE.AUTH_STATE.test(path)) return finish(await handleGetAuthState(deps, id, new URL(request.url).searchParams.get("after")));
      if (ROUTE_RE.AUTH_RECOVERY_HISTORY.test(path)) return finish(await handleGetRecoveryHistory(deps, id));
      return finish(await handleGetRecoveryPending(deps, id));
    }
    if (ROUTE_RE.AUTH_STATE.test(path) && method === "POST") return finish(await handlePostAuthState(deps, id, await readJson(request)));
  }
  // UMK rotation staging and later secret deliveries (pq-suites.md §33.1-§33.3, Q01 P27): every object is signed by a
  // credential and re-verified by the device that opens it; reads take the account's read token.
  if (
    ((m = path.match(ROUTE_RE.UMK_ROTATION)) && method === "POST") ||
    ((m = path.match(ROUTE_RE.UMK_ROTATION_DONE)) && method === "POST") ||
    ((m = path.match(ROUTE_RE.SECRET_DELIVERIES)) && (method === "GET" || method === "POST"))
  ) {
    const deps = { ...authStateDeps(storage, env), umk: new D1UmkRotationStorage(env.DB as D1Database) };
    const id = await resolveAccountId(deps.store, decodeURIComponent(m[1]!));
    if (!id) return finish({ status: 404, body: { error: "account-not-found", code: "account-not-found" }, headers: { "cache-control": "private, no-store" } });
    if (ROUTE_RE.SECRET_DELIVERIES.test(path) && method === "GET") {
      const username = await deps.store.usernameFor(id);
      const gate = await gateAccountRead(storage, env, request, username ?? "");
      if (gate) return gate;
      return finish(await handleGetDeliveries(deps, id, new URL(request.url).searchParams.get("cred")));
    }
    const body = await readJson(request);
    if (ROUTE_RE.SECRET_DELIVERIES.test(path)) return finish(await handlePostGrantDelivery(deps, id, body));
    if (ROUTE_RE.UMK_ROTATION.test(path)) return finish(await handleStageUmkRotation(deps, id, body));
    return finish(await handleUmkRotationDone(deps, id, m[2]!, body));
  }
  // The factor-proved recovery cancel (pq-suites.md §32.6): an admin person's factors, from the recovery surface.
  if (path === "/api/recovery/cancel" && method === "POST") {
    return finish(await handleRecoveryCancel(authStateDeps(storage, env), await readJson(request)));
  }
  // Live sync's write lease (docs/app-sync-and-failover.md §10): the box's signed hello on the channel `crown`.
  if (path === "/api/app-sync/crown" && method === "POST") {
    const apex = env.CONTROL_APEX ?? "flagshipserver.com";
    return finish(
      await handleAppSyncCrown(
        {
          ca: caHybridFromEnv(env, workerCaKeysPq()),
          servers: storage.servers,
          crowns: storage.syncCrowns,
          // An app with a direct name: the name follows the crown, and failover prefers a direct-capable server.
          direct: directCrownPreference(directAccessDeps(env, storage)),
          onCrownMoved: (u, serviceId) => directNameFollowsCrown(env, storage, u, serviceId, options.waitUntil),
          pqTrust: storage.pqTrust,
          hosts: [apex, new URL(request.url).hostname],
          syncApps: (u, now) => accountLimit({ rights: new D1RightsPolicyStorage(env.DB), tiers: storage.tiers, orgs: storage.orgs }, u, "sync.apps", now),
        },
        await readJson(request),
      ),
    );
  }
  if (path === "/api/direct-access/address" && method === "POST") {
    const r = await handlePostDirectAddress(directAccessDeps(env, storage), await readJson(request));
    if (r.status === 200) {
      const host = (r.body as { serverDomain?: string }).serverDomain;
      const owner = host ? (await storage.servers.get(host))?.username : undefined;
      if (owner) options.waitUntil?.(publishPendingNow(env, storage, owner).catch(() => undefined));
    }
    return finish(r);
  }
  if ((m = path.match(ROUTE_RE.DIRECT_ACCESS))) {
    const account = decodeURIComponent(m[1]!).toLowerCase();
    if (method === "GET") {
      const denied = await gateAccountRead(storage, env, request, account);
      if (denied) return denied;
      return finish(await handleGetDirectAccess(directAccessDeps(env, storage), account));
    }
    if (method === "POST") {
      const r = await handlePostDirectAccessOrder(directAccessDeps(env, storage), account, await readJson(request));
      if (r.status === 200) options.waitUntil?.(publishPendingNow(env, storage, account).catch(() => undefined));
      return finish(r);
    }
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.DIRECT_NAMES))) {
    const account = decodeURIComponent(m[1]!).toLowerCase();
    const r = await handlePostDirectName(directAccessDeps(env, storage), account, await readJson(request));
    if (r.status === 200) options.waitUntil?.(publishPendingNow(env, storage, account).catch(() => undefined));
    return finish(r);
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.DIRECT_NAME_PROBE))) {
    const account = decodeURIComponent(m[1]!).toLowerCase();
    const denied = await gateAccountRead(storage, env, request, account);
    if (denied) return denied;
    return finish(await handleProbeDirectName({ ...directAccessDeps(env, storage), prober: fetchProber() }, account, m[2]!));
  }
  // Q01 P29 (pq-suites.md §29.5 window D): signed box orders deposited for the account's boxes; each box verifies again.
  if (method === "POST" && (m = path.match(ROUTE_RE.BOX_COMMANDS_POST))) {
    return finish(await handlePostBoxCommand(boxCommandLaneDeps(storage, env), m[1]!, await readJson(request)));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.BOX_COMMANDS_GET))) {
    return finish(await handleGetBoxCommands(boxCommandLaneDeps(storage, env), m[1]!, m[2]!));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.ACCOUNT_DIRECTORY))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handleGetAccountDirectory(
      accountDirectoryDeps(storage, env.DB),
      accountId,
      directoryAuthorization(request, accountId, path),
    ));
  }
  if (method === "PUT" && (m = path.match(ROUTE_RE.DEVICE_SELF_PROFILE))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handlePutDeviceSelfProfile(
      accountDirectoryDeps(storage, env.DB),
      accountId,
      decodeURIComponent(m[2]!),
      directoryAuthorization(request, accountId, path),
      await readJson(request),
    ));
  }
  if (method === "PUT" && (m = path.match(ROUTE_RE.DEVICE_DIRECTORY_KEY_GRANT))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handlePutAccountDirectoryKeyGrant(
      accountDirectoryDeps(storage, env.DB),
      accountId,
      decodeURIComponent(m[2]!),
      directoryAuthorization(request, accountId, path),
      await readJson(request),
    ));
  }
  // Slice D §5 — admin master-root recovery rotation. The apply endpoint
  // verifies the OLD-root-signed proof against the account's STORED admin root
  // (never `.com`'s own prior word), swaps it, and appends to the served lane a
  // box replays. The list is the ordered chain.
  if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_ROOT_ROTATION_APPLY))) {
    return finish(
      await handleApplyAdminRootRotation(
        {
          usernames: storage.usernames,
          rotations: storage.adminRootRotations,
          pqTrust: storage.pqTrust,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  // Account master-key rotation (docs/account-key-rotation.md): the bare admin root authorises a hop; the
  // lane is an account read (devices and the account's own boxes); deliveries are device-signed.
  if (method === "POST" && (m = path.match(ROUTE_RE.ACCOUNT_KEY_ROTATION_APPLY))) {
    const forwarder = buildOptionalPushForwarder(env);
    return finish(await handleApplyAccountKeyRotation(
      {
        ...accountKeyRotationDeps(storage, env.DB),
        passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX),
        ...(forwarder
          ? { notifyKeyRotated: buildAccountKeyRotatedNotifier(forwarder), notifyDeviceRemoved: buildDeviceRemovedNotifier(forwarder) }
          : {}),
      },
      decodeURIComponent(m[1]!),
      await readJson(request),
    ));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.ACCOUNT_KEY_ROTATIONS_LIST))) {
    const username = decodeURIComponent(m[1]!).toLowerCase();
    const refused = await gateAccountRead(storage, env, request, username);
    if (refused) return refused;
    return finishRead(await handleListAccountKeyRotations(accountKeyRotationDeps(storage, env.DB), username));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.UMK_ROTATION))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handleGetUmkRotationDeliveries(
      accountKeyRotationDeps(storage, env.DB), accountId, decodeURIComponent(m[2]!), directoryAuthorization(request, accountId, path),
    ));
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.UMK_ROTATION_ACK))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handleAckUmkRotationDeliveries(
      accountKeyRotationDeps(storage, env.DB), accountId, decodeURIComponent(m[2]!), directoryAuthorization(request, accountId, path), await readJson(request),
    ));
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.ROLLOVER_KEY_ATTESTATION))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handleRolloverKeyAttestation(
      { ...accountKeyRotationDeps(storage, env.DB), ca, caGate },
      accountId, decodeURIComponent(m[2]!), directoryAuthorization(request, accountId, path), await readJson(request),
    ));
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.DEVICE_KEY_ROTATE))) {
    return finish(await handleRotateDeviceKey(
      accountKeyRotationDeps(storage, env.DB), decodeURIComponent(m[1]!), decodeURIComponent(m[2]!), await readJson(request),
    ));
  }
  if (method === "PUT" && (m = path.match(ROUTE_RE.DEVICE_RECEIVE_KEY))) {
    const accountId = decodeURIComponent(m[1]!);
    return finish(await handlePutDeviceReceiveKey(
      accountKeyRotationDeps(storage, env.DB), accountId, decodeURIComponent(m[2]!), directoryAuthorization(request, accountId, path), await readJson(request),
    ));
  }
  if (method === "PUT" && (m = path.match(ROUTE_RE.ADMIN_ROOT_ATTESTATION))) {
    return finish(
      await handlePutAdminRootAttestation({ usernames: storage.usernames }, decodeURIComponent(m[1]!), await readJson(request)),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.ADMIN_ROOT_ROTATIONS_LIST))) {
    return finish(
      await handleListAdminRootRotations(
        {
          usernames: storage.usernames,
          rotations: storage.adminRootRotations,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // Watch delegate keys (Phase 2c). Same ordering hazard as device grants:
  // the `/revoke` suffix must hit BEFORE the bare list/mint path.
  if (method === "POST" && (m = path.match(ROUTE_RE.WATCH_DELEGATES_REVOKE))) {
    return finish(
      await handleRevokeWatchDelegate(
        {
          storage: storage.watchDelegates,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.WATCH_DELEGATES_LIST))) {
    return finish(
      await handleMintWatchDelegate(
        {
          storage: storage.watchDelegates,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.WATCH_DELEGATES_LIST))) {
    return finish(
      await handleListWatchDelegates(
        {
          storage: storage.watchDelegates,
          usernames: storage.usernames,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // Per-user-cert ACME account-key grants. Same ordering hazard as device
  // grants / watch delegates: the `/revoke` suffix must hit BEFORE the bare
  // list/mint path. List + mint are metadata-only / public-field replies —
  // the sealed account key is NEVER echoed (delivery is the request's job).
  if (method === "POST" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEYS_REVOKE))) {
    return finish(
      await handleRevokeAcmeAccountKeyGrant(
        {
          storage: storage.acmeAccountKeyGrants,
          usernames: storage.usernames,
          // #28 — a grant-key rotation ALSO drops the box's seal-to-box
          // delivery slot for that key (so a stolen box can't re-release it).
          delivery: storage.acmeAccountKeyDelivery,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEYS_LIST))) {
    return finish(
      await handleMintAcmeAccountKeyGrant(
        {
          storage: storage.acmeAccountKeyGrants,
          usernames: storage.usernames,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.ACME_ACCOUNT_KEYS_LIST))) {
    return finish(
      await handleListAcmeAccountKeyGrants(
        {
          storage: storage.acmeAccountKeyGrants,
          usernames: storage.usernames,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // Per-user-cert mint-reservation lease. `/release` before the bare acquire.
  if (method === "POST" && (m = path.match(ROUTE_RE.MINT_RESERVATION_RELEASE))) {
    return finish(
      await handleReleaseMintReservation(
        {
          reservations: storage.mintReservations,
          acmeGrants: storage.acmeAccountKeyGrants,
          usernames: storage.usernames,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.MINT_RESERVATION))) {
    return finish(
      await handleAcquireMintReservation(
        {
          reservations: storage.mintReservations,
          acmeGrants: storage.acmeAccountKeyGrants,
          usernames: storage.usernames,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_AUDIT))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    const since = parseInt(url.searchParams.get("since") ?? "0", 10) || 0;
    const limit = parseInt(url.searchParams.get("limit") ?? "50", 10) || 50;
    return finishRead(
      await handleGetAuditEvents(
        { auditEvents: storage.auditEvents },
        decodeURIComponent(m[1]!),
        since,
        limit,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_HEALTH))) {
    return finish(
      await handlePostServerHealth(
        {
          servers: storage.servers,
          serverHealth: storage.serverHealth,
          serverBootKeys: storage.serverBootKeys,
          daemonStatus: storage.daemonStatus,
          pqTrust: storage.pqTrust,
        },
        decodeURIComponent(m[1]!),
        (await readJson(request)) as { report?: unknown; signature?: unknown; pqSignature?: unknown } | undefined,
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.DAEMON_STATUS.test(path)) {
    return finish(
      await handlePostDaemonStatus(
        {
          daemonStatus: storage.daemonStatus,
          servers: storage.servers,
          routing: storage.routing,
          // 0058 — coarse "account in use" bump for the username-reclaim tool.
          usernames: storage.usernames,
          serverOrders: storage.serverOrders,
          pqTrust: storage.pqTrust,
          serving: (server) => servingForBox(requestDb, server),
          diskKeyslot: (reg, report) =>
            handleDiskKeyslotReport({ luksKeys: storage.luksKeys, authStates: new D1AuthStateStorage(env.DB as D1Database) }, reg, report),
          doorbell: (server) =>
            buildBoxDoorbell(
              {
                secretMailbox: storage.secretMailbox,
                serverMigrations: storage.serverMigrations,
                serverTransfers: storage.serverTransfers,
                userServiceAliases: storage.userServiceAliases,
                grants: storage.deviceCapabilityGrants,
                identities: storage.deviceIdentities,
                usernames: storage.usernames,
                rotations: storage.adminRootRotations,
                accountKeyRotations: storage.accountKeyRotations,
                headReceipt: async (username) => {
                  const d = authStateDeps(storage, env);
                  const id = await d.store.accountIdFor(username);
                  return id ? issueHeadReceipt(d, id) : null;
                },
              },
              server,
            ),
          tiers: storage.tiers,
          rights: new D1RightsPolicyStorage(env.DB),
        },
        await readJson(request),
      ),
    );
  }
  // NOTE: the legacy signed provision-event channel (C) is RETIRED — the box +
  // daemon now report every provisioning phase to the single canonical
  // order-status channel (POST /api/order/<serial>/status), and the demo VPS
  // bootstrap posts there too. The provision_event D1 table is retained as a
  // workspace artifact, but there is no route in front of it.
  if (method === "POST" && (m = path.match(ROUTE_RE.RE_PAIR_INITIATE))) {
    const rePairFanout = buildOptionalV12PushFanout(env);
    return finishPlain(
      await handleInitiateRePair(
        {
          usernames: storage.usernames,
          pendingRePairs: storage.pendingRePairs,
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          pushTokens: storage.pushTokens,
          // v1.2 Phase 5 — audit emission + push fan-out on initiate.
          // Audit captures recovery-code-consumed (when applicable);
          // push fans out a T+0 "new device taking over" alert to
          // every trusted device.
          auditEvents: storage.auditEvents,
          ...(rePairFanout ? { pushFanout: rePairFanout } : {}),
          // The recovery-credential gate: the escrow row says whether
          // the account HAS a cloud-recovery credential, and the secret
          // verifies the proof that the caller passed its passphrase
          // gate. Both fail CLOSED when absent — unlike the optional
          // deps above, degrading these would reopen the takeover.
          webauthnRecovery: storage.webauthnRecovery,
          ...(env.FLAGSHIP_RECOVERY_PROOF_SECRET
            ? { recoveryProofSecret: env.FLAGSHIP_RECOVERY_PROOF_SECRET }
            : {}),
          // Real TOTP verification + atomic recovery-code consumption
          // for accounts with a code credential. Also fail-closed.
          ...(env.FLAGSHIP_TOTP_KEK ? { totpKekHex: env.FLAGSHIP_TOTP_KEK } : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
        request.headers.get("if-match") ?? undefined,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.TOTP_ENROLL_BEGIN))) {
    const name = decodeURIComponent(m[1]!);
    const body = await readJson(request);
    return totpOutcome(rawDb, options, "enroll-begin", () =>
      handleTotpEnrollBegin(
        {
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}),
        },
        name,
        body,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.TOTP_ENROLL_CONFIRM))) {
    const name = decodeURIComponent(m[1]!);
    const body = await readJson(request);
    return totpOutcome(rawDb, options, "enroll-confirm", () =>
      handleTotpEnrollConfirm(
        {
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          // v1.2 Phase 5 — appends `account-type-changed-…` +
          // `totp-enrolled` rows on success so the Activity feed shows
          // the upgrade.
          auditEvents: storage.auditEvents,
          ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}),
        },
        name,
        body,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.TOTP_VERIFY))) {
    const totpFanout = buildOptionalV12PushFanout(env);
    return finishPlain(
      await handleTotpVerify(
        {
          usernames: storage.usernames,
          // v1.2 Phase 5 — pushTokens + auditEvents enable the
          // failed-rate alert: when the 5-in-15-min counter trips,
          // we fan a push out to all the user's trusted devices
          // AND append a `totp-failed-rate` audit row.
          pushTokens: storage.pushTokens,
          auditEvents: storage.auditEvents,
          ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
        totpFanout ?? undefined,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.TOTP_DISABLE))) {
    const name = decodeURIComponent(m[1]!);
    const body = await readJson(request);
    return totpOutcome(rawDb, options, "disable", () =>
      handleTotpDisable(
        {
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
          pushTokens: storage.pushTokens,
          // v1.2 Phase 5 — appends `account-type-changed-…` +
          // `totp-disabled` rows on success.
          auditEvents: storage.auditEvents,
          ...(env.FLAGSHIP_TOTP_KEK ? { kekHex: env.FLAGSHIP_TOTP_KEK } : {}),
        },
        name,
        body,
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.RE_PAIR_GET))) {
    // The pending row carries the initiate's signatures (for the account's boxes to
    // verify) and the admin root: only the account's own devices and servers read it
    // (security report F3, docs/account-read-token.md).
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleGetRePair(
        { usernames: storage.usernames, pendingRePairs: storage.pendingRePairs },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.WIPE_RESTART))) {
    return finish(
      await handleWipeRestart(
        {
          usernames: storage.usernames,
          webauthnRecovery: storage.webauthnRecovery,
          auditEvents: storage.auditEvents,
          pushTokens: storage.pushTokens,
          passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX),
          // v2 — wipe also revokes every active DeviceCapabilityGrant
          // on the cloud (their old-IRK signatures are now dead anyway).
          deviceCapabilityGrants: storage.deviceCapabilityGrants,
          // The encrypted names are sealed under UMK-derived keys. The new UMK
          // derives different keys, so these become undecryptable the moment
          // the rotation lands — clear them instead of leaving every name
          // permanently opaque with dead ciphertext behind it.
          accountProfiles: storage.accountProfiles,
          deviceSelfProfiles: storage.deviceSelfProfiles,
          deviceManagedProfiles: storage.deviceManagedProfiles,
          accountDirectoryKeyGrants: storage.accountDirectoryKeyGrants,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
        request.headers.get("if-match") ?? undefined,
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.APP_RENAME))) {
    return finish(
      await handleServiceRename(
        {
          usernames: storage.usernames,
          userServiceAliases: storage.userServiceAliases,
          voiciLinks: storage.voiciLinks,
          voiciNames: storage.voiciNames,
          codeLength: voiciCodeLength(env.VOICI_CODE_LENGTH),
          servers: storage.servers,
          daemonStatus: storage.daemonStatus,
          auditEvents: storage.auditEvents,
          // publishDns hook intentionally omitted in the Worker
          // wiring for now — the services-zone publisher integration
          // is a follow-up. The alias + short-link cascade still
          // completes; the daemon-side Caddy refresh will pick up
          // the new label on the next status sync.
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.VOICI_NAME_SET))) {
    return finish(
      await handleVoiciNameSet(voiciNamesDeps(storage, env), decodeURIComponent(m[1]!), decodeURIComponent(m[2]!), await readJson(request)),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.VOICI_NAME_CHECK))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleVoiciNameCheck(
        voiciNamesDeps(storage, env),
        decodeURIComponent(m[1]!),
        url.searchParams.get("service"),
        url.searchParams.get("name") ?? "",
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.VOICI_NAMES_LIST))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(await handleListVoiciNames(voiciNamesDeps(storage, env), decodeURIComponent(m[1]!)));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.APP_LINKS))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleGetAppLinks(
        {
          usernames: storage.usernames,
          userServiceAliases: storage.userServiceAliases,
          voiciLinks: storage.voiciLinks,
          voiciNames: storage.voiciNames,
          codeLength: voiciCodeLength(env.VOICI_CODE_LENGTH),
          tiers: storage.tiers,
          servers: storage.servers,
          daemonStatus: storage.daemonStatus,
          auditEvents: storage.auditEvents,
          customDomainOrders: storage.customDomainOrders,
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.CUSTOM_DOMAIN))) {
    return finish(
      await handleSetCustomDomain(
        {
          usernames: storage.usernames,
          customDomainOrders: storage.customDomainOrders,
          tiers: storage.tiers,
          rights: new D1RightsPolicyStorage(env.DB),
          grants: storage.deviceCapabilityGrants,
          // Replace-time DELETE(old fqdn): only wired when the control
          // channel is configured (same gate as the verifier cron).
          ...(env.SERVICES_BASE_URL && env.SERVICES_CONTROL_SECRET
            ? {
                pushRedirection: async (
                  op: "add" | "delete",
                  fqdn: string,
                  podCanonical?: string,
                ) => {
                  await pushRedirection(
                    {
                      servicesBaseUrl: env.SERVICES_BASE_URL!,
                      secret: env.SERVICES_CONTROL_SECRET!,
                    },
                    { op, fqdn, podCanonical },
                  );
                },
              }
            : {}),
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.CUSTOM_DOMAIN_CONNECT))) {
    const { handleDomainConnect } = await import("@flagship/control-plane");
    const { isPublicSuffix } = await import("@flagship/protocol");
    const out = await handleDomainConnect(
      {
        customDomainOrders: storage.customDomainOrders,
        aliases: storage.userServiceAliases,
        servicesApex: env.SERVICES_APEX ?? "flagship.services",
        relay: { ...(env.SERVICES_PASSTHROUGH_IPV4 ? { ipv4: env.SERVICES_PASSTHROUGH_IPV4 } : {}), ...(env.SERVICES_PASSTHROUGH_IPV6 ? { ipv6: env.SERVICES_PASSTHROUGH_IPV6 } : {}) },
        signRs256: env.DOMAIN_CONNECT_PRIVATE_KEY_PEM ? await domainConnectSigner(env.DOMAIN_CONNECT_PRIVATE_KEY_PEM) : null,
        txt: async (name) => {
          const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: "application/dns-json" } });
          const j = (await r.json()) as { Answer?: Array<{ type: number; data: string }> };
          return (j.Answer ?? []).filter((a) => a.type === 16).map((a) => a.data.replace(/" "/g, "").replace(/^"|"$/g, ""));
        },
        fetch: (url) => fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) }),
        isPublicSuffix,
      },
      decodeURIComponent(m[1]!),
      decodeURIComponent(m[2]!),
      await readJson(request).catch(() => null),
    );
    return new Response(JSON.stringify(out.body), { status: out.status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.CUSTOM_DOMAIN))) {
    return finish(
      await handleGetCustomDomain(
        { usernames: storage.usernames, customDomainOrders: storage.customDomainOrders, tiers: storage.tiers },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.INTERNAL_ACTIVE_REDIRECTIONS.test(path)) {
    return finish(
      await handleActiveRedirections(
        { customDomainOrders: storage.customDomainOrders, tiers: storage.tiers, rights: new D1RightsPolicyStorage(env.DB) },
        bearer(request.headers.get("authorization")),
        env.SERVICES_CONTROL_SECRET,
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.INTERNAL_REDIRECTION_LOOKUP.test(path)) {
    return finish(
      await handleRedirectionLookup(
        { customDomainOrders: storage.customDomainOrders, tiers: storage.tiers, rights: new D1RightsPolicyStorage(env.DB) },
        bearer(request.headers.get("authorization")),
        env.SERVICES_CONTROL_SECRET,
        url.searchParams.get("fqdn"),
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.INTERNAL_MARKETPLACE_SCAN_QUEUE.test(path)) {
    const sd = parseInt(url.searchParams.get("staleDays") ?? "", 10);
    return finish(
      await handleMarketplaceScanQueue(
        { marketplace: storage.marketplace },
        bearer(request.headers.get("authorization")),
        env.MARKETPLACE_SCAN_QUEUE_SECRET,
        Number.isFinite(sd) ? sd : undefined,
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.APP_ALIASES))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleListAppAliases(
        { userServiceAliases: storage.userServiceAliases },
        decodeURIComponent(m[1]!),
      ),
    );
  }

  if (
    method === "POST" &&
    (ROUTE_RE.ADMIN_CLEANUP_APEX.test(path) ||
      ROUTE_RE.ADMIN_DNS_CHALLENGE_GC.test(path) ||
      ROUTE_RE.ADMIN_DNS_ROUTE_GC.test(path))
  ) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    if (
      !env.CLOUDFLARE_DNS_API_TOKEN ||
      !env.CLOUDFLARE_SERVICES_ZONE_ID
    ) {
      return jsonResponse({ error: "DNS API not configured" }, 503);
    }
    const dns = new CloudflareDnsClient({
      apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
      zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
    });
    if (ROUTE_RE.ADMIN_DNS_CHALLENGE_GC.test(path)) {
      const result = await dns.deleteStaleAcmeTxt({
        apex: env.SERVICES_APEX ?? "flagship.services",
        cutoffMs: Date.now() - 60 * 60 * 1000,
      });
      return jsonResponse({ ok: true, ...result });
    }
    if (ROUTE_RE.ADMIN_DNS_ROUTE_GC.test(path)) {
      // The legacy-record sweep: removes every A/AAAA/CAA an earlier layout
      // left at an account or box name (docs/wildcard-dns.md). `?dryRun=true`
      // lists them, `?max=<n>` (default 20, at most 100) bounds one pass. It
      // does nothing until the root wildcard is in the zone.
      const relay = relayAddressOf(env);
      if (!relay) return jsonResponse({ error: "SERVICES_PASSTHROUGH_IPV4 not set" }, 503);
      const max = Math.min(100, Math.max(1, Number(url.searchParams.get("max")) || 20));
      const result = await dns.deleteLegacyAccountRecords({
        apex: env.SERVICES_APEX ?? "flagship.services",
        relay,
        cutoffMs: Date.now() - 60 * 60 * 1000,
        dryRun: url.searchParams.get("dryRun") === "true",
        maxDeletes: max,
        skipUsers: protectedAccountsFrom(env),
      });
      return jsonResponse({ ok: true, ...result });
    }
    return finishPlain(
      await handleCleanupApex({ dns, apex: env.SERVICES_APEX ?? "flagship.services" }),
    );
  }

  // ── Admin: migration-ledger visibility (OPS-2) ────────────────
  // GET /api/admin/schema-status — diff the recorded ledger against the
  // repo's known migration set so prod D1 drift is visible at a glance.
  if (method === "GET" && ROUTE_RE.ADMIN_SCHEMA_STATUS.test(path)) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleSchemaStatus({ schemaVersion: storage.schemaVersion }),
    );
  }
  // POST /api/admin/schema-version/:version — admin-gated ledger backfill
  // (stamp a version as applied; idempotent).
  if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_SCHEMA_STAMP))) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleStampSchemaVersion(
        { schemaVersion: storage.schemaVersion, now: () => Date.now() },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // ── Admin: CA-endorsement lease health (OPS-3) ────────────────
  // GET /api/admin/ca-lease-status — queryable lapse warning so the
  // 14-day YubiKey ceremony happens BEFORE the lease lapses (a hard
  // pubkey-cert outage under ENFORCE).
  if (method === "GET" && ROUTE_RE.ADMIN_CA_LEASE_STATUS.test(path)) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleCaLeaseStatus({
        activeLeaseNotAfterMs: activeCaLeaseNotAfterMs,
        now: () => Date.now(),
      }),
    );
  }

  // ── Admin: tier grant (#8) ────────────────────────────────────
  // POST /api/admin/tier-grant — the entitlement-WRITE path the manual
  // cash/Monero Pro flow uses: set a username's tier + expiry by hand.
  // Body: { username, tier, durationDays }. Admin-secret authed.
  if (method === "POST" && ROUTE_RE.ADMIN_TIER_GRANT.test(path)) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(await handleAdminTierGrant({ tiers: storage.tiers }, await readJson(request)));
  }

  // ── Vouchers (#9) — prepaid Pro, bearer codes ─────────────────
  // POST /api/admin/voucher/issue (admin) — mint a code, return it ONCE.
  if (method === "POST" && ROUTE_RE.ADMIN_VOUCHER_ISSUE.test(path)) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleIssueVoucher(
        { vouchers: new D1VoucherStorage(env.DB), tiers: storage.tiers },
        await readJson(request),
      ),
    );
  }
  // POST /api/admin/name-grant (admin) — set one name aside for a friend (nameGrant.ts); the code is returned ONCE.
  if (method === "POST" && ROUTE_RE.ADMIN_NAME_GRANT.test(path)) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(await handleIssueNameGrant({ vouchers: new D1VoucherStorage(env.DB) }, await readJson(request)));
  }
  // POST /api/voucher/redeem (PUBLIC) — the code is the bearer secret.
  if (method === "POST" && ROUTE_RE.VOUCHER_REDEEM.test(path)) {
    return finishPlain(
      await handleRedeemVoucher(
        { vouchers: new D1VoucherStorage(env.DB), tiers: storage.tiers },
        await readJson(request),
      ),
    );
  }

  // ── Feature rights policy (docs/payments-privacy-and-rails.md "configurable feature rights"; rightsPolicy.ts) ──
  if (ROUTE_RE.RIGHTS_POLICY_ADMIN.test(path) && (method === "GET" || method === "POST")) {
    const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
    if (auth) return finishPlain(auth);
    const rp = new D1RightsPolicyStorage(env.DB);
    return finish(method === "GET" ? await handleRightsPolicyAdminRead(rp, Date.now()) : await handleRightsPolicyPublish(rp, await readJson(request), Date.now(), paymentsConfigFromEnv(env.PAYMENTS_CONFIG).maxAheadDays));
  }
  if (method === "GET" && ROUTE_RE.RIGHTS_POLICY_PUBLIC.test(path)) {
    return finish(await handleRightsPolicyPublic(new D1RightsPolicyStorage(env.DB), Date.now()));
  }

  // ── Flagship Vault (docs/plans-and-backup-offer.md §10.4; vaultRoutes.ts) ──
  if (isVaultPath(path)) {
    const r = await handleVaultRoute(env, env.DB, paymentsConfigFromEnv(env.PAYMENTS_CONFIG), method, path, request, accountReadTokenDeps(storage, env));
    if (r) return finish(r);
  }

  // ── Blind-signed $1 vouchers (docs/payments-privacy-and-rails.md "As built") ──
  if (
    ROUTE_RE.PAYMENTS_CONFIG.test(path) ||
    ROUTE_RE.VOUCHERS_REDEEM.test(path) ||
    ROUTE_RE.VOUCHERS_ISSUE_ADMIN.test(path) ||
    ROUTE_RE.VOUCHERS_SUPPLY_ADMIN.test(path) ||
    ROUTE_RE.VOUCHERS_TEST_ISSUE.test(path) ||
    ROUTE_RE.VOUCHER_WALLET.test(path) ||
    ROUTE_RE.VOUCHERS_PAID_ISSUE.test(path) ||
    ROUTE_RE.VOUCHERS_STRIPE_CHECKOUT.test(path) ||
    ROUTE_RE.VOUCHERS_EXCHANGE.test(path) ||
    ROUTE_RE.VOUCHERS_BATCH_CHECKOUT.test(path) ||
    ROUTE_RE.VOUCHERS_BATCH_ISSUE.test(path) ||
    ROUTE_RE.VOUCHERS_APPLE_NOTIFICATIONS.test(path)
  ) {
    const voucherKeys = voucherSigningKeysFromEnv(env.VOUCHER_SIGNING_KEYS);
    const paymentsConfig = paymentsConfigFromEnv(env.PAYMENTS_CONFIG);
    const testIssue = env.VOUCHER_TEST_ISSUE === "1";
    const rails = voucherRailsDeps(env, voucherKeys, paymentsConfig);
    if (method === "GET" && ROUTE_RE.PAYMENTS_CONFIG.test(path)) {
      return finish(
        handlePaymentsConfig({
          config: paymentsConfig,
          keys: voucherKeys,
          testIssue,
          rails: railsSummary(rails),
          ohttp: await ohttpPublicConfigWithCommunity(env, env.CONTROL_APEX ?? "flagshipserver.com"),
          ...(vaultOn(env) ? { vaultKeys: vaultIncludedPublicKeys(vaultIncludedKeys(env), Date.now()) } : {}),
        }),
      );
    }
    // The rails (§11): a proof of payment buys blind signatures; no credential, nothing about the caller kept.
    if (method === "POST" && ROUTE_RE.VOUCHERS_PAID_ISSUE.test(path)) {
      return finish(await handlePaidIssue(rails, await readJson(request)));
    }
    if (method === "POST" && ROUTE_RE.VOUCHERS_STRIPE_CHECKOUT.test(path)) {
      return finish(await handleStripeVoucherCheckout(rails, await readJson(request)));
    }
    // Business (docs/plans-and-backup-offer.md "As built"): a company's invoiced batch, issued in chunks.
    if (method === "POST" && ROUTE_RE.VOUCHERS_BATCH_CHECKOUT.test(path)) {
      return finish(await handleStripeBatchCheckout(rails, await readJson(request)));
    }
    if (method === "POST" && ROUTE_RE.VOUCHERS_BATCH_ISSUE.test(path)) {
      return finish(await handleBatchIssue(rails, await readJson(request)));
    }
    // An org wallet's exchange after its key rotated: spends old vouchers, blind-signs as many fresh ones.
    if (method === "POST" && ROUTE_RE.VOUCHERS_EXCHANGE.test(path)) {
      return finish(
        await handleVoucherExchange(
          { keys: voucherKeys, config: paymentsConfig, store: new D1BlindVoucherStorage(env.DB), supply: new D1VoucherSupplyStorage(env.DB) },
          await readJson(request),
        ),
      );
    }
    if (method === "POST" && ROUTE_RE.VOUCHERS_APPLE_NOTIFICATIONS.test(path)) {
      return finishPlain(await handleAppleNotification(rails, await readJson(request)));
    }
    // Issuing: the admin secret (comps, tests) until the rails land; the gym's free test issue (30 at a time).
    if (method === "POST" && ROUTE_RE.VOUCHERS_ISSUE_ADMIN.test(path)) {
      const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
      if (auth) return finishPlain(auth);
      return finish(await handleVoucherIssue({ keys: voucherKeys, config: paymentsConfig, supply: new D1VoucherSupplyStorage(env.DB) }, await readJson(request)));
    }
    // The per-key supply ceiling (voucherSupply.ts): signed and spent per key and the recent alarms, for `npm run ops -- vouchers`.
    if (method === "GET" && ROUTE_RE.VOUCHERS_SUPPLY_ADMIN.test(path)) {
      const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
      if (auth) return finishPlain(auth);
      return finish(await handleVoucherSupplyReport(new D1VoucherSupplyStorage(env.DB), Date.now(), Number(new URL(request.url).searchParams.get("days") ?? 14)));
    }
    if (method === "POST" && ROUTE_RE.VOUCHERS_TEST_ISSUE.test(path)) {
      if (!testIssue) return finishPlain({ status: 404, body: { error: "issue-off", code: "issue-off" } });
      return finish(await handleVoucherIssue({ keys: voucherKeys, config: paymentsConfig, supply: new D1VoucherSupplyStorage(env.DB) }, await readJson(request), 30));
    }
    // Spending: no credential and nothing about the caller kept; also reachable through the OHTTP relay.
    if (method === "POST" && ROUTE_RE.VOUCHERS_REDEEM.test(path)) {
      return finish(
        await handleVoucherRedeem(
          {
            keys: voucherKeys,
            config: paymentsConfig,
            store: new D1BlindVoucherStorage(env.DB),
            tiers: storage.tiers,
            usernames: storage.usernames,
            meter: new D1MeterStorage(env.DB),
            spends: new D1VoucherSpendTxnStorage(env.DB),
            readTokens: accountReadTokenDeps(storage, env),
            rights: new D1RightsPolicyStorage(env.DB),
            orgs: { orgs: storage.orgs, usernames: storage.usernames, payments: paymentsConfig },
            ...(() => {
              const vault = vaultRedeemDeps(env, env.DB, paymentsConfig, voucherKeys);
              return vault ? { vault } : {};
            })(),
          },
          await readJson(request),
        ),
      );
    }
    const wm = path.match(ROUTE_RE.VOUCHER_WALLET);
    if (wm) {
      const username = decodeURIComponent(wm[1]!).toLowerCase();
      const store = new D1BlindVoucherStorage(env.DB);
      if (method === "GET") {
        return finish(await handleVoucherWalletGet({ store, readTokens: accountReadTokenDeps(storage, env) }, username, request.headers.get("authorization")));
      }
      if (method === "PUT") {
        return finish(
          await handleVoucherWalletPut(
            { store, directory: { identities: storage.deviceIdentities, nonces: new D1NonceStore(env.DB) } },
            username,
            directoryAuthorization(request, username, path),
            await request.text(),
          ),
        );
      }
    }
  }

  // ── Stripe (#11) — the convenient card lane ───────────────────
  // POST /api/stripe/webhook (Stripe → us). Needs the EXACT signed bytes, so
  // read request.text() (NOT readJson) and pass the Stripe-Signature header.
  if (method === "POST" && ROUTE_RE.STRIPE_WEBHOOK.test(path)) {
    const rawBody = await request.text();
    // The voucher rail's events (refunds, disputes, its own sessions) never reach the older tier/app handler.
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      /* the handler below answers 400 */
    }
    if (isVoucherStripeEvent(parsed)) {
      const rails = voucherRailsDeps(env, voucherSigningKeysFromEnv(env.VOUCHER_SIGNING_KEYS), paymentsConfigFromEnv(env.PAYMENTS_CONFIG));
      return finishPlain(
        await handleStripeVoucherWebhook({ ...rails, ...(env.STRIPE_WEBHOOK_SECRET ? { webhookSecret: env.STRIPE_WEBHOOK_SECRET } : {}) }, { rawBody, signature: request.headers.get("stripe-signature") }),
      );
    }
    return finishPlain(
      await handleStripeWebhook(
        {
          tiers: storage.tiers,
          stripeEvents: new D1StripeEventStore(env.DB),
          purchases: new D1AppPurchaseStorage(env.DB),
          marketplace: storage.marketplace,
          sales: new D1AppSalesStorage(env.DB),
          cutBps: parseCutBps(env.MARKETPLACE_CUT_BPS),
          config: stripeConfigFromEnv(env),
        },
        { rawBody, signature: request.headers.get("stripe-signature") },
      ),
    );
  }
  // POST /api/stripe/checkout (PUBLIC) — mint a hosted subscription Checkout URL.
  if (method === "POST" && ROUTE_RE.STRIPE_CHECKOUT.test(path)) {
    return finishPlain(
      await handleCreateCheckout(
        {
          tiers: storage.tiers,
          stripeEvents: new D1StripeEventStore(env.DB),
          config: stripeConfigFromEnv(env),
        },
        await readJson(request),
      ),
    );
  }
  // POST /api/stripe/app-checkout (PUBLIC) — mint a one-time app-purchase URL.
  if (method === "POST" && ROUTE_RE.STRIPE_APP_CHECKOUT.test(path)) {
    return finishPlain(
      await handleCreateAppCheckout(
        {
          tiers: storage.tiers,
          stripeEvents: new D1StripeEventStore(env.DB),
          purchases: new D1AppPurchaseStorage(env.DB),
          marketplace: storage.marketplace,
          config: stripeConfigFromEnv(env),
        },
        await readJson(request),
      ),
    );
  }

  if (method === "POST" && (m = path.match(ROUTE_RE.INSTALL_EVENTS))) {
    return finish(
      await handlePostInstallEvent(
        // Pass authCodes so the handler gates on serial-existence (#18).
        { storage: storage.installEvents, authCodes: storage.authCodes, orgSerialKnown: async (s: string) => (await storage.orgs.findServerCodeOrg(s)) !== null },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.INSTALL_EVENTS))) {
    const sinceSeq = parseInt(url.searchParams.get("since") ?? "0", 10) || 0;
    return finish(
      await handleGetInstallEvents(
        { storage: storage.installEvents },
        decodeURIComponent(m[1]!),
        sinceSeq,
      ),
    );
  }

  // ── Desktop-builder base-ISO manifest ──────────────────────────
  // Unauthenticated + rate-limited (the "iso-manifest" bucket lives in
  // rateLimit.ts and is applied at the edge in route.ts). The server is
  // the sole decider; the builder is a dumb executor.
  if (method === "POST" && ROUTE_RE.ISO_MANIFEST.test(path)) {
    return finish(
      handleIsoManifest(
        {
          blessedManifest: parseBlessedIsoManifest(env.FLAGSHIP_ISO_MANIFEST),
          blessedManifestArm64: parseBlessedIsoManifest(
            env.FLAGSHIP_ISO_MANIFEST_ARM64,
          ),
          seedManifest: parseBlessedIsoManifest(env.FLAGSHIP_ISO_SEED),
          seedManifestArm64: parseBlessedIsoManifest(env.FLAGSHIP_ISO_SEED_ARM64),
        },
        await readJson(request),
      ),
    );
  }

  // ── Provisioning-status channel (per-order install progress) ──
  if (method === "POST" && (m = path.match(ROUTE_RE.PROVISION_STATUS))) {
    const psFanout = buildOptionalV12PushFanout(env);
    return finish(
      await handlePostProvisionStatus(
        {
          storage: storage.provisionStatus,
          // Resolve SERIAL → owner (the auth-code records the username
          // that created the order) → push subscriptions, so each status
          // change wakes the owner's devices. All best-effort inside the
          // handler — a push failure never fails the status write.
          authCodes: storage.authCodes,
          // An org server's serial is its org's server code (no AuthCode): its timeline is kept too.
          orgSerialKnown: async (s: string) => (await storage.orgs.findServerCodeOrg(s)) !== null,
          pushTokens: storage.pushTokens,
          // Mirror the canonical phase onto the owner's demo_users row so the
          // demo install-progress timeline reads off this same channel (the
          // demo VPS bootstrap posts here now). Best-effort inside the handler.
          demoUsers: storage.demoUsers,
          // Activity feed: emit `server-online` on the first `live` report.
          auditEvents: storage.auditEvents,
          ...(psFanout ? { pushFanout: psFanout } : {}),
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
      ),
    );
  }
  if ((m = path.match(ROUTE_RE.BOX_PROXY_ORDER)) || (m = path.match(ROUTE_RE.BOX_PROXY_ALERT))) {
    const laneFanout = buildOptionalV12PushFanout(env);
    const laneDeps = {
      lane: storage.boxProxyLane,
      servers: storage.servers,
      usernames: storage.usernames,
      grants: storage.deviceCapabilityGrants,
      pushTokens: storage.pushTokens,
      ...(laneFanout ? { pushFanout: laneFanout } : {}),
      apex: env.CONTROL_APEX ?? "flagshipserver.com",
    };
    const domain = decodeURIComponent(m[1]!);
    const auth = request.headers.get("authorization");
    if (ROUTE_RE.BOX_PROXY_ORDER.test(path)) {
      if (method === "POST") return finish(await handlePostProxyOrder(laneDeps, domain, await readJson(request)));
      if (method === "GET") return finish(await handleGetProxyOrder(laneDeps, domain, path, auth));
    } else if (method === "POST") {
      return finish(await handlePostProxyAlert(laneDeps, domain, path, auth, new Uint8Array(await request.arrayBuffer())));
    }
    return finishPlain({ status: 405, body: { error: "method not allowed" } });
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.SERVER_SEEN))) {
    return finish(await handlePostServerSeen({ storage: storage.provisionStatus }, decodeURIComponent(m[1]!), await readJson(request)));
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.ORDER_HEALTH))) {
    return finish(
      await handleGetOrderHealth(
        { authCodes: storage.authCodes, servers: storage.servers, serverHealth: storage.serverHealth },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.PROVISION_STATUS))) {
    return finish(
      await handleGetProvisionStatus(
        { storage: storage.provisionStatus },
        decodeURIComponent(m[1]!),
      ),
    );
  }

  // ── Marketplace ──────────────────────────────────────────────
  if (method === "POST" && ROUTE_RE.MARKETPLACE_LIST.test(path)) {
    return finish(
      await handleMarketplaceList(
        {
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          servers: storage.servers,
          bundles: bundleStore(env.MARKETPLACE_BUNDLES),
          blockedInstallGrades: parseBlockedInstallGrades(env.MARKETPLACE_INSTALL_BLOCKED_GRADES),
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && ROUTE_RE.MARKETPLACE_SEARCH.test(path)) {
    const limit = parseInt(url.searchParams.get("limit") ?? "30", 10) || 30;
    const offset = parseInt(url.searchParams.get("offset") ?? "0", 10) || 0;
    const sortRaw = url.searchParams.get("sort");
    const sort = sortRaw === "newest" || sortRaw === "name" || sortRaw === "popular" ? sortRaw : undefined;
    return finish(
      await handleMarketplaceSearch(
        {
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          blockedInstallGrades: parseBlockedInstallGrades(env.MARKETPLACE_INSTALL_BLOCKED_GRADES),
        },
        {
          text: url.searchParams.get("q") ?? undefined,
          category: url.searchParams.get("cat") ?? undefined,
          verifiedOnly: url.searchParams.get("verified") === "1",
          limit,
          offset,
          sort,
        },
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.MARKETPLACE_GET))) {
    return finish(
      await handleMarketplaceGet(
        {
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          blockedInstallGrades: parseBlockedInstallGrades(env.MARKETPLACE_INSTALL_BLOCKED_GRADES),
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
      ),
    );
  }
  if (method === "DELETE" && (m = path.match(ROUTE_RE.MARKETPLACE_GET))) {
    return finish(
      await handleMarketplaceRemove(
        {
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          servers: storage.servers,
          bundles: bundleStore(env.MARKETPLACE_BUNDLES),
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }
  if (method === "PUT" && (m = path.match(ROUTE_RE.MARKETPLACE_BUNDLE))) {
    const declared = Number(request.headers.get("content-length") ?? "0");
    if (declared > MARKETPLACE_BUNDLE_MAX_BYTES) {
      return finishPlain({ status: 413, body: { error: "bundle too large", code: "bundle-too-large" } });
    }
    return finishPlain(
      await handleMarketplaceBundleUpload(
        { marketplace: storage.marketplace, usernames: storage.usernames, servers: storage.servers, bundles: bundleStore(env.MARKETPLACE_BUNDLES) },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        request.headers.get("x-flagship-request"),
        request.headers.get("x-flagship-signature"),
        new Uint8Array(await request.arrayBuffer()),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.MARKETPLACE_BUNDLE))) {
    if (!env.MARKETPLACE_BUNDLES) return finishPlain({ status: 503, body: { error: "marketplace bundles not configured" } });
    const found = await resolveMarketplaceBundle(
      { marketplace: storage.marketplace, usernames: storage.usernames },
      decodeURIComponent(m[1]!),
      decodeURIComponent(m[2]!),
    );
    if (!found.ok) return finishPlain(found.res);
    const obj = await env.MARKETPLACE_BUNDLES.get(found.key);
    if (!obj?.body) return finishPlain({ status: 404, body: { error: "bundle not found" } });
    return new Response(obj.body, {
      status: 200,
      headers: {
        "content-type": "application/gzip",
        "content-length": String(obj.size),
        "x-flagship-bundle-sha256": found.sha256Hex,
        "cache-control": "no-store",
      },
    });
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.MARKETPLACE_REPORT))) {
    return finishPlain(
      await handleMarketplaceReport(
        {
          marketplace: storage.marketplace,
          ...(env.MARKETPLACE_REPORT_SALT ? { reporterSalt: env.MARKETPLACE_REPORT_SALT } : {}),
          ...(env.MARKETPLACE_REPORT_THRESHOLD ? { threshold: Math.max(1, parseInt(env.MARKETPLACE_REPORT_THRESHOLD, 10) || 5) } : {}),
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        (await readJson(request)) as { reason?: unknown; note?: unknown } | undefined,
        clientIp(request),
      ),
    );
  }
  if (path.startsWith("/api/admin/marketplace/") && (ROUTE_RE.ADMIN_MARKETPLACE_REPORTS.test(path) || ROUTE_RE.ADMIN_MARKETPLACE_ACTION.test(path))) {
    const auth = authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: request.headers.get("x-admin-secret") });
    if (auth) return finishPlain(auth);
    const adminDeps = { marketplace: storage.marketplace, bundles: bundleStore(env.MARKETPLACE_BUNDLES) };
    if (method === "GET" && ROUTE_RE.ADMIN_MARKETPLACE_REPORTS.test(path)) {
      return finishPlain(
        await handleMarketplaceAdminReports(adminDeps, {
          ...(url.searchParams.get("creator") ? { creator: url.searchParams.get("creator")! } : {}),
          ...(url.searchParams.get("slug") ? { slug: url.searchParams.get("slug")! } : {}),
          all: url.searchParams.get("all") === "1",
        }),
      );
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_MARKETPLACE_ACTION))) {
      return finishPlain(
        await handleMarketplaceAdmin(adminDeps, m[1] as "takedown" | "restore" | "dismiss", (await readJson(request)) as Record<string, unknown> | undefined),
      );
    }
  }
  if (method === "POST" && (m = path.match(ROUTE_RE.MARKETPLACE_SCAN_RESULT))) {
    if (!env.MARKETPLACE_SCANNER_PUBKEY_HEX) {
      return finishPlain({
        status: 503,
        body: { error: "marketplace scanner not configured on this deployment" },
      });
    }
    let scannerPubkey: Uint8Array;
    try {
      const hex = env.MARKETPLACE_SCANNER_PUBKEY_HEX;
      scannerPubkey = new Uint8Array(hex.length / 2);
      for (let i = 0; i < scannerPubkey.length; i++) {
        scannerPubkey[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
    } catch {
      return finishPlain({ status: 500, body: { error: "scanner pubkey misconfigured" } });
    }
    return finish(
      await handleMarketplaceScanResult(
        { marketplace: storage.marketplace, scannerPubkey },
        await readJson(request),
      ),
    );
  }
  // POST /api/marketplace/:creator/:slug/price (CREATOR, #15) — creator-signed
  // self-serve pricing (distinct from the admin path below).
  if (method === "POST" && (m = path.match(ROUTE_RE.MARKETPLACE_SET_PRICE))) {
    return finishPlain(
      await handleCreatorSetAppPrice(
        {
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          servers: storage.servers,
        },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }

  // GET /api/developer/sales/:creator (CREATOR-signed, #15) — the developer
  // console payout report (ledger + rollups). Gated by a creator signature in
  // the query (?issuedAt=&sig=), not the admin secret.
  if (method === "GET" && (m = path.match(ROUTE_RE.DEVELOPER_SALES))) {
    return finishPlain(
      await handleDeveloperSales(
        {
          sales: new D1AppSalesStorage(env.DB),
          marketplace: storage.marketplace,
          usernames: storage.usernames,
          servers: storage.servers,
          cutBps: parseCutBps(env.MARKETPLACE_CUT_BPS),
        },
        decodeURIComponent(m[1]!),
        url.searchParams.get("issuedAt"),
        url.searchParams.get("sig"),
      ),
    );
  }

  // ── Paid apps (#14) — purchase entitlements + curated pricing ─
  // GET /api/users/:u/purchases — the install-what-you-own list, gated by the
  // account's read token like /pods (docs/account-read-token.md).
  if (method === "GET" && (m = path.match(ROUTE_RE.USER_PURCHASES))) {
    const gate = await gateAccountRead(storage, env, request, decodeURIComponent(m[1]!));
    if (gate) return gate;
    return finishRead(
      await handleListUserPurchases(
        { purchases: new D1AppPurchaseStorage(env.DB), marketplace: storage.marketplace },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // POST /api/admin/marketplace/:creator/:slug/price (ADMIN) — set a price.
  if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_APP_PRICE))) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleAdminSetAppPrice(
        { purchases: new D1AppPurchaseStorage(env.DB), marketplace: storage.marketplace },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }
  // POST /api/admin/marketplace/:creator/:slug/grant-purchase (ADMIN) — comp.
  if (method === "POST" && (m = path.match(ROUTE_RE.ADMIN_APP_GRANT_PURCHASE))) {
    const auth = authorizeAdmin({
      expected: env.FLAGSHIP_ADMIN_SECRET,
      provided: request.headers.get("x-admin-secret"),
    });
    if (auth) return finishPlain(auth);
    return finishPlain(
      await handleAdminGrantPurchase(
        { purchases: new D1AppPurchaseStorage(env.DB), marketplace: storage.marketplace },
        decodeURIComponent(m[1]!),
        decodeURIComponent(m[2]!),
        await readJson(request),
      ),
    );
  }

  // ── Push notifications ──────────────────────────────────────
  if (method === "GET" && ROUTE_RE.PUSH_VAPID_KEY.test(path)) {
    // Public endpoint — webapp fetches this to subscribe via the
    // PushManager. Key rotation is just a wrangler-secret swap; the
    // webapp re-fetches every time settings opens.
    if (!env.WEBPUSH_VAPID_PUBLIC_KEY_B64URL) {
      return finishPlain({
        status: 503,
        body: { error: "web push not configured on this deployment" },
      });
    }
    return finishPlain({
      status: 200,
      body: { key: env.WEBPUSH_VAPID_PUBLIC_KEY_B64URL },
    });
  }
  if (method === "POST" && ROUTE_RE.PUSH_REGISTER.test(path)) {
    return finish(
      await handlePushRegister(
        {
          pushTokens: storage.pushTokens,
          deviceIdentities: storage.deviceIdentities,
          usernames: storage.usernames,
          ...pushEndpointDeps(env),
        },
        await readJson(request),
      ),
    );
  }
  if (method === "POST" && ROUTE_RE.PUSH_RELAY.test(path)) {
    // Build the forwarder iff at least one provider's secrets are
    // wired. Otherwise the handler short-circuits with simulated:true
    // (preserves the dev-environment loop).
    const forwarder = buildOptionalPushForwarder(env);
    return finish(
      await handlePushRelay(
        {
          pushTokens: storage.pushTokens,
          deviceIdentities: storage.deviceIdentities,
          usernames: storage.usernames,
          servers: storage.servers,
          ...(forwarder ? { forwardToProviders: forwarder } : {}),
        },
        await readJson(request),
      ),
    );
  }
  if (method === "DELETE" && (m = path.match(ROUTE_RE.PUSH_REVOKE))) {
    // Admin override: only when the x-admin-secret header is present AND
    // matches. A present-but-wrong header is NOT admin (and is NOT a hard
    // 401/503 here) — it simply falls through to the owner-signed path,
    // which fails closed on its own if no valid envelope is supplied.
    const adminHeader = request.headers.get("x-admin-secret");
    const isAdmin =
      adminHeader != null &&
      authorizeAdmin({ expected: env.FLAGSHIP_ADMIN_SECRET, provided: adminHeader }) === null;
    return finish(
      await handlePushRevoke(
        {
          pushTokens: storage.pushTokens,
          deviceIdentities: storage.deviceIdentities,
          usernames: storage.usernames,
        },
        decodeURIComponent(m[1]!),
        await readJson(request),
        { isAdmin },
      ),
    );
  }

  // ── Flagship Inference (docs/build-modes.md) ─────────────────
  if (
    method === "POST" &&
    (ROUTE_RE.FREE_AI_TOKEN.test(path) || ROUTE_RE.FREE_AI_STATUS.test(path) || ROUTE_RE.FREE_AI_ALLOWANCE.test(path))
  ) {
    const inferenceSettings = await loadInferenceSettings(env);
    const freeAi: FreeAiDeps = {
      usernames: storage.usernames,
      servers: storage.servers,
      daemonStatus: storage.daemonStatus,
      meter: new D1MeterStorage(env.DB),
      rights: new D1RightsPolicyStorage(env.DB),
      tiers: storage.tiers,
      endpoint: parseBlessedInferenceEndpoint(env.FLAGSHIP_INFERENCE_ENDPOINT),
      tokenSecret: env.FLAGSHIP_INFERENCE_TOKEN_SECRET,
      config: freeAiConfigFrom(env, inferenceSettings),
      lineup: inferenceLineup(inferenceSettings),
    };
    const body = await readJson(request);
    if (ROUTE_RE.FREE_AI_TOKEN.test(path)) return finish(await handleFreeAiToken(freeAi, body));
    if (ROUTE_RE.FREE_AI_STATUS.test(path)) return finish(await handleFreeAiStatus(freeAi, body));
    return finishPlain(await handleFreeAiAllowance(freeAi, body));
  }

  // ── LLM promo ──────────────────────────────────────────────
  if (method === "POST" && ROUTE_RE.LLM_PROMO_ISSUE.test(path)) {
    const inferenceEndpoint = parseBlessedInferenceEndpoint(env.FLAGSHIP_INFERENCE_ENDPOINT);
    const inferenceSecret = env.FLAGSHIP_INFERENCE_TOKEN_SECRET;
    const issueBody = await readJson(request);
    // Anthropic, OpenAI and Google can't mint per-user keys with a hard
    // token cap, so only the metered in-house endpoint is offered; never
    // hand out a placeholder key the box can't use.
    const issueProvider = (issueBody as { request?: { provider?: unknown } } | undefined)?.request?.provider;
    if (issueProvider !== undefined && issueProvider !== "flagship") {
      return finish({ status: 410, body: { error: "only Flagship Inference is offered; use /api/free-ai/token" } });
    }
    return finish(
      await handleLlmPromoIssue(
        {
          llmPromo: storage.llmPromo,
          tiers: storage.tiers,
          usernames: storage.usernames,
          // #85 — enforce the demo rolling-token ceiling in production.
          demoLlmLedger: storage.demoLlmLedger,
          // The monthly "ai-tokens" allowance (metering core).
          meter: new D1MeterStorage(env.DB),
          rights: new D1RightsPolicyStorage(env.DB),
          // Both the endpoint AND the signing secret must be present for
          // a `flagship` issue; missing either ⇒ the handler's 503.
          inferenceEndpoint: inferenceSecret ? inferenceEndpoint : null,
          // For `provider:"flagship"` mint a scoped, short-lived (1h)
          // `.com`-signed token the metering shim verifies — NOT a real
          // upstream key. Refuse if the signing secret is unset (belt to
          // the handler's endpoint-configured check). Other providers are
          // refused above.
          mintProviderKey: async (args) => {
            if (args.provider === "flagship") {
              if (!inferenceSecret) throw new Error("inference token secret not configured");
              const keyId = `fp-${crypto.randomUUID()}`;
              const key = await mintScopedInferenceToken(
                {
                  username: args.username,
                  keyId,
                  iat: Date.now(),
                  exp: args.expiresAt,
                  dailyInputTokenCap: args.dailyInputTokenCap,
                  dailyOutputTokenCap: args.dailyOutputTokenCap,
                  serverFqdn: args.serverFqdn,
                },
                inferenceSecret,
              );
              return { key, providerKeyId: keyId };
            }
            throw new Error("only the flagship provider is offered");
          },
        },
        issueBody,
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.LLM_PROMO_STATUS))) {
    return finish(
      await handleLlmPromoStatus(
        {
          llmPromo: storage.llmPromo,
          tiers: storage.tiers,
          usernames: storage.usernames,
          mintProviderKey: async () => ({ key: "", providerKeyId: "" }),
          meter: new D1MeterStorage(env.DB),
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // Metering webhook — the in-house inference shim reports TRUE token
  // usage (model (b)). Authenticated by the scoped token the shim
  // re-presents; refused if the signing secret is unset.
  if (method === "POST" && ROUTE_RE.LLM_PROMO_USAGE.test(path)) {
    const inferenceSecret = env.FLAGSHIP_INFERENCE_TOKEN_SECRET;
    if (!inferenceSecret) {
      return finishPlain({ status: 503, body: { error: "in-house inference not configured" } });
    }
    const usageBody = (await readJson(request)) as
      | { inputTokens?: number; outputTokens?: number; model?: unknown }
      | undefined;
    const meter = new D1MeterStorage(env.DB);
    let reportedFor: string | null = null;
    const res = await handleLlmPromoUsage(
      {
        llmPromo: storage.llmPromo,
        meter,
        tiers: storage.tiers,
        verifyToken: async (token) => {
          const v = await verifyScopedInferenceToken(token, inferenceSecret);
          if (!v.ok) return { ok: false };
          // `.com`'s own calls (adapter review): the service's counters, never an account's.
          if (v.claims.service !== undefined) {
            return isInferenceService(v.claims.service)
              ? { ok: true, username: v.claims.username, service: v.claims.service }
              : { ok: false };
          }
          reportedFor = v.claims.username;
          return { ok: true, username: v.claims.username };
        },
        recordServiceUsage: async (service, inputTokens, outputTokens) => {
          const inferenceSettings = await loadInferenceSettings(env);
          await recordServiceUsage(
            {
              meter,
              tiers: storage.tiers,
              config: freeAiConfigFrom(env, inferenceSettings),
              lineup: inferenceLineup(inferenceSettings),
            },
            service,
            inputTokens,
            outputTokens,
          );
        },
      },
      usageBody,
    );
    // The same report also charges the free AI promotion (weekly top-up,
    // then starter reserve, plus the all-accounts daily counter).
    if (res.status === 200 && reportedFor && usageBody) {
      const inferenceSettings = await loadInferenceSettings(env);
      await recordFreeAiUsage(
        { meter, tiers: storage.tiers, config: freeAiConfigFrom(env, inferenceSettings) },
        reportedFor,
        usageBody.inputTokens ?? 0,
        usageBody.outputTokens ?? 0,
        // Charged at the catalog model's multiplier (.com's own settings, not the shim's word).
        chargeMultiplier(
          typeof usageBody.model === "string" ? usageBody.model : undefined,
          inferenceLineup(inferenceSettings),
        ),
      );
    }
    return finish(res);
  }

  // ── Entitlement revocation lists (N12c) ───────────────────────
  if (method === "POST" && ROUTE_RE.CERT_REVOCATIONS_POST.test(path)) {
    return finishPlain(
      await handlePostEntitlementRevocations(
        {
          storage: storage.entitlementRevocations,
          usernames: storage.usernames,
          grants: storage.deviceCapabilityGrants,
        },
        await readJson(request),
      ),
    );
  }
  if (method === "GET" && (m = path.match(ROUTE_RE.CERT_REVOCATIONS_GET))) {
    return finishPlain(
      await handleGetEntitlementRevocations(
        {
          storage: storage.entitlementRevocations,
          usernames: storage.usernames,
        },
        decodeURIComponent(m[1]!),
      ),
    );
  }
  // #88 — flexible-query revocation API. Daemons + webapp/phone fetch
  // with ?since=<ts> for incremental sync; ?certId=<hex> for an
  // interactive lookup.
  if (method === "GET" && ROUTE_RE.REVOCATIONS_LIST.test(path)) {
    const since = parseInt(url.searchParams.get("since") ?? "", 10);
    return finishPlain(
      await handleListRevocations(
        {
          storage: storage.entitlementRevocations,
          usernames: storage.usernames,
        },
        {
          username: url.searchParams.get("username") ?? undefined,
          since: Number.isFinite(since) ? since : undefined,
          certId: url.searchParams.get("certId") ?? undefined,
        },
      ),
    );
  }

  // ──────────────────────────────────────────────────────────────────
  // One admin-owned demo lifecycle: create-or-resume, status, and exact-ID
  // cleanup. Pairing and share acceptance are the only public writes: knowing a
  // demo username is the capability; pairing signs only a non-sensitive paired
  // session, and share-key-attestation only a per-share key for that account.
  if (path.startsWith("/api/dev/sample-user")) {
    const demoServers = createDemoServerRouter(env);
    const sshKeyIdRaw = env.DEMO_PUBLIC_SSH_KEY_ID;
    const sshKeyId = sshKeyIdRaw ? parseInt(sshKeyIdRaw, 10) : 0;
    // DNS cleanup on demo teardown: when the CF token is configured, hand
    // the demo handlers a CloudflareDnsClient so deleting a demo user also
    // reaps the per-box + per-user DNS records its server published —
    // otherwise the zone accumulates orphans (the leak that exhausted the
    // 200-record cap + broke cert issuance). Direct client (has
    // deleteByName); the broker has no delete RPC.
    const demoDns =
      env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
        ? new CloudflareDnsClient({
            apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
            zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
          })
        : undefined;
    const demoDeps = {
      storage: storage.demoUsers,
      usernames: storage.usernames,
      hetzner: demoServers,
      sshKeyId,
      audit: storage.auditEvents,
      ...(demoDns ? { dns: demoDns } : {}),
      apex: env.SERVICES_APEX ?? "flagship.services",
    };
    if (method === "POST" && (m = path.match(ROUTE_RE.DEMO_USER_PAIR))) {
      if (!env.DEMO_IRK_KEK) {
        return jsonResponse({ error: "demo pairing is not configured" }, 503);
      }
      return finishPlain(await handlePairDemoUser({
        storage: storage.demoUsers,
        demoIrkKek: hexDecode(env.DEMO_IRK_KEK),
        postOrder: async (fqdn, envelope) => {
          const response = await fetch(`https://${fqdn}/api/orders-from-user`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(envelope),
          });
          return { status: response.status };
        },
      }, decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.DEMO_USER_SHARE_KEY_ATTESTATION))) {
      if (!env.DEMO_IRK_KEK) {
        return jsonResponse({ error: "demo share acceptance is not configured" }, 503);
      }
      const demoUser = decodeURIComponent(m[1]!);
      const signed = await demoShareKeyAttestationRequest({
        storage: storage.demoUsers,
        demoIrkKek: hexDecode(env.DEMO_IRK_KEK),
      }, demoUser, await readJson(request));
      if (!signed.ok) return finishPlain(signed.response);
      return finishPlain(await handleShareKeyAttestation(
        { ca, usernames: storage.usernames, caGate, grants: storage.deviceCapabilityGrants },
        demoUser,
        { request: signed.request, signature: signed.signature },
      ));
    }
    if (method === "POST" && (m = path.match(ROUTE_RE.DEMO_USER_ORDER_UPDATE))) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      if (!env.DEMO_IRK_KEK) {
        return jsonResponse({ error: "demo update is not configured" }, 503);
      }
      return finishPlain(await handleOrderDemoUpdate({
        storage: storage.demoUsers,
        servers: storage.servers,
        secretMailbox: storage.secretMailbox,
        demoIrkKek: hexDecode(env.DEMO_IRK_KEK),
      }, decodeURIComponent(m[1]!), await readJson(request)));
    }
    // The example voi.ci page of a sample account (docs/sample-users.md "Example voi.ci page"): operator only, fixed
    // content signed here with the account's derived key; the body may only say `remove: true`.
    if (method === "POST" && (m = path.match(ROUTE_RE.DEMO_USER_VOICI_EXAMPLE_PAGE))) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      const voiciEnv = env as unknown as VoiciEnv;
      if (!env.DEMO_IRK_KEK || !voiciEnabled(voiciEnv) || !voiciEnv.VOICI) {
        return jsonResponse({ error: "demo example pages need DEMO_IRK_KEK, VOICI_ENABLED=on and the VOICI bucket" }, 503);
      }
      return finishPlain(await handleDemoVoiciExamplePage({
        ...voiciPagesDeps(voiciEnv, storage, requestDb),
        demos: storage.demoUsers,
        demoIrkKek: hexDecode(env.DEMO_IRK_KEK),
      }, decodeURIComponent(m[1]!), await readJson(request)));
    }
    if (method === "POST" && ROUTE_RE.DEMO_USER_CREATE.test(path)) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      const missingDemoConfig = [env.DEMO_IRK_KEK ? null : "DEMO_IRK_KEK", demoCreateMissingConfig(env)]
        .filter((v): v is string => !!v);
      if (!env.DEMO_IRK_KEK || missingDemoConfig.length) {
        return jsonResponse({ error: `demo creation requires ${missingDemoConfig.join(" + ")}` }, 503);
      }
      const demoCloud = createDemoCreateSettings(env);
      return finishPlain(await handleCreateDemoAccount({
        provisioning: storage.demoAccountProvisioning,
        demos: storage.demoUsers,
        authCodes: storage.authCodes,
        hetzner: demoCloud.client,
        demoIrkKek: hexDecode(env.DEMO_IRK_KEK),
        pqTrust: storage.pqTrust,
        defaultRegion: demoCloud.defaultRegion,
        defaultSize: demoCloud.defaultSize,
        ...(demoCloud.fallbackServerTypes ? { fallbackServerTypes: demoCloud.fallbackServerTypes } : {}),
        ...(demoCloud.image ? { hetznerImage: demoCloud.image } : {}),
        ...(sshKeyId && demoCloud.provider === "hetzner" ? { demoSshKeyId: sshKeyId } : {}),
        apex: env.SERVICES_APEX ?? "flagship.services",
        controlApex: env.CONTROL_APEX ?? "flagshipserver.com",
        ...(env.DEMO_INSTALLER_GIT_REF ? { installerGitRef: env.DEMO_INSTALLER_GIT_REF } : {}),
      }, await readJson(request)));
    }
    if (method === "POST" && ROUTE_RE.DEMO_USER_CLEANUP.test(path)) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      const servicesApex = env.SERVICES_APEX ?? "flagship.services";
      return finishPlain(await handleCleanupDemoAccount({
        provisioning: storage.demoAccountProvisioning,
        demos: storage.demoUsers,
        destroyServer: (serverId) => demoServers.destroyServer(serverId),
        voiciPages: { deleteAccount: (u: string) => deleteAccountPagesAndWallet(env, storage, u) },
        ...(demoDns ? {
          cleanupDns: async (username: string) => {
            const domain = `home.${username}.${servicesApex}`;
            await removeBoxDns(demoDns, domain);
            await removeAccountDns(demoDns, `${username}.${servicesApex}`);
          },
        } : {}),
      }, await readJson(request)));
    }
    if (method === "GET" && ROUTE_RE.DEMO_USER_LIST.test(path)) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      return finishPlain(await handleListDemoUsers(demoDeps));
    }
    if (method === "GET" && (m = path.match(ROUTE_RE.DEMO_USER_GET))) {
      {
        const _adminAuth = authorizeAdmin({
          expected: env.FLAGSHIP_ADMIN_SECRET,
          provided: request.headers.get("x-admin-secret"),
        });
        if (_adminAuth) return finishPlain(_adminAuth);
      }
      return finishPlain(await handleGetDemoUser(demoDeps, decodeURIComponent(m[1]!)));
    }
  }

  // Phase 1 of the gym recipe→cloud pipeline (docs/gym-recipe-to-hetzner.md)
  // and its teardown. gym-only; provision accepts an IRK priv to self-mint
  // entitlements — must never be enabled on prod. Fenced three ways: (1) the
  // env must be the gym env (CONTROL_APEX is the gym apex), (2) the admin
  // secret header, and (3) the demo cloud must be configured. Prod uses the
  // entitlement relay instead.
  if (method === "POST" && (ROUTE_RE.GYM_PROVISION.test(path) || ROUTE_RE.GYM_TEARDOWN.test(path))) {
    const controlApex = env.CONTROL_APEX ?? "flagshipserver.com";
    if (!controlApex.startsWith("gym.")) {
      return jsonResponse({ error: "not found" }, 404);
    }
    {
      const _adminAuth = authorizeAdmin({
        expected: env.FLAGSHIP_ADMIN_SECRET,
        provided: request.headers.get("x-admin-secret"),
      });
      if (_adminAuth) return finishPlain(_adminAuth);
    }
    if (ROUTE_RE.GYM_TEARDOWN.test(path)) {
      const [label] = Object.entries(parseUpCloudLabels(env.UPCLOUD_EXTRA_LABELS));
      if (!env.UPCLOUD_TOKEN || !label) {
        return jsonResponse({ error: "gym teardown requires UPCLOUD_TOKEN + UPCLOUD_EXTRA_LABELS" }, 503);
      }
      const dns =
        env.CLOUDFLARE_DNS_API_TOKEN && env.CLOUDFLARE_SERVICES_ZONE_ID
          ? new CloudflareDnsClient({
              apiToken: env.CLOUDFLARE_DNS_API_TOKEN,
              zoneId: env.CLOUDFLARE_SERVICES_ZONE_ID,
            })
          : undefined;
      const result = await handleGymTeardown(
        {
          cloud: createUpCloudClient({ token: env.UPCLOUD_TOKEN }),
          label: { key: label[0], value: label[1] },
          ...(dns ? { dns: { listAll: () => dns.listAll(), deleteById: (id: string) => dns.deleteById(id) } } : {}),
          servicesApex: env.SERVICES_APEX ?? "flagship.services",
        },
        (await readJson(request)) as GymTeardownBody | undefined,
      );
      return jsonResponse(result.body, result.status);
    }
    const missingCloud = demoCreateMissingConfig(env);
    if (missingCloud) {
      return jsonResponse({ error: `gym provision requires ${missingCloud} on the Worker` }, 503);
    }
    const gymCloud = createDemoCreateSettings(env);
    const gymSshKeyRaw = env.DEMO_PUBLIC_SSH_KEY_ID;
    const gymSshKeyId = gymSshKeyRaw ? parseInt(gymSshKeyRaw, 10) : 0;
    return finishPlain(
      await handleGymProvision(
        {
          usernames: storage.usernames,
          authCodes: storage.authCodes,
          cloud: gymCloud.client,
          ...(gymSshKeyId && gymCloud.provider === "hetzner" ? { demoSshKeyId: gymSshKeyId } : {}),
          defaultRegion: gymCloud.defaultRegion,
          defaultSize: gymCloud.defaultSize,
          ...(gymCloud.fallbackServerTypes ? { fallbackServerTypes: gymCloud.fallbackServerTypes } : {}),
          ...(gymCloud.image ? { image: gymCloud.image } : {}),
        },
        await readJson(request),
      ),
    );
  }

  return null;
}

/** v1.2 Phase 5 — null when no push provider is configured. */
function buildOptionalV12PushFanout(env: ControlPlaneEnv) {
  const forwarder = buildOptionalPushForwarder(env);
  return forwarder ? wrapForwarderAsV12Fanout(forwarder) : null;
}

/** Web Push / UnifiedPush endpoints never name `.com` itself, and must resolve to public addresses when registered. */
export function pushEndpointPolicy(env: Pick<ControlPlaneEnv, "CONTROL_APEX">): PushEndpointPolicy {
  return { blockedHosts: env.CONTROL_APEX ? [env.CONTROL_APEX] : [] };
}

function pushEndpointDeps(env: ControlPlaneEnv) {
  return {
    pushEndpointPolicy: pushEndpointPolicy(env),
    checkPushEndpointHost: (url: URL) => resolvePushEndpointHost(url, globalThis.fetch as unknown as FetchLike),
  };
}

export function buildOptionalPushForwarder(env: ControlPlaneEnv) {
  const apnsConfigured =
    !!env.APNS_KEY_ID &&
    !!env.APNS_TEAM_ID &&
    !!env.APNS_PRIVATE_KEY_PEM &&
    !!env.APNS_BUNDLE_ID;
  const fcmConfigured = !!env.FCM_SERVICE_ACCOUNT_JSON && !!env.FCM_PROJECT_ID;
  const webpushConfigured =
    !!env.WEBPUSH_VAPID_PRIVATE_KEY_PEM &&
    !!env.WEBPUSH_VAPID_PUBLIC_KEY_B64URL &&
    !!env.WEBPUSH_CONTACT;
  if (!apnsConfigured && !fcmConfigured && !webpushConfigured) return null;
  return buildPushForwarder({
    endpointPolicy: pushEndpointPolicy(env),
    ...(apnsConfigured
      ? {
          apns: {
            keyId: env.APNS_KEY_ID!,
            teamId: env.APNS_TEAM_ID!,
            privateKeyPem: env.APNS_PRIVATE_KEY_PEM!,
            bundleId: env.APNS_BUNDLE_ID!,
            host: env.APNS_HOST,
          },
        }
      : {}),
    ...(fcmConfigured
      ? {
          fcm: {
            serviceAccountJson: env.FCM_SERVICE_ACCOUNT_JSON!,
            projectId: env.FCM_PROJECT_ID!,
          },
        }
      : {}),
    ...(webpushConfigured
      ? {
          webpush: {
            vapidPrivateKeyPem: env.WEBPUSH_VAPID_PRIVATE_KEY_PEM!,
            vapidPublicKeyB64Url: env.WEBPUSH_VAPID_PUBLIC_KEY_B64URL!,
            contact: env.WEBPUSH_CONTACT!,
          },
        }
      : {}),
  });
}

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// Returns `any` because the handlers in @flagship/control-plane all
// re-validate input shape internally. Casting to specific body types here
// would be busy-work without adding safety.
async function readJson(request: Request): Promise<any> {
  if (request.method === "GET" || request.method === "HEAD") return undefined;
  const text = await request.text();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Parse the `FLAGSHIP_ISO_MANIFEST` env var (a JSON string of the
 * IsoManifest shape) into a manifest, or null when unset / unparseable /
 * shape-invalid. NEVER throws — a bad config simply degrades to
 * "unconfigured", and POST /api/iso-manifest then answers
 * `{ download: null }` rather than failing the builder's launch.
 */
function parseBlessedIsoManifest(raw: string | undefined): IsoManifest | null {
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const m = parsed as Record<string, unknown>;
  if (
    typeof m.version !== "string" ||
    typeof m.url !== "string" ||
    typeof m.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/i.test(m.sha256) ||
    typeof m.sizeBytes !== "number" ||
    !Number.isInteger(m.sizeBytes) ||
    typeof m.attestation !== "string"
  ) {
    return null;
  }
  return {
    version: m.version,
    url: m.url,
    sha256: m.sha256,
    sizeBytes: m.sizeBytes,
    attestation: m.attestation,
  };
}

function finish(r: HandlerResponseWithHeaders): Response {
  const headers = new Headers({ "content-type": "application/json" });
  if (r.headers) for (const [k, v] of Object.entries(r.headers)) headers.set(k, v);
  return new Response(JSON.stringify(r.body), { status: r.status, headers });
}

/**
 * Runs one code protection call and counts how it ended (totpOutcomeLog.ts):
 * `ok`, the refusal's `code`, or `internal-error` for a throw, which is then
 * rethrown for route()'s catch to answer.
 */
async function totpOutcome(
  db: D1Database,
  options: ControlPlaneOptions,
  endpoint: TotpOutcomeEndpoint,
  run: () => Promise<HandlerResponse>,
): Promise<Response> {
  const note = async (outcome: string): Promise<void> => {
    const p = recordTotpOutcome(db, endpoint, outcome);
    if (options.waitUntil) options.waitUntil(p);
    else await p;
  };
  let r: HandlerResponse;
  try {
    r = await run();
  } catch (err) {
    await note("internal-error");
    throw err;
  }
  await note(outcomeOf(r.status, r.body));
  return finishPlain(r);
}

function finishPlain(r: HandlerResponse): Response {
  return new Response(JSON.stringify(r.body), {
    status: r.status,
    headers: { "content-type": "application/json" },
  });
}

/** Private per-account reads answer `private, no-store` so no cache keeps them. */
function finishRead(r: HandlerResponseWithHeaders): Response {
  return finish({ ...r, headers: { ...(r.headers ?? {}), ...ACCOUNT_READ_HEADERS } });
}

/** Everything the custom-name handlers need (docs/named-links.md); the dibs part is the same window and proofs as the account-name claim. */
function voiciNamesDeps(storage: D1Storage, env: ControlPlaneEnv) {
  return {
    usernames: storage.usernames,
    voiciLinks: storage.voiciLinks,
    voiciNames: storage.voiciNames,
    names: storage.names,
    tiers: storage.tiers,
    rights: new D1RightsPolicyStorage(env.DB),
    grants: storage.deviceCapabilityGrants,
    auditEvents: storage.auditEvents,
    dibs: {
      claims: storage.nameDibsClaims,
      window: parseDibsWindow(env.DIBS_WINDOW_START, env.DIBS_WINDOW_END),
      fetch: (url: string, init?: Parameters<DibsFetch>[1]) => fetch(url, init),
    },
    appRunning: appRunningCheck(storage, Date.now()),
  };
}

/** Account deletion: the voi.ci page and calls, and the sealed voucher wallet (its vouchers are on the phones). */
async function deleteAccountPagesAndWallet(env: ControlPlaneEnv, storage: D1Storage, username: string): Promise<void> {
  await deleteVoiciAccount(env, storage, username);
  await new D1BlindVoucherStorage(env.DB).deleteWallet(username.toLowerCase());
}

/** Who may read each org GET (docs/account-read-token.md "Org routes"); `plan` and the invite offer are not gated. */
export function orgReadScope(sub: string): OrgReadScope {
  if (sub === "log" || sub === "export") return "admin";
  if (sub === "keys") return "admin-or-box";
  if (sub === "authority" || sub === "seats" || sub === "ceremonies") return "joining";
  return "any";
}

function accountReadTokenDeps(storage: D1Storage, env: ControlPlaneEnv) {
  return {
    secret: env.ACCOUNT_READ_TOKEN_SECRET,
    usernames: storage.usernames,
    servers: storage.servers,
    demoUsers: storage.demoUsers,
    nonces: new D1NonceStore(env.DB),
    authStates: new D1AuthStateStorage(env.DB as D1Database),
    commandReplay: (accountId: string) => new D1CommandReplayStore(env.DB as D1Database, accountId),
  };
}

/** `.com`'s command lane to the boxes (boxCommandLane.ts, Q01 P29); a kept `server.order` also becomes the account's order. */
function boxCommandLaneDeps(storage: D1Storage, env: ControlPlaneEnv): BoxCommandLaneDeps {
  const deps = authStateDeps(storage, env);
  return {
    commands: new D1BoxCommandStorage(env.DB as D1Database),
    accountState: (accountId) => comAccountCommandState(deps, accountId),
    now: () => Date.now(),
    onServerOrder: async (accountId, command) => {
      const username = await deps.store.usernameFor(accountId);
      if (username) await recordServerOrderCommand(storage.serverOrders, username, command);
    },
    onDecommission: (_accountId, command, server) => recordDecommissionCommand(storage.serverEvictions, command, server),
  };
}

/** A migration's freeze hands its `server.decommission` to the box command lane of the host's account. */
function migrationDecommission(storage: D1Storage, env: ControlPlaneEnv) {
  const authStates = new D1AuthStateStorage(env.DB as D1Database);
  const accountOf = async (host: string) => {
    const reg = await storage.servers.get(host.toLowerCase());
    return reg ? ((await authStates.accountIdFor(reg.username)) ?? null) : null;
  };
  return {
    serverIdOf: async (host: string) => {
      const accountId = await accountOf(host);
      const head = accountId ? await comAccountCommandState(authStateDeps(storage, env), accountId) : null;
      const servers = head?.head.body.servers as ReadonlyArray<{ serverId: string; domain: string }> | undefined;
      return servers?.find((x) => x.domain === host.toLowerCase())?.serverId ?? null;
    },
    deposit: async (body: unknown) => {
      const c = (body as { command?: { accountId?: unknown } }).command;
      return handlePostBoxCommand(boxCommandLaneDeps(storage, env), typeof c?.accountId === "string" ? c.accountId : "", body);
    },
  };
}

/** The authorization-state service (pq-suites.md §28, §32), with content-free pushes to the account's devices. */
/** Receipt-key certificates: the committed ones, plus the gym's (`HEAD_RECEIPT_KEY_CERTS`). */
export function receiptKeyCerts(env: ControlPlaneEnv): unknown[] {
  let extra: unknown[] = [];
  try {
    const parsed = env.HEAD_RECEIPT_KEY_CERTS ? (JSON.parse(env.HEAD_RECEIPT_KEY_CERTS) as unknown) : [];
    if (Array.isArray(parsed)) extra = parsed;
  } catch {
    extra = [];
  }
  return [...(committedReceiptKeys as { certs: unknown[] }).certs, ...extra];
}

/** The account's encrypted recovery-code secret while the code check is on (INTERIM until P25 makes it per person). */
async function recoveryTotpSecretFor(storage: D1Storage, env: ControlPlaneEnv, accountId: string): Promise<string | undefined> {
  const username = await new D1AuthStateStorage(env.DB as D1Database).usernameFor(accountId);
  return username ? (await storage.recoveryTotp.get(username))?.secretEncrypted || undefined : undefined;
}

export function authStateDeps(storage: D1Storage, env: ControlPlaneEnv): AuthStateServiceDeps {
  const store = new D1AuthStateStorage(env.DB as D1Database);
  const forwarder = buildOptionalPushForwarder(env);
  const push = forwarder ? buildAuthStateNotifier(forwarder) : null;
  return {
    store,
    replay: (accountId) => new D1CommandReplayStore(env.DB as D1Database, accountId),
    ...(env.AUTH_STATE_GYM === "1" ? { gym: true } : {}),
    ...(env.FLAGSHIP_RECOVERY_PROOF_SECRET ? { recoveryProofSecret: env.FLAGSHIP_RECOVERY_PROOF_SECRET } : {}),
    escrow: { records: new D1RecoveryRecordV4Storage(env.DB as D1Database), passkeyPolicy: recoveryPasskeyPolicy(env.CONTROL_APEX) },
    ...(env.HEAD_RECEIPT_KEY && /^[0-9a-f]{128}$/.test(env.HEAD_RECEIPT_KEY) ? { receiptSecret: hexToBytes(env.HEAD_RECEIPT_KEY) } : {}),
    grantRecipient: (accountId, personId) =>
      grantRecipientV4(new D1RecoveryRecordV4Storage(env.DB as D1Database), async (id) => !!(await recoveryTotpSecretFor(storage, env, id)), accountId, personId),
    umk: new D1UmkRotationStorage(env.DB as D1Database),
    dropRevoked: async (accountId, credIds) => {
      await new D1CredentialDirectoryStorage(env.DB as D1Database).dropCredentials(accountId, credIds);
      await new D1UmkRotationStorage(env.DB as D1Database).dropCredentials(accountId, credIds);
    },
    ...(push
      ? {
          notify: async (accountId: string) => {
            const username = await store.usernameFor(accountId);
            if (!username) return;
            const tokens = await storage.pushTokens.listByUser(username);
            await push(tokens.map((t) => ({ tokenId: t.tokenId, platform: t.platform, providerToken: t.providerToken })));
          },
        }
      : {}),
  };
}

/** Refuses a read of `username`'s private state without its read token
 *  (docs/account-read-token.md); null when the read may go ahead. */
async function gateAccountRead(
  storage: D1Storage,
  env: ControlPlaneEnv,
  request: Request,
  username: string,
): Promise<Response | null> {
  const check = await requireAccountRead(
    accountReadTokenDeps(storage, env),
    username,
    request.headers.get("authorization"),
  );
  return check.ok ? null : finish(check.response);
}

/** Refuses a server's consume-once deposit read unless it carries that server's own read
 *  token (box STK-minted); null when the read may go ahead. Demo accounts pass. */
async function gateServerRead(
  storage: D1Storage,
  env: ControlPlaneEnv,
  request: Request,
  host: string,
): Promise<Response | null> {
  const check = await requireServerRead(accountReadTokenDeps(storage, env), host, request.headers.get("authorization"));
  return check.ok ? null : finish(check.response);
}

/**
 * Start together the reads an account route is about to make one after the
 * other: the account-gone lookups, the caller's device row and grant (signed
 * requests), or the signer row behind a bearer read token. They leave as one D1
 * round trip and the handlers' own reads are then answered from memory
 * (RequestD1). Nothing here decides anything and a failed read is ignored: the
 * handler asks again for itself.
 */
async function warmAccountReads(
  storage: D1Storage,
  env: ControlPlaneEnv,
  request: Request,
  account: string,
): Promise<void> {
  const a = account.toLowerCase();
  const deviceId = request.headers.get("x-flagship-device-id");
  const devicePub = request.headers.get("x-flagship-device-pub");
  // Decide what to read before reading anything: the reads below go out as one
  // batch only if they are all started in the same turn.
  const claims =
    deviceId && devicePub
      ? null
      : await peekAccountReadToken(env.ACCOUNT_READ_TOKEN_SECRET, request.headers.get("authorization"));
  const reads: Promise<unknown>[] = [storage.demoUsers.get(a), storage.usernames.get(a)];
  if (deviceId && devicePub) {
    reads.push(storage.deviceIdentities.get(a, deviceId.toLowerCase()));
    reads.push(storage.deviceCapabilityGrants.getByDevicePub(devicePub.toLowerCase()));
  } else if (claims && claims.u === a) {
    if (claims.sub.startsWith("c:")) reads.push(new D1AuthStateStorage(env.DB as D1Database).headForName(claims.u));
    else if (claims.sub.startsWith("s:")) reads.push(storage.servers.get(claims.sub.slice(2)));
  }
  await Promise.all(reads.map((r) => r.catch(() => undefined)));
}

function accountDirectoryDeps(storage: D1Storage, db: D1Database) {
  return {
    usernames: storage.usernames,
    identities: storage.deviceIdentities,
    grants: storage.deviceCapabilityGrants,
    accountProfiles: storage.accountProfiles,
    selfProfiles: storage.deviceSelfProfiles,
    managedProfiles: storage.deviceManagedProfiles,
    keyGrants: storage.accountDirectoryKeyGrants,
    pushTokens: storage.pushTokens,
    nonces: new D1NonceStore(db),
    callKeys: storage.voiciCalls,
    receiveKeys: storage.accountKeyRotations,
  };
}

function accountKeyRotationDeps(storage: D1Storage, db: D1Database | undefined) {
  return {
    usernames: storage.usernames,
    rotations: storage.accountKeyRotations,
    adminRootRotations: storage.adminRootRotations,
    identities: storage.deviceIdentities,
    grants: storage.deviceCapabilityGrants,
    pushTokens: storage.pushTokens,
    webauthnRecovery: storage.webauthnRecovery,
    accountProfiles: storage.accountProfiles,
    managedProfiles: storage.deviceManagedProfiles,
    // The Worker always binds DB; the type allows its absence for the test harnesses.
    nonces: new D1NonceStore(db as D1Database),
    pqTrust: storage.pqTrust,
    servers: storage.servers,
    callKeys: storage.voiciCalls,
  };
}

function directoryAuthorization(request: Request, accountId: string, path: string) {
  const deviceId = request.headers.get("x-flagship-device-id");
  const signerPubHex = request.headers.get("x-flagship-device-pub");
  const requestId = request.headers.get("x-flagship-request-id");
  const issuedAtRaw = request.headers.get("x-flagship-issued-at");
  const signature = request.headers.get("x-flagship-signature");
  const issuedAt = issuedAtRaw === null ? Number.NaN : Number(issuedAtRaw);
  if (!deviceId || !signerPubHex || !requestId || !Number.isFinite(issuedAt) || !signature) {
    return undefined;
  }
  return {
    request: {
      accountId: accountId.toLowerCase(),
      deviceId: deviceId.toLowerCase(),
      signerPubHex: signerPubHex.toLowerCase(),
      method: request.method.toUpperCase(),
      path,
      requestId,
      issuedAt,
    },
    signature,
  };
}

/** Decode a hex string into bytes. Used by the DEMO_IRK_KEK secret
 *  loader; throws on non-hex / odd-length input so a malformed secret
 *  surfaces at deploy time rather than at the first admin-claim
 *  request. */
function hexDecode(s: string): Uint8Array {
  if (s.length % 2 !== 0) throw new Error("DEMO_IRK_KEK must be even-length hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error("DEMO_IRK_KEK contains non-hex characters");
    out[i] = v;
  }
  return out;
}

/** RS256 with the Domain Connect key (control-plane domainConnect.ts). */
async function domainConnectSigner(pem: string): Promise<(data: Uint8Array) => Promise<Uint8Array>> {
  const der = Uint8Array.from(atob(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  return async (data) => new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, data));
}
