import type { SchemaVersionStorage } from "@flagship/storage";
import type { HandlerResponse } from "./types.js";

/**
 * Migration-ledger visibility (OPS-2).
 *
 * The `.com` D1 migration path is manual + out-of-band (one `wrangler d1
 * execute --file` per file), so prod D1 silently drifts from the repo's
 * migration set. The `schema_version` ledger (migration 0049) records
 * which migrations an operator has applied; this handler reads the ledger
 * back and diffs it against the repo's KNOWN migration set so drift is
 * visible at a glance from `GET /api/admin/schema-status`.
 *
 * This is a READ/visibility tool, not an auto-migrator. Recording happens
 * out-of-band (the operator runs the migrations and then stamps the ledger,
 * either manually or via the admin POST stamp endpoint).
 *
 * The known set is embedded here (the Worker has no filesystem). It MUST
 * stay in lockstep with packages/storage/migrations/*.sql — a unit test
 * (tests/schemaStatus.test.ts) asserts this constant equals the actual
 * on-disk filenames, so a new migration that forgets to update the list
 * fails CI rather than silently under-reporting drift.
 */
export const KNOWN_MIGRATIONS: readonly string[] = [
  "0001", "0002", "0003", "0004", "0005", "0006", "0007", "0008",
  "0009", "0010", "0011", "0012", "0013", "0014", "0015", "0016",
  "0017", "0018", "0019", "0020", "0021", "0022", "0023", "0024",
  "0025", "0026", "0027", "0028", "0029", "0030", "0031", "0032",
  "0033", "0034", "0035", "0036", "0037", "0038", "0039", "0040",
  "0041", "0042", "0043", "0044", "0045", "0046", "0047", "0048",
  "0049", "0050", "0051", "0052", "0053", "0054", "0055", "0056",
  "0057", "0058", "0059", "0060", "0061", "0062", "0063", "0064",
  "0065", "0066", "0067", "0068",
  // Metering core: one counter per (account, resource, period).
  "0069",
  // Metering: batch ids that make relay usage reports idempotent.
  "0070",
  // 0071–0079 are deliberately absent: this branch's feature migrations were
  // parked in a far block (0080+) while main kept allocating organically from
  // 0067 upward (it took 0067 and 0068 before the merge). The prod
  // schema_version ledger stores only the 4-digit prefix, so a shared number
  // would have made the deploy-time drift gate false-pass; the parked numbers
  // stay where prod stamped them, and 0069–0079 were left for main's next
  // organic allocations (0069 and 0070 so far).
  "0080",
  "0081",
  "0082",
  // Private account/device naming: the clean directory schema.
  "0083",
  // Box-signed health reports (memory, OOM kills, daemon restarts, tunnel).
  "0084",
  // The anonymous repo adapter queue (published to a public repo) + do-not-adapt list.
  "0085",
  // Repo adapter verdict attempts + install complaints.
  "0086",
  // Share this server: offers, the second account's boot copy, its inbox.
  "0087",
  // feat/marketplace — carries the app manifest JSON on the listing (Blocker 1).
  // Parked at 0090 (main skips 0088–0094 for the feature branches); the prod
  // ledger stores only the 4-digit prefix.
  "0090",
  // feat/marketplace — app_sales payout ledger (#15 developer payouts).
  "0091",
  // Name dibs claims (feat/named-links; main skips 0088–0094 for the feature branches).
  "0092",
  // Voucher kinds: name change + dibs claim (feat/custom-names).
  "0093",
  // Name-change history + rate limit (feat/custom-names).
  "0094",
  // The capability table behind own-key AI model menus.
  "0095",
  // The owner's server order (who leads, who's next).
  "0096",
  // A co-manager's devices to wake when a shared server waits to start.
  "0097",
  // Erase the plaintext auto-unlock leases (v1 is gone).
  "0098",
  // Who signed each service invite (admin or member tier) and from which device.
  "0100",
  // Hourly counts of rate-limit refusals and near-limit passes.
  "0101",
  // The signed revoke beside each revoked service invite (the box verifies it).
  "0102",
  // Flagship Inference's server-side settings and their history.
  "0103",
  // Peer backup between accounts: holders, leases, spent tokens, sealed roots.
  "0104",
  // The signatures a re-pair carried, kept so a box can verify the swap itself.
  "0105",
  // The hub's list of hosts boxes' AI calls may leave through, and per-host totals.
  "0106",
  // Which servers are locked, so no auto-unlock lease is released for them.
  "0107", "0108", "0109",
  // A server's disk key sealed to the watch's boot-only key, for approving a start-up with the phone locked.
  "0110",
  // Custom voi.ci names, their changes and retired codes (named links).
  "0111",
  // Recovery passkey key, one-use challenges, server-seen reports.
  "0112",
  // Signed community adapter attestations, the adapter index chain, distinct complaint sources.
  "0113",
  // The key each box keeps on /boot for unlocking, vouched for by its STK.
  "0114",
  // Hybrid key bindings, the boot-key binding's hybrid signature, assurance policy per scope.
  "0115",
  // Owner-signed assurance policy changes, chained per scope.
  "0116",
  // The owner's hybrid signature beside the server order's classical one.
  "0117",
  // Boot unlock v2: the hybrid boot key's material and the v2 request extensions.
  "0118",
  // Canary update receipts: counts per release, cohort, profile and day (V02).
  "0119",
  // The serving authority: servers.reg_gen, policies, delegations, leases, the revocation log and relay acks.
  "0120",
  // The certificate issuance service: orders, the service's ACME account URL, the CA back-off, CA revocations.
  "0121",
  // The relay mesh: the relay log and its triggers, admitted relays, directories, mesh-key epochs.
  "0122",
  // voi.ci pages and Messages: pages, pieces, the mailbox, blocks, revoked browser keys, drafts, the state blob.
  "0123",
  // voi.ci abuse: attestation counters, Messages enrollments, App Attest keys, reports, bans, takedowns.
  "0124",
  // voi.ci reply alerts: a visitor's opt-in Web Push subscription, bound to one conversation.
  "0125",
  // Relay log: device-grant-revoke for the apps' grant ids (UUIDs), not only 64-hex ones.
  "0126",
  // voi.ci namespace: one `names` registry for usernames, link names, codes and reserved words (unique safety key).
  "0127",
  // voi.ci: browser-key revocations keyed by (browser key, pseudonym), so one pseudonym never signs another's out.
  "0128",
  // voi.ci: the one page each pseudonym may write to (bound at its first accepted send).
  "0129",
  // Abuse reports for links and apps, notices to an account, suspensions (docs/abuse-handling.md).
  "0130",
  // voi.ci: the owner removed their page (removed_at; the row keeps its seq for anti-replay).
  "0131",
  // Messages: a second account on a device this month enrolls on the slow tier for good (slow_tier).
  "0132",
  // Direct access: owner-signed orders, box address updates, the fshp.app name registry, the `direct` certificate class.
  "0133",
  // Retail box claims: the phone's pre-registered box key per AuthCode, and the blind remote-claim mailbox.
  "0134",
  // UnifiedPush: push_tokens.platform may be 'unifiedpush' (table rebuilt for the CHECK).
  "0136",
  // voi.ci link-name changes say what they were (op) and whether they count; custom domains' 30-day lapse grace.
  "0137",
  // Quantum-safe stage 1: hybrid companions of admin-root rotations and device grants (pq_json, pq_signature_json).
  "0138",
  // Enterprise accounts: org rows, every signed org object and the org's audit hash chain.
  "0141",
  // voi.ci calls: per-page daily ring counts, one live call per account, VoIP tokens, call allows, missed calls.
  "0146",
  // voi.ci calls answered while locked: each device's bound call-only key and the revocations.
  "0147",
  // Enterprise accounts: index org_objects by (kind, object_key) for the org server code serial lookup.
  "0148",
  // voi.ci call modes: ring-back channels, rings in progress, spent proofs of work, blocked anonymous callers.
  "0149",
  // voi.ci call hours: the owner's sealed call settings, synced between the owner's devices (ciphertext only).
  "0150",
  // voi.ci call keys: an owner-signed revocation applies to the signing account only (05c review F1).
  "0151",
  // Blind-signed vouchers: spent nullifiers (no account) and the sealed wallet synced between the owner's devices.
  "0152",
  // Payment rails: a hash of each payment that bought vouchers (no account), so a retry gets the same signatures.
  "0153",
  // How proxy servers' setup calls reached .com: private relay or direct (was 0099 on feat/outbound-proxy).
  "0154",
  // The outbound proxy's fallback lane: an order left for an unreachable box, and its proxy-failing report.
  "0155",
  // Business plan for orgs: the trial's end and the seats the org's vouchers pay for.
  "0156",
  // One push-token row per (account, device, platform, token): racing registrations converge (release-0.5 list).
  "0157",
  // The ring-back channel's ring tag key: a locked caller phone names the page ringing it back.
  "0158",
  // Drops the removed user-identity store (security report F1).
  "0159",
  // Code protection: a begun secret waits apart until confirmed; hourly enrolment outcome counts (security report F2).
  "0160",
  // Re-pair initiates single use; an admin veto refuses that key for a day (security report F3).
  "0161",
  // Vulnerability reports from the website form, encrypted on intake to the security key.
  "0162",
  // Paired devices stored their push service as their platform ("fcm" showed as "Device"): mapped to the platform.
  "0163",
  // Account master-key rotation: the lane of signed hops, sealed deliveries, device receive keys, the key epoch.
  "0164",
  // The account key's statement of the admin root, for a device that has no admin-root pin yet.
  "0165",
  // Admin-key recovery requests: the escrowed admin root is released only after a wait any admin may veto.
  "0166",
  // Push registrations with an empty provider token dropped (`.com` refuses them now).
  "0167",
  // A rename keeps the owner's signed order, so the box can follow it and devices learn the new name.
  "0168",
  // Where a renamed account's servers went, for a box that boots with the old name.
  "0169",
  // voi.ci comments and reposts.
  "0170",
  // Flagship Vault.
  "0171",
  // Community OHTTP relays, their checks and the signed list (docs/outbound-proxy.md "Community relays").
  "0172",
  // Marketplace bundles, takedowns and reports (docs/marketplace.md).
  "0173",
  // Live sync's write lease, the crown (docs/app-sync-and-failover.md §10).
  "0174",
  // The per-key supply ceiling for blind-signed tokens (docs/pq-vouchers-research.md §3.3).
  "0175",
  // The feature-rights policy, revisioned (docs/payments-privacy-and-rails.md "configurable feature rights").
  "0176",
  // Durable voucher spending: the operation's stored reply and the tier row's last writer.
  "0177",
  // Vault's included-space issue, retry-safe: the claimed batch's digest.
  "0178",
  // Rights policy revision 2: Business gets cluster backup like Pro Max.
  "0179",
  // Durable org seat and Vault block spends: the rows' last spend operation.
  "0180",
  // The box's X-Wing receive key (pq-suites.md §23, 0.5 PQ gate B-11).
  "0181",
  // The account's X-Wing receive key for the disk key's copy (pq-suites.md §24, 0.5 PQ gate B-12).
  "0182",
  // Cloud recovery keeps nothing passphrase-derived; the admin's code check on the download (recoveryTotp.ts).
  "0183",
  // flagship/command/v1 execute-once on .com (pq-suites.md §29.4, Q01 P03).
  "0184",
  // The account authorization state on .com (pq-suites.md §28, §32, Q01 P04).
  "0185",
  // Cloud recovery record v4, the escrow the recovery surface writes at signup (pq-suites.md §32.1, Q01 P12).
  "0186",
  // flagship/command/v1 operation-level execute-once: command_nonces + command_ops (pq-suites.md §29.4 R2, Q01 P03R).
  "0187",
  // Recovery records v4 per admin person with the UMK seal, staged beside their hop (pq-suites.md §32.1 R2, Q01 P12R).
  "0188",
  // Head receipts: the transparency inbox and the signed cancelled decision (pq-suites.md §26.7, Q01 P46).
  "0189",
  // The disk-key backup flagship/disk-backup/v3, one per server (pq-suites.md §31.2, Q01 P23).
  "0190",
  // The authorization-state service R2: checkpoints and the retry column dropped, recovery history and single-use
  // factor grants (pq-suites.md §28.7, §32.2, §32.3, Q01 P04R).
  "0191",
  // The v3 boot mailbox: request, reply v3 and lease v4 (pq-suites.md §30, Q01 P18).
  "0192",
  "0194",
  // Staged UMK rotations and grant deliveries (pq-suites.md §33.1-§33.3, Q01 P27).
  "0195",
  // Recovery code check per admin person (pq-suites.md §32.1 R2, Q01 P25).
  "0196",
  // The box command lane: deposited command v1 box orders until they expire (pq-suites.md §29.5, Q01 P29).
  "0197",
  "0199",
  "0200",
  // Cash top-up codes (docs/voici-helpdesk.md §11).
  "0201",
  // The Enterprise plan (docs/voici-helpdesk.md §11).
  "0202",
];

export interface SchemaStatusDeps {
  schemaVersion: SchemaVersionStorage;
  /** Override the known set (tests). Defaults to KNOWN_MIGRATIONS. */
  known?: readonly string[];
}

export interface SchemaStatusBody {
  /** The repo's known migration version ids (ascending). */
  known: string[];
  /** Versions recorded in the ledger as applied (with timestamps). */
  applied: { version: string; appliedAt: number }[];
  /** Known migrations with NO ledger row — the drift the operator must close. */
  missing: string[];
  /** Ledger rows for versions NOT in the repo's known set (ahead of repo / typo). */
  unknown: string[];
  /** Convenience: true iff every known migration is recorded and nothing is unknown. */
  inSync: boolean;
}

/**
 * GET /api/admin/schema-status — diff the ledger against the known set.
 * Admin-gated at the route layer (FLAGSHIP_ADMIN_SECRET).
 */
export async function handleSchemaStatus(
  deps: SchemaStatusDeps,
): Promise<HandlerResponse<SchemaStatusBody>> {
  const known = [...(deps.known ?? KNOWN_MIGRATIONS)].sort((a, b) =>
    a.localeCompare(b),
  );
  const appliedRows = await deps.schemaVersion.list();
  const appliedSet = new Set(appliedRows.map((r) => r.version));
  const knownSet = new Set(known);

  const missing = known.filter((v) => !appliedSet.has(v));
  const unknown = appliedRows
    .map((r) => r.version)
    .filter((v) => !knownSet.has(v))
    .sort((a, b) => a.localeCompare(b));

  return {
    status: 200,
    body: {
      known,
      applied: appliedRows.map((r) => ({
        version: r.version,
        appliedAt: r.appliedAt,
      })),
      missing,
      unknown,
      inSync: missing.length === 0 && unknown.length === 0,
    },
  };
}

export interface SchemaStampDeps {
  schemaVersion: SchemaVersionStorage;
  now: () => number;
}

/**
 * POST /api/admin/schema-version/:version — admin-gated ledger backfill.
 * Stamps a single version as applied so an operator can reconcile a DB
 * that was migrated before the ledger existed. Idempotent: stamping an
 * already-recorded version is a no-op (original appliedAt preserved).
 */
export async function handleStampSchemaVersion(
  deps: SchemaStampDeps,
  version: string,
): Promise<HandlerResponse<{ version: string; recorded: boolean; alreadyPresent: boolean }>> {
  const v = version.trim();
  if (!/^\d{3,}$/.test(v)) {
    return {
      status: 400,
      body: { version, recorded: false, alreadyPresent: false },
    };
  }
  const inserted = await deps.schemaVersion.record(v, deps.now());
  return {
    status: 200,
    body: { version: v, recorded: inserted, alreadyPresent: !inserted },
  };
}
