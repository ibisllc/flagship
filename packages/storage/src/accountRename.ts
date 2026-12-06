// Which rows move when an account changes its name
// (docs/naming-recovery-and-name-change.md §5).
//
// Account state is keyed by the username string in many tables. A rename moves
// every row that belongs to the ACCOUNT; it deliberately leaves rows that
// encode the name somewhere it can't simply be rewritten (a box's FQDN, an
// app's immutable id) or that are history. Every username-like column in the
// schema must appear in exactly one of the two lists below — the storage test
// `accountRename.test.ts` fails on a column that is in neither, so a new table
// can't silently be left behind by a rename.

/** (table, column) pairs rewritten old → new, inside the rename transaction. */
export const RENAMED_ACCOUNT_COLUMNS: ReadonlyArray<readonly [table: string, column: string]> = [
  ["acme_account_key_grants", "username"],
  ["abuse_notices", "account"],
  ["account_suspensions", "account"],
  ["admin_root_rotations", "username"],
  // The account key lane, its pending deliveries and the devices' receive keys belong to the account. A hop's
  // signed bytes keep the name it was made under; boxes and devices replay only the hops after their own place.
  ["account_key_rotations", "username"],
  ["umk_rotation_deliveries", "username"],
  ["device_receive_keys", "account_id"],
  ["app_purchases", "username"],
  ["app_sales", "buyer_account"],
  ["audit_events", "username"],
  ["ct_alerts", "username"],
  ["custom_domain_orders", "user_id"],
  ["device_identities", "account_id"],
  ["device_capability_grants", "username"],
  ["account_profiles", "account_id"],
  ["device_self_profiles", "account_id"],
  ["device_managed_profiles", "account_id"],
  ["account_directory_key_grants", "account_id"],
  ["entitlement_revocation_lists", "username"],
  ["hardware_orders", "username"],
  ["llm_promo_issues", "username"],
  ["llm_promo_lifetime", "username"],
  ["llm_promo_usage", "username"],
  ["meter_counters", "account"],
  ["messages_attest_counters", "username"],
  ["messages_enrollments", "username"],
  ["mint_reservations", "username"],
  ["name_claims", "username"],
  ["name_dibs_claims", "username"],
  ["name_dibs_starts", "username"],
  ["pending_re_pairs", "username"],
  // An admin's veto holds its day against the rejected key under the new name too (security report F3).
  ["re_pair_vetoed_keys", "username"],
  // An admin-key recovery waiting (and a vetoed request key's block) moves with the account.
  ["admin_root_recoveries", "username"],
  ["push_tokens", "username"],
  ["recovery_shards", "username"],
  ["tier_subscriptions", "username"],
  ["trust_exceptions", "username"],
  ["usage_counters", "username"],
  ["user_service_aliases", "username"],
  ["voici_bans", "username"],
  ["voici_takedowns", "username"],
  ["voici_links", "username"],
  ["voici_name_changes", "username"],
  ["voici_names", "username"],
  // voi.ci calls: the account's devices' PushKit tokens and its one live call move with it, and a previous holder's
  // leftovers under the new name are cleared, so their devices are never rung for this account.
  ["voici_voip_tokens", "username"],
  ["voici_live_calls", "username"],
  // The owner's call hours (one ciphertext under a key from the account's UMK, not the name) and a caller account's
  // ring-back channel (whose phones a call-back rings) belong to the account.
  ["voici_call_settings", "username"],
  ["voucher_wallets", "username"],
  // A spend's stored reply (0177): a retry after a lost reply under the new name finds it.
  ["voucher_spend_ops", "username"],
  // Flagship Vault: which months the account took its included-space tokens (one batch a month).
  ["vault_included_issued", "username"],
  ["voici_ring_backs", "username"],
  ["vouchers", "redeemed_by"],
  ["watch_delegates", "username"],
  // The account's servers move with it: their rows are keyed by the account and by the server's name, which
  // becomes `<server>.<new>` (RENAMED_SERVER_DOMAIN_COLUMNS).
  ["servers", "username"],
  ["routing", "username"],
  ["auth_codes", "username"],
  ["box_claim_keys", "username"],
  ["secret_mailbox", "username"],
  ["install_policy_fanout", "username"],
  ["peer_backup_manifests", "username"],
  ["pb_holders", "username"],
  ["pb_roots", "username"],
  ["server_migrations", "username"],
  ["server_shares", "owner_username"],
  ["box_proxy_lane", "username"],
  ["service_aliases", "username"],
  // Live sync's write lease moves with the account (its holder with the server, below), so the term keeps climbing
  // under the new name: a box that holds a higher term refuses a lower one, so a restarted term would stall sync.
  ["app_sync_crowns", "username"],

  // The voi.ci page moves under its pageId (the R2 index at the old name is deleted after the rename); its signed index
  // names the account, so the renaming device publishes it again, one seq up, under the new name. The sealed Messages
  // state is opened and sealed again under the new name by the same device.
  ["voici_pages", "username"],
  ["voici_pieces", "username"],
  ["messages_state", "username"],

  ["webauthn_recovery_records", "username"],
  // The name → Q01 accountId binding (D1 0185): the name moves, the id stays.
  ["account_ids", "username"],
];

/** Username-like columns a rename leaves alone, and why. */
export const NOT_RENAMED_ACCOUNT_COLUMNS: ReadonlyArray<readonly [table: string, column: string, reason: string]> = [
  ["voici_call_keys", "username", "each binding is signed over the old name, so a rewritten row would not verify; the device binds its call key again under the new name"],
  ["voici_call_key_revocations", "username", "a revocation the call key signed itself, keyed by the call key; the name is the signer's at the time"],
  ["voici_call_key_account_revocations", "username", "an owner-signed revocation, signed over the old name; the old name's bindings are dropped too, so the device binds again under the new name"],
  ["usernames", "username", "the row itself — moved by insert-then-delete, not an UPDATE"],
  ["account_kem", "username", "no longer read or written (pq-suites.md §31 replaced the account receive key, Q01 P23)"],
  ["disk_backups", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_totp", "account_id", "the random Q01 accountId, which a rename keeps"],
  // The names registry moves in the same batch by its own rule (names.ts renameOwnerStatements): the old username is
  // held or released, never deleted, and a previous holder's retired links must keep blocking, so no blanket clear.
  ["names", "owner", "moved by renameOwnerStatements in the rename batch (hold or release the old name, claim the new)"],
  ["usernames_aliases", "old_username", "history of the removed #93 rename route"],
  ["usernames_aliases", "new_username", "history of the removed #93 rename route"],
  ["name_changes", "old_username", "the rename history this transaction appends to"],
  ["name_changes", "new_username", "the rename history this transaction appends to"],
  ["username_offer", "name", "suggestion roster entries, not an account"],
  ["server_transfers", "giver_username", "transfer history"],
  ["server_transfers", "acquirer_username", "transfer history"],
  // The rename moves the account's servers (RENAMED_SERVER_DOMAIN_COLUMNS below); these are history.
  ["direct_access_orders", "username", "the owner's order is signed over the old account and box names; the reconcile withdraws what it published (no live box under that name) and the renaming device orders the new names"],
  ["direct_names", "username", "a derived direct name carries the account name in its label and its signed order; left for the reconcile to withdraw, the renaming device orders the new names"],
  ["certificate_orders", "username", "certificate order history; the zone names the old account"],
  // Quantum-safe trust signs the account name into its bytes, so the rows can't be rewritten.
  ["pq_key_bindings", "subject_id", "signed over the old name; kept so the binding under the new name must keep its ML-DSA key (a previous holder's under the new name is deleted); the phone and the renaming browser bind again under the new name"],
  // Serving authority and issuance (architecture v2): per box, or signed records naming the account.
  ["revocation_log", "account", "signed append-only log — history"],
  ["relay_log", "account", "signed append-only log — history"],
  // voi.ci drafts: each is signed and sealed for the old name by the device that sent it; a rename is refused while
  // the account has any (D1NameChangeStorage.renameAccount).
  ["voici_drafts", "username", "voi.ci page drafts — rename refused while the account has any"],
  ["voici_reports", "username", "reports about a page — history"],
  ["voici_comment_reports", "username", "reports about a comment on a page — history"],
  ["abuse_reports", "account", "the account a report was resolved to at intake — history"],
  ["assurance_policy_changes", "account", "signed — the account a change was signed under; the chain moves by scope_id and the renaming device signs a carry under the new name (assurancePolicyCarry.ts)"],
  ["assurance_policy_states", "scope_id", "names a server, service or device, never the account; a server's scopes move to its new name in the rename batch"],
  // Demo accounts are operator-managed and can't rename.
  ["demo_users", "username", "demo accounts can't rename"],
  ["demo_llm_ledger", "username", "demo accounts can't rename"],
  // An app's id is `<creator>--<slug>` and immutable; payouts follow it.
  ["marketplace_listings", "creator", "app ids embed the creator and are immutable"],
  ["marketplace_installs", "creator", "app ids embed the creator and are immutable"],
  ["marketplace_reports", "creator", "reports name a listing, whose creator is immutable"],
  ["app_purchases", "creator", "app ids embed the creator and are immutable"],
  ["app_sales", "creator_account", "app ids embed the creator and are immutable"],
  // pq-suites.md §26.2: the Q01 accountId is random and never changes, a rename keeps it.
  ["command_nonces", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["command_ops", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["account_ids", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["auth_state", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["auth_records", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_pending", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_history", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_grants_used", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_grants_used", "person_id", "the random R2 person id, not a name"],
  ["equivocation_proofs", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["account_profiles_v3", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["credential_labels", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["boot_unlock_requests", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["boot_leases_v4", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["unlock_wraps", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["umk_rotations", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["grant_deliveries", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["box_commands", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_escrow_v4", "account_id", "the random Q01 accountId, which a rename keeps"],
  ["recovery_escrow_v4", "person_id", "the random R2 person id, not a name"],
];

/** (table, column) pairs a rename DELETES for the old account, inside the rename transaction: each row is signed over
 *  the old account or server names, so it can't move, and the renaming device signs a new one under the new name. */
export const DROPPED_ON_RENAME_COLUMNS: ReadonlyArray<readonly [table: string, column: string, reason: string]> = [
  ["server_orders", "username", "the owner's server order names every server; the renaming device signs it again under the new names"],
  ["serving_policies", "username", "owner-signed over the account name; the owner's device issues it again under the new name"],
  ["serving_leases", "username", "signed over the account name; renewed under the new name"],
  ["renewal_delegations", "username", "signed over the account name; the device delegates its renewal key again under the new name"],
];

/**
 * Columns holding one of the account's server names (`<server>.<account>.<apex>`, exactly one server label). The
 * rename rewrites each `<server>.<old>.<apex>` to `<server>.<new>.<apex>` in the same transaction, clears a previous
 * holder's leftovers under the new names first, and records each server's old name in `server_renames` so the boot
 * routes still find a box that was off through the rename. Every column whose name looks like a server name must be
 * in this list or in {@link NOT_RENAMED_SERVER_DOMAIN_COLUMNS} (`accountRename.test.ts`).
 */
export const RENAMED_SERVER_DOMAIN_COLUMNS: ReadonlyArray<readonly [table: string, column: string]> = [
  ["servers", "server_domain"],
  ["routing", "subdomain"],
  ["auth_codes", "server_domain"],
  ["box_claim_keys", "server_domain"],
  ["sealed_luks_keys", "server_domain"],
  ["disk_backups", "server_domain"],
  ["disk_keyslots", "server_domain"],
  ["unlock_key_deposits", "server_domain"],
  ["service_aliases", "server_domain"],
  ["auto_unlock_leases", "server_domain"],
  ["pending_unlock_approvals", "server_domain"],
  ["daemon_status", "server_domain"],
  ["install_policy_fanout", "server_domain"],
  ["box_sealed_leases", "server_domain"],
  ["provision_status", "server_domain"],
  ["acme_account_key_delivery", "server_domain"],
  ["peer_backup_manifests", "server_domain"],
  ["server_migrations", "server_domain"],
  ["server_migrations", "new_server_domain"],
  ["server_health", "server_domain"],
  ["server_shares", "server_domain"],
  ["server_share_unlocks", "server_domain"],
  ["server_share_push", "server_domain"],
  ["pb_holders", "server_domain"],
  ["pb_token_issue", "server_domain"],
  ["pb_roots", "server_domain"],
  ["boot_suspensions", "server_domain"],
  ["watch_boot_keys", "server_domain"],
  ["box_proxy_lane", "server_domain"],
  ["app_sync_crowns", "holder"],
  ["custom_domain_orders", "pod_canonical"],
  ["server_evictions", "pod_canonical"],
  // An earlier rename's alias follows the server to its newest name.
  ["server_renames", "new_domain"],
];

/** Server-name columns a rename leaves alone, and why. */
export const NOT_RENAMED_SERVER_DOMAIN_COLUMNS: ReadonlyArray<readonly [table: string, column: string, reason: string]> = [
  ["server_boot_keys", "server_domain", "the box's binding is signed over the name it was made for; kept there and found through server_renames until the box binds its boot key again under the new name"],
  ["server_boot_key_hybrid", "server_domain", "signed over the old name, like server_boot_keys"],
  ["server_boot_key_pq", "server_domain", "signed over the old name, like server_boot_keys"],
  ["boot_unlock_requests", "server_domain", "the request is signed over the name the box asked under and lives at most 6 hours; the box posts a new one under the new name"],
  ["server_box_kem", "server_domain", "the box's receive key is vouched for over the old name, like server_boot_keys; the box sends it again under the new one"],
  ["direct_access_orders", "server_domain", "owner-signed over the old box name (see the account list)"],
  ["direct_names", "server_domain", "owner-signed over the old box name (see the account list)"],
  ["server_renames", "old_domain", "the name the server had: the alias itself"],
  ["secret_mailbox", "server_domain", "a pending box request: the phone checks the box's signature over the name the box asked under, and the row lapses in minutes"],
  ["boot_request_pq", "server_domain", "the pending request's v2 extension, keyed like secret_mailbox"],
  ["certificate_orders", "server_domain", "certificate order history"],
  ["server_transfers", "server_domain", "transfer history"],
  ["abuse_reports", "server_domain", "the server a report named at intake — history"],
  ["custom_domain_orders", "fqdn", "the owner's own domain, not a server name"],
  ["demo_users", "active_server_fqdn", "demo accounts can't rename"],
];

/** JSON columns that list server names: `"<server>.<old>.<apex>"` becomes `"<server>.<new>.<apex>"` inside them. */
export const RENAMED_SERVER_DOMAIN_JSON_COLUMNS: ReadonlyArray<readonly [table: string, column: string]> = [
  ["service_aliases", "replication_set"],
  ["account_suspensions", "servers_json"],
];

/** Columns holding a full URL whose host may be one of the account's names (`https://<app>.<server>.<old>.<apex>/…`,
 *  a one-off voi.ci code's target): the host's `.<old>.<apex>` becomes `.<new>.<apex>`. App-bound codes and named
 *  links resolve their target on each visit and need nothing. */
export const RENAMED_SERVER_URL_COLUMNS: ReadonlyArray<readonly [table: string, column: string]> = [
  ["voici_links", "target_url"],
  ["names", "target"],
];
