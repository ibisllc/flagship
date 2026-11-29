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
  ["voici_ring_backs", "username"],
  ["vouchers", "redeemed_by"],
  ["watch_delegates", "username"],
  ["webauthn_recovery_records", "username"],
];

/** Username-like columns a rename leaves alone, and why. */
export const NOT_RENAMED_ACCOUNT_COLUMNS: ReadonlyArray<readonly [table: string, column: string, reason: string]> = [
  ["voici_call_keys", "username", "each binding is signed over the old name, so a rewritten row would not verify; the device binds its call key again under the new name"],
  ["voici_call_key_revocations", "username", "a revocation the call key signed itself, keyed by the call key; the name is the signer's at the time"],
  ["voici_call_key_account_revocations", "username", "an owner-signed revocation, signed over the old name; the old name's bindings are dropped too, so the device binds again under the new name"],
  ["usernames", "username", "the row itself — moved by insert-then-delete, not an UPDATE"],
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
  // Server-scoped rows encode the owner in the box's FQDN (`<server>.<user>`).
  // Renaming an account that has servers is refused until the box re-home
  // (transfer-a-box's namespace migration, same owner) is built and validated,
  // so these only ever hold revoked servers' history at rename time.
  ["servers", "username", "server-scoped — rename refused while servers exist"],
  ["routing", "username", "server-scoped — rename refused while servers exist"],
  ["auth_codes", "username", "server-scoped — rename refused while servers exist"],
  ["box_claim_keys", "username", "server-scoped (keyed by an AuthCode serial) — rename refused while servers exist"],
  ["secret_mailbox", "username", "server-scoped — rename refused while servers exist"],
  ["install_policy_fanout", "username", "server-scoped — rename refused while servers exist"],
  ["peer_backup_manifests", "username", "server-scoped — rename refused while servers exist"],
  ["pb_holders", "username", "server-scoped — rename refused while servers exist"],
  ["pb_roots", "username", "server-scoped — rename refused while servers exist"],
  ["server_migrations", "username", "server-scoped — rename refused while servers exist"],
  ["server_shares", "owner_username", "server-scoped — rename refused while servers exist"],
  ["server_orders", "username", "names the account's servers — rename refused while servers exist"],
  ["box_proxy_lane", "username", "server-scoped (keyed by the server's domain) — rename refused while servers exist"],
  ["service_aliases", "username", "server-scoped — rename refused while servers exist"],
  ["direct_access_orders", "username", "server-scoped, and the owner's signed order names the box — rename refused while servers exist"],
  ["direct_names", "username", "a derived direct name carries the account name in its label and its signed order; a rename is refused while servers exist, and without a server a name publishes nothing"],
  // Quantum-safe trust signs the account name into its bytes; a rename is refused
  // while the account holds an account-irk / admin-root binding or a policy change.
  ["pq_key_bindings", "subject_id", "signed — names the account; rename refused while it holds a binding"],
  // Serving authority and issuance (architecture v2): per box, or signed records naming the account.
  ["serving_policies", "username", "server-scoped (owner-signed per box) — rename refused while servers exist"],
  ["serving_leases", "username", "server-scoped (signed per box) — rename refused while servers exist"],
  ["renewal_delegations", "username", "signed — names the account; serves the account's servers, rename refused while servers exist"],
  ["certificate_orders", "username", "certificate order history; the zone names the old account"],
  ["revocation_log", "account", "signed append-only log — history"],
  ["relay_log", "account", "signed append-only log — history"],
  // voi.ci pages and Messages: the page's signed index lives at voi.ci/<name>; a rename is refused while the account
  // has a page, drafts or Messages (D1NameChangeStorage.renameAccount).
  ["voici_pages", "username", "voi.ci page — rename refused while the account has one"],
  ["voici_pieces", "username", "pieces of the voi.ci page — rename refused while the account has a page"],
  ["voici_drafts", "username", "voi.ci page drafts — rename refused while the account has any"],
  ["messages_state", "username", "Messages — rename refused while the account has set it up"],
  ["voici_reports", "username", "reports about a page — history"],
  ["abuse_reports", "account", "the account a report was resolved to at intake — history"],
  ["assurance_policy_changes", "account", "signed — names the account; rename refused while it holds a change"],
  ["assurance_policy_states", "scope_id", "names a server, service or device, never the account"],
  // Demo accounts are operator-managed and can't rename.
  ["demo_users", "username", "demo accounts can't rename"],
  ["demo_llm_ledger", "username", "demo accounts can't rename"],
  // An app's id is `<creator>--<slug>` and immutable; payouts follow it.
  ["marketplace_listings", "creator", "app ids embed the creator and are immutable"],
  ["marketplace_installs", "creator", "app ids embed the creator and are immutable"],
  ["app_purchases", "creator", "app ids embed the creator and are immutable"],
  ["app_sales", "creator_account", "app ids embed the creator and are immutable"],
];
