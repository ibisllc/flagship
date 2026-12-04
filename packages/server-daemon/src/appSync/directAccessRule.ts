/**
 * Direct access has no failover (owner, 2026-12-04; docs/app-sync-and-failover.md §10): an app that offers a direct
 * name (fshp.app) forgoes live sync and copies on other servers for now. The box refuses both with this sentence and
 * the code `sync-direct-access`, the same words `.com` uses; the apps translate it.
 */
export const SYNC_DIRECT_ACCESS =
  "This app has a direct name, and direct access has no failover. Turn off its direct name to use live sync or copies on other servers.";
