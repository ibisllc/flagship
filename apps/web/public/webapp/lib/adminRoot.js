// Slice D — Phase 2 (webapp) — the admin-master-root SIGNING GATE.
//
// docs/device-admin-tier-spec.md §8.3: every sensitive/destructive order the
// webapp signs must sign with the ADMIN MASTER ROOT when this account has one,
// falling back to the legacy owner-IRK (or, for service-invites, the account
// AID) on a pre-wipe / legacy account that never pinned an admin root. The
// canonical bytes are byte-identical — ONLY the signing key changes.
//
// The gate is tag-routed: it inspects the canonical-bytes tag (the token before
// the first `|`). A tag in {@link SENSITIVE_TAGS} signs under the admin root;
// EVERYTHING ELSE (mailbox-auth `flagship/device-endpoint-claim/v1`, pairing,
// deposits, journal, …) signs with the legacy key. This is why a single gated
// signer can be dropped into a mailbox-wrapped flow (decommission / transfer):
// the ORDER routes to the admin root while the co-signed mailbox AUTH stays
// the membership IRK the deposit lane requires. It is fail-SAFE: an
// unrecognised tag never accidentally admin-signs a membership credential.
//
// The gate keys entirely off `session.adminRootSeed` (populated by
// state.unlockSession / ensureAdminRoot). No admin root ⇒ pure legacy behaviour,
// so this is inert for every existing account until the clean-slate reburn.

import {
  signWithIrk as ksSignWithIrk,
  signWithAdminRoot as ksSignWithAdminRoot,
  adminRootPubHex as ksAdminRootPubHex,
  hasAdminRoot as ksHasAdminRoot,
  generateAdminRoot as ksGenerateAdminRoot,
  loadAdminRootSeed as ksLoadAdminRootSeed,
} from "../keystore.js";
import { adminKeyLabel, getSession } from "./state.js";
import { isAdminRootKey, loadAdminRootKey } from "./keyCustody.js";
import { adminGrantKey } from "./adminByGrant.js";

/**
 * The canonical-bytes tags of the SENSITIVE orders the webapp signs — mirrors
 * the docs/device-admin-tier-spec.md §2 table rows that Phase 1 re-pointed
 * through `authorizeSensitiveComOp` / `adminAuthorityLocal`. Keep in sync with
 * the box (`packages/server-daemon`) + `.com` (`packages/control-plane`)
 * enforcement surface; every entry here is verified against the admin root when
 * the gate is open.
 */
export const SENSITIVE_TAGS = new Set([
  // Box-side (adminAuthorityLocal)
  "flagship/root-entitlement/v1", //       authorize a box to serve (boot approval)
  "flagship/server-decommission/v1", //    replace / decommission
  "flagship/order/set-front-page/v1", //   apex front page
  "flagship/server-order/v1", //           the owner's server order (who leads)
  "flagship/order/power-off/v1", //        power off / restart
  "flagship/app-egress/v1", //             a live app's internet access (v1)
  "flagship/app-access/v1", //             a live app's access list
  "flagship/app-api-key/v1", //            a live app's API key
  "flagship/app-db-write/v1", //           a write to a live app's database
  "flagship/app-copy/v1", //               copy an app to another server
  "flagship/app-sync/v1", //               keep an app live on several servers (appSync/service.ts)
  "flagship/archive-download/v1", //       download a server backup in a browser
  "flagship/server-archive-keys/v1", //    keys for a server's scheduled backups
  "flagship/backup-policy/v1", //          a server's backup policy (and the size limit it sets)
  "flagship/app-rank/v1", //               a rank in an app, or refuse a device or co-manager
  "flagship/service-access-mode/v2", //    open to all / members only
  "flagship/service-allow-remove/v2", //   remove a person from an app
  "flagship/restored-access-approve/v1", // approve the permissions a restore held back
  "flagship/companion-delegation/v1", //   let one Remote session build or deploy one app
  "flagship/uninstall-service/v1", //      uninstall an app
  "flagship/server-restore/v1", //         a new server waits for one backup (adding a server)
  "flagship/server-restore-stage/v1", //   open a backup on a running server (changes no app)
  "flagship/server-restore-merge/v1", //   restore a backup's apps into a running server, per the signed plan
  "flagship/app-restore-undo/v1", //       put an app's pre-restore copy back, or delete it now
  "flagship/debug-access/v2", //           let an SSH key in as `debug` until a set time
  "flagship/debug-access-revoke/v1", //    turn debug access off at once
  "flagship/chat-approval/v1", //          answer an app chat request (chat/approvals.ts)
  "flagship/ai-repair-consent/v1", //      agree to one AI run's cost (buildmodes/adaptConsent.ts)
  "flagship/browser-grant/v1", //          let an app's browser beyond its manifest (browser/grantRequests.ts)
  "flagship/browser-grant-revoke/v1", //   withdraw a browser grant the owner gave (browser/grantRequests.ts)
  "flagship/server-wildcard-grant/v1", //  a server may hold the account's app-name certificate
  "flagship/local-ai-app-grant/v1", //     let an app call the server's own AI model (localAi/orders.ts)
  "flagship/local-ai-train/v1", //         fine-tune a model on one app's staged sample data
  "flagship/gpu-approval/v2", //           let one app installation use a GPU on these terms (gpu/approvals.ts)
  "flagship/gpu-approval-withdraw/v1", //  withdraw that approval and stop its GPU work
  "flagship/journal-read/v2", //           read a unit's journal (the IRK only on an unpinned box)
  "flagship/arch-v2-switch/v1", //         move a classic box to the new stack (archV2Switch.ts)
  "flagship/app-list-scope/v1", //         a separate access list on each server (Pro, feat/marketplace)
  "flagship/box-proxy/v1", //              a server's outbound proxy
  "flagship/direct-access/v1", //          reach the server at its own public addresses (directAccess.js)
  "flagship/overlay-stranger-direct/v1", // offer strangers a direct path (overlayStranger.js)
  // `.com`-side (authorizeSensitiveComOp)
  "flagship/server-update/v1", //          in-place server update (2-of-2)
  "flagship/account-self-delete/v1", //    account deletion
  "flagship/servers-self-delete/v1", //    content wipe
  "flagship/server-transfer-offer/v1", //  transfer (giver)
  "flagship/server-transfer-claim/v2", //  transfer (acquirer; v2 binds their admin root pub)
  "flagship/server-migration/v1", //       migrate to a new machine / VM (order)
  "flagship/server-migration-control/v1", // migration confirm-ready / abort
  "flagship/release-server-name/v1", //    release server name
  "flagship/server-unrevoke/v1", //        un-revoke a lost/stolen server
  "flagship/abuse-notice-done/v1", //      mark an operator's abuse notice done (docs/abuse-handling.md)
  "flagship/rck-register/v1", //           a new server's routing key (adding a server)
  "flagship/voici-name/v1", //             an app's custom voi.ci name (set / clear)
  "flagship/totp-enroll-begin/v1", //      turn code protection on (security report F2: admin-only)
  "flagship/totp-enroll-confirm/v1", //    confirm it with the first code
  "flagship/totp-disable/v1", //           turn code protection off
  "flagship/direct-name/v1", //            an app's name on the direct domain (directName.js)
  "flagship/service-invite/create/v1", //  service collaborator invite (D-2)
  "flagship/service-invite/revoke/v1", //  service collaborator revoke (D-2)
  // Share this server (docs/share-a-server.md): who the server is shared with
  "flagship/server-share/v1", //           grant or change a share (box)
  "flagship/server-share-revoke/v1", //    end a share (box + .com)
  "flagship/server-share-offer/v1", //     offer a share (.com)
  "flagship/server-share-unlock/v1", //    a share's copy of the disk key (.com)
  "flagship/share-key-attestation-request/v1", // have .com attest a per-share key to accept a share (#12 signs with that key)
]);

const _decoder = new TextDecoder();

/** The canonical-bytes tag (the token before the first `|`). Decodes only the
 *  head so a large body — e.g. a service-invite `encryptedBundle` — is cheap. */
export function canonicalTag(bytes) {
  const head = _decoder.decode(bytes.subarray(0, 64));
  const bar = head.indexOf("|");
  return bar === -1 ? head : head.slice(0, bar);
}

/**
 * Build a sensitive-order signer with the SAME `(umk, bytes) => Promise<sig>`
 * shape the legacy signer has. When `adminRootSeed` is present AND the canonical
 * bytes carry a {@link SENSITIVE_TAGS} tag, it signs with the admin master root;
 * otherwise it defers to `legacy` (the owner IRK by default, or the account AID
 * for service-invite callsites).
 *
 * @param {Uint8Array|null} adminRootSeed  this device's admin-root seed, or null
 * @param {(umk: Uint8Array, bytes: Uint8Array) => Promise<Uint8Array>} [legacy]
 * @param {{ signWithAdminRoot?: Function }} [deps]  test seam
 */
export function makeSensitiveSigner(adminRootSeed, legacy = ksSignWithIrk, deps = {}) {
  const signAdmin = deps.signWithAdminRoot || ksSignWithAdminRoot;
  return async (umk, bytes) => {
    if (SENSITIVE_TAGS.has(canonicalTag(bytes))) {
      if (isAdminRootKey(adminRootSeed)) return signAdmin(adminRootSeed, bytes);
      // An admin by grant signs with its own account device key (lib/adminByGrant.js).
      const grantKey = deps.adminGrantKey ? await deps.adminGrantKey() : null;
      if (grantKey) return grantKey.sign(bytes);
    }
    return legacy(umk, bytes);
  };
}

/**
 * Session-scoped convenience: the gated signer bound to the currently-unlocked
 * session's admin root. Pass the resulting function wherever a sensitive lib
 * expects a `signWithIrk`-shaped signer.
 *
 * @param {(umk: Uint8Array, bytes: Uint8Array) => Promise<Uint8Array>} [legacy]
 */
export function sensitiveSigner(legacy = ksSignWithIrk) {
  const session = getSession();
  return makeSensitiveSigner(session?.adminRootSeed ?? null, legacy, { adminGrantKey: () => adminGrantKey(session) });
}

/**
 * This browser's admin key for an order it signs itself: the admin root when it holds it, else its own
 * account device key when it is an admin by grant. `{ kind, pubHex, sign(bytes) }` or null.
 */
export async function adminKeyFor(session = getSession()) {
  if (isAdminRootKey(session?.adminRootSeed)) {
    const seed = session.adminRootSeed;
    return { kind: "admin-root", pubHex: await ksAdminRootPubHex(seed), sign: (bytes) => ksSignWithAdminRoot(seed, bytes) };
  }
  const g = await adminGrantKey(session);
  return g ? { kind: "admin-grant", ...g } : null;
}

/**
 * Ensure this (first) device holds an admin master root, minting one if absent,
 * and load it into the live session so subsequent sensitive signs use it.
 * Returns the admin-root pubkey hex to PUBLISH (username-claim body + recipe
 * AuthCode), or null when there's no unlocked session.
 *
 * Generation is idempotent — only when NO admin root exists for the profile —
 * so re-running the open-account / create-server path never rotates the root.
 *
 * @param {{ umk: Uint8Array, adminRootSeed?: Uint8Array|null }} session
 * @param {{ hasAdminRoot?, generateAdminRoot?, loadAdminRootSeed?, adminRootPubHex? }} [deps]
 * @returns {Promise<string|null>}
 */
export async function ensureAdminRoot(session, deps = {}) {
  if (!session || !(session.umk instanceof Uint8Array)) return null;
  const has = deps.hasAdminRoot || ksHasAdminRoot;
  const gen = deps.generateAdminRoot || ksGenerateAdminRoot;
  const load = deps.loadAdminRootSeed || ksLoadAdminRootSeed;
  const pubHex = deps.adminRootPubHex || ksAdminRootPubHex;

  if (isAdminRootKey(session.adminRootSeed)) return pubHex(session.adminRootSeed);
  if (!deps.loadAdminRootSeed && !deps.generateAdminRoot) {
    // Production: a new root is written as a version 1 record and the session gets the handle,
    // so the seed moves under a passkey on its first signature (lib/keyCustody.js).
    if (!(await has())) {
      const fresh = await gen(session.umk);
      fresh.fill(0);
    }
    const handle = await (deps.loadAdminRootKey || loadAdminRootKey)(() => session.umk, { userName: adminKeyLabel(session.username) });
    session.adminRootSeed = handle;
    return handle ? pubHex(handle) : null;
  }
  const seed = (await has()) ? await load(session.umk) : await gen(session.umk);
  session.adminRootSeed = seed;
  return seed ? pubHex(seed) : null;
}
