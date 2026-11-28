import { requireMasterAdmin, type AdminGrantView } from "@flagship/protocol";
import { gateSigner, pqAuthority, type HybridOrderSignature, type PqAuthorityContext } from "./pqAuthority.js";
import { trustedNow } from "./trustedClock.js";
import { authorizeOrgSensitiveOrder, currentOrgPin, type OrgPinned } from "./orgAuthorityPin.js";
import type { OrgAction, OrgApproval } from "@flagship/protocol";

/**
 * Slice D — box-local sensitive-order authorization gate
 * (docs/device-admin-tier-spec.md §3.1).
 *
 * ONE shared predicate every re-pointed box-side SENSITIVE op routes through, so
 * the gated transition is identical everywhere. It wraps the pure
 * `requireMasterAdmin` predicate from `@flagship/protocol` with the box's local
 * signature-verification: the deposited carrier holds only the order + a bare
 * signature (no explicit signer pubkey), so we RESOLVE the signer by trying the
 * candidate authority keys and confirming the order signature verifies under one.
 *
 * GATED TRANSITION (the critical no-op requirement):
 *   - `adminRootPub` ABSENT (every pre-wipe box today) ⇒ fall back to the EXISTING
 *     owner-IRK verification UNCHANGED. The admin tier is a strict no-op until a
 *     box is reburned with a pinned admin root.
 *   - `adminRootPub` PRESENT ⇒ the order is authorized ONLY when it is signed by
 *     the bare admin master root (the box-side owner-admin-device path — pass
 *     `activeGrants: []`) OR by a device holding an admin-root-signed `admin`
 *     grant that `requireMasterAdmin` accepts. An owner-IRK-signed order is
 *     REJECTED (the membership IRK is never a master admin).
 *
 * A caller that passes no `activeGrants` gets the device book's admin grants
 * ({@link setAdminGrantSource}), so an admin promoted by grant signs with its own
 * device key wherever the root is accepted.
 */
export interface AuthorizeSensitiveOrderArgs<TOrder> {
  /** The parsed order/envelope whose signature is being authorized. */
  order: TOrder;
  /** Ed25519 signature over the order's canonical bytes. */
  signature: Uint8Array;
  /**
   * The order-type-specific verifier (`verifyServersSelfDelete`,
   * `verifyPhoneOrder`, `verifyRootEntitlement`, …). Every sensitive verifier in
   * the daemon has the `(order, sig, pub) => boolean` shape.
   */
  verify: (order: TOrder, sig: Uint8Array, pub: Uint8Array) => boolean;
  /** The config-pinned MEMBERSHIP owner IRK — the LEGACY (fallback) anchor. */
  ownerIrkPub: Uint8Array;
  /**
   * The config-pinned ADMIN MASTER ROOT (`ServerConfig.adminRootPub`). Absent ⇒
   * legacy owner-IRK path (the gate is a no-op).
   */
  adminRootPub?: Uint8Array;
  /** The account name (for the delegated-grant username check). */
  username: string;
  /** The account's ACTIVE admin device grants; defaults to the device book's ({@link setAdminGrantSource}). */
  activeGrants?: readonly AdminGrantView[];
  /** Take the bare admin root alone, never an admin grant (docs/account-key-rotation.md "Bare admin root only"). */
  bareRootOnly?: boolean;
  /** ms clock (defaults to the box's authenticated clock, trustedClock.ts); used for grant expiry. */
  now?: number;
  /**
   * Architecture v2: the order's hybrid signature by the same signer, when the client sent one.
   * Required while the installation's strict profile is in force; verified whenever present.
   */
  hybrid?: HybridOrderSignature;
  /** The policy and bindings to apply; defaults to the box's (pqAuthority.ts). */
  pq?: PqAuthorityContext | null;
  /**
   * Enterprise orgs: on an org server the order is decided ONLY by the org's approvals under the
   * pinned org chain (docs/enterprise-accounts.md §4.2, §6); the admin root and IRK paths are not
   * consulted. `pinned` defaults to the box's current org pin.
   */
  org?: { action: OrgAction; order: Uint8Array; approvals: readonly OrgApproval[]; pinned?: OrgPinned | null };
}

let adminGrantSource: (() => readonly AdminGrantView[]) | null = null;

/**
 * Where {@link authorizeSensitiveOrder} reads the account's admin grants when a caller passes none:
 * the box's device book (accessPrincipals.ts), whose grants it verified under the pinned admin root.
 * An admin promoted by grant then signs every admin order with its own key, like the root
 * (docs/account-key-rotation.md "Admins by grant").
 */
export function setAdminGrantSource(source: (() => readonly AdminGrantView[]) | null): void {
  adminGrantSource = source;
}

function defaultAdminGrants(): readonly AdminGrantView[] {
  try {
    return adminGrantSource?.() ?? [];
  } catch {
    return [];
  }
}

/**
 * Authorize a SENSITIVE box order under the Slice D master-admin authority, with
 * the clean-slate transition gate. Returns true iff the order is authorized.
 */
export function authorizeSensitiveOrder<TOrder>(
  args: AuthorizeSensitiveOrderArgs<TOrder>,
): boolean {
  if (args.org) {
    const pinned = args.org.pinned === undefined ? currentOrgPin() : args.org.pinned;
    return authorizeOrgSensitiveOrder(pinned, args.org.action, args.org.order, args.org.approvals, args.now ?? trustedNow()).ok;
  }
  const signer = classicalSigner(args);
  if (!signer) return false;
  return gateSigner(args.pq === undefined ? pqAuthority() : args.pq, signer, args.hybrid) === null;
}

/** The authority key the order's classical signature verifies under, or null. */
function classicalSigner<TOrder>(args: AuthorizeSensitiveOrderArgs<TOrder>): string | null {
  // Transition gate: no pinned admin anchor ⇒ legacy owner-IRK verification,
  // byte-for-byte unchanged. (A malformed/short value is treated as absent —
  // config.ts already drops a malformed adminRootPub, this is belt-and-braces.)
  if (!args.adminRootPub || args.adminRootPub.length !== 32) {
    return args.verify(args.order, args.signature, args.ownerIrkPub) ? bytesToHex(args.ownerIrkPub) : null;
  }

  const adminRootHex = bytesToHex(args.adminRootPub);
  // `bareRootOnly` callers (the acts that change who the admins are) take the root alone.
  const grants = args.bareRootOnly ? [] : (args.activeGrants ?? defaultAdminGrants());

  // 1. The bare admin master root signs directly (the box-side owner-admin path).
  if (args.verify(args.order, args.signature, args.adminRootPub)) {
    return requireMasterAdmin(adminRootHex, args.username, adminRootHex, grants, args.now ?? trustedNow()).ok ? adminRootHex : null;
  }

  // 2. An admin by grant: the order is signed by a device key that holds a
  //    valid admin-root-signed `admin` grant.
  for (const g of grants) {
    const devicePub = g.grant.devicePubKey;
    if (devicePub.length !== 32) continue;
    if (!args.verify(args.order, args.signature, devicePub)) continue;
    if (requireMasterAdmin(bytesToHex(devicePub), args.username, adminRootHex, grants, args.now ?? trustedNow()).ok) {
      return bytesToHex(devicePub);
    }
  }

  return null;
}

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}
