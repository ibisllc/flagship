/**
 * The owner's sync switch for one app (docs/app-sync-and-failover.md §2, §3), signed by the sensitive-order key (admin
 * root when held, else the owner IRK), as the app-copy order is:
 *
 *   flagship/app-sync/v1|<serviceId>|<on|off>|<issuedAt ms>
 *
 * It names no server: the master is whichever server leads the app, and every other server with the app installed
 * gets the copy. The newest signed order wins on every server (servers pass it to each other); without one, the app's
 * own definition (`data.sync`) decides.
 *
 * `test-vectors/app-sync/vectors.json` is the cross-platform reference.
 */
import { ed } from "./edSync.js";
import { legacyFieldGuard, resolveMsgSigner, type MsgSigner } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_APP_SYNC = "flagship/app-sync/v1";

export interface AppSyncOrder {
  /** The installed service, `<creator>--<slug>`. */
  serviceId: string;
  enabled: boolean;
  /** Unix ms. */
  issuedAt: number;
}

export function appSyncOrderCanonicalBytes(o: AppSyncOrder): Bytes {
  if (o.serviceId.length === 0) throw new Error("app-sync: empty serviceId");
  legacyFieldGuard("serviceId", o.serviceId);
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt < 0) throw new Error("app-sync: bad issuedAt");
  return new TextEncoder().encode(
    [TAG_APP_SYNC, o.serviceId, o.enabled ? "on" : "off", String(o.issuedAt)].join("|"),
  );
}

export function signAppSyncOrder(o: AppSyncOrder, signer: MsgSigner): Bytes {
  return resolveMsgSigner(signer)(appSyncOrderCanonicalBytes(o));
}

/** Never throws: a malformed order simply fails. */
export function verifyAppSyncOrder(o: AppSyncOrder, sig: Bytes, pub: Bytes): boolean {
  try {
    return ed.verify(sig, appSyncOrderCanonicalBytes(o), pub);
  } catch {
    return false;
  }
}

/** Shape-check an untrusted JSON order (no signature check). */
export function parseAppSyncOrder(v: unknown): AppSyncOrder | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (typeof r.serviceId !== "string" || typeof r.enabled !== "boolean") return null;
  if (typeof r.issuedAt !== "number" || !Number.isSafeInteger(r.issuedAt)) return null;
  const o: AppSyncOrder = { serviceId: r.serviceId, enabled: r.enabled, issuedAt: r.issuedAt };
  try {
    appSyncOrderCanonicalBytes(o);
  } catch {
    return null;
  }
  return o;
}
