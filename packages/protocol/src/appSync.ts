/**
 * The owner's order to keep an app's data live on several of their servers (docs/app-sync-and-failover.md §3),
 * signed by the sensitive-order key (admin root when held, else the owner IRK), as the app-copy order is:
 *
 *   flagship/app-sync/v1|<serviceId>|<on|off>|<servers, comma list, preferred primary first>|<issuedAt ms>
 *
 * The phone sends it to every server it names; each verifies it and checks that it names itself. The live primary is
 * always the server holding the app's relay slot; the list's first server is only the preference.
 *
 * `test-vectors/app-sync/vectors.json` is the cross-platform reference.
 */
import { ed } from "./edSync.js";
import { legacyFieldGuard, resolveMsgSigner, type MsgSigner } from "./canonicalBase.js";
import type { Bytes } from "./types.js";

export const TAG_APP_SYNC = "flagship/app-sync/v1";
/** A sync names at least a primary and one standby, and at most this many servers. */
export const APP_SYNC_MAX_SERVERS = 8;

export interface AppSyncOrder {
  /** The installed service, `<creator>--<slug>`. */
  serviceId: string;
  enabled: boolean;
  /** Server FQDNs, preferred primary first; distinct. */
  servers: string[];
  /** Unix ms. */
  issuedAt: number;
}

const FQDN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function appSyncOrderCanonicalBytes(o: AppSyncOrder): Bytes {
  if (o.serviceId.length === 0) throw new Error("app-sync: empty serviceId");
  legacyFieldGuard("serviceId", o.serviceId);
  if (o.servers.length < 2 || o.servers.length > APP_SYNC_MAX_SERVERS) {
    throw new Error(`app-sync: name 2 to ${APP_SYNC_MAX_SERVERS} servers`);
  }
  for (const s of o.servers) {
    if (!FQDN_RE.test(s)) throw new Error(`app-sync: bad server ${JSON.stringify(s)}`);
  }
  if (new Set(o.servers).size !== o.servers.length) throw new Error("app-sync: a server is named twice");
  if (!Number.isSafeInteger(o.issuedAt) || o.issuedAt < 0) throw new Error("app-sync: bad issuedAt");
  return new TextEncoder().encode(
    [TAG_APP_SYNC, o.serviceId, o.enabled ? "on" : "off", o.servers.join(","), String(o.issuedAt)].join("|"),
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
  if (typeof r.serviceId !== "string" || typeof r.enabled !== "boolean" || !Array.isArray(r.servers)) return null;
  if (!r.servers.every((s) => typeof s === "string")) return null;
  if (typeof r.issuedAt !== "number" || !Number.isSafeInteger(r.issuedAt)) return null;
  const o: AppSyncOrder = { serviceId: r.serviceId, enabled: r.enabled, servers: [...(r.servers as string[])], issuedAt: r.issuedAt };
  try {
    appSyncOrderCanonicalBytes(o);
  } catch {
    return null;
  }
  return o;
}
