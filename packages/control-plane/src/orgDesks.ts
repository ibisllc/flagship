/** `.com`'s records of a helpdesk's desk phones (docs/voici-helpdesk.md §2; protocol deskDevice.ts). */
import {
  OrgAuthorityError,
  canonicalDeskDevice,
  canonicalDeskDeviceRevocation,
  canonicalDeskInboxKey,
  canonicalDeskJoin,
  canonicalDeskPush,
  canonicalDeskStatus,
  ed25519VerifyHex,
  type DeskJoinRequest,
  type DeskPushRegistration,
  type DeskStatusRequest,
  orgSha256Hex,
  verifyDeskDevice,
  verifyDeskDeviceRevocation,
  verifyDeskInboxKey,
  type DeskInboxKeyDelivery,
  type DeskDeviceRecord,
  type DeskDeviceRevocation,
  type OrgApproval,
} from "@flagship/protocol";
import type { OrgStorage } from "@flagship/storage";
import { loadOrg, type OrgDeps } from "./orgs.js";
import { enterpriseRequired, orgEnterpriseActive } from "./orgEnterprise.js";
import { checkWebPushSubscription } from "./pushEndpointGuard.js";
import { conflict, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

export const MAX_DESK_REQUESTS_PER_ORG = 20;
export const DESK_REQUEST_MS = 60 * 60_000;
const DESK_SKEW_MS = 5 * 60_000;

export interface StoredDeskPush {
  platform: DeskPushRegistration["platform"];
  token: string;
}

/** Removed devices count too: their labels stay taken. */
export const MAX_DESK_DEVICES_PER_ORG = 500;

export interface StoredDeskDevice {
  record: DeskDeviceRecord;
  approvals: OrgApproval[];
}

const refuse = (e: unknown): HandlerResponseWithHeaders => {
  if (e instanceof OrgAuthorityError) return { status: 403, body: { error: e.message, code: `org-${e.code}` } };
  return malformed(e instanceof Error ? e.message : "malformed");
};
const nowOf = (d: OrgDeps) => (d.now ?? Date.now)();
const stored = (json: string): StoredDeskDevice => JSON.parse(json) as StoredDeskDevice;

export async function handleOrgDeskPut(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as Partial<StoredDeskDevice> | undefined;
  if (!b?.record || !b.approvals) return malformed("record and approvals required");
  const { record, approvals } = b as StoredDeskDevice;
  try {
    const v = await loadOrg(deps, orgId, now);
    if (!v) return notFound("org not found");
    if (!(await orgEnterpriseActive(deps.orgs, orgId, now))) return enterpriseRequired;
    verifyDeskDevice(v.state, v.book, record, approvals, now);
    if (record.account !== v.org.name) return malformed("record.account is not this org");
    if (record.oarVersion !== v.state.current.version) return { status: 403, body: { error: "stale authority version", code: "org-stale-oar" } };
    if (record.expiresAt <= now) return malformed("record has ended");
    if (await deps.orgs.getObject(orgId, "desk-revoke", record.desk)) return conflict("this desk was removed; pair the phone again");
    const all = await deps.orgs.listObjects(orgId, "desk");
    const held = all.find((o) => o.key === record.desk);
    if (held) {
      const prev = stored(held.bodyJson).record;
      if (prev.deskPub !== record.deskPub || record.issuedAt <= prev.issuedAt) return conflict("desk label taken or record not newer");
    } else {
      if (all.length >= MAX_DESK_DEVICES_PER_ORG) return conflict("too many desk devices");
      if (all.some((o) => stored(o.bodyJson).record.deskPub === record.deskPub)) return conflict("this phone already has a desk record");
    }
    const row = { kind: "desk" as const, key: record.desk, bodyJson: JSON.stringify({ record, approvals }), issuedAt: record.issuedAt, storedAt: now };
    if (!(await deps.orgs.putObject(orgId, row, !!held))) return conflict("desk label taken");
    await deps.orgs.appendLog(orgId, "desk", orgSha256Hex(canonicalDeskDevice(record)), now);
    return ok({ desk: record.desk });
  } catch (e) {
    return refuse(e);
  }
}

export async function handleOrgDeskRevoke(deps: OrgDeps, orgId: string, desk: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as { revocation?: DeskDeviceRevocation; approvals?: OrgApproval[] } | undefined;
  if (!b?.revocation || !b.approvals) return malformed("revocation and approvals required");
  const { revocation, approvals } = b;
  try {
    const v = await loadOrg(deps, orgId, now);
    if (!v) return notFound("org not found");
    if (revocation.desk !== desk) return malformed("revocation.desk");
    verifyDeskDeviceRevocation(v.state, v.book, revocation, approvals, now);
    if (!(await deps.orgs.getObject(orgId, "desk", desk))) return notFound("no such desk");
    const row = { kind: "desk-revoke" as const, key: desk, bodyJson: JSON.stringify({ revocation, approvals }), issuedAt: revocation.issuedAt, storedAt: now };
    if (await deps.orgs.putObject(orgId, row, false)) {
      await deps.orgs.appendLog(orgId, "desk-revoke", orgSha256Hex(canonicalDeskDeviceRevocation(revocation)), now);
    }
    await deps.orgs.deleteObject(orgId, "desk-push", desk);
    return ok({ revoked: desk });
  } catch (e) {
    return refuse(e);
  }
}

export async function handleOrgDeskList(deps: OrgDeps, orgId: string): Promise<HandlerResponseWithHeaders> {
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  const [desks, revokes] = await Promise.all([deps.orgs.listObjects(orgId, "desk"), deps.orgs.listObjects(orgId, "desk-revoke")]);
  return ok({
    desks: desks.map((o) => stored(o.bodyJson)),
    revocations: revokes.map((o) => JSON.parse(o.bodyJson) as unknown),
  });
}

/**
 * The record of an org's desk phone that is enrolled, not removed, not ended and covered by the Enterprise plan, by
 * its label or its key. This is what
 * `.com` answers the relay, the certificate service and the call queue from.
 */
export async function liveDeskDevice(
  orgs: OrgStorage,
  account: string,
  by: { desk: string } | { deskPub: string },
  now: number,
): Promise<DeskDeviceRecord | null> {
  const org = await orgs.getOrgByName(account);
  if (!org || !(await orgEnterpriseActive(orgs, org.orgId, now))) return null;
  const found = "desk" in by
    ? await orgs.getObject(org.orgId, "desk", by.desk)
    : (await orgs.listObjects(org.orgId, "desk")).find((o) => stored(o.bodyJson).record.deskPub === by.deskPub);
  if (!found) return null;
  const { record } = stored(found.bodyJson);
  if (record.expiresAt <= now || (await orgs.getObject(org.orgId, "desk-revoke", record.desk))) return null;
  return record;
}

/** The page's inbox key, sealed by an admin to one desk phone so it can read callers' notes. A newer one replaces it. */
export async function handleOrgDeskInboxKey(deps: OrgDeps, orgId: string, desk: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as { delivery?: DeskInboxKeyDelivery; approvals?: OrgApproval[] } | undefined;
  if (!b?.delivery || !b.approvals) return malformed("delivery and approvals required");
  const { delivery, approvals } = b;
  try {
    const v = await loadOrg(deps, orgId, now);
    if (!v) return notFound("org not found");
    if (!(await orgEnterpriseActive(deps.orgs, orgId, now))) return enterpriseRequired;
    if (delivery.desk !== desk) return malformed("delivery.desk");
    verifyDeskInboxKey(v.state, v.book, delivery, approvals, now);
    if (!(await deps.orgs.getObject(orgId, "desk", desk)) || (await deps.orgs.getObject(orgId, "desk-revoke", desk))) return notFound("no such desk");
    const held = await deps.orgs.getObject(orgId, "desk-inbox", desk);
    if (held && delivery.issuedAt <= held.issuedAt) return conflict("delivery not newer");
    const row = { kind: "desk-inbox" as const, key: desk, bodyJson: JSON.stringify({ delivery, approvals }), issuedAt: delivery.issuedAt, storedAt: now };
    if (!(await deps.orgs.putObject(orgId, row, !!held))) return conflict("delivery not stored");
    await deps.orgs.appendLog(orgId, "desk-inbox", orgSha256Hex(canonicalDeskInboxKey(delivery)), now);
    return ok({ desk });
  } catch (e) {
    return refuse(e);
  }
}

function signedAs<T extends { orgId: string; desk: string; issuedAt: number }>(r: T | undefined, orgId: string, canonical: (r: T) => Uint8Array, signature: unknown, deskPub: string, now: number): r is T {
  if (!r || r.orgId !== orgId || typeof signature !== "string" || Math.abs(now - r.issuedAt) > DESK_SKEW_MS) return false;
  try {
    return ed25519VerifyHex(signature, canonical(r), deskPub);
  } catch {
    return false;
  }
}

/** A phone asks to be added. Signed only by its own new key, so it grants nothing: an admin still signs the desk record. */
export async function handleOrgDeskJoin(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as { request?: DeskJoinRequest; signature?: unknown } | undefined;
  const request = b?.request;
  if (!request || !signedAs(request, orgId, canonicalDeskJoin, b!.signature, String(request.deskPub), now)) return malformed("request and its signature required");
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  if (await deps.orgs.getObject(orgId, "desk", request.desk)) return conflict("desk label taken");
  const held = await deps.orgs.listObjects(orgId, "desk-request");
  const live = [];
  for (const o of held) {
    if (now - o.storedAt > DESK_REQUEST_MS) await deps.orgs.deleteObject(orgId, "desk-request", o.key);
    else live.push(o);
  }
  const mine = live.find((o) => o.key === request.desk);
  if (mine && (JSON.parse(mine.bodyJson) as DeskJoinRequest).deskPub !== request.deskPub) return conflict("desk label taken");
  if (!mine && live.length >= MAX_DESK_REQUESTS_PER_ORG) return conflict("too many phones waiting to be added");
  const row = { kind: "desk-request" as const, key: request.desk, bodyJson: JSON.stringify(request), issuedAt: request.issuedAt, storedAt: now };
  if (!(await deps.orgs.putObject(orgId, row, !!mine))) return conflict("desk label taken");
  return ok({ desk: request.desk });
}

export async function handleOrgDeskJoinList(deps: OrgDeps, orgId: string): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  const held = await deps.orgs.listObjects(orgId, "desk-request");
  return ok({ requests: held.filter((o) => now - o.storedAt <= DESK_REQUEST_MS).map((o) => JSON.parse(o.bodyJson) as unknown) });
}

/** How a waiting phone learns it was added (or removed): the live record under its own key, or 404. */
export async function handleOrgDeskStatus(deps: OrgDeps, orgId: string, desk: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as { request?: DeskStatusRequest; signature?: unknown } | undefined;
  const org = await deps.orgs.getOrg(orgId);
  const record = org ? await liveDeskDevice(deps.orgs, org.name, { desk }, now) : null;
  if (!record) return notFound("not a desk");
  if (b?.request?.desk !== desk || !signedAs(b.request, orgId, canonicalDeskStatus, b.signature, record.deskPub, now)) return { status: 403, body: { error: "bad signature" } };
  await deps.orgs.deleteObject(orgId, "desk-request", desk);
  return ok({ account: record.account, repId: record.repId, name: record.name });
}

export async function handleOrgDeskPush(deps: OrgDeps, orgId: string, desk: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as { request?: DeskPushRegistration; signature?: unknown } | undefined;
  const org = await deps.orgs.getOrg(orgId);
  const record = org ? await liveDeskDevice(deps.orgs, org.name, { desk }, now) : null;
  if (!record) return notFound("not a desk");
  const request = b?.request;
  if (!request || request.desk !== desk || !signedAs(request, orgId, canonicalDeskPush, b!.signature, record.deskPub, now)) return { status: 403, body: { error: "bad signature" } };
  if (request.platform === "unifiedpush" && !checkWebPushSubscription(request.token).ok) return malformed("endpoint not allowed");
  const held = await deps.orgs.getObject(orgId, "desk-push", desk);
  if (held && request.issuedAt <= held.issuedAt) return conflict("registration not newer");
  const push: StoredDeskPush = { platform: request.platform, token: request.token };
  const row = { kind: "desk-push" as const, key: desk, bodyJson: JSON.stringify(push), issuedAt: request.issuedAt, storedAt: now };
  if (!(await deps.orgs.putObject(orgId, row, !!held))) return conflict("registration not stored");
  return ok({ desk });
}

/** Where to ring a live desk, or null. */
export async function deskPushTarget(orgs: OrgStorage, account: string, desk: string, now: number): Promise<StoredDeskPush | null> {
  const record = await liveDeskDevice(orgs, account, { desk }, now);
  const org = record ? await orgs.getOrgByName(account) : null;
  const held = org ? await orgs.getObject(org.orgId, "desk-push", desk) : null;
  return held ? (JSON.parse(held.bodyJson) as StoredDeskPush) : null;
}
