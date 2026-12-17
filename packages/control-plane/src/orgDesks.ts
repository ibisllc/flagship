/** `.com`'s records of a helpdesk's desk phones (docs/voici-helpdesk.md §2; protocol deskDevice.ts). */
import {
  OrgAuthorityError,
  canonicalDeskDevice,
  canonicalDeskDeviceRevocation,
  canonicalDeskInboxKey,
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
import { conflict, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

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
