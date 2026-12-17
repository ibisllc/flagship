/** `.com`'s records of an organization's helpdesk page (docs/voici-helpdesk.md §3, §9; protocol orgPage.ts). */
import {
  OrgAuthorityError,
  canonicalOrgPage,
  canonicalOrgPageContent,
  orgPageBodyBytes,
  orgPageContentSha256,
  orgSha256Hex,
  parseOrgPageBody,
  verifyOrgPage,
  verifyOrgPageContent,
  ORG_PAGE_CONTENT_MAX_BYTES,
  type OrgApproval,
  type OrgPageBody,
  type OrgPageContent,
  type OrgPageIndex,
} from "@flagship/protocol";
import type { OrgStorage } from "@flagship/storage";
import { loadOrg, type OrgDeps } from "./orgs.js";
import { enterpriseRequired, orgEnterpriseActive } from "./orgEnterprise.js";
import { conflict, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";

interface StoredIndex {
  page: OrgPageIndex;
  approvals: OrgApproval[];
}
interface StoredContent {
  record: OrgPageContent;
  approvals: OrgApproval[];
  body: OrgPageBody;
}

const refuse = (e: unknown): HandlerResponseWithHeaders => {
  if (e instanceof OrgAuthorityError) return { status: 403, body: { error: e.message, code: `org-${e.code}` } };
  return malformed(e instanceof Error ? e.message : "malformed");
};
const nowOf = (d: OrgDeps) => (d.now ?? Date.now)();
const stale = { status: 403, body: { error: "stale authority version", code: "org-stale-oar" } };

async function held<T>(orgs: OrgStorage, orgId: string, kind: "page" | "page-content"): Promise<T | null> {
  const o = await orgs.getObject(orgId, kind, kind === "page" ? "index" : "content");
  return o ? (JSON.parse(o.bodyJson) as T) : null;
}

/** Publishing is direct: a verified, newer index is live at once. */
export async function handleOrgPagePut(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as Partial<StoredIndex> | undefined;
  if (!b?.page || !b.approvals) return malformed("page and approvals required");
  const { page, approvals } = b as StoredIndex;
  try {
    const v = await loadOrg(deps, orgId, now);
    if (!v) return notFound("org not found");
    if (!(await orgEnterpriseActive(deps.orgs, orgId, now))) return enterpriseRequired;
    verifyOrgPage(v.state, v.book, page, approvals, now);
    if (page.account !== v.org.name) return malformed("page.account is not this org");
    if (page.oarVersion !== v.state.current.version) return stale;
    const prev = await held<StoredIndex>(deps.orgs, orgId, "page");
    if (prev && page.version <= prev.page.version) return conflict("not newer than the published page");
    await deps.orgs.putObject(orgId, { kind: "page", key: "index", bodyJson: JSON.stringify({ page, approvals }), issuedAt: page.version, storedAt: now }, true);
    await deps.orgs.appendLog(orgId, "page", orgSha256Hex(canonicalOrgPage(page)), now);
    return ok({ version: page.version });
  } catch (e) {
    return refuse(e);
  }
}

export async function handleOrgPageContentPut(deps: OrgDeps, orgId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const b = body as Partial<StoredContent> | undefined;
  if (!b?.record || !b.approvals || !b.body) return malformed("record, approvals and body required");
  const { record, approvals } = b as StoredContent;
  try {
    const parsed = parseOrgPageBody(b.body);
    if (!parsed) return malformed("body is not a page");
    const bytes = orgPageBodyBytes(parsed);
    if (bytes.length > ORG_PAGE_CONTENT_MAX_BYTES) return malformed("page is too large");
    const v = await loadOrg(deps, orgId, now);
    if (!v) return notFound("org not found");
    if (!(await orgEnterpriseActive(deps.orgs, orgId, now))) return enterpriseRequired;
    if (record.contentSha256 !== orgPageContentSha256(bytes)) return malformed("record.contentSha256 does not match body");
    verifyOrgPageContent(v.state, v.book, record, approvals, now);
    if (record.oarVersion !== v.state.current.version) return stale;
    if (!(await held(deps.orgs, orgId, "page"))) return conflict("publish the page before its content");
    const prev = await held<StoredContent>(deps.orgs, orgId, "page-content");
    if (prev && record.version <= prev.record.version) return conflict("not newer than the published content");
    const row = { kind: "page-content" as const, key: "content", bodyJson: JSON.stringify({ record, approvals, body: parsed }), issuedAt: record.version, storedAt: now };
    await deps.orgs.putObject(orgId, row, true);
    await deps.orgs.appendLog(orgId, "page-content", orgSha256Hex(canonicalOrgPageContent(record)), now);
    return ok({ version: record.version });
  } catch (e) {
    return refuse(e);
  }
}

/** For the org's own editors: what is published, with its signatures. */
export async function handleOrgPageGet(deps: OrgDeps, orgId: string): Promise<HandlerResponseWithHeaders> {
  if (!(await deps.orgs.getOrg(orgId))) return notFound("org not found");
  return ok({ page: await held<StoredIndex>(deps.orgs, orgId, "page"), content: await held<StoredContent>(deps.orgs, orgId, "page-content") });
}

/**
 * What the public page is served from. The index counts as verified when published (as desk records do); the content
 * is checked again on every read and left out once its signer is gone, until an admin signs it again.
 */
export async function liveOrgPage(deps: OrgDeps, account: string): Promise<{ page: OrgPageIndex; content: OrgPageBody | null; enterprise: boolean } | null> {
  const org = await deps.orgs.getOrgByName(account);
  if (!org) return null;
  const index = await held<StoredIndex>(deps.orgs, org.orgId, "page");
  if (!index) return null;
  const c = await held<StoredContent>(deps.orgs, org.orgId, "page-content");
  let content: OrgPageBody | null = null;
  if (c) {
    const now = nowOf(deps);
    const v = await loadOrg(deps, org.orgId, now);
    try {
      if (v) {
        verifyOrgPageContent(v.state, v.book, c.record, c.approvals, now);
        content = c.body;
      }
    } catch (e) {
      if (!(e instanceof OrgAuthorityError)) throw e;
    }
  }
  return { page: index.page, content, enterprise: await orgEnterpriseActive(deps.orgs, org.orgId, nowOf(deps)) };
}
