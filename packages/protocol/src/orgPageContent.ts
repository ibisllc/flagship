/**
 * The signed content of an org's voi.ci page (docs/voici-helpdesk.md §9): layout, deck, script, rules. It is its own
 * record with its own version, so editing it never needs the admin's page key and cannot swap the keys callers reach.
 *
 *   flagship/org-page-content/v1|<orgId>|<version>|<contentSha256>|<oarVersion>|<issuedAt>
 *
 * Signed by one org admin, or alone by a seat that may edit the page. It verifies only while that signer is current:
 * removing an editor means an admin signs the same content again under the next version, in the same step.
 */
import { hex } from "./canonicalBase.js";
import { sha256 } from "@noble/hashes/sha256";
import {
  OrgAuthorityError,
  verifyOrgRecordedApprovals,
  type OrgApproval,
  type OrgAuthorityState,
  type OrgSeatBook,
} from "./orgAuthority.js";
import type { Bytes } from "./types.js";

export const TAG_ORG_PAGE_CONTENT = "flagship/org-page-content/v1";

export interface OrgPageContent {
  orgId: string;
  version: number;
  contentSha256: string;
  oarVersion: number;
  issuedAt: number;
}

export const orgPageContentSha256 = (content: Bytes): string => hex(sha256(content));

export function canonicalOrgPageContent(c: OrgPageContent): Bytes {
  if (!/^[0-9a-f]{32}$/.test(c.orgId)) throw new OrgAuthorityError("malformed", "orgId");
  if (!/^[0-9a-f]{64}$/.test(c.contentSha256)) throw new OrgAuthorityError("malformed", "contentSha256");
  // oarVersion 0 is the genesis record.
  for (const k of ["version", "oarVersion", "issuedAt"] as const) {
    if (!Number.isSafeInteger(c[k]) || c[k] < (k === "oarVersion" ? 0 : 1)) throw new OrgAuthorityError("malformed", k);
  }
  return new TextEncoder().encode([TAG_ORG_PAGE_CONTENT, c.orgId, c.version, c.contentSha256, c.oarVersion, c.issuedAt].join("|"));
}

/** Throws unless the record is signed by someone who may edit the page now. Callers also refuse a lower version. */
export function verifyOrgPageContent(
  state: OrgAuthorityState,
  book: OrgSeatBook,
  record: OrgPageContent,
  approvals: readonly OrgApproval[],
  now: number,
): { signers: string[]; editorSeat: string | null } {
  if (record.orgId !== state.orgId) throw new OrgAuthorityError("wrong-org");
  const r = verifyOrgRecordedApprovals(state, book, canonicalOrgPageContent(record), approvals, record.oarVersion, now, { kind: "page-edit" });
  return { signers: r.signers, editorSeat: r.scopedSeat };
}
