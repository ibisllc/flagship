import {
  orgAdmissionCheckpointDigest, orgAdmissionExtends, orgAdmissionRosterMatches, verifyOrgAdmissionApproval,
  signOrgAdmissionEntitlement, type OrgAdmissionCheckpoint, type OrgAdmissionEntitlementApproval,
  type OrgApproval, type OrgAuthorityState, type OrgSeatBook,
} from "@flagship/protocol";

/** State owned by the protected entitlement issuer, never populated from an admission request. */
export interface OrgAdmissionLedgerRow {
  revision: number;
  orgId: string;
  genesisHash: string;
  authorityHead: string;
  revocationHead: string;
  rightsDigest: string;
  rightsRevision: number;
  admissionEpoch: number;
  seatLimit: number | "unlimited";
  activeUntil: number;
  frozen: boolean;
  head: OrgAdmissionCheckpoint | null;
  approval: OrgAdmissionEntitlementApproval | null;
}

export interface OrgAdmissionLedgerStorage {
  get(orgId: string): Promise<OrgAdmissionLedgerRow | null>;
  /** Atomically compare the revision including rights, authority, revocations and freezes.
   * Refuse when entitlement has expired at commit time, using the protected store's clock. */
  replace(orgId: string, expectedRevision: number, next: OrgAdmissionLedgerRow): Promise<boolean>;
  /** Release only after the exact committed revision is acknowledged by the independent recovery journal. */
  acknowledgeRecovery(orgId: string, revision: number): Promise<boolean>;
}

export type OrgAdmissionResult = { ok: true; approval: OrgAdmissionEntitlementApproval } | { ok: false; reason: string };

/** Issue only after a committed compare-and-set; a losing candidate's signature never leaves this function. */
export async function commitOrgAdmission(input: {
  storage: OrgAdmissionLedgerStorage;
  signer: Parameters<typeof signOrgAdmissionEntitlement>[1];
  checkpoint: OrgAdmissionCheckpoint;
  /** Independently verified authority and complete seat history matching the protected ledger heads. */
  state: OrgAuthorityState;
  book: OrgSeatBook;
  approvals: readonly OrgApproval[];
  now: () => number;
}): Promise<OrgAdmissionResult> {
  const { checkpoint: c, storage, state, book } = input;
  const held = await storage.get(c.orgId);
  if (!held || held.orgId !== c.orgId || held.genesisHash !== c.genesisHash) return { ok: false, reason: "unprovisioned" };
  if (!Number.isSafeInteger(held.revision) || held.revision < 0 || held.revision >= Number.MAX_SAFE_INTEGER) return { ok: false, reason: "invalid-revision" };
  const release = async (revision: number, approval: OrgAdmissionEntitlementApproval): Promise<OrgAdmissionResult> => {
    try {
      if (!await storage.acknowledgeRecovery(c.orgId, revision)) return { ok: false, reason: "recovery-pending" };
      return { ok: true, approval };
    } catch { return { ok: false, reason: "recovery-pending" }; }
  };
  if (held.head && held.approval && orgAdmissionCheckpointDigest(held.head) === orgAdmissionCheckpointDigest(c)) {
    return release(held.revision, held.approval);
  }
  if (!Number.isSafeInteger(held.activeUntil) || !Number.isSafeInteger(input.now()) || held.frozen || input.now() >= held.activeUntil) return { ok: false, reason: "inactive-entitlement" };
  if (held.authorityHead !== c.authorityHead || held.revocationHead !== c.revocationHead) return { ok: false, reason: "authority-mismatch" };
  if (held.rightsDigest !== c.rightsDigest || held.rightsRevision !== c.rightsRevision || held.admissionEpoch !== c.admissionEpoch) return { ok: false, reason: "entitlement-mismatch" };
  if (held.seatLimit !== "unlimited" && (!Number.isSafeInteger(held.seatLimit) || held.seatLimit < 0 || c.activeCount > held.seatLimit)) return { ok: false, reason: "seat-limit" };
  if (held.head ? !orgAdmissionExtends(held.head, c) : c.sequence !== 0) return { ok: false, reason: "head-conflict" };
  const now = input.now();
  const active = [...book.seats.values()].filter((seat) => !book.revoked.has(seat.seatId) && seat.grant.expiresAt > now).map((seat) => seat.grant);
  if (!orgAdmissionRosterMatches(c, active) || !verifyOrgAdmissionApproval(c, state, book, input.approvals, now)) return { ok: false, reason: "org-approval" };
  const approval = signOrgAdmissionEntitlement(c, input.signer);
  // A time check after signing also prevents a slow signer from authorizing after the held entitlement ends.
  if (input.now() >= held.activeUntil) return { ok: false, reason: "inactive-entitlement" };
  const next = { ...held, revision: held.revision + 1, head: structuredClone(c), approval };
  if (!await storage.replace(c.orgId, held.revision, next)) return { ok: false, reason: "head-conflict" };
  return release(next.revision, approval);
}
