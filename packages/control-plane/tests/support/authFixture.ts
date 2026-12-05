// Fresh hops and cancels on the auth-state vectors' fixture chain (pq-suites.md §26.6.1), for `.com` tests that need
// a hop issued at `.com`'s own clock (the ±SKEW intake rule, §28.3 step 3 R2). The vectors' own hops are dated days
// apart; these are signed now from the same deterministic seeds.
import { createHash } from "node:crypto";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { handlePostAuthState, type AuthStateServiceDeps } from "../../src/authStateService.js";
import { signAuthStateBody, signRecoveryCancel, sortHopSigs, stateHash, type AuthHop, type AuthStateBody } from "@flagship/protocol";

const fx = (label: string): Buffer => createHash("sha256").update(`flagship/q01-fixture/v1|${label}`).digest();
const umkDerive = (info: string): Buffer => Buffer.from(hkdf(sha256, Buffer.from("51".repeat(32), "hex"), new Uint8Array(32), new TextEncoder().encode(info), 32));
const secretOf = (ed: Buffer, mldsa: Buffer): Uint8Array => new Uint8Array([...ed, ...mldsa]);

/** The fixture's people (`a`, `b` admin persons with factors `ra`, `ra2`; `m` a member). */
export const PEOPLE = { a: fx("person/a").subarray(0, 16).toString("hex"), b: fx("person/b").subarray(0, 16).toString("hex") };
const AUTHORITY = { a: secretOf(fx("ra/ed"), fx("ra/mldsa")), b: secretOf(fx("ra2/ed"), fx("ra2/mldsa")) };
const UMK_PROOF = secretOf(umkDerive("flagship/umk-proof/ed25519/v1"), umkDerive("flagship/umk-proof/mldsa65/v1"));
const ADMIN_PHONE = { secret: secretOf(fx("admin-phone/ed"), fx("admin-phone/mldsa")) };

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

/** A `recovery-retire` of `removed`'s factors on top of `prev`, signed by person `by`'s authority and the UMK proof key. */
export function freshRetire(prev: AuthStateBody, removed: keyof typeof PEOPLE, by: keyof typeof PEOPLE, issuedAt: number): AuthHop {
  const body: AuthStateBody = {
    ...clone(prev),
    version: prev.version + 1,
    prevHash: stateHash(prev),
    transition: "recovery-retire",
    issuedAt,
    people: prev.people.map((p) => {
      if (p.id !== PEOPLE[removed]) return p;
      const { recovery: _r, ...rest } = p;
      return rest;
    }),
  };
  const sigs = [
    signAuthStateBody(body, "recovery-authority", AUTHORITY[by], { person: PEOPLE[by], deterministic: true }),
    signAuthStateBody(body, "umk-proof", UMK_PROOF, { deterministic: true }),
  ];
  return { body, sigs: sortHopSigs(sigs), records: [] };
}

/** A `change` on top of `prev` by the founder's admin phone, otherwise the same state (an ordinary admin edit). */
export function freshChange(prev: AuthStateBody, adminCredId: string, issuedAt: number, over: Partial<AuthStateBody> = {}): AuthHop {
  const body: AuthStateBody = { ...clone(prev), version: prev.version + 1, prevHash: stateHash(prev), transition: "change", issuedAt, ...over };
  return { body, sigs: [signAuthStateBody(body, "credential", ADMIN_PHONE.secret, { cred: adminCredId, deterministic: true })], records: [] };
}

/**
 * A §32.6 cancel of `proposal` (recovering `recovered`) by admin person `by`, with its retire hop on `head` at
 * `issuedAt`; `rp3` is `by`'s factor grant.
 */
export function freshCancel(
  proposal: { proposalHash: string; baseHash: string; accountId: string },
  head: AuthStateBody,
  recovered: keyof typeof PEOPLE,
  by: keyof typeof PEOPLE,
  issuedAt: number,
  rp3?: string,
): Record<string, unknown> {
  const c = { v: 1, accountId: proposal.accountId, proposalHash: proposal.proposalHash, canceller: PEOPLE[by], baseHash: proposal.baseHash, issuedAt };
  return {
    ...c,
    sigs: sortHopSigs([
      signRecoveryCancel(c, "recovery-authority", AUTHORITY[by], { deterministic: true }),
      signRecoveryCancel(c, "umk-proof", UMK_PROOF, { deterministic: true }),
    ]),
    retireHop: freshRetire(head, recovered, by, issuedAt),
    ...(rp3 ? { rp3 } : {}),
  };
}

/** Posts the vectors' hops one by one, `.com`'s clock at each hop's issuedAt (they are dated days apart). */
export async function postAtIssue(
  deps: AuthStateServiceDeps,
  accountId: string,
  hops: ReadonlyArray<{ body: { issuedAt: number } }>,
): Promise<Awaited<ReturnType<typeof handlePostAuthState>>> {
  let r!: Awaited<ReturnType<typeof handlePostAuthState>>;
  for (const h of hops) {
    r = await handlePostAuthState({ ...deps, now: () => h.body.issuedAt }, accountId, { hops: [h] });
    if (r.status >= 300) return r;
  }
  return r;
}
