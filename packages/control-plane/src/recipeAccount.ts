/**
 * `.com`'s link in the recipe trust chain (pq-suites.md §31.9): once `com.server-create` is admitted, its CA says which
 * account key, credential and server the recipe is for, beside the public material an installer needs to check that
 * from the pinned root. Null when `.com` holds no holder-signed hybrid CA key or no lease with a PQ companion covers
 * it: the recipe then carries no chain and installers refuse it.
 */
import {
  CA_LEASE_PQ_PIN,
  gateCaLeasesPq,
  signRecipeAccount,
  RECIPE_ACCOUNT_MAX_MS,
  type AuthStateBody,
  type CaHybridSigner,
  type CaLeasePqMaterial,
  type CaLeasePqPin,
  type RecipeTrust,
} from "@flagship/protocol";
import type { CaEndorsement, Mandate } from "@ibisllc/maintainers";

export interface RecipeCa {
  signer: CaHybridSigner;
  mandates: readonly Mandate[];
  caEndorsements: readonly CaEndorsement[];
  caLeasePq: CaLeasePqMaterial;
  /** Only tests pass this. */
  pin?: CaLeasePqPin;
}

export type RecipeAccountPart = Pick<RecipeTrust, "v" | "mandates" | "lease" | "leasePq" | "account">;

export function buildRecipeAccount(
  ca: RecipeCa,
  input: {
    head: { body: AuthStateBody; stateHash: string };
    credId: string;
    username: string;
    serverDomain: string;
    serial: string;
    expiresAt: number;
    now: number;
  },
): RecipeAccountPart | null {
  const { head, now } = input;
  const caPub = ca.signer.caPq.caEd25519PubHex;
  const pin = ca.pin ?? CA_LEASE_PQ_PIN;
  const lease = gateCaLeasesPq(ca.caEndorsements, ca.caLeasePq, { pin: { ...pin, legacyLeases: [] }, now })
    .accepted.filter((e) => e.caPubkey.toLowerCase() === caPub && Date.parse(e.notBefore) <= now && now < Date.parse(e.notAfter))
    .sort((a, b) => Date.parse(b.notAfter) - Date.parse(a.notAfter))[0];
  if (!lease) return null;
  const k = head.body.umkProofKey;
  const account = signRecipeAccount(
    {
      v: 1,
      accountId: head.body.accountId,
      username: input.username,
      accountKey: { id: k.id, edPub: k.edPub, mldsaPub: k.mldsaPub },
      umkEpoch: head.body.umkEpoch,
      headVersion: head.body.version,
      headHash: head.stateHash,
      credId: input.credId,
      serverDomain: input.serverDomain,
      serial: input.serial,
      issuedAt: now,
      expiresAt: Math.min(input.expiresAt, now + RECIPE_ACCOUNT_MAX_MS),
    },
    ca.signer,
  );
  const companions = (ca.caLeasePq.endorsements as Array<{ endorsementId?: unknown }>).filter((c) => c.endorsementId === lease.endorsementId);
  return { v: 1, mandates: [...ca.mandates], lease, leasePq: { bindings: ca.caLeasePq.bindings, endorsements: companions }, account };
}
