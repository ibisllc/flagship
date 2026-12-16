/**
 * What an installer checks before it applies a recipe's settings (pq-suites.md §31.9; owner, 2026-12-16). One compact
 * chain from the pinned offline root to the install blob, no account history:
 *
 *   pinned ca mandate + pinned ca-track hybrid key  →  CA lease (and its PQ companion)  →  .com's CA hybrid key
 *   →  `flagship/recipe-account/v1` (.com: this account key, this credential, this server, for a day)
 *   →  `flagship/recipe-signer-delegation/v1` (the account key: this credential may sign recipes)
 *   →  the recipe pin (that credential), whose `blobDigest` is this install blob
 *
 * Every signature is hybrid Ed25519 + ML-DSA-65; a lease signed before the PQ cut-over gives no authority here.
 * The box's own check against the live account history (recipeAuthPin.ts) is unchanged and still required: nothing
 * here can know of a revocation made after `.com` signed.
 */
import {
  authorizedCaKeys,
  verifyMandateChainFromPin,
  type CaEndorsement,
  type Mandate,
} from "@ibisllc/maintainers";
import { verifyCaHybridArtifact, signAsCaHybrid, type CaHybridSigner, type CaKeyPqWire } from "./caKeyPq.js";
import { CA_LEASE_PQ_PIN, caLeasePqPinConfigured, gateCaLeasesPq, type CaLeasePqMaterial, type CaLeasePqPin } from "./caLeasePq.js";
import {
  credentialId,
  parseCredentialRecord,
  recordHash,
  signCredential,
  verifyCredentialSignature,
  ADMIN_KINDS,
  type CredentialRecord,
  type CredentialSecrets,
  type CredentialSig,
} from "./credential.js";
import { installBlobDigest, type InstallBlob } from "./installBlob.js";
import { MAINTAINER_PINNED_MANDATE_HASH } from "./maintainerCa.js";
import { parseRecipeAuthPin, TAG_RECIPE_AUTH_PIN } from "./recipeAuthPin.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_RECIPE_ACCOUNT = "flagship/recipe-account/v1";
export const TAG_RECIPE_DELEGATION = "flagship/recipe-signer-delegation/v1";
export const RECIPE_DELEGATION_SCOPE = "recipe-sign";
/** A recipe's longest life: how long a revoked credential's recipe can still pass an offline installer. */
export const RECIPE_ACCOUNT_MAX_MS = 86_400_000;
const SKEW_MS = 300_000;

export interface AccountSigningKey {
  id: string;
  edPub: string;
  mldsaPub: string;
}

/** What `.com`'s CA says, for one order, after it verified the account's current head. */
export interface RecipeAccountBody {
  v: 1;
  accountId: string;
  username: string;
  /** The account key the head names (`umkProofKey`). */
  accountKey: AccountSigningKey;
  umkEpoch: number;
  headVersion: number;
  headHash: string;
  credId: string;
  serverDomain: string;
  serial: string;
  issuedAt: number;
  expiresAt: number;
}
export type RecipeAccountAttestation = RecipeAccountBody & { signature: string; caPq: CaKeyPqWire };

/** Made once, while the account key is open; stored with the credential. */
export interface RecipeDelegationBody {
  v: 1;
  accountId: string;
  accountKeyId: string;
  credId: string;
  recordHash: string;
  scope: typeof RECIPE_DELEGATION_SCOPE;
  notBefore: number;
  notAfter: number;
}
export type RecipeDelegation = RecipeDelegationBody & { sig: CredentialSig };

export interface RecipeTrust {
  v: 1;
  /** The ca-track mandate log from the installer's pin forward. */
  mandates: Mandate[];
  lease: CaEndorsement;
  leasePq: CaLeasePqMaterial;
  account: RecipeAccountAttestation;
  delegation: RecipeDelegation;
  credential: CredentialRecord;
}

export type RecipeTrustRefusal =
  | "trust-missing"
  | "bad-encoding"
  | "root"
  | "ca-lease"
  | "ca-signature"
  | "account-signature"
  | "delegation-scope"
  | "credential"
  | "pin-signature"
  | "expired"
  | "target-mismatch"
  | "blob-mismatch"
  | "wrong-account";

const payload = (o: object): Uint8Array => new TextEncoder().encode(canonicalJson(o));
/** The CA's strict check reads the purpose from the message itself (`<tag>|…`). */
const accountMessage = (body: RecipeAccountBody): Uint8Array => new TextEncoder().encode(`${TAG_RECIPE_ACCOUNT}|${canonicalJson(body)}`);

export function signRecipeAccount(body: RecipeAccountBody, ca: CaHybridSigner, opts: { deterministic?: boolean } = {}): RecipeAccountAttestation {
  return { ...body, signature: signAsCaHybrid(ca.edSeed, ca.mldsaSeed, TAG_RECIPE_ACCOUNT, accountMessage(body), opts), caPq: ca.caPq };
}

export function signRecipeDelegation(
  body: RecipeDelegationBody,
  accountKey: Pick<CredentialSecrets, "edSeed" | "mldsaSeed">,
  opts: { deterministic?: boolean } = {},
): RecipeDelegation {
  return { ...body, sig: signCredential(accountKey, TAG_RECIPE_DELEGATION, payload(body), opts) };
}

export interface RecipeTrustInput {
  trust: unknown;
  authPin: unknown;
  blob: InstallBlob;
  now: number;
  /** What the installer learned outside the recipe (a paired phone, the person): a recipe of another account is refused. */
  expected?: { accountId?: string; accountKeyId?: string; username?: string };
  /** The roots built into the installer. Only tests pass these. */
  pins?: { mandateHash: string; caLeasePq: CaLeasePqPin };
}

export type RecipeTrustResult =
  | { ok: true; accountId: string; username: string; accountKeyId: string; serverDomain: string }
  | { ok: false; reason: RecipeTrustRefusal };

export function verifyRecipeTrust(input: RecipeTrustInput): RecipeTrustResult {
  try {
    return check(input);
  } catch {
    return { ok: false, reason: "bad-encoding" };
  }
}

function check({ trust, authPin, blob, now, expected, pins }: RecipeTrustInput): RecipeTrustResult {
  const no = (reason: RecipeTrustRefusal) => ({ ok: false as const, reason });
  if (!trust || typeof trust !== "object") return no("trust-missing");
  const t = trust as RecipeTrust;
  if (t.v !== 1 || !Array.isArray(t.mandates) || !t.lease || !t.account || !t.delegation) return no("bad-encoding");
  const mandateHash = pins?.mandateHash ?? MAINTAINER_PINNED_MANDATE_HASH;
  const leasePin = pins?.caLeasePq ?? CA_LEASE_PQ_PIN;
  if (!mandateHash || !caLeasePqPinConfigured(leasePin)) return no("root");

  const chain = verifyMandateChainFromPin(mandateHash, t.mandates);
  if (chain.validMandates.length === 0) return no("root");
  // No grandfathering: a classical-only lease never authorizes a recipe.
  const leases = gateCaLeasesPq([t.lease], t.leasePq, { pin: { ...leasePin, legacyLeases: [] }, now }).accepted;
  const caKeys = authorizedCaKeys(leases, chain, new Date(now));
  if (caKeys.length === 0) return no("ca-lease");

  const { signature, caPq, ...account } = t.account;
  const ca = verifyCaHybridArtifact({
    message: accountMessage(account), purpose: TAG_RECIPE_ACCOUNT, signatureHex: signature, caPq,
    authorizedCaKeys: caKeys, holderBindings: t.leasePq?.bindings ?? [], now, pin: leasePin,
  });
  if (!ca.ok) return no("ca-signature");
  if (account.v !== 1) return no("bad-encoding");
  if (!(account.issuedAt <= now + SKEW_MS && now < account.expiresAt && account.expiresAt - account.issuedAt <= RECIPE_ACCOUNT_MAX_MS)) return no("expired");

  const key = account.accountKey;
  if (credentialId(key.edPub, key.mldsaPub) !== key.id) return no("account-signature");
  const { sig: delegationSig, ...delegation } = t.delegation;
  if (verifyCredentialSignature(key, TAG_RECIPE_DELEGATION, payload(delegation), delegationSig) !== "ok") return no("account-signature");
  if (delegation.v !== 1 || delegation.scope !== RECIPE_DELEGATION_SCOPE || delegation.accountId !== account.accountId || delegation.accountKeyId !== key.id) return no("delegation-scope");
  if (!(delegation.notBefore <= now + SKEW_MS && now < delegation.notAfter)) return no("expired");

  const parsed = parseCredentialRecord(t.credential);
  if (!parsed.ok) return no("credential");
  const record = parsed.record;
  if (!ADMIN_KINDS.includes(record.kind)) return no("credential");
  const credId = credentialId(record.edPub, record.mldsaPub);
  if (credId !== account.credId || credId !== delegation.credId || recordHash(record) !== delegation.recordHash) return no("credential");

  const pin = parseRecipeAuthPin(authPin);
  if (typeof pin === "string") return no("bad-encoding");
  const { sig, ...pinBody } = pin;
  if (verifyCredentialSignature(record, TAG_RECIPE_AUTH_PIN, payload(pinBody), sig) !== "ok") return no("pin-signature");
  if (pin.accountId !== account.accountId || pin.headHash !== account.headHash || pin.headVersion !== account.headVersion) return no("target-mismatch");
  if (!(pin.issuedAt <= now + SKEW_MS && now < pin.issuedAt + RECIPE_ACCOUNT_MAX_MS)) return no("expired");
  const domain = account.serverDomain;
  if (pin.serverDomain !== domain || blob.serverDomain !== domain || blob.authCode.serverDomain !== domain) return no("target-mismatch");
  if (domain.split(".")[1] !== account.username || blob.username !== account.username || blob.authCode.username !== account.username) return no("target-mismatch");
  if (pin.serial !== account.serial || blob.authCode.serial !== account.serial) return no("target-mismatch");
  if (!(now < blob.authCode.expiresAt)) return no("expired");
  if (pin.blobDigest !== installBlobDigest(blob)) return no("blob-mismatch");

  if (
    (expected?.accountId !== undefined && expected.accountId !== account.accountId) ||
    (expected?.accountKeyId !== undefined && expected.accountKeyId !== key.id) ||
    (expected?.username !== undefined && expected.username !== account.username)
  ) return no("wrong-account");

  return { ok: true, accountId: account.accountId, username: account.username, accountKeyId: key.id, serverDomain: domain };
}
