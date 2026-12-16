/**
 * The account pin a recipe carries (pq-suites.md §28.5, §31.6; Q01 P48): the authorization state the new server
 * starts from, signed by the creating device's admin credential for this one order.
 *
 * `authPin = { v: 1, accountId, genesisHash, headVersion, headHash, serverDomain, serial, joinKeyId, issuedAt, sig }`;
 * the signature is the §27.2 hybrid signature, purpose `flagship/recipe-auth-pin/v1`, over `canonicalJson` of every
 * member but `sig`. `joinKeyId` names the reserved slot's key (§28.12); the head the pin names already holds the slot.
 * The pin is trusted through the channel that carried the recipe (§31.6): the signature ties it to this order and to a
 * credential that still holds `admin` when the box checks.
 */
import { canonicalJson } from "./webEnvelope.js";
import { credentialIn, type AuthState } from "./authState.js";
import { signCredential, verifyCredentialSignature, type CredentialSecrets, type CredentialSig } from "./credential.js";

export const TAG_RECIPE_AUTH_PIN = "flagship/recipe-auth-pin/v1";

export interface RecipeAuthPinBody {
  v: 1;
  accountId: string;
  genesisHash: string;
  headVersion: number;
  headHash: string;
  serverDomain: string;
  serial: string;
  /** The id of the join slot's key, derived from this recipe's enrolment secret (serverJoin.ts). */
  joinKeyId: string;
  issuedAt: number;
  /** `installBlobDigest` of the install blob this pin authorizes (recipeTrust.ts). An installer requires it. */
  blobDigest?: string;
}
export type RecipeAuthPin = RecipeAuthPinBody & { sig: CredentialSig };

export type RecipeAuthPinRefusal = "bad-encoding" | "unsupported-version" | "wrong-order" | "signer-unknown" | "permission-denied" | "bad-signature" | "mixed-credential" | "signature-missing";

const HEX = (s: unknown, bytes: number): boolean => typeof s === "string" && s.length === bytes * 2 && /^[0-9a-f]+$/.test(s);
const payload = (body: object): Uint8Array => new TextEncoder().encode(canonicalJson(body));

export function signRecipeAuthPin(
  body: RecipeAuthPinBody,
  secrets: Pick<CredentialSecrets, "edSeed" | "mldsaSeed">,
  opts: { deterministic?: boolean } = {},
): RecipeAuthPin {
  return { ...body, sig: signCredential(secrets, TAG_RECIPE_AUTH_PIN, payload(body), opts) };
}

/** Shape only (what an installer can check before it has the chain). */
export function parseRecipeAuthPin(x: unknown): RecipeAuthPin | RecipeAuthPinRefusal {
  if (!x || typeof x !== "object" || Array.isArray(x)) return "bad-encoding";
  const p = x as Record<string, unknown>;
  if (p.v !== 1) return "unsupported-version";
  const ints = [p.headVersion, p.issuedAt].every((n) => Number.isSafeInteger(n) && (n as number) >= 1);
  if (!ints || !HEX(p.accountId, 16) || !HEX(p.genesisHash, 32) || !HEX(p.headHash, 32) || !HEX(p.joinKeyId, 32) || typeof p.serverDomain !== "string" ||
      !p.serverDomain || typeof p.serial !== "string" || !p.serial || (p.blobDigest !== undefined && !HEX(p.blobDigest, 32)) || !p.sig || typeof p.sig !== "object") {
    return "bad-encoding";
  }
  return p as unknown as RecipeAuthPin;
}

/**
 * The box's check, on the `head` it verified from `genesisHash`: this order's pin, signed by a credential that holds
 * `admin` in that head now (so a revoked or expired creator's recipe is refused).
 */
export function verifyRecipeAuthPin(
  pin: unknown,
  expected: { serverDomain: string; serial: string },
  head: AuthState,
  now: number,
): "ok" | RecipeAuthPinRefusal {
  const p = parseRecipeAuthPin(pin);
  if (typeof p === "string") return p;
  if (p.serverDomain !== expected.serverDomain || p.serial !== expected.serial || p.accountId !== head.body.accountId) return "wrong-order";
  const entry = credentialIn(head.body, String(p.sig.cred), now);
  const record = entry && head.records.get(entry.recordHash);
  if (!entry || !record) return "signer-unknown";
  if (!entry.permissions.includes("admin")) return "permission-denied";
  const { sig, ...body } = p;
  const r = verifyCredentialSignature(record, TAG_RECIPE_AUTH_PIN, payload(body), sig);
  return r === "ok" ? "ok" : (r as RecipeAuthPinRefusal);
}
