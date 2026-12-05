/**
 * The recovery passkey's public key from its attestation (pq-suites.md §32.1: `.com` stores the key and later checks
 * the person's assertions with it) and the account-wide checks the remaining recovery and rotation paths share.
 */
import { strictInForce } from "@flagship/protocol";
import type { DeviceIdentityStorage, PqTrustStorage, ServerStorage } from "@flagship/storage";
import { policyStateOf } from "./accountPqTrust.js";
import { parseCoseKey, readAttestationObject, unb64, type PasskeyPolicy } from "./passkeyAssertion.js";
import { forbidden, malformed, type HandlerResponse } from "./types.js";

const MAX_ATTESTATION_BYTES = 16 * 1024;

async function sha256Hex(b: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", b));
  let s = "";
  for (const x of h) s += x.toString(16).padStart(2, "0");
  return s;
}

function hexOf(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/**
 * True when strict assurance is in force on any of the account's scopes: one of its servers (installation, and
 * the `<server>:<name>` service/data/connector scopes are under a server the owner already made strict at the
 * installation in every flow we offer) or one of its live devices.
 */
export async function accountUnderStrict(
  deps: { servers: Pick<ServerStorage, "listForUser">; pqTrust: Pick<PqTrustStorage, "getPolicy">; identities?: Pick<DeviceIdentityStorage, "listForAccount"> },
  username: string,
): Promise<boolean> {
  const u = username.toLowerCase();
  const [servers, devices] = await Promise.all([
    deps.servers.listForUser(u),
    deps.identities ? deps.identities.listForAccount(u) : Promise.resolve([]),
  ]);
  const scopes: Array<{ kind: "installation" | "device"; id: string }> = [
    ...servers.filter((sv) => !sv.revokedAt).map((sv) => ({ kind: "installation" as const, id: sv.serverDomain.toLowerCase() })),
    ...devices.filter((d) => d.revokedAt == null).map((d) => ({ kind: "device" as const, id: d.deviceId })),
  ];
  const recs = await Promise.all(scopes.map((sc) => deps.pqTrust.getPolicy(sc.kind, sc.id)));
  return recs.some((rec, i) => rec !== null && strictInForce(policyStateOf(rec, scopes[i]!)));
}

/** A write or a rotation that names no recovery passkey: every record needs one (SEC-REPAIR-001, 0.5). */
export function recoveryPasskeyRequired(): HandlerResponse {
  return {
    status: 400,
    body: {
      error: "Cloud recovery needs a passkey. Set it up again from the newest version of Flagship.",
      code: "passkey-attestation-required",
    },
  };
}

/**
 * The passkey's public key from the attestation object the platform returned at creation (base64),
 * accepted only for the credential the signed request names and a recovery rpId.
 */
export async function passkeyFromAttestation(
  attB64: unknown,
  credentialIdHex: string,
  policy: PasskeyPolicy,
): Promise<{ passkey: { coseHex: string; alg: number } } | { response: HandlerResponse }> {
  const att = unb64(attB64);
  if (!att || att.length > MAX_ATTESTATION_BYTES) return { response: malformed("passkeyAttestationObject must be base64") };
  let read: ReturnType<typeof readAttestationObject>;
  try {
    read = readAttestationObject(att);
  } catch (e) {
    return { response: malformed(`passkeyAttestationObject: ${(e as Error).message}`) };
  }
  if (hexOf(read.credentialId) !== credentialIdHex.toLowerCase()) return { response: forbidden("the passkey is not the credential the record names") };
  let rpOk = false;
  for (const rp of policy.rpIds) if (hexOf(read.rpIdHash) === (await sha256Hex(new TextEncoder().encode(rp)))) rpOk = true;
  if (!rpOk) return { response: forbidden("the passkey belongs to another site") };
  try {
    return { passkey: { coseHex: hexOf(read.cose), alg: parseCoseKey(read.cose).alg } };
  } catch (e) {
    return { response: malformed(`passkeyAttestationObject: ${(e as Error).message}`) };
  }
}
