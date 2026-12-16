// A browser-only owner creates a server (Q01 P34; owner decision 2026-12-05; pq-suites.md §28.12, §31.6, §36). The
// browser holds no `admin` credential, so the recovery window signs everything that needs one, once, behind one passkey
// confirmation: the slot that reserves the server in the account's history, the recipe's account pin, `com.server-create`
// and `com.rck-register` (lib/recoverySurface.js createServerThroughSurface; recovery/rsFlows.js runServerCreate). This
// page makes the keys that are public or one-time (the box's delegated key, its routing key, the recipe's enrolment
// secret and the slot key derived from it), sends the two commands to `.com`, and writes the recipe.
//
// An account made on the recovery surface has no account key (IRK), so the recipe carries zero signatures. Studio
// verifies it through its chain instead (pq-suites.md §31.9): `.com`'s attestation from the issue reply, and the
// delegation and pin the surface signed.

import { ed25519, hkdf, sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { mldsaPublicKey } from "./mldsaWasm.js";
import { controlApex } from "./apex.js";
import { tr } from "./i18n.js";
import { createServerWithRecoverySurface } from "./recoverySurface.js";
import { BOX_RELEASE_COMMIT } from "./boxRelease.js";
import { hex } from "./voiciCore.js";

const te = new TextEncoder();
export const TAG_SERVER_JOIN_KEY_ED = "flagship/server-join-key/ed25519/v1";
export const TAG_SERVER_JOIN_KEY_MLDSA = "flagship/server-join-key/mldsa65/v1";
export const TAG_RCK_SERVER = "flagship/rck-server/v1";
/** The signature field of an AuthCode and a recipe blob nobody holds a key for: 64 zero bytes. */
export const ZERO_SIGNATURE_HEX = "00".repeat(64);
const MAX_RECIPE_TTL_MS = 24 * 3_600_000;

/** The `server` of a `com.rck-register` command (packages/protocol `rckRegisterServerRef`). */
export function rckRegisterServerRef(subdomain) {
  return hex(sha256(te.encode(`${TAG_RCK_SERVER}|${String(subdomain).toLowerCase()}`)));
}

/** The slot's public key from the recipe's 32-byte enrolment secret (packages/protocol serverJoin.ts `deriveJoinKey`). */
export async function joinKeyPublic(enrolmentSecret) {
  if (!(enrolmentSecret instanceof Uint8Array) || enrolmentSecret.length !== 32) throw new Error("the enrollment secret is 32 bytes");
  const derive = (info) => hkdf(sha256, enrolmentSecret, new Uint8Array(32), te.encode(info), 32);
  return { edPub: hex(ed25519.getPublicKey(derive(TAG_SERVER_JOIN_KEY_ED))), mldsaPub: hex(await mldsaPublicKey(derive(TAG_SERVER_JOIN_KEY_MLDSA))) };
}

const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const serial = () => `01${hex(rand(10)).toUpperCase()}`.slice(0, 26);

async function postJson(fetchImpl, url, body) {
  const r = await fetchImpl(url, { method: "POST", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (r.ok) return r.json().catch(() => ({}));
  const j = await r.json().catch(() => ({}));
  throw Object.assign(new Error(typeof j.code === "string" ? j.code : `http-${r.status}`), { code: typeof j.code === "string" ? j.code : `http-${r.status}`, status: r.status, body: j });
}

/**
 * The recipe bundle for a new server (the shape `downloadRecipe` writes). `inputs` = { serverName, bootUnlockMode,
 * diskEncryption?, recipeTtlMs }. `createWithSurface` and `fetchImpl` are the seams the tests replace.
 */
export async function mintBrowserRecipe({ session, inputs, createWithSurface = createServerWithRecoverySurface, fetchImpl = globalThis.fetch.bind(globalThis), apex = controlApex(), now = Date.now, commit = BOX_RELEASE_COMMIT }) {
  const account = session?.username || session?.accountId;
  if (!account || !session?.credential) throw Object.assign(new Error("no-credential"), { code: "no-credential" });
  const unlockMode = inputs.bootUnlockMode === "approve" ? "approve" : "lease";
  const issuedAt = now();
  const expiresAt = issuedAt + Math.min(Math.max(Number(inputs.recipeTtlMs) || MAX_RECIPE_TTL_MS, 60_000), MAX_RECIPE_TTL_MS);
  const enrolmentSecret = rand(32);
  const delegatedPubKey = hex(ed25519.getPublicKey(rand(32)));
  const rckPub = hex(ed25519.getPublicKey(rand(32)));
  const created = await createWithSurface({
    account,
    create: {
      name: inputs.serverName, serial: serial(), delegatedPubKey, issuedAt, expiresAt, unlockMode, joinKey: await joinKeyPublic(enrolmentSecret), rckPub,
      installerGitRef: commit, ...(inputs.diskEncryption === "none" ? { diskEncryption: "none" } : {}),
    },
  });
  const code = created.authCode;
  const issued = await postJson(fetchImpl, `${apex}/api/auth-code/issue`, { code: { ...code }, command: created.serverCreate });
  // Without `.com`'s attestation Studio would refuse the recipe, so say so now rather than write it.
  if (!issued?.recipeAccount) throw Object.assign(new Error("recipe-unattested"), { code: "recipe-unattested", userMessage: tr("Your setup file couldn’t be signed yet. Try again later.") });
  await postJson(fetchImpl, `${apex}/api/routing/register-rck`, { command: created.rckRegister, subdomain: code.serverDomain });
  const recipeTrust = { ...issued.recipeAccount, delegation: created.delegation, credential: created.credential };
  // The surface built the blob: it is what the pin signed.
  return { blob: created.blob, blobSignature: ZERO_SIGNATURE_HEX, enrollmentKeyHex: hex(enrolmentSecret), authPin: created.authPin, recipeTrust };
}
