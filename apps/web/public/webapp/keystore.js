// Flagship webapp keystore.
//
// Generates a UMK on first run, wraps it with PBKDF2(passphrase) → AES-GCM,
// stores the wrapped blob in IndexedDB. Exposes deriveIRK/BAK that mirror
// the canonical-bytes shapes the rest of Flagship uses (Ed25519 via the
// browser's WebCrypto subtle interface).
//
// IMPORTANT: this is software-only key storage. The Secure Enclave / StrongBox
// path is reserved for the native iOS / Android apps.
//
// Multi-profile keying (docs/login-and-account-redesign.md — "Multi-profile
// integration"). One browser profile can hold multiple clouds (personal +
// family + work — see lib/profiles.js). Each cloud has its OWN device key, so
// the wrapped UMK is stored under a per-profile IndexedDB record key derived
// from the profile's `cloudName` (lowercased). A second profile's UMK must
// never clobber the first.
//
// Backward-compat: a sentinel DEFAULT profile reuses the EXISTING `wrappedUmk`
// record so pre-existing installs (and recovery.js export/import, which reads
// that exact key) keep working unchanged. Non-default profiles get keyed
// records (`wrappedUmk.<profileId>`). The active profile is sourced from
// lib/profiles.js (`activeCloudName`) — see {@link activeProfileId} — with an
// in-process override ({@link setActiveKeystoreProfile}) for callers that want
// to scope an op without touching localStorage.

import * as profilesStore from "./lib/profilesStore.js";
import { verifyEd25519 } from "./lib/edKey.js";

import { tr } from "./lib/i18n.js";
import { argon2idAsync } from "./vendor/noble-hashes/argon2.js";
const DB_NAME = "flagship-webapp";
const DB_STORE = "keystore";
const RECORD_KEY = "wrappedUmk";

// The `flagship-webapp` IndexedDB is SHARED across keystore.js / providers.js /
// lib/buildDraft.js — all open the SAME database. Its schema version is 2
// (the since-removed invite label book + buildDraft bumped it from keystore.js's
// original v1 to add their stores). Every opener MUST therefore open at the
// SAME version: opening at a LOWER version than the DB already has throws
// `VersionError`, so once a v2 store has been created (e.g. the user touched the
// build-draft / label features) a stale v1 keystore open would break unlock /
// PIN / providers. We open at v2 and create EVERY known store in the upgrade
// handler so whichever module first creates the DB provisions all of them
// (an opener at the same version never re-runs onupgradeneeded, so it would
// otherwise find a sibling's store missing).
const DB_VERSION = 2;
function upgradeFlagshipWebappDb(db) {
  if (!db.objectStoreNames.contains("keystore")) db.createObjectStore("keystore");
  // Unused since the collaborator invites were removed; kept so the schema
  // every opener creates stays the same.
  if (!db.objectStoreNames.contains("labelBook")) db.createObjectStore("labelBook");
  if (!db.objectStoreNames.contains("buildDrafts")) {
    db.createObjectStore("buildDrafts", { keyPath: "id" });
  }
}

/** Sentinel profileId that maps to the legacy {@link RECORD_KEY} record so
 *  pre-multi-profile installs read/write the same row they always did. */
export const DEFAULT_PROFILE_ID = "__default__";

// PBKDF2 parameters. iters is intentionally high — this is a one-off
// per session and we want to make a brute-force on the IndexedDB blob expensive.
const PBKDF2_ITERS = 600_000;
const PBKDF2_SALT_BYTES = 16;
// The passphrase wrap is Argon2id (memory-hard, so a stolen copy of this browser's data cannot be guessed at
// on GPUs the way PBKDF2 can). Records written before 0.5 are PBKDF2 (version 1); they are read as before and
// moved to Argon2id the next time the passphrase unlocks them. m is in KiB.
const WRAP_ARGON2 = { m: 32_768, t: 3, p: 1 };
const WRAP_ARGON2_LIMITS = { mMin: 8_192, mMax: 262_144, tMin: 1, tMax: 10, pMin: 1, pMax: 4 };
const AES_NONCE_BYTES = 12;

/* ---------- IndexedDB helpers ---------- */

function openDb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB_NAME, DB_VERSION);
    r.onupgradeneeded = () => {
      upgradeFlagshipWebappDb(r.result);
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function dbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readonly");
    const r = tx.objectStore(DB_STORE).get(key);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function dbPut(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function dbDel(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

/* ---------- shared KV (used by lib/pinLock.js) ----------
 * Thin re-exports of the same `flagship-webapp`/`keystore` object store so
 * the PIN-lock feature persists alongside the wrapped UMK in ONE database
 * (no second connection, no upgrade-version race). Values may be any
 * structured-cloneable type — including a non-extractable CryptoKey. */
export const kvGet = dbGet;
export const kvPut = dbPut;
export const kvDel = dbDel;

/* ---------- per-profile keying ---------- */

// In-process override for the active profile. When non-null it wins over the
// localStorage-backed active profile (lib/profiles.js). Lets callers scope a
// keystore op (e.g. "store this NEW profile's UMK") without first having to
// mutate the persisted active pointer — and keeps the resolution testable in
// environments without localStorage.
let _activeProfileOverride = null;

/** Normalize a cloudName into a profileId. Empty / nullish → the DEFAULT
 *  sentinel (legacy record). Otherwise lowercased (cloudName is the
 *  identity handle; case is not significant for the record key).
 *  @param {string|null|undefined} cloudName
 *  @returns {string}
 */
export function profileIdFromCloudName(cloudName) {
  if (typeof cloudName !== "string") return DEFAULT_PROFILE_ID;
  const v = cloudName.trim().toLowerCase();
  return v ? v : DEFAULT_PROFILE_ID;
}

/** Set (or clear, with null) the in-process active keystore profile. This is
 *  the explicit handle the ADD-profile flows use to point subsequent
 *  wrapped-UMK writes at the NEW profile before it's been made the persisted
 *  active one — so adding profile B never clobbers profile A's record.
 *  @param {string|null|undefined} cloudName  pass null to clear the override
 *  @returns {string}  the resolved profileId now in effect
 */
export function setActiveKeystoreProfile(cloudName) {
  _activeProfileOverride =
    cloudName == null ? null : profileIdFromCloudName(cloudName);
  return activeProfileId();
}

/** Resolve the active profileId: the in-process override if set, else the
 *  persisted active cloud from lib/profiles.js, else the DEFAULT sentinel.
 *  Reading profiles.js is best-effort — any failure (no localStorage, parse
 *  error) degrades to DEFAULT so the legacy single-profile path always works.
 *  @returns {string}
 */
export function activeProfileId() {
  if (_activeProfileOverride != null) return _activeProfileOverride;
  try {
    const active = readActiveCloudName();
    return active ? profileIdFromCloudName(active) : DEFAULT_PROFILE_ID;
  } catch {
    return DEFAULT_PROFILE_ID;
  }
}

/** Read the persisted active cloudName straight from lib/profiles.js storage.
 *  Synchronous + dependency-light (the keystore can't await an import on every
 *  read) — we parse the same `flagship.profiles.v1` localStorage blob
 *  profiles.js owns. Returns null when there's no active profile / no storage.
 *  @returns {string|null}
 */
function readActiveCloudName() {
  const storage = globalThis.localStorage;
  if (!storage) return null;
  const raw = storage.getItem("flagship.profiles.v1");
  if (!raw) return null;
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object") return null;
  return typeof parsed.activeCloudName === "string" ? parsed.activeCloudName : null;
}

/** Map a profileId to its IndexedDB record key. DEFAULT reuses the legacy
 *  `wrappedUmk` row (backward-compat); every other profile gets a keyed row.
 *  @param {string} [profileId]  defaults to the active profile
 *  @returns {string}
 */
export function wrappedUmkRecordKey(profileId = activeProfileId()) {
  return profileId === DEFAULT_PROFILE_ID
    ? RECORD_KEY
    : `${RECORD_KEY}.${profileId}`;
}

/* ---------- bytes / hex helpers ---------- */

export function bytesToHex(b) {
  return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/* ---------- KEK derivation + UMK wrap/unwrap ---------- */

async function deriveKek(passphrase, salt) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: PBKDF2_ITERS,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function validWrapArgon2(k) {
  const L = WRAP_ARGON2_LIMITS;
  return !!k && k.algo === "argon2id"
    && Number.isInteger(k.m) && k.m >= L.mMin && k.m <= L.mMax
    && Number.isInteger(k.t) && k.t >= L.tMin && k.t <= L.tMax
    && Number.isInteger(k.p) && k.p >= L.pMin && k.p <= L.pMax;
}

async function deriveKekArgon2(passphrase, salt, kdf) {
  const raw = await argon2idAsync(new TextEncoder().encode(passphrase), salt, { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function wrapUmk(passphrase, umkSeed) {
  const salt = randomBytes(PBKDF2_SALT_BYTES);
  const nonce = randomBytes(AES_NONCE_BYTES);
  const kdf = { algo: "argon2id", ...WRAP_ARGON2 };
  const kek = await deriveKekArgon2(passphrase, salt, kdf);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, kek, umkSeed),
  );
  return {
    version: 2,
    kdf,
    salt: bytesToHex(salt),
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(ciphertext),
  };
}

/** The pre-0.5 wrap (PBKDF2), kept so old records and their tests still open. */
async function wrapUmkPbkdf2(passphrase, umkSeed) {
  const salt = randomBytes(PBKDF2_SALT_BYTES);
  const nonce = randomBytes(AES_NONCE_BYTES);
  const kek = await deriveKek(passphrase, salt);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, kek, umkSeed),
  );
  return {
    version: 1,
    salt: bytesToHex(salt),
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(ciphertext),
  };
}

async function unwrapUmk(passphrase, blob) {
  const salt = hexToBytes(blob.salt);
  const nonce = hexToBytes(blob.nonce);
  const ciphertext = hexToBytes(blob.ciphertext);
  let kek;
  if (blob.version === 2) {
    if (!validWrapArgon2(blob.kdf)) throw new Error("unsupported key-derivation parameters");
    kek = await deriveKekArgon2(passphrase, salt, blob.kdf);
  } else {
    kek = await deriveKek(passphrase, salt);
  }
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, kek, ciphertext),
  );
}

/* ---------- HKDF + Ed25519 derivations (mirror @flagship/protocol) ---------- */

export async function hkdf32(ikm, info) {
  const baseKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(info) },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

function pkcs8FromSeed(seed) {
  // PKCS8 prefix for Ed25519 private key (RFC 8410 §7):
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20,
  ]);
  const out = new Uint8Array(prefix.length + seed.length);
  out.set(prefix, 0);
  out.set(seed, prefix.length);
  return out;
}

/** HKDF info for the IRK at a given version. Version 1 is the canonical
 *  `flagship.irk.v1` the rest of Flagship registers; higher versions are
 *  the rotation slots a re-pair/takeover moves to (a fresh DEVICE key
 *  derived from the SAME user key — see ReplaceDeviceViewModel + the
 *  versioned `flagship/irk/v<N>` keystore on mobile). The webapp keeps
 *  the dotted `flagship.irk.v<N>` shape it already ships for v1. */
function irkInfo(version) {
  return `flagship.irk.v${version}`;
}

async function irkFromInfoSeed(umkSeed, info) {
  const seed = await hkdf32(umkSeed, info);
  const pkcs8 = pkcs8FromSeed(seed);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  // We don't have a portable way to derive the public key from PKCS8 via
  // WebCrypto, but the keypair-import-from-seed pattern lets us also
  // generate a JWK-exportable form.
  const jwkPub = await jwkPubFromSeed(seed);
  return { privateKey, publicKey: jwkPub };
}

/** Read the current IRK rotation version for the active profile.
 *  Persists in localStorage under `flagship.irk.version` (legacy /
 *  default profile) or `flagship.irk.version.<profileId>`. Defaults to
 *  1 so every existing install keeps signing under `flagship.irk.v1`
 *  exactly as before — this is the Worker's registered key for any
 *  account that hasn't run a Replace-device ceremony from the webapp.
 *
 *  A successful Replace-device complete on the webapp writes
 *  `version+1` here so subsequent signing (push, recovery, release-
 *  server-name, RCK orders…) uses the rotated IRK. */
export function currentIrkVersion(profileId = activeProfileId()) {
  try {
    const ls = globalThis.localStorage;
    if (!ls) return 1;
    // Default profile keeps the legacy direct-read path (the legacy
    // flat key has no cloudName under which profilesStore could
    // index it). Named profiles read through profilesStore — that's
    // the B3 cut-over.
    if (profileId === DEFAULT_PROFILE_ID) {
      const raw = ls.getItem("flagship.irk.version");
      const n = raw == null ? 1 : Number(raw);
      return Number.isInteger(n) && n >= 1 ? n : 1;
    }
    const fromStore = profilesStore.get("currentIrkVersion", {
      storage: ls,
      cloudName: profileId,
    });
    if (fromStore != null) {
      const n = Number(fromStore);
      if (Number.isInteger(n) && n >= 1) return n;
    }
    // Pre-B3 installs wrote `flagship.irk.version.<profileId>`
    // directly. Read forward + migrate one-shot into profilesStore
    // so the next call hits the canonical path. We don't bother
    // migrating when the value is 1 — that's the implicit default,
    // already what an absent slot resolves to.
    const raw = ls.getItem(`flagship.irk.version.${profileId}`);
    if (raw != null) {
      const n = Number(raw);
      const valid = Number.isInteger(n) && n >= 1 ? n : 1;
      if (valid > 1) {
        try {
          profilesStore.set("currentIrkVersion", String(valid), {
            storage: ls,
            cloudName: profileId,
            mirror: false,
          });
        } catch {
          // best-effort migration; reading the legacy value still
          // returns a correct result this round.
        }
      }
      return valid;
    }
    return 1;
  } catch {
    return 1;
  }
}

/** Persist the active IRK rotation version. Used by the webapp's
 *  Replace-device ceremony AFTER the server's complete leg has
 *  succeeded. */
export function setCurrentIrkVersion(version, profileId = activeProfileId()) {
  if (!Number.isInteger(version) || version < 1) {
    throw new Error("irk version must be a positive integer");
  }
  // A completed rotation always lands in this app's own derivation.
  try { globalThis.localStorage?.removeItem(irkSchemeKey(profileId)); } catch { /* best-effort */ }
  const ls = globalThis.localStorage;
  if (!ls) return; // best-effort
  if (profileId !== DEFAULT_PROFILE_ID) {
    // Canonical: per-profile slot in profilesStore. mirror:false
    // suppresses the SLOT_FIELDS auto-mirror (which would write
    // `flagship.irk.version` — the DEFAULT-profile key — clobbering
    // the default profile's value with this named profile's version).
    try {
      profilesStore.set("currentIrkVersion", String(version), {
        storage: ls,
        cloudName: profileId,
        mirror: false,
      });
    } catch {
      // fall through to the legacy mirror so we don't drop the write.
    }
  }
  // Always also write the profile-specific legacy key. For the
  // default profile this is the canonical store. For named profiles
  // it's a backward-compat mirror so an old webapp tab reading the
  // suffix key directly stays consistent until it refreshes.
  const key = profileId === DEFAULT_PROFILE_ID
    ? "flagship.irk.version"
    : `flagship.irk.version.${profileId}`;
  ls.setItem(key, String(version));
}

export async function deriveIrkFromSeed(umkSeed) {
  return deriveIrkVersioned(umkSeed, currentIrkVersion());
}

/** The three clients' IRK derivations of the UMK (HKDF-SHA256 salt / info,
 *  `{n}` = version): this app's and @flagship/protocol's ("web"), iOS's and
 *  Android's. An account holds whichever one its creating client, or its last
 *  re-pair, used. Vectors: packages/protocol/test-vectors/irk-lineage. */
export const IRK_SCHEMES = Object.freeze({
  web: { salt: "", info: "flagship.irk.v{n}" },
  ios: { salt: "", info: "flagship/irk/v{n}" },
  android: { salt: "flagship/irk/v{n}", info: "ed25519-seed" },
});
export const OWN_IRK_SCHEME = "web";

/** The IRK at `version` under one client's derivation. */
export async function deriveIrkInScheme(umkSeed, scheme, version) {
  const s = IRK_SCHEMES[scheme];
  if (!s) throw new Error(`unknown IRK scheme ${scheme}`);
  if (!Number.isInteger(version) || version < 1) throw new Error("irk version must be a positive integer");
  const fill = (t) => t.split("{n}").join(String(version));
  return deriveIrkWithHkdf(umkSeed, fill(s.salt), fill(s.info));
}

function irkSchemeKey(profileId) {
  return profileId === DEFAULT_PROFILE_ID ? "flagship.irk.scheme" : `flagship.irk.scheme.${profileId}`;
}

/** Which client's derivation the CURRENT version uses ("web" unless an
 *  account another client made was adopted). */
export function currentIrkScheme(profileId = activeProfileId()) {
  try {
    const v = globalThis.localStorage?.getItem(irkSchemeKey(profileId));
    return v && Object.hasOwn(IRK_SCHEMES, v) ? v : OWN_IRK_SCHEME;
  } catch {
    return OWN_IRK_SCHEME;
  }
}

/** The account holds `key` (`{ scheme, version }`, found by lib/irkLineage.js
 *  among this UMK's derivations): make it the current IRK, so every IRK
 *  signature, the next rotation's old key included, is made by the key `.com`
 *  and the boxes know. Called when this browser recovers or joins an account
 *  another client made. The next rotation lands in this app's own scheme. */
export function adoptRegisteredIrk(key, profileId = activeProfileId()) {
  setCurrentIrkVersion(key.version, profileId);
  try {
    if (key.scheme !== OWN_IRK_SCHEME) globalThis.localStorage?.setItem(irkSchemeKey(profileId), key.scheme);
  } catch { /* best-effort, like the version */ }
}

/** An IRK under another client's derivation of the UMK: HKDF-SHA256 with this
 *  salt and info (lib/irkLineage.js names them). Used only to find and sign
 *  with the key `.com` holds for an account another client made.
 *  Returns `{ privateKey: CryptoKey (sign), publicKey: Uint8Array(32) }`. */
export async function deriveIrkWithHkdf(umkSeed, salt, info) {
  const baseKey = await crypto.subtle.importKey("raw", umkSeed, "HKDF", false, ["deriveBits"]);
  const enc = new TextEncoder();
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode(salt), info: enc.encode(info) },
    baseKey,
    256,
  ));
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8FromSeed(seed), { name: "Ed25519" }, false, ["sign"]);
  return { privateKey, publicKey: await jwkPubFromSeed(seed) };
}

/** The raw 32-byte Ed25519 seed of the IRK at `version` (default: the current one, in its scheme). Only for the
 *  account key's derived ML-DSA half (lib/accountIrkPq.js, pq-suites.md §25); the caller wipes it. */
export async function irkSeedVersioned(umkSeed, version = currentIrkVersion()) {
  if (!Number.isInteger(version) || version < 1) throw new Error("irk version must be a positive integer");
  const scheme = version === currentIrkVersion() ? currentIrkScheme() : OWN_IRK_SCHEME;
  const s = IRK_SCHEMES[scheme];
  const fill = (t) => t.split("{n}").join(String(version));
  const baseKey = await crypto.subtle.importKey("raw", umkSeed, "HKDF", false, ["deriveBits"]);
  const enc = new TextEncoder();
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode(fill(s.salt)), info: enc.encode(fill(s.info)) },
    baseKey,
    256,
  ));
}

/** Derive the IRK at a specific rotation version. v1 == {@link
 *  deriveIrkFromSeed} (the registered key). A takeover rotates to the
 *  next version so the NEW device key signs the re-pair while the OLD
 *  (v1, currently-registered) key is what the swap displaces. */
export async function deriveIrkVersioned(umkSeed, version) {
  if (!Number.isInteger(version) || version < 1) {
    throw new Error("irk version must be a positive integer");
  }
  // The current version may be an adopted key of another client; every other
  // version (a rotation's new key) is this app's own.
  const scheme = version === currentIrkVersion() ? currentIrkScheme() : OWN_IRK_SCHEME;
  if (scheme !== OWN_IRK_SCHEME) return deriveIrkInScheme(umkSeed, scheme, version);
  return irkFromInfoSeed(umkSeed, irkInfo(version));
}

/**
 * Account Identity Key (AID) — the STABLE, NON-rotating account identity,
 * mirroring `deriveAccountId` in @flagship/protocol byte-for-byte (HKDF-SHA256
 * over the UMK seed under the FIXED info `flagship/account-id/v1`). Unlike the
 * IRK (versioned, rotates on re-pair / Wipe & restart), the AID is a pure
 * function of the UMK, so it survives every IRK rotation and is the right
 * identifier for service-access allow-lists + capability-invite bindings
 * (docs/service-access-gating.md). The friend signs the redeem + each visit
 * proof with this key; the author records it as the bound principal.
 *
 * Returns `{ privateKey: CryptoKey (sign), publicKey: Uint8Array(32) }`, the
 * same shape `deriveIrkFromSeed` returns.
 */
export async function deriveAccountIdFromSeed(umkSeed) {
  return irkFromInfoSeed(umkSeed, "flagship/account-id/v1");
}

export async function deriveAccountDeviceKeyFromSeed(umkSeed, accountId, deviceId) {
  return deriveAdminRootFromSeed(await deriveAccountDeviceSeedFromSeed(umkSeed, accountId, deviceId));
}

export async function deriveAccountDeviceSeedFromSeed(umkSeed, accountId, deviceId) {
  if (typeof accountId !== "string" || !accountId || accountId.includes("|") ||
      typeof deviceId !== "string" || !/^[0-9a-f]{32}$/.test(deviceId)) {
    throw new Error("invalid account-scoped device key coordinates");
  }
  const stored = await loadAccountDeviceSeed(umkSeed, accountId, deviceId);
  return stored ?? hkdf32(umkSeed, accountDeviceInfo(accountId, deviceId));
}

// A browser that joins an account with a pairing code picks its device key
// before it holds the account key (the admin vouches for that key first), so
// the key can't be derived from the account key afterwards. It is kept here,
// wrapped under the account key, and read back by the two functions above.
const ACCOUNT_DEVICE_SEED_KEY = "accountDeviceSeed";
const ACCOUNT_DEVICE_SEED_WRAP_INFO = "flagship.account-device-seed-wrap.v1";
const accountDeviceSeedCache = new Map();

function accountDeviceSeedRecordKey(accountId, deviceId) {
  return `${ACCOUNT_DEVICE_SEED_KEY}.${accountId.toLowerCase()}|${deviceId}`;
}

async function accountDeviceSeedWrapKey(umkSeed) {
  const raw = await hkdf32(umkSeed, ACCOUNT_DEVICE_SEED_WRAP_INFO);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

/** Keep a device key picked before the account key was known (a pairing-code
 *  join), wrapped under the account key. */
export async function persistAccountDeviceSeed(umkSeed, accountId, deviceId, deviceSeed) {
  if (!(deviceSeed instanceof Uint8Array) || deviceSeed.length !== 32) {
    throw new Error("device seed must be a 32-byte Uint8Array");
  }
  const recordKey = accountDeviceSeedRecordKey(accountId, deviceId);
  const kek = await accountDeviceSeedWrapKey(umkSeed);
  const nonce = randomBytes(AES_NONCE_BYTES);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, kek, deviceSeed));
  await dbPut(recordKey, { version: 1, nonce: bytesToHex(nonce), ciphertext: bytesToHex(ct) });
  accountDeviceSeedCache.set(recordKey, { umkHex: bytesToHex(umkSeed), seed: deviceSeed.slice() });
}

async function loadAccountDeviceSeed(umkSeed, accountId, deviceId) {
  const recordKey = accountDeviceSeedRecordKey(accountId, deviceId);
  const umkHex = bytesToHex(umkSeed);
  const cached = accountDeviceSeedCache.get(recordKey);
  if (cached && cached.umkHex === umkHex) return cached.seed ? cached.seed.slice() : null;
  if (typeof indexedDB === "undefined") return null;
  try {
    const blob = await dbGet(recordKey);
    if (!blob) {
      accountDeviceSeedCache.set(recordKey, { umkHex, seed: null });
      return null;
    }
    const seed = await withRetiredUmks(umkSeed, async (k) => new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: hexToBytes(blob.nonce) }, await accountDeviceSeedWrapKey(k), hexToBytes(blob.ciphertext),
    )));
    accountDeviceSeedCache.set(recordKey, { umkHex, seed: seed.slice() });
    return seed;
  } catch {
    return null;
  }
}

/** Wrap a small device-local secret under an account-key-derived AES-GCM key (`info` picks the key,
 *  `recordKey` binds the ciphertext to where it is kept). Never synced: the record stays here. */
export async function sealDeviceSecret(umkSeed, info, recordKey, plaintext) {
  const kek = await crypto.subtle.importKey("raw", await hkdf32(umkSeed, info), { name: "AES-GCM" }, false, ["encrypt"]);
  const nonce = randomBytes(AES_NONCE_BYTES);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(recordKey) }, kek, plaintext,
  ));
  return { version: 1, nonce: bytesToHex(nonce), ciphertext: bytesToHex(ct) };
}

async function openDeviceSecretWith(umkSeed, info, recordKey, blob) {
  const kek = await crypto.subtle.importKey("raw", await hkdf32(umkSeed, info), { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: hexToBytes(blob.nonce), additionalData: new TextEncoder().encode(recordKey) },
    kek,
    hexToBytes(blob.ciphertext),
  ));
}

/** Opens what {@link sealDeviceSecret} sealed: under `umkSeed`, else under one of its retired account keys
 *  (a secret kept before the account key changed stays readable). */
export async function openDeviceSecret(umkSeed, info, recordKey, blob) {
  return withRetiredUmks(umkSeed, (k) => openDeviceSecretWith(k, info, recordKey, blob));
}

/** Sign canonical-bytes with this device's account device key. */
export async function signWithAccountDeviceKey(umkSeed, accountId, deviceId, canonicalBytes) {
  const key = await deriveAccountDeviceKeyFromSeed(umkSeed, accountId, deviceId);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, canonicalBytes));
}

function accountDeviceInfo(accountId, deviceId) {
  return `flagship/account-device-key/v1|${accountId.toLowerCase()}|${deviceId}`;
}

/**
 * App Account Id — the identity a visitor presents to ONE app (redeem, visit,
 * sign-in, acceptance), mirroring `deriveAppAccountId` in @flagship/protocol
 * byte-for-byte: HKDF-SHA256 over the UMK seed under
 * `flagship/app-aid/v2|<accountZone>|<appRef>`. `accountZone` is the hosting
 * account's `<account>.<data apex>` ({@link appAccountZone} of the box name we
 * sign for and post to, never a link parameter); appRef = the app's service id.
 * Two apps, or one app id on two accounts, see unrelated ids, and the owner's
 * invite and a co-manager's invite to one app bind the same id
 * (docs/service-access-gating.md, "Per-app identity").
 *
 * @param {Uint8Array} umkSeed
 * @param {string} accountZone  `<account>.<data apex>`
 * @param {string} appRef   the app's service id (`<creator>--<slug>`)
 */
export async function deriveAppAccountIdFromSeed(umkSeed, accountZone, appRef) {
  if (typeof accountZone !== "string" || !ACCOUNT_ZONE_RE.test(accountZone)) {
    throw new Error("account zone must be <account>.<data apex>");
  }
  if (typeof appRef !== "string" || !/^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/.test(appRef)) {
    throw new Error("app ref must be a service id");
  }
  return irkFromInfoSeed(umkSeed, `flagship/app-aid/v2|${accountZone}|${appRef}`);
}

const DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const DNS_LABEL_RE = new RegExp(`^${DNS_LABEL}$`);
const ACCOUNT_ZONE_RE = new RegExp(`^(?=.{3,253}$)${DNS_LABEL}(?:\\.${DNS_LABEL})+$`);

/**
 * The hosting account's zone for a box name, mirroring `appAccountZone` in
 * @flagship/protocol: the label just left of `dataApex` plus the apex
 * (`home.alice.flagship.services` → `alice.flagship.services`), or null for a
 * name outside the data apex.
 *
 * @param {string} serverId
 * @param {string} dataApex
 * @returns {string|null}
 */
export function appAccountZone(serverId, dataApex) {
  if (typeof serverId !== "string" || typeof dataApex !== "string") return null;
  const host = serverId.trim().toLowerCase().replace(/\.$/, "");
  const apex = dataApex.trim().toLowerCase().replace(/^\./, "").replace(/\.$/, "");
  if (!apex || !host.endsWith(`.${apex}`)) return null;
  const labels = host.slice(0, host.length - apex.length - 1).split(".");
  if (!labels.every((l) => DNS_LABEL_RE.test(l))) return null;
  const zone = `${labels[labels.length - 1]}.${apex}`;
  return ACCOUNT_ZONE_RE.test(zone) ? zone : null;
}

/** Sign canonical-bytes with the visitor's id for one app ({@link deriveAppAccountIdFromSeed}). */
export async function signWithAppAccountId(umkSeed, accountZone, appRef, canonicalBytes) {
  const app = await deriveAppAccountIdFromSeed(umkSeed, accountZone, appRef);
  return new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, app.privateKey, canonicalBytes));
}

/**
 * Household encryption key — a 32-byte symmetric AEAD key derived from the UMK
 * under the FIXED info `flagship/household-key/v1`, byte-identical to
 * `deriveHouseholdKey` in @flagship/protocol. Every device of the account (all
 * share the UMK) derives the same key, so it seals the capability-invite
 * `{ name, photo? }` bundle that flagshipserver.com only ever stores as
 * ciphertext (it holds no UMK → cannot read the friend's name/photo).
 *
 * Returns the raw 32 key bytes (not a CryptoKey) — lib/serviceInvite.js seals
 * with WebCrypto AES-256-GCM, whose ciphertext||tag layout matches the
 * @noble/ciphers GCM the protocol uses, so a bundle is openable on either side.
 */
export async function deriveHouseholdKeyFromSeed(umkSeed) {
  return hkdf32(umkSeed, "flagship/household-key/v1");
}

/**
 * Sign canonical-bytes with the account AID (stable). Mirrors `signWithIrk`
 * but uses {@link deriveAccountIdFromSeed} — the friend's redeem + visit
 * proofs are AID-signed (the IRK rotates; the AID does not).
 */
export async function signWithAccountId(umkSeed, canonicalBytes) {
  const aid = await deriveAccountIdFromSeed(umkSeed);
  return new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, aid.privateKey, canonicalBytes),
  );
}

/** The box's Service Workload Key (SWK) — byte-identical to @flagship/protocol
 *  `deriveSWK`: HKDF-SHA256(umkSeed, salt=empty, info="flagship.swk.v1|<serverId>",
 *  32). DOTS info — the protocol/daemon derivation the box's STK + tunnel + the
 *  service/build platform key off. The box can't derive it (no UMK), so the
 *  create-server recipe builder embeds the hex as an UNSIGNED `swkHex` sibling
 *  the daemon persists at first boot. Returns lowercase hex. (Distinct from the
 *  app-backup SWK, which uses a SLASH info "flagship/swk/v1|…".) */
export async function deriveSwkFromSeed(umkSeed, serverId) {
  return bytesToHex(await hkdf32(umkSeed, `flagship.swk.v1|${serverId}`));
}

/** The account's Cloud Gossip Key (CGK) — byte-identical to @flagship/protocol
 *  `deriveCGK`: HKDF-SHA256(umkSeed, salt=empty, info="flagship.cloud-gossip.v1",
 *  32). DOT info (PROTOCOL family), and — unlike the SWK — there is NO `|serverId`
 *  suffix: the CGK is ONE key for the WHOLE cloud (every pod of the account
 *  derives the same one), so siblings can authenticate gossip with no per-pod
 *  exchange. The box can't derive it (no UMK), so once it registers the webapp
 *  seals this to the box identity + IRK-signs a cgk-delivery wrapper + deposits
 *  it (the exact twin of the SWK delivery). Returns lowercase hex. */
export async function deriveCgkFromSeed(umkSeed) {
  return bytesToHex(await hkdf32(umkSeed, "flagship.cloud-gossip.v1"));
}

export async function deriveBakFromSeed(umkSeed, serverId) {
  const seed = await hkdf32(umkSeed, `flagship.bak.v1|${serverId}`);
  const pkcs8 = pkcs8FromSeed(seed);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const jwkPub = await jwkPubFromSeed(seed);
  return { privateKey, publicKey: jwkPub };
}

async function jwkPubFromSeed(seed) {
  // Generate the keypair, immediately export the public part as raw bytes.
  // We do this by importing the seed as a JWK (after deriving x via curve math
  // on the private scalar). Browsers' WebCrypto Ed25519 implementations don't
  // expose a way to derive x from the seed without doing the curve-mul, so we
  // fall back to an in-process implementation: load the seed as PKCS8 keypair,
  // export-then-export.
  const kp = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8FromSeed(seed),
    { name: "Ed25519" },
    true,
    ["sign"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", kp);
  // The jwk.x is base64url of the public 32 bytes.
  if (typeof jwk.x !== "string") throw new Error(tr("Ed25519 export missing x"));
  return base64urlToBytes(jwk.x);
}

function base64urlToBytes(s) {
  const padded = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Sign a canonical-bytes payload with the IRK derived from a seed. Mirrors
 * `signRebuildRequest` etc. in @flagship/protocol — callers compose the
 * canonical-bytes string in the same shape the server expects.
 */
export async function signWithIrk(umkSeed, canonicalBytes) {
  const irk = await deriveIrkFromSeed(umkSeed);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, irk.privateKey, canonicalBytes),
  );
  return sig;
}

/** Sign canonical-bytes with a SPECIFIC IRK rotation version. The
 *  re-pair-initiate envelope must be signed by the NEW IRK (the one the
 *  swap installs), so the takeover flow signs with the rotated version. */
export async function signWithIrkVersioned(umkSeed, version, canonicalBytes) {
  const irk = await deriveIrkVersioned(umkSeed, version);
  return new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, irk.privateKey, canonicalBytes),
  );
}

/**
 * Verify an Ed25519 signature over `canonicalBytes` under a raw 32-byte
 * public key. Used by the cross-device pairing incoming side to check a
 * `DeviceAdmit` vouch under the account's registered IRK pub (the admin
 * holds the matching private key). Returns false (never throws) on a bad
 * key / signature so callers can branch cleanly.
 *
 * @param {Uint8Array} pub             raw 32-byte Ed25519 public key
 * @param {Uint8Array} signature       64-byte Ed25519 signature
 * @param {Uint8Array} canonicalBytes  the signed pre-image
 * @returns {Promise<boolean>}
 */
export async function verifyWithEd25519Pub(pub, signature, canonicalBytes) {
  return verifyEd25519(pub, signature, canonicalBytes);
}

/**
 * Generate an ephemeral X25519/ECDH pubkey the same way the dev/phone.html
 * dance does: P-256 ECDH, take the X coordinate as a 32-byte representative
 * pubkey. The control plane treats it as opaque bytes — we only need it for
 * the pairing handshake's wifiPskHash slot per the existing protocol.
 */
export async function generateEphemeralPub() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  // raw[0] = 0x04 (uncompressed marker); X coordinate is the next 32 bytes.
  return raw.slice(1, 33);
}

/* ---------- Slice D: admin master root (device-admin tier) ---------- */
//
// The ADMIN MASTER ROOT (docs/device-admin-tier-spec.md §1) is a FRESH RANDOM
// Ed25519 keypair minted at account creation on the first device — it is NOT
// UMK-derived, so a device that merely holds the UMK cannot recompute the
// authority key. It signs the sensitive/destructive orders (§2) the box/`.com`
// verify against the pinned `admin_root_pub_hex`; the membership IRK keeps
// signing pairing/deposits (non-sensitive).
//
// Custody in the webapp: the 32-byte admin-root SEED (== the Ed25519 seed) is
// stored device-local in the SAME `flagship-webapp`/`keystore` IndexedDB store
// as the wrapped UMK, but wrapped at rest under a UMK-DERIVED AES-GCM KEK. That
// keeps the ciphertext unreadable at rest while being unlockable whenever the
// session is unlocked (no separate passphrase to thread). The authority split
// holds because the ciphertext is DEVICE-LOCAL: a different device that recovers
// only the UMK does NOT get the admin root — it must come through the recovery
// escrow (recovery.js). This is the webapp analogue of the iOS Keychain /
// Android EncryptedSharedPreferences device-local seal.

const ADMIN_ROOT_RECORD_KEY = "adminRootSeed";
const ADMIN_ROOT_WRAP_INFO = "flagship.admin-root-wrap.v1";

/** Map a profileId to its admin-root IndexedDB record key (mirrors
 *  {@link wrappedUmkRecordKey}: DEFAULT reuses the flat key, named profiles get
 *  a keyed row so a second cloud never clobbers the first's admin root). */
export function adminRootRecordKey(profileId = activeProfileId()) {
  return profileId === DEFAULT_PROFILE_ID
    ? ADMIN_ROOT_RECORD_KEY
    : `${ADMIN_ROOT_RECORD_KEY}.${profileId}`;
}

/** The AES-GCM at-rest wrap key for the admin-root seed — HKDF over the UMK seed
 *  under a fixed info (distinct from every membership derivation). Only used to
 *  encrypt/decrypt the device-local seed at rest; it is NOT the admin root. */
async function adminRootWrapKey(umkSeed) {
  const raw = await hkdf32(umkSeed, ADMIN_ROOT_WRAP_INFO);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

/** True iff this device holds an admin-root record for the profile. */
export async function hasAdminRoot(profileId = activeProfileId()) {
  return !!(await dbGet(adminRootRecordKey(profileId)));
}

/** Wrap + persist a 32-byte admin-root seed device-local for the profile. */
export async function persistAdminRootSeed(umkSeed, adminSeed, profileId = activeProfileId()) {
  if (!(adminSeed instanceof Uint8Array) || adminSeed.length !== 32) {
    throw new Error("admin root seed must be a 32-byte Uint8Array");
  }
  const kek = await adminRootWrapKey(umkSeed);
  const nonce = randomBytes(AES_NONCE_BYTES);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, kek, adminSeed),
  );
  // A browser that already sealed a root under a passkey keeps that passkey: the new root moves
  // under it on first use (lib/keyCustody.js) instead of creating a second one.
  const prev = await dbGet(adminRootRecordKey(profileId));
  const passkey = prev && prev.version === 2 && typeof prev.credentialId === "string" ? { credentialId: prev.credentialId } : {};
  await dbPut(adminRootRecordKey(profileId), {
    version: 1,
    nonce: bytesToHex(nonce),
    ciphertext: bytesToHex(ct),
    ...passkey,
  });
}

/** Generate a FRESH RANDOM admin master root for the profile (account-creation,
 *  first device) and persist it device-local. Returns the 32-byte seed. */
export async function generateAdminRoot(umkSeed, profileId = activeProfileId()) {
  const adminSeed = randomBytes(32);
  await persistAdminRootSeed(umkSeed, adminSeed, profileId);
  return adminSeed;
}

/** Load + unwrap this device's admin-root seed for the profile, or null when
 *  absent (a pre-Slice-D / legacy account, or a device that never held it). */
export async function loadAdminRootSeed(umkSeed, profileId = activeProfileId()) {
  const blob = await dbGet(adminRootRecordKey(profileId));
  if (!blob) return null;
  if (blob.version === 2) {
    // Sealed under a passkey: only lib/keyCustody.js opens it, for one action.
    throw Object.assign(new Error("admin root is sealed under a passkey"), { code: "custody-sealed" });
  }
  const nonce = hexToBytes(blob.nonce);
  const ct = hexToBytes(blob.ciphertext);
  return withRetiredUmks(umkSeed, async (k) => new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, await adminRootWrapKey(k), ct),
  ));
}

/** Derive the admin master-root Ed25519 keypair from its raw 32-byte seed. The
 *  seed IS the Ed25519 seed (a fresh random keypair — no HKDF, unlike the IRK).
 *  Returns `{ privateKey: CryptoKey(sign), publicKey: Uint8Array(32) }`. This is
 *  the `adminRootKey()` helper (docs/device-admin-tier-spec.md §8.1). */
export async function deriveAdminRootFromSeed(adminSeed) {
  if (!(adminSeed instanceof Uint8Array) || adminSeed.length !== 32) {
    throw new Error("admin root seed must be a 32-byte Uint8Array");
  }
  const pkcs8 = pkcs8FromSeed(adminSeed);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"],
  );
  const publicKey = await jwkPubFromSeed(adminSeed);
  return { privateKey, publicKey };
}

/** The admin master-root public key as lowercase hex — the value published to
 *  `.com` (username claim) + pinned in the recipe AuthCode (`adminRootPubKey`). */
export async function adminRootPubHex(adminSeed) {
  if (isLockedKey(adminSeed)) return adminSeed.pubHex;
  const kp = await deriveAdminRootFromSeed(adminSeed);
  return bytesToHex(kp.publicKey);
}

/** A sealed-key handle from lib/keyCustody.js (kept import-free here to avoid a module cycle). */
function isLockedKey(x) {
  return !!x && typeof x === "object" && x[Symbol.for("flagship.lockedKey")] === true;
}

/** Sign canonical-bytes with the admin master root. Same output shape as
 *  {@link signWithIrk}; the ONLY difference is the signing KEY (canonical bytes
 *  are byte-identical — a sensitive order signs the same bytes, just under the
 *  admin root instead of the membership IRK). */
export async function signWithAdminRoot(adminSeed, canonicalBytes) {
  if (isLockedKey(adminSeed)) {
    // One passkey prompt, one signature, seeds wiped (docs/webapp-key-custody.md item 6).
    const s = await adminSeed.open();
    try {
      return await signWithAdminRoot(s.edSeed, canonicalBytes);
    } finally {
      s.edSeed.fill(0);
      s.mldsaSeed?.fill(0);
    }
  }
  const kp = await deriveAdminRootFromSeed(adminSeed);
  return new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, canonicalBytes),
  );
}

/* ---------- account key epochs (docs/account-key-rotation.md) ----------
 *
 * The passphrase (and a PIN) keep wrapping the account key this browser first held. When an admin device
 * changes the account key, the new key is kept as a link from the old one: AES-GCM under a key derived from
 * the old account key, in one record per profile. Every unlock follows the links to the current key, so the
 * passphrase, a PIN and the old key's local secrets keep working, and the old keys stay reachable (retired,
 * same custody) for what they sealed before: device secrets, server pins, old backups.
 */
const UMK_SUCCESSORS_KEY = "umkSuccessors";
const UMK_SUCCESSOR_WRAP_INFO = "flagship.umk-successor-wrap.v1";
const UMK_FINGERPRINT_INFO = "flagship.umk-fingerprint.v1";
const UMK_PENDING_KEY = "umkPendingRotation";
const UMK_PENDING_WRAP_INFO = "flagship.umk-pending-wrap.v1";
const MAX_UMK_LINKS = 64;
const retiredByUmk = new Map();

export function umkSuccessorsRecordKey(profileId = activeProfileId()) {
  return `${UMK_SUCCESSORS_KEY}.${profileId}`;
}

const UMK_RETIRED_KEY = "umkRetired";
const UMK_RETIRED_WRAP_INFO = "flagship.umk-retired-wrap.v1";

export function umkRetiredRecordKey(profileId = activeProfileId()) {
  return `${UMK_RETIRED_KEY}.${profileId}`;
}

/**
 * Keep `oldUmk` retired under `currentUmk` when no link leads from one to the other (Reset account keys wraps
 * the new key under a new passphrase). What the old key sealed here stays readable: the admin-root record
 * (sealed again under the current key on first use), the device key, server pins.
 */
export async function keepRetiredUmk(currentUmk, oldUmk, epoch = 0, profileId = activeProfileId()) {
  const recordKey = umkRetiredRecordKey(profileId);
  const underFp = await umkFingerprint(currentUmk);
  const record = (await dbGet(recordKey)) ?? { version: 1, keys: [] };
  const sealed = await sealDeviceSecret(currentUmk, UMK_RETIRED_WRAP_INFO, `${recordKey}|${underFp}|${epoch}`, oldUmk);
  const keys = (Array.isArray(record.keys) ? record.keys : []).filter((k) => !(k.underFp === underFp && k.epoch === epoch));
  keys.push({ underFp, epoch, ...sealed });
  await dbPut(recordKey, { version: 1, keys });
  rememberRetired(currentUmk, [{ epoch, umk: oldUmk }, ...(retiredByUmk.get(bytesToHex(currentUmk)) ?? [])]);
}

export function umkPendingRecordKey(profileId = activeProfileId()) {
  return `${UMK_PENDING_KEY}.${profileId}`;
}

/** A public name for an account key (never the key): which link starts from it. */
export async function umkFingerprint(umkSeed) {
  return bytesToHex((await hkdf32(umkSeed, UMK_FINGERPRINT_INFO)).slice(0, 16));
}

/** The account keys this one replaced, newest first (empty for a key that never changed here). */
export function retiredUmksFor(umkSeed) {
  if (!(umkSeed instanceof Uint8Array)) return [];
  return (retiredByUmk.get(bytesToHex(umkSeed)) ?? []).map((r) => r.umk.slice());
}

/** `fn(key)` with the current account key, then with each retired one; the first that does not throw wins. */
async function withRetiredUmks(umkSeed, fn) {
  try {
    return await fn(umkSeed);
  } catch (first) {
    for (const old of retiredUmksFor(umkSeed)) {
      try {
        return await fn(old);
      } catch { /* the next older key */ }
    }
    throw first;
  }
}

function rememberRetired(current, retired) {
  retiredByUmk.set(bytesToHex(current), retired.map((r) => ({ epoch: r.epoch, umk: r.umk.slice() })));
}

/**
 * Follows the links from `seed` to the profile's current account key. Returns `{ umk, epoch, retired }`:
 * `epoch` is the key epoch of the last link followed (0 when there is none), `retired` the keys passed on
 * the way, newest first, each with its epoch.
 */
export async function resolveUmkChain(seed, profileId = activeProfileId()) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed must be a 32-byte Uint8Array");
  let record = null;
  try {
    record = typeof indexedDB === "undefined" ? null : await dbGet(umkSuccessorsRecordKey(profileId));
  } catch {
    record = null;
  }
  const links = Array.isArray(record?.links) ? record.links : [];
  let umk = seed;
  let epoch = 0;
  const retired = [];
  for (let i = 0; i < MAX_UMK_LINKS; i++) {
    const fp = await umkFingerprint(umk);
    const link = links.find((l) => l.fromFp === fp);
    if (!link) break;
    let next;
    try {
      next = await openDeviceSecretWith(umk, UMK_SUCCESSOR_WRAP_INFO, `${umkSuccessorsRecordKey(profileId)}|${fp}`, link);
    } catch {
      break;
    }
    retired.unshift({ epoch: link.toEpoch - 1, umk });
    umk = next;
    epoch = link.toEpoch;
  }
  // Keys retired without a link (Reset account keys: a new passphrase wraps the new key) are kept sealed
  // under the key that replaced them.
  try {
    const kept = typeof indexedDB === "undefined" ? null : await dbGet(umkRetiredRecordKey(profileId));
    for (const r of Array.isArray(kept?.keys) ? kept.keys : []) {
      if (r.underFp !== (await umkFingerprint(umk))) continue;
      try {
        const old = await openDeviceSecretWith(umk, UMK_RETIRED_WRAP_INFO, `${umkRetiredRecordKey(profileId)}|${r.underFp}|${r.epoch}`, r);
        if (!retired.some((x) => bytesToHex(x.umk) === bytesToHex(old))) retired.push({ epoch: r.epoch, umk: old });
      } catch { /* unreadable: skipped */ }
    }
  } catch { /* no record */ }
  // Keys this browser pulled forward through older links (a key restored from a backup) stay retired too.
  rememberRetired(umk, [...retired, ...(retiredByUmk.get(bytesToHex(umk)) ?? []).filter((r) => !retired.some((x) => bytesToHex(x.umk) === bytesToHex(r.umk)))]);
  return { umk, epoch, retired };
}

/** The profile's current key epoch as this browser knows it (the last link's), or 0. */
export async function localKeyEpoch(profileId = activeProfileId()) {
  try {
    const record = await dbGet(umkSuccessorsRecordKey(profileId));
    const links = Array.isArray(record?.links) ? record.links : [];
    return links.reduce((m, l) => Math.max(m, Number(l.toEpoch) || 0), 0);
  } catch {
    return 0;
  }
}

/**
 * Makes `newUmk` the profile's current account key: a link from `oldUmk` (which becomes retired, reachable
 * only through the same passphrase or PIN). Idempotent for the same pair.
 */
export async function installSuccessorUmk(oldUmk, newUmk, toEpoch, profileId = activeProfileId()) {
  if (!(newUmk instanceof Uint8Array) || newUmk.length !== 32) throw new Error("new account key must be 32 bytes");
  if (!Number.isSafeInteger(toEpoch) || toEpoch < 1) throw new Error("bad key epoch");
  const recordKey = umkSuccessorsRecordKey(profileId);
  const record = (await dbGet(recordKey)) ?? { version: 1, links: [] };
  const fp = await umkFingerprint(oldUmk);
  const links = (Array.isArray(record.links) ? record.links : []).filter((l) => l.fromFp !== fp);
  const sealed = await sealDeviceSecret(oldUmk, UMK_SUCCESSOR_WRAP_INFO, `${recordKey}|${fp}`, newUmk);
  links.push({ fromFp: fp, toEpoch, ...sealed });
  await dbPut(recordKey, { version: 1, links });
  rememberRetired(newUmk, [{ epoch: toEpoch - 1, umk: oldUmk }, ...(retiredByUmk.get(bytesToHex(oldUmk)) ?? [])]);
}

/**
 * The rotator's pending slot: the new account key (sealed under the current one) and the exact request body,
 * kept until `.com` answered, so a crash after `.com` applied it still ends on the new key.
 */
export async function putPendingRotation(umkSeed, { newUmk, toEpoch, body, issuedAt }, profileId = activeProfileId()) {
  const recordKey = umkPendingRecordKey(profileId);
  const sealed = await sealDeviceSecret(umkSeed, UMK_PENDING_WRAP_INFO, recordKey, newUmk);
  await dbPut(recordKey, { version: 1, fromFp: await umkFingerprint(umkSeed), toEpoch, issuedAt, body: JSON.stringify(body), ...sealed });
}

/** `{ newUmk, toEpoch, issuedAt, body }`, or null when no rotation is pending from this key. */
export async function loadPendingRotation(umkSeed, profileId = activeProfileId()) {
  const recordKey = umkPendingRecordKey(profileId);
  const record = await dbGet(recordKey);
  if (!record || record.fromFp !== (await umkFingerprint(umkSeed))) return null;
  try {
    const newUmk = await openDeviceSecretWith(umkSeed, UMK_PENDING_WRAP_INFO, recordKey, record);
    return { newUmk, toEpoch: record.toEpoch, issuedAt: record.issuedAt, body: JSON.parse(record.body) };
  } catch {
    return null;
  }
}

export async function clearPendingRotation(profileId = activeProfileId()) {
  await dbDel(umkPendingRecordKey(profileId));
}

/* ---------- the receive key (flagship/device-receive-key/v1) ---------- */

const RECEIVE_KEY_RECORD = "receiveKey";
const RECEIVE_KEY_WRAP_INFO = "flagship.receive-key-wrap.v1";

function receiveKeyRecordKey(accountId, deviceId) {
  return `${RECEIVE_KEY_RECORD}.${String(accountId).toLowerCase()}|${deviceId}`;
}

/** This device's X-Wing receive-key seed for the account (32 bytes), sealed like its other local secrets, or null. */
export async function loadReceiveKeySeed(umkSeed, accountId, deviceId) {
  const recordKey = receiveKeyRecordKey(accountId, deviceId);
  const blob = await dbGet(recordKey);
  if (!blob) return null;
  try {
    return { seed: await openDeviceSecret(umkSeed, RECEIVE_KEY_WRAP_INFO, recordKey, blob), publishedFor: blob.publishedFor ?? null };
  } catch {
    return null;
  }
}

/** Keep the receive-key seed; `publishedFor` records the device key `.com` last accepted it under. */
export async function persistReceiveKeySeed(umkSeed, accountId, deviceId, seed, publishedFor = null) {
  const recordKey = receiveKeyRecordKey(accountId, deviceId);
  await dbPut(recordKey, { ...(await sealDeviceSecret(umkSeed, RECEIVE_KEY_WRAP_INFO, recordKey, seed)), publishedFor });
}

/** Give a device id made on this browser a random account device key before anything signs with it (a recovered
 *  or imported account), unless one is stored already. Best-effort: without storage the old derivation stays. */
export async function ensureRandomAccountDeviceSeed(umkSeed, accountId, deviceId) {
  try {
    if (await loadAccountDeviceSeed(umkSeed, accountId, deviceId)) return false;
    await persistAccountDeviceSeed(umkSeed, accountId, deviceId, randomBytes(32));
    return true;
  } catch {
    return false;
  }
}

/** True when this device keeps its account device key as a stored seed (random, or carried over), rather than
 *  deriving it from the account key. */
export async function accountDeviceSeedIsStored(umkSeed, accountId, deviceId) {
  return (await loadAccountDeviceSeed(umkSeed, accountId, deviceId)) !== null;
}

/* ---------- public surface ---------- */

export async function hasWrappedUmk(profileId = activeProfileId()) {
  return !!(await dbGet(wrappedUmkRecordKey(profileId)));
}

export async function bootstrapNewIdentity(passphrase, profileId = activeProfileId()) {
  if (await hasWrappedUmk(profileId)) throw new Error("device already has an identity");
  if (!passphrase || passphrase.length < 8) throw new Error("passphrase must be 8+ chars");
  const seed = randomBytes(32);
  const wrapped = await wrapUmk(passphrase, seed);
  await dbPut(wrappedUmkRecordKey(profileId), wrapped);
  return seed;
}

/**
 * Persist a recovered UMK seed under a fresh local passphrase. Used by
 * the cloud-recovery flow on a new browser: the WebAuthn-PRF unwrap
 * gives us back the original 32-byte seed, and we wrap it again
 * locally so subsequent unlocks can use the cheaper passphrase path
 * (avoiding a passkey prompt every time the user opens the webapp).
 */
export async function bootstrapFromExistingSeed(passphrase, seed, profileId = activeProfileId()) {
  if (await hasWrappedUmk(profileId)) throw new Error("device already has an identity");
  if (!passphrase || passphrase.length < 8) throw new Error("passphrase must be 8+ chars");
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Error("seed must be a 32-byte Uint8Array");
  }
  const wrapped = await wrapUmk(passphrase, seed);
  await dbPut(wrappedUmkRecordKey(profileId), wrapped);
}

export async function unlockUmk(passphrase, profileId = activeProfileId()) {
  const blob = await dbGet(wrappedUmkRecordKey(profileId));
  if (!blob) throw new Error("no identity on this device");
  // The passphrase (and a PIN) wrap the key this browser first held; an account key change since then is a
  // link from it to its successor (resolveUmkChain), so every way of unlocking ends at the current key.
  const wrappedSeed = await unwrapUmk(passphrase, blob);
  if (blob.version !== 2) {
    // A pre-0.5 PBKDF2 record: the passphrase just opened it, so seal the same key under Argon2id. Best effort;
    // the old record stays (and keeps working) if this fails.
    try { await dbPut(wrappedUmkRecordKey(profileId), await wrapUmk(passphrase, wrappedSeed)); } catch { /* keep the old record */ }
  }
  return (await resolveUmkChain(wrappedSeed, profileId)).umk;
}

export async function resetDevice(profileId = activeProfileId()) {
  await dbDel(wrappedUmkRecordKey(profileId));
  await dbDel(umkSuccessorsRecordKey(profileId));
  await dbDel(umkPendingRecordKey(profileId));
  await dbDel(umkRetiredRecordKey(profileId));
  // The serving renewal key belongs to this device's place in the account: a
  // reset device starts again with none (a new login delegates a new one).
  await dbDel(servingRenewalKeyRecordKey(profileId));
  // Also drop any tier-1 PIN: a PIN-wrapped copy of the UMK would otherwise
  // survive a tier-2/tier-3 wipe and defeat the "erases the key" promise.
  // Dynamic import avoids a static keystore↔pinLock cycle; best-effort.
  try {
    const { clearPin } = await import("./lib/pinLock.js");
    await clearPin({ profileId });
  } catch {
    /* pinLock unavailable / no PIN — nothing to clear */
  }
  // Forget any held service-access "secured sessions" (the phone-held secretId
  // handles) — they're tied to this device's identity, so a device reset should
  // drop them too. Best-effort; dynamic import avoids a static cycle.
  try {
    const { clearSecuredSessions } = await import("./lib/securedSessions.js");
    clearSecuredSessions();
  } catch {
    /* securedSessions unavailable — nothing to clear */
  }
}

/** Persist a UMK seed under a SPECIFIC profile's record, scoping the
 *  keystore's active profile to that cloud as a side effect. Used by the
 *  ADD-profile flows (open-account, takeover) so a newly-bound profile's
 *  device key lands under ITS OWN record key — never clobbering another
 *  profile. Unlike {@link bootstrapFromExistingSeed}, this overwrites the
 *  named profile's own row if present (idempotent re-bind), but it can
 *  only ever touch the one profile it's pointed at.
 *
 *  @param {Uint8Array} seed       the 32-byte UMK seed
 *  @param {string} cloudName      the new profile's cloud handle
 *  @param {string} passphrase     local at-rest wrap passphrase (8+ chars)
 *  @returns {Promise<string>}     the profileId the seed was stored under
 */
export async function persistSeedForProfile(seed, cloudName, passphrase) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Error("seed must be a 32-byte Uint8Array");
  }
  if (!passphrase || passphrase.length < 8) {
    throw new Error("passphrase must be 8+ chars");
  }
  const profileId = setActiveKeystoreProfile(cloudName);
  const wrapped = await wrapUmk(passphrase, seed);
  await dbPut(wrappedUmkRecordKey(profileId), wrapped);
  return profileId;
}

/**
 * Forget every key this device holds for a profile once its account is gone
 * (docs/account-gone.md): the wrapped device key, any PIN wrap and held
 * sessions (resetDevice), and the sealed admin-root record. `profileId` is the
 * keystore id, as {@link activeProfileId} returns it.
 */
export async function forgetProfileKeys(profileId = activeProfileId()) {
  await resetDevice(profileId);
  await dbDel(adminRootRecordKey(profileId));
}

/** The IndexedDB record that holds this profile's serving renewal key (a
 *  non-extractable ECDSA P-256 CryptoKey pair, lib/servingAuthority.js). */
export function servingRenewalKeyRecordKey(profileId = activeProfileId()) {
  return `flagship.servingRenewalKey.v1.${profileId}`;
}

/** Forget the bootstrap's DEFAULT record too. The first account's key is
 *  created there and copied onto the account's own profile, so it outlives
 *  the account unless it is dropped with it. */
export async function forgetDefaultProfileKeys() {
  await forgetProfileKeys(DEFAULT_PROFILE_ID);
}

/**
 * Carry this device's keys onto a newly opened account's profile: the wrapped
 * device key (still under the passphrase the owner chose) and the admin-root
 * record, both from the profile active now (the bootstrap's DEFAULT record for
 * a first account). Opening an account used to re-wrap the key under a random
 * passphrase nobody kept, so the next unlock failed, and left the admin root
 * behind. Returns the new profileId, or null when there is no key to carry.
 *
 *  @param {string} cloudName  the new profile's cloud handle
 *  @returns {Promise<string|null>}
 */
export async function adoptProfileKeys(cloudName) {
  const fromId = activeProfileId();
  const wrapped = await dbGet(wrappedUmkRecordKey(fromId));
  if (!wrapped) return null;
  const adminRoot = await dbGet(adminRootRecordKey(fromId));
  const profileId = setActiveKeystoreProfile(cloudName);
  if (profileId === fromId) return profileId;
  await dbPut(wrappedUmkRecordKey(profileId), wrapped);
  if (adminRoot && !(await dbGet(adminRootRecordKey(profileId)))) {
    await dbPut(adminRootRecordKey(profileId), adminRoot);
  }
  for (const key of [umkSuccessorsRecordKey, umkPendingRecordKey, umkRetiredRecordKey]) {
    const v = await dbGet(key(fromId));
    if (v && !(await dbGet(key(profileId)))) await dbPut(key(profileId), v);
  }
  return profileId;
}

/**
 * The account was renamed ("Choose your own account name", lib/chooseName.js): carry every key record this browser
 * keeps for the old profile to the new one (the wrapped device key, the admin-root record, the serving renewal key,
 * a PIN wrap), then drop the old copies. The records are copied as they are: none of them is bound to the name.
 * Returns the new profileId.
 */
export async function moveProfileKeys(fromCloudName, toCloudName) {
  const fromId = profileIdFromCloudName(fromCloudName);
  const toId = profileIdFromCloudName(toCloudName);
  if (fromId === toId) return toId;
  const pairs = [
    [wrappedUmkRecordKey(fromId), wrappedUmkRecordKey(toId)],
    [adminRootRecordKey(fromId), adminRootRecordKey(toId)],
    [servingRenewalKeyRecordKey(fromId), servingRenewalKeyRecordKey(toId)],
    [`pinWrap.${fromId}`, `pinWrap.${toId}`],
    [`pinAttempts.${fromId}`, `pinAttempts.${toId}`],
    [umkSuccessorsRecordKey(fromId), umkSuccessorsRecordKey(toId)],
    [umkPendingRecordKey(fromId), umkPendingRecordKey(toId)],
    [umkRetiredRecordKey(fromId), umkRetiredRecordKey(toId)],
  ];
  for (const [from, to] of pairs) {
    const v = await dbGet(from);
    if (v !== undefined && v !== null) await dbPut(to, v);
  }
  for (const [from] of pairs) await dbDel(from);
  return toId;
}

export const _internal = {
  PBKDF2_ITERS,
  pkcs8FromSeed,
  hkdf32,
  wrapUmk,
  wrapUmkPbkdf2,
  unwrapUmk,
  WRAP_ARGON2,
  bytesToHex,
  hexToBytes,
  RECORD_KEY,
  DEFAULT_PROFILE_ID,
  wrappedUmkRecordKey,
  profileIdFromCloudName,
  activeProfileId,
  setActiveKeystoreProfile,
  // Test-only: read the in-process override (null when unset).
  getActiveProfileOverride: () => _activeProfileOverride,
};
