// Transfer-a-box — webapp client (docs/account-deletion-and-name-reclaim.md §4).
//
// A cross-account ownership handoff brokered by `.com`. Two phones:
//
//   GIVER (current owner), on the server's detail page:
//     - build + IRK-sign a one-time, short-TTL ServerTransferOffer
//     - deposit it (IRK mailbox-auth) → POST <controlApex>/api/server/:d/transfer/offer
//     - render the OFFER as a QR (serverDomain, transferNonce, giver IRK pub,
//       expiresAt, the offer signature) — enough for the acquirer to claim and
//       for `.com` to verify.
//     - later: poll GET .../transfer/claim to learn the acquirer IRK so the
//       giver's phone can re-seal the LUKS disk key for the new owner.
//
//   ACQUIRER, from Home → Add a server → "Pair an existing box":
//     - parse the QR (paste-able so it's headlessly testable; camera optional)
//     - build + IRK-sign a ServerTransferClaim binding their username + IRK pub
//       to the offer's nonce → POST .../transfer/claim → take ownership.
//
// Canonical bytes are built here byte-identical to @flagship/protocol's
// canonicalServerTransferOffer / canonicalServerTransferClaim + the
// device-endpoint mailbox-auth (the same bytes the broker re-derives + verifies).

import { controlApex } from "./apex.js";
import { AddServerRefusedError, isAddServerRefusal } from "./addServerGate.js";
import { ed25519PubToX25519 } from "./edToMont.js";
import { sealForBrowserKey } from "./buildDraft.js";
import { openSealedWithIrk } from "./leases.js";
import { readDiskKey } from "./bootApproval.js";
import { verifyWithEd25519Pub, hexToBytes as keystoreHexToBytes } from "../keystore.js";

import { tr } from "./i18n.js";
// ---- Canonical-bytes tags — MUST match @flagship/protocol ----
export const TAG_SERVER_TRANSFER_OFFER = "flagship/server-transfer-offer/v1";
export const TAG_SERVER_TRANSFER_CLAIM = "flagship/server-transfer-claim/v2";
export const TAG_DEVICE_ENDPOINT_CLAIM = "flagship/device-endpoint-claim/v1";
export const TAG_SERVER_REHOME_AUTH = "flagship/server-rehome-auth/v1";

function defaultBytesToHex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function err(message, status) {
  const e = new Error(message);
  if (status != null) e.status = status;
  return e;
}

function randHex(n, getRandom) {
  const b = new Uint8Array(n);
  (getRandom || ((x) => crypto.getRandomValues(x)))(b);
  return defaultBytesToHex(b);
}

/** ServerTransferOffer canonical bytes (giver IRK). serverDomain + nonce are
 *  lowercased to match the TS canonicalServerTransferOffer. */
export function canonicalOfferBytes({ serverDomain, transferNonce, issuedAt, expiresAt }) {
  return new TextEncoder().encode(
    [
      TAG_SERVER_TRANSFER_OFFER,
      String(serverDomain).toLowerCase(),
      String(transferNonce).toLowerCase(),
      issuedAt,
      expiresAt,
    ].join("|"),
  );
}

/** ServerTransferClaim v2 canonical bytes (acquirer). All string fields
 *  lowercased. v2 (Slice D §9.8) binds the acquirer's ADMIN MASTER ROOT pub
 *  into the signed claim — empty string when the acquirer account has none —
 *  so the giver's hand-off proof (and the box's re-pin) can never be pointed
 *  at a key the acquirer didn't sign for. */
export function canonicalClaimBytes({
  serverDomain,
  transferNonce,
  acquirerUsername,
  acquirerIrkPubHex,
  acquirerAdminRootPubHex,
  issuedAt,
}) {
  return new TextEncoder().encode(
    [
      TAG_SERVER_TRANSFER_CLAIM,
      String(serverDomain).toLowerCase(),
      String(transferNonce).toLowerCase(),
      String(acquirerUsername).toLowerCase(),
      String(acquirerIrkPubHex).toLowerCase(),
      String(acquirerAdminRootPubHex ?? "").toLowerCase(),
      issuedAt,
    ].join("|"),
  );
}

/** RehomeAuthorization canonical bytes (giver owner IRK) — v1-sec GAP 3. The
 *  old/new domains + acquirer IRK pub are lowercased to match the TS
 *  canonicalRehomeAuthorization. A box with NO pinned admin master root
 *  re-homes ONLY on this proof, verified against its pinned owner IRK. */
export function canonicalRehomeAuthBytes({
  oldServerDomain,
  newServerDomain,
  acquirerIrkPubHex,
  issuedAt,
}) {
  return new TextEncoder().encode(
    [
      TAG_SERVER_REHOME_AUTH,
      String(oldServerDomain).toLowerCase(),
      String(newServerDomain).toLowerCase(),
      String(acquirerIrkPubHex).toLowerCase(),
      issuedAt,
    ].join("|"),
  );
}

/** DeviceEndpointClaim mailbox-auth canonical bytes. NOTE: username is NOT
 *  lowercased here (matches @flagship/protocol's canonicalDeviceEndpointClaim,
 *  which uses c.username verbatim). */
function canonicalMailboxAuthBytes({
  username,
  endpointLabel,
  phoneIrkPubHex,
  issuedAt,
  expiresAt,
  nonceHex,
}) {
  return new TextEncoder().encode(
    [
      TAG_DEVICE_ENDPOINT_CLAIM,
      username,
      endpointLabel,
      String(phoneIrkPubHex).toLowerCase(),
      issuedAt,
      expiresAt,
      String(nonceHex).toLowerCase(),
    ].join("|"),
  );
}

/**
 * Build an IRK mailbox-auth credential (signed DeviceEndpointClaim) — the same
 * credential the secret-mailbox / deposit lanes use. Returns the wire object
 * `{ auth, authSignature }`.
 */
async function buildMailboxAuth(args, deps) {
  const { username, umk, signWithIrk, irkPubHex } = args;
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const now = (deps.now || Date.now)();
  const nonceHex = randHex(32, deps.getRandomValues);
  const auth = {
    username,
    endpointLabel: deps.endpointLabel || "webapp",
    phoneIrkPub: irkPubHex,
    issuedAt: now,
    expiresAt: now + 120_000,
    nonce: nonceHex,
  };
  const sig = await signWithIrk(
    umk,
    canonicalMailboxAuthBytes({
      username,
      endpointLabel: auth.endpointLabel,
      phoneIrkPubHex: irkPubHex,
      issuedAt: now,
      expiresAt: auth.expiresAt,
      nonceHex,
    }),
  );
  return { auth, authSignature: toHex(sig) };
}

/**
 * GIVER: build + sign the offer, deposit it, and return both the QR payload and
 * the deposit response.
 *
 * @param {object} args
 * @param {string} args.serverDomain    the box FQDN being transferred
 * @param {string} args.username        the giver's account name (current owner)
 * @param {Uint8Array} args.umk         session UMK (for IRK signing)
 * @param {string} args.irkPubHex       the giver's IRK pubkey, hex
 * @param {(umk: Uint8Array, bytes: Uint8Array) => Promise<Uint8Array>} args.signWithIrk
 * @param {number} [args.ttlMs]         offer TTL (default 15 min)
 * @param {object} [deps]
 * @returns {Promise<{ ok: true, qr: object, qrText: string, expiresAt: number, body: any }>}
 */
export async function createTransferOffer(args, deps = {}) {
  const { serverDomain, username, umk, irkPubHex, signWithIrk } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  if (!irkPubHex) throw err("irkPubHex required", 400);
  const f = deps.fetch || fetch;
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const origin = deps.origin || controlApex();
  const issuedAt = (deps.now || Date.now)();
  const ttlMs = Number.isFinite(args.ttlMs) ? args.ttlMs : 15 * 60_000;
  const expiresAt = issuedAt + ttlMs;
  const transferNonce = randHex(32, deps.getRandomValues);

  const offer = { serverDomain, transferNonce, issuedAt, expiresAt };
  const offerSig = await signWithIrk(umk, canonicalOfferBytes(offer));
  const offerSignatureHex = toHex(offerSig);

  const mailboxAuth = await buildMailboxAuth(
    { username, umk, signWithIrk, irkPubHex },
    deps,
  );
  const reqBody = { ...mailboxAuth, offer, offerSignature: offerSignatureHex };

  let resp;
  try {
    resp = await f(`${origin}/api/server/${encodeURIComponent(serverDomain)}/transfer/offer`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(reqBody),
    });
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);

  // The QR carries everything the acquirer + `.com` need to claim + verify.
  const qr = {
    v: 1,
    kind: "flagship-transfer-offer",
    serverDomain,
    transferNonce,
    giverIrkPub: String(irkPubHex).toLowerCase(),
    issuedAt,
    expiresAt: (body && body.expiresAt) || expiresAt,
    offerSignature: offerSignatureHex,
  };
  return { ok: true, qr, qrText: JSON.stringify(qr), expiresAt: qr.expiresAt, body };
}

/**
 * ACQUIRER: parse a pasted/scanned QR payload. Accepts the JSON string or an
 * already-parsed object. Throws on a malformed / wrong-kind payload.
 */
export function parseTransferOfferQR(input) {
  let obj = input;
  if (typeof input === "string") {
    try {
      obj = JSON.parse(input);
    } catch {
      throw err("not a transfer QR", 400);
    }
  }
  if (!obj || obj.kind !== "flagship-transfer-offer") throw err("not a transfer QR", 400);
  if (
    typeof obj.serverDomain !== "string" ||
    typeof obj.transferNonce !== "string" ||
    typeof obj.giverIrkPub !== "string" ||
    typeof obj.expiresAt !== "number"
  ) {
    throw err("malformed transfer QR", 400);
  }
  return {
    serverDomain: obj.serverDomain,
    transferNonce: obj.transferNonce,
    giverIrkPub: obj.giverIrkPub,
    issuedAt: obj.issuedAt,
    expiresAt: obj.expiresAt,
    offerSignature: obj.offerSignature,
  };
}

/* ─────────────────────────────────────────────────────────────────────
 * Universal-link QR — encode (giver) + parse (acquirer / DeepLink).
 *
 * The offer is a SIGNED NON-SECRET (docs/device-admin-entitlements.md
 * Slice C), so it rides in the QUERY param `o=` — NOT a `#fragment`
 * (Android/webapp strip fragments) — as `base64url(UTF8(offerJSON))` with
 * NO padding. A phone's native Camera opens the `https://` form straight
 * into the app; the same link doubles as the in-browser fallback (the
 * DeepLink router parses it → the acquirer claim view). Mirrors
 * crossDevicePairing.buildJoinLink's query-carried payload.
 * ───────────────────────────────────────────────────────────────────── */

/** The DeepLink path a transfer offer lands on. */
export const TRANSFER_LINK_PATH = "/transfer";

/** base64url (no padding) of a UTF-8 string. `-_` alphabet, `=` stripped. */
export function utf8ToBase64Url(str) {
  const bytes = new TextEncoder().encode(String(str));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Inverse of {@link utf8ToBase64Url}. Tolerates missing padding. */
export function base64UrlToUtf8(b64url) {
  const b64 = String(b64url).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "="));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

/** Encode a transfer OFFER (the QR object from {@link createTransferOffer},
 *  or its JSON string) as the `o=` query payload. */
export function encodeTransferOffer(offer) {
  return utf8ToBase64Url(typeof offer === "string" ? offer : JSON.stringify(offer));
}

/** Build the universal link a phone Camera opens — `<baseUrl>/transfer?o=…`.
 *  `baseUrl` defaults to the control apex (`https://flagshipserver.com` in
 *  prod), so the QR is byte-identical to the iOS/Android twins.
 *  @param {object|string} offer   the QR object or its JSON string
 *  @param {{ baseUrl?: string }} [opts]
 *  @returns {string}
 */
export function buildTransferLink(offer, opts = {}) {
  const o = encodeTransferOffer(offer);
  const base = String(opts.baseUrl || controlApex()).replace(/\/+$/, "");
  return `${base}/transfer?o=${o}`;
}

/** Pull the `o=` payload out of a raw string: a full `https://…/transfer?o=`
 *  URL, the `flagship://transfer?o=` deep-link, or a bare `o=…` /
 *  `?o=…` query. Returns the base64url payload or null. */
function extractOfferParam(raw) {
  const text = (raw || "").trim();
  if (!text) return null;
  try {
    if (text.includes("?")) {
      const normalized = text.startsWith("flagship://")
        ? text.replace("flagship://", "https://_/")
        : text;
      const u = new URL(normalized, controlApex());
      // Only treat it as a transfer link when the path is /transfer (a stray
      // ?o= on some other view must not hijack it).
      if (!/\/transfer\/?$/.test(u.pathname) && !text.startsWith("flagship://transfer")) {
        return null;
      }
      return u.searchParams.get("o");
    }
    const sp = new URLSearchParams(text.replace(/^\?/, ""));
    return sp.get("o");
  } catch {
    return null;
  }
}

/** Parse a `/transfer?o=…` link (https, `flagship://`, or a bare `o=` query)
 *  into the parsed offer (same shape as {@link parseTransferOfferQR}), or
 *  null when the input isn't a transfer link / is malformed. The DeepLink
 *  router uses null to fall through to the normal boot.
 *  @param {string} raw
 *  @returns {object|null}
 */
export function parseTransferLink(raw) {
  const param = extractOfferParam(raw);
  if (!param) return null;
  let json;
  try {
    json = base64UrlToUtf8(param);
  } catch {
    return null;
  }
  try {
    return parseTransferOfferQR(json);
  } catch {
    return null;
  }
}

/** Read a transfer offer out of `window.location` at boot — the DeepLink
 *  hook. Returns the parsed offer when this load IS a `/transfer?o=`
 *  deep-link, else null. Tolerates a test env with no `window`.
 *  @param {{ pathname?: string, search?: string }} [loc]
 *  @returns {object|null}
 */
export function transferLinkFromLocation(loc) {
  const l = loc ?? (typeof window !== "undefined" ? window.location : null);
  if (!l) return null;
  const path = l.pathname ?? "";
  if (!/\/transfer\/?$/.test(path)) return null;
  const search = l.search ?? "";
  if (!search) return null;
  // Rebuild a path+query the link parser recognises (a bare `?o=…` has no
  // path for the parser's /transfer gate to match).
  return parseTransferLink(`${TRANSFER_LINK_PATH}${search.startsWith("?") ? "" : "?"}${search}`);
}

/* ─────────────────────────────────────────────────────────────────────
 * Offer VERIFICATION (Slice C security gate).
 *
 * A deep-linked / camera-scanned offer is ATTACKER-SUPPLIED. Before we ever
 * sign + POST an acquirer claim we MUST:
 *   1. Ed25519-verify `offerSignature` over the canonical offer bytes vs
 *      the offer's own `giverIrkPub`; AND
 *   2. reject an expired offer (`expiresAt <= now`).
 * The canonical bytes are byte-identical to createTransferOffer's
 * (canonicalOfferBytes) so what the acquirer verifies is what the giver
 * signed. This does NOT establish that giverIrkPub is a giver you trust —
 * it establishes the offer is internally consistent + fresh; the human
 * severe-confirm (type the domain) is the trust decision.
 * ───────────────────────────────────────────────────────────────────── */

/** Verify a parsed transfer offer: signature vs `giverIrkPub` + not expired.
 *  Never throws — resolves `{ ok: true }` or `{ ok: false, reason }`.
 *  `verify`/`hexToBytes`/`now` are injectable for tests; the defaults use
 *  the browser WebCrypto Ed25519 verifier.
 *  @param {object} offer   a parseTransferOfferQR / parseTransferLink result
 *  @param {{ verify?: Function, hexToBytes?: Function, now?: () => number }} [deps]
 *  @returns {Promise<{ ok: true } | { ok: false, reason: string }>}
 */
export async function verifyTransferOffer(offer, deps = {}) {
  if (!offer || typeof offer !== "object") {
    return { ok: false, reason: tr("That doesn't look like a transfer code.") };
  }
  const { serverDomain, transferNonce, giverIrkPub, issuedAt, expiresAt, offerSignature } = offer;
  if (
    typeof serverDomain !== "string" ||
    typeof transferNonce !== "string" ||
    typeof giverIrkPub !== "string" ||
    typeof offerSignature !== "string"
  ) {
    return { ok: false, reason: tr("This transfer code is missing required fields.") };
  }
  if (!/^[0-9a-f]{64}$/i.test(giverIrkPub)) {
    return { ok: false, reason: tr("This transfer code has a malformed owner key.") };
  }
  const now = (deps.now || Date.now)();
  if (typeof expiresAt === "number" && expiresAt <= now) {
    return { ok: false, reason: tr("This transfer code has expired. Ask the current owner for a new one.") };
  }
  const hexToBytes = deps.hexToBytes || keystoreHexToBytes;
  const verify = deps.verify || verifyWithEd25519Pub;
  let ok = false;
  try {
    ok = await verify(
      hexToBytes(giverIrkPub),
      hexToBytes(offerSignature),
      canonicalOfferBytes({ serverDomain, transferNonce, issuedAt, expiresAt }),
    );
  } catch {
    ok = false;
  }
  if (!ok) {
    return { ok: false, reason: tr("This transfer code's signature didn't verify — it may be corrupted or tampered with.") };
  }
  return { ok: true };
}

/**
 * ACQUIRER: build + sign a ServerTransferClaim for a parsed offer and POST it.
 * Resolves `{ ok: true, body }` (body carries newServerDomain) on 200; throws
 * with `.status` on a non-2xx.
 *
 * @param {object} args
 * @param {object} args.offer           the parsed QR (parseTransferOfferQR)
 * @param {string} args.acquirerUsername
 * @param {Uint8Array} args.umk
 * @param {string} args.acquirerIrkPubHex   the acquirer's registered IRK pubkey
 * @param {string} [args.acquirerAdminRootPubHex]  the acquirer's admin master
 *   root pub, hex — "" (default) when the acquirer account has no admin root
 * @param {(umk, bytes) => Promise<Uint8Array>} args.signWithIrk
 */
export async function submitTransferClaim(args, deps = {}) {
  const { offer, acquirerUsername, umk, acquirerIrkPubHex, signWithIrk } = args;
  if (!offer || !offer.serverDomain || !offer.transferNonce) throw err("invalid offer", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  if (!acquirerUsername || !acquirerIrkPubHex) throw err("acquirer identity required", 400);
  if (typeof offer.expiresAt === "number" && offer.expiresAt <= (deps.now || Date.now)()) {
    throw err("this transfer code has expired", 410);
  }
  const acquirerAdminRootPubHex = String(args.acquirerAdminRootPubHex ?? "").toLowerCase();
  if (acquirerAdminRootPubHex && !/^[0-9a-f]{64}$/.test(acquirerAdminRootPubHex)) {
    throw err("acquirerAdminRootPubHex must be 32-byte hex or empty", 400);
  }
  const f = deps.fetch || fetch;
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const origin = deps.origin || controlApex();
  const issuedAt = (deps.now || Date.now)();
  const lowered = String(acquirerUsername).toLowerCase();

  const claimSig = await signWithIrk(
    umk,
    canonicalClaimBytes({
      serverDomain: offer.serverDomain,
      transferNonce: offer.transferNonce,
      acquirerUsername: lowered,
      acquirerIrkPubHex,
      acquirerAdminRootPubHex,
      issuedAt,
    }),
  );
  const reqBody = {
    claim: {
      serverDomain: offer.serverDomain,
      transferNonce: offer.transferNonce,
      acquirerUsername: lowered,
      acquirerIrkPub: String(acquirerIrkPubHex).toLowerCase(),
      acquirerAdminRootPub: acquirerAdminRootPubHex,
      issuedAt,
    },
    claimSignature: toHex(claimSig),
  };

  let resp;
  try {
    resp = await f(
      `${origin}/api/server/${encodeURIComponent(offer.serverDomain)}/transfer/claim`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(reqBody),
      },
    );
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  const body = await resp.json().catch(() => ({}));
  // Taking a box over adds a server: `.com` refuses a non-admin device.
  if (isAddServerRefusal(resp.status, body)) throw new AddServerRefusedError();
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);
  return { ok: true, body };
}

/**
 * GIVER: poll for "did someone claim my offer?" (IRK mailbox-auth). Returns
 * `{ claimed: false }` while pending, or `{ claimed: true, acquirerIrkPub,
 * acquirerUsername, newServerDomain }` once claimed — the acquirer IRK the
 * giver's phone re-seals the LUKS disk key for.
 */
export async function pollTransferClaim(args, deps = {}) {
  const { serverDomain, username, umk, irkPubHex, signWithIrk } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  const f = deps.fetch || fetch;
  const origin = deps.origin || controlApex();
  const mailboxAuth = await buildMailboxAuth(
    { username, umk, signWithIrk, irkPubHex },
    deps,
  );
  let resp;
  try {
    // POST (not GET) — the IRK mailbox-auth rides the body; a GET-with-body is
    // non-portable. The broker routes claim-poll to the giver-auth read handler.
    resp = await f(`${origin}/api/server/${encodeURIComponent(serverDomain)}/transfer/claim-poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(mailboxAuth),
    });
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  if (resp.status === 404) return { claimed: false };
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);
  return {
    claimed: true,
    acquirerIrkPub: body.acquirerIrkPub,
    acquirerUsername: body.acquirerUsername,
    newServerDomain: body.newServerDomain,
    // Slice D §9.8: the acquirer's admin master root pub from the v2 claim —
    // "" when the acquirer account has none, null on a pre-v2 broker.
    acquirerAdminRootPub:
      typeof body.acquirerAdminRootPub === "string" ? body.acquirerAdminRootPub : null,
  };
}

// ── Layer B — giver-phone disk-key re-seal ─────────────────────────────────
//
// Only the GIVER's phone can unseal the box's LUKS disk key (it holds the giver
// IRK; the box holds only the sealed blob). After the acquirer claims, the
// giver's phone:
//   1. fetches the box-sealed disk key (sealed to the GIVER IRK at install) and
//      opens it with the giver IRK;
//   2. RE-SEALS it to the ACQUIRER IRK (learned from `pollTransferClaim`);
//   3. deposits the sealed blob via .../transfer/disk-key (giver IRK
//      mailbox-auth). `.com` stays content-blind — only the acquirer IRK opens
//      it. The acquirer then picks it up + completes the box-sealed-lease
//      deposit (the accepted two-phone handshake, giver first).

/**
 * GIVER: unseal the box's disk key with the giver IRK, re-seal it to the
 * acquirer IRK, and deposit it. `args.acquirerIrkPubHex` comes from
 * `pollTransferClaim`. Resolves `{ ok: true }` on a 200.
 */
export async function resealDiskKeyForAcquirer(args, deps = {}) {
  const { serverDomain, username, umk, irkPubHex, signWithIrk, acquirerIrkPubHex } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  if (!acquirerIrkPubHex) throw err("acquirerIrkPubHex required", 400);
  const f = deps.fetch || fetch;
  const origin = deps.origin || controlApex();

  // 1. Fetch + open the giver-sealed disk key. Injectable for tests.
  const diskKey =
    typeof deps.openDiskKey === "function"
      ? await deps.openDiskKey()
      : await defaultOpenGiverDiskKey({ serverDomain, username, umk, origin, fetch: f });

  // 2. Re-seal to the acquirer IRK (Ed25519 pub → X25519 → seal).
  const acquirerX = ed25519PubToX25519(hexFromHexString(acquirerIrkPubHex));
  const sealed = await (deps.sealForRecipient || sealForBrowserKey)(diskKey, bytesToHexStr(acquirerX));
  const sealedHex = bytesToHexStr(sealed);

  // 3. Deposit (giver IRK mailbox-auth).
  const mailboxAuth = await buildMailboxAuth({ username, umk, signWithIrk, irkPubHex }, deps);
  let resp;
  try {
    resp = await f(`${origin}/api/server/${encodeURIComponent(serverDomain)}/transfer/disk-key`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...mailboxAuth, sealedDiskKey: sealedHex }),
    });
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);
  return { ok: true };
}

// ── v1-sec GAP 3 — giver-phone LEGACY re-home authorization ────────────────
//
// A box with NO pinned admin master root re-homes ONLY on a giver-owner-IRK
// `flagship/server-rehome-auth/v1` proof it verifies against its pinned owner
// IRK — never on `.com`'s unauthenticated word. Runs at the SAME point as the
// disk-key re-seal (once `pollTransferClaim` yields the acquirer IRK + the new
// domain), the LEGACY sibling of `runGiverAdminHandoff`. `.com` reconstructs
// the signed (old/new domain, acquirer IRK) fields from the claimed row, so the
// deposit body carries only `issuedAt` + the signature.

/**
 * GIVER: sign the RehomeAuthorization with the owner IRK and deposit it.
 * `acquirerIrkPubHex` + `newServerDomain` come from `pollTransferClaim`.
 * Resolves `{ ok: true }` on a 200; throws on a non-200 (ownership has already
 * moved, so the caller surfaces a retryable warning like the disk-key re-seal).
 */
export async function depositRehomeAuth(args, deps = {}) {
  const { serverDomain, newServerDomain, acquirerIrkPubHex, umk, signWithIrk } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!newServerDomain) throw err("newServerDomain required", 400);
  if (!acquirerIrkPubHex) throw err("acquirerIrkPubHex required", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  const toHex = deps.bytesToHex || defaultBytesToHex;
  const now = (deps.now || Date.now)();
  const f = deps.fetch || fetch;
  const origin = deps.origin || controlApex();

  const issuedAt = now;
  const sig = await signWithIrk(
    umk,
    canonicalRehomeAuthBytes({
      oldServerDomain: serverDomain,
      newServerDomain,
      acquirerIrkPubHex,
      issuedAt,
    }),
  );
  const signatureHex = toHex(sig);

  let resp;
  try {
    resp = await f(
      `${origin}/api/server/${encodeURIComponent(serverDomain)}/transfer/rehome-auth`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ issuedAt, signatureHex }),
      },
    );
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);
  return { ok: true };
}

/**
 * ACQUIRER: pick up the giver's re-sealed disk key (acquirer IRK mailbox-auth),
 * open it with the acquirer IRK. Returns the raw disk key bytes; the caller then
 * completes the standard box-sealed-lease deposit. Resolves `{ ready: false }`
 * (404) while the giver hasn't re-sealed yet.
 */
export async function claimResealedDiskKey(args, deps = {}) {
  const { serverDomain, username, umk, irkPubHex, signWithIrk } = args;
  if (!serverDomain) throw err("serverDomain required", 400);
  if (!(umk instanceof Uint8Array) || typeof signWithIrk !== "function") {
    throw err("unlock the webapp first", 400);
  }
  const f = deps.fetch || fetch;
  const origin = deps.origin || controlApex();
  const mailboxAuth = await buildMailboxAuth({ username, umk, signWithIrk, irkPubHex }, deps);
  let resp;
  try {
    resp = await f(
      `${origin}/api/server/${encodeURIComponent(serverDomain)}/transfer/disk-key-claim`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(mailboxAuth),
      },
    );
  } catch (e) {
    throw err(`network error: ${(e && e.message) || e}`);
  }
  if (resp.status === 404) return { ready: false };
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw err((body && body.error) || `HTTP ${resp.status}`, resp.status);
  if (typeof body.sealedDiskKey !== "string") throw err("malformed handoff", 502);
  const diskKey = await openSealedWithIrk(umk, hexFromHexString(body.sealedDiskKey));
  return { ready: true, diskKey };
}

async function defaultOpenGiverDiskKey({ serverDomain, username, umk, origin, fetch: f }) {
  // `.com`'s copy: hybrid, or a pre-0.5 copy moved on the way (pq-suites.md §24).
  return readDiskKey(serverDomain, { umk, username, fetch: f, comBase: origin });
}

function hexFromHexString(hex) {
  const clean = String(hex).toLowerCase();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHexStr(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Test seam: seal `plaintext` to an Ed25519 recipient pubkey (hex), exactly as
 *  resealDiskKeyForAcquirer does (Ed25519 pub → X25519 → sealForBrowserKey).
 *  Exported for the cross-platform crypto round-trip test against
 *  @flagship/protocol's openSealedFromEd25519Recipient. */
export async function __sealToEd25519ForTest(plaintext, recipientEdPubHex) {
  const x = ed25519PubToX25519(hexFromHexString(recipientEdPubHex));
  return sealForBrowserKey(plaintext, bytesToHexStr(x));
}

/**
 * GIVER claim-watch: poll until the acquirer claims, then run the admin-root
 * hand-off, retrying a failed deposit on the poll cadence while `isActive()`
 * (e.g. the transfer dialog stays open). DOM-free; the view supplies bound
 * `poll`/`handoff` closures + an `onStatus` renderer.
 *
 * @param {{
 *   poll: () => Promise<{ claimed: boolean, acquirerUsername?: string, acquirerAdminRootPub?: string|null }>,
 *   handoff: (claim: object) => Promise<{ status: string }>,
 *   onStatus?: (result: object, claim: object) => void,
 *   isActive?: () => boolean,
 *   intervalMs?: number,
 *   sleep?: (ms: number) => Promise<void>,
 * }} deps
 * @returns {Promise<{ status: "deposited"|"skipped"|"failed"|"inactive" }>}
 */
export async function watchClaimThenHandoff(deps) {
  const { poll, handoff, onStatus = () => {}, isActive = () => true } = deps;
  const intervalMs = deps.intervalMs ?? 5000;
  const sleep = deps.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));

  let claim = null;
  while (!claim) {
    if (!isActive()) return { status: "inactive" };
    try {
      const res = await poll();
      if (res && res.claimed) claim = res;
    } catch {
      // transient poll error — keep polling
    }
    if (!claim) await sleep(intervalMs);
  }

  for (;;) {
    const out = await handoff(claim);
    onStatus(out, claim);
    if (out.status !== "failed") return out;
    if (!isActive()) return out;
    await sleep(intervalMs);
  }
}
