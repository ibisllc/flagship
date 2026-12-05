// voi.ci pages and Messages, the owner's side, on the webapp (docs/voici-and-messages.md §3, §5, §7.4, §8.3, §9,
// §10). The talking-to-`.com` half: read and verify the published page, publish a new index (admin devices),
// hand a change to the admin device as a sealed draft (other devices), read the inbox, reply, block, report, and keep
// the sealed Messages state blob. The protocol itself is lib/voiciProtocol.js (chunk A); this module adds only the
// HTTP shapes and the keys this browser holds. Every function takes `deps` (fetch, now, session, profile) so the
// unit tests run it without a browser.
//
// Pages and messages never reach a model (§10.4): nothing here is shared with any AI code.

import { carriedShareCard, renderShareCard, shareCardStale } from "./voiciShareCard.js";
import { isAdminRootKey } from "./keyCustody.js";
import {
  b64Encode,
  b64Decode,
  canonicalJsonBytes,
  canonicalVoiciPageIndex,
  canonicalVoiciPieceUpload,
  checkVoiciDraft,
  checkVoiciMessage,
  checkVoiciPageIndex,
  checkVoiciReply,
  deriveMessagesStateKey,
  deriveVoiciDraftsKey,
  deriveVoiciInboxKey,
  deriveVoiciOwnerSignKey,
  emptyMessagesState,
  hex,
  hexToBytes,
  isVoiciJpeg,
  mergeMessagesState,
  mergeVoiciPage,
  openMessagesState,
  openVoiciBody,
  openVoiciBodyAny,
  checkVoiciReveal,
  signVoiciConvDeleteOwner,
  signVoiciAnonBlock,
  openVoiciDraft,
  parseVoiciChunkPiece,
  parseVoiciProfilePiece,
  sealMessagesState,
  sealVoiciBody,
  sealVoiciDraft,
  sha256Hex,
  signVoiciBlock,
  signVoiciMessageReport,
  signWebEnvelopeEd25519,
  parsePhoneLiveAnswer,
  voiciCardRole,
  voiciIsPhoneChunk,
  voiciPhoneChunksFor,
  VOICI_WEB_ORIGIN,
  VOICI_WEB_ORIGIN_GYM,
  PHONE_LIVE_PATH,
  PHONE_DELIVER_PATH,
  PHONE_ENVELOPE_CONTENT_TYPE,
  ed25519VerifyHex,
  ed25519PublicKey,
  ed25519SignHex,
  canonicalVoiciPageRemove,
} from "./voiciProtocol.js";
import { controlApex, controlHost, dataApex } from "./apex.js";
import { openVoiciMissedCall, sealVoiciRingHint, signVoiciCallAllow, signVoiciRing, voiciRingHintB64 } from "./voiciCalls.js";
import { deriveVoiciCallSettingsKey, openVoiciCallSettings, sealVoiciCallSettings } from "./voiciCallSettings.js";
import { accountReadFetch } from "./accountRead.js";
import { canonicalDirectoryRequest } from "./accountMetadata.js";
import { deviceGrantCanonicalBytes } from "./adminByGrant.js";
import { demoAccountKey, threadSeedSync } from "./sessionRoots.js";
import { getSession } from "./state.js";
import { getActiveProfile } from "./profiles.js";
import { canSignAdminOrders } from "./addServerGate.js";
import { isAdminByGrant } from "./adminByGrant.js";
import { serverTrust } from "./serverTrust.js";
import {
  adminRootPubHex,
  bytesToHex,
  deriveAccountDeviceSeedFromSeed,
  deriveIrkFromSeed,
  signWithAdminRoot,
  signWithIrk,
} from "../keystore.js";

/** Default profile of a page that was never published: the account name as the display name. */
export function defaultVoiciProfile(username) {
  return { v: 1, displayName: String(username).slice(0, 64), bio: "", avatar: null, theme: "classic", links: [] };
}

/**
 * What a page carries on its first publish (owner decision 2026-11-16, docs/voici-and-messages.md §5.4): messages on,
 * and calls on from people signed in with Flagship, never anonymous. A later publish keeps the owner's choices.
 */
export const VOICI_FIRST_PUBLISH = Object.freeze({ acceptsMessages: 1, acceptsCalls: true, callsFrom: "callback" });

/** The page a never-published account starts from: the default profile, messages on. */
export function newVoiciPageBase(username) {
  return { profile: defaultVoiciProfile(username), acceptsMessages: VOICI_FIRST_PUBLISH.acceptsMessages, chunks: [], issuedAt: 0 };
}

const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const randHex = (n) => hex(rand(n));

/** The origin a delegation names: voi.ci, or gym.voi.ci when this webapp talks to the gym apex. */
export function voiciWebOrigin(host = controlHost()) {
  return /^gym\./.test(host) ? VOICI_WEB_ORIGIN_GYM : VOICI_WEB_ORIGIN;
}

/** The public page address shown to the owner. */
export function voiciPageUrl(username, origin = voiciWebOrigin()) {
  return `${origin}/${username}`;
}

/** An error the views turn into a sentence: `code` is `.com`'s (or ours), `retryAfterSec` when given. */
export class VoiciError extends Error {
  constructor(code, extra = {}) {
    super(code);
    this.name = "VoiciError";
    this.code = code;
    Object.assign(this, extra);
  }
}

async function readError(r) {
  let body = null;
  try {
    body = await r.json();
  } catch {
    /* no body */
  }
  const code = typeof body?.code === "string" ? body.code : r.status === 404 ? "not-found" : r.status === 429 ? "rate-limited" : "failed";
  return new VoiciError(code, { status: r.status, body, retryAfterSec: typeof body?.retryAfterSec === "number" ? body.retryAfterSec : undefined });
}

function ctx(deps = {}) {
  return {
    fetch: deps.fetch ?? ((...a) => globalThis.fetch(...a)),
    readFetch: deps.readFetch ?? accountReadFetch,
    now: deps.now ?? Date.now,
    session: deps.session ?? getSession(),
    profile: deps.profile ?? getActiveProfile(),
    apex: deps.apex ?? controlApex(),
    deviceSeed: deps.deviceSeed ?? null,
  };
}

const usernameOf = (c) => String(c.session?.username ?? "").toLowerCase();
// P15: voi.ci's owner keys (inbox, owner signing, drafts, messages state) start from the thread-seed root.
const umkOf = (c) => {
  try {
    return { seed: threadSeedSync(c.session) };
  } catch (e) {
    if (e?.code === "needs-admin-device") throw e;
    throw new VoiciError("locked");
  }
};
/** A demo profile's pre-0.5 account key (its IRK and device key), until P33/P42 move these to the credential. */
const accountKeyOf = (c) => {
  const k = demoAccountKey(c.session);
  if (!k) throw new VoiciError("locked");
  return k;
};

// ── the account's keys ────────────────────────────────────────────────────

/** `.com`'s public keys for an account (`GET /api/username/<u>`): the sensitive key that signs its page. */
export async function fetchAccountKeys(username, deps = {}) {
  const c = ctx(deps);
  const r = await c.fetch(`${c.apex}/api/username/${encodeURIComponent(username)}`, { cache: "no-store" });
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  const admin = typeof body.adminRootPub === "string" && /^[0-9a-f]{64}$/i.test(body.adminRootPub) ? body.adminRootPub.toLowerCase() : null;
  const irk = String(body.irkPub ?? body.irkPubHex ?? "").toLowerCase();
  return admin ? { kind: "admin-root", pub: admin, adminRootPub: admin, irkPub: irk } : { kind: "irk", pub: irk, adminRootPub: null, irkPub: irk };
}

/** The key this device signs the page with, or null when it can't publish (a device without the admin root). */
export async function ownPageSigner(deps = {}) {
  const c = ctx(deps);
  const canPublish = deps.canPublish ?? canSignAdminOrders;
  if (!canPublish(c.session, c.profile)) return null;
  const seed = c.session?.adminRootSeed;
  if (isAdminRootKey(seed)) {
    return { kind: "admin-root", pub: await adminRootPubHex(seed), sign: async (bytes) => bytesToHex(await signWithAdminRoot(seed, bytes)) };
  }
  // Visitors check the page under the admin root itself, so an admin by grant does not publish it
  // (docs/account-key-rotation.md "Bare admin root only").
  if (isAdminByGrant(c.profile)) return null;
  const umk = accountKeyOf(c);
  const irk = await deriveIrkFromSeed(umk);
  return { kind: "irk", pub: bytesToHex(irk.publicKey), sign: async (bytes) => bytesToHex(await signWithIrk(umk, bytes)) };
}

/** The owner's inbox (X-Wing) and messages signing (Ed25519) keys for one page and epoch. */
export function ownerKeys(umk, pageId, inboxEpoch) {
  return { inbox: deriveVoiciInboxKey(umk, pageId, inboxEpoch), sign: deriveVoiciOwnerSignKey(umk, pageId, inboxEpoch) };
}

// ── the published page ────────────────────────────────────────────────────

/**
 * The page as published, checked: `{index, profile, acceptsMessages, chunks: [[post]], issuedAt, pieces: Map}` or null
 * when the account never published. The index must carry the account's sensitive key; every piece is checked
 * against its hash and size. `pieces` maps sha256 → bytes for the pieces read (profile, chunks, avatar).
 */
export async function loadPublishedPage(username, deps = {}) {
  const c = ctx(deps);
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}`, { cache: "no-store" });
  if (r.status === 404) return null;
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  return verifyPublishedIndex(username, body?.index, deps);
}

/** Checks a signed index against the account's key, then reads and checks its pieces. */
export async function verifyPublishedIndex(username, rawIndex, deps = {}) {
  const c = ctx(deps);
  const keys = deps.accountKeys ?? (await fetchAccountKeys(username, deps));
  const checked = checkVoiciPageIndex(rawIndex, { username, sensitiveKind: keys.kind, sensitivePub: keys.pub });
  if (!checked.ok) throw new VoiciError("page-unverified", { reason: checked.code });
  const index = checked.index;
  const pieces = new Map();
  const read = async (p) => {
    const bytes = await fetchPiece(username, p, c);
    pieces.set(p.sha256, bytes);
    return bytes;
  };
  const byRole = new Map(index.pieces.map((p) => [p.role, p]));
  const profile = parseVoiciProfilePiece(await read(byRole.get("profile")));
  if (!profile) throw new VoiciError("page-unverified", { reason: "bad-piece" });
  const chunks = [];
  // Phone-only chunks (§2.7a): read from `.com`'s cache when it has one; else carried unchanged into the next publish
  // (an empty placeholder here, its ref in `carried`). The webapp's origin can't reach the owner's phone.
  const carried = [];
  for (let i = 0; byRole.has(`chunk-${i}`); i++) {
    const ref = byRole.get(`chunk-${i}`);
    let bytes = null;
    try {
      bytes = await read(ref);
    } catch (e) {
      if (!voiciIsPhoneChunk(index, ref.role)) throw e;
    }
    if (!bytes) {
      carried.push(ref);
      chunks.push([]);
      continue;
    }
    const chunk = parseVoiciChunkPiece(bytes, i);
    if (!chunk) throw new VoiciError("page-unverified", { reason: "bad-piece" });
    chunks.push(chunk.posts);
  }
  if (byRole.has("avatar")) {
    try {
      await read(byRole.get("avatar"));
    } catch {
      /* the photo is shown when it can be read; the page stays usable without it */
    }
  }
  return { index, profile, acceptsMessages: index.acceptsMessages, chunks, issuedAt: index.issuedAt, pieces, carried };
}

/** F (spec §3): the apps read a piece from `.com` (`GET /api/voici/pages/<u>/pieces/<sha256>`), whose bytes equal
 *  `files.voi.ci`'s; the webapp's CSP reaches only the control apex. Checked against the index's hash and size. */
async function fetchPiece(username, piece, c) {
  if (!piece) throw new VoiciError("page-unverified", { reason: "missing-piece" });
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/pieces/${piece.sha256}`, { cache: "force-cache" });
  if (!r.ok) throw await readError(r);
  const bytes = new Uint8Array(await r.arrayBuffer());
  if (bytes.length !== piece.size || sha256Hex(bytes) !== piece.sha256) throw new VoiciError("page-unverified", { reason: "bad-piece" });
  return bytes;
}

/** Every post of a page model, newest first. */
export function postsNewestFirst(chunks) {
  return chunks.flat().sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : -1));
}

// ── publishing (admin devices, §5.1, §5.3) ────────────────────────────────

const json = (v) => canonicalJsonBytes(v);

/**
 * Builds the pieces and the signed index for `merged` on top of `published` (null for a first publish).
 * images: Map sha256 → bytes for any image not already on the page. Returns {index, uploads: [{role, sha256,
 * size, bytes, contentType}]} with only the pieces `published` doesn't list.
 */
/**
 * The "who can call" a picker shows and a publish writes. "signed-in" (anyone signed in with Flagship) is no longer
 * offered (owner, 2026-11-20): an index that still says it reads as "callback", and the next publish writes that.
 * `.com` and voi.ci keep accepting "signed-in" in indexes old apps publish.
 */
export function callsFromChoice(from) {
  if (from === "signed-in") return "callback";
  return ["accepted", "anyone", "callback"].includes(from) ? from : "accepted";
}

/** The calls fields a publish signs: an explicit change (`calls`), else those of the index it replaces. */
export function carriedCalls(published, calls) {
  if (calls) {
    if (!calls.acceptsCalls) return {};
    return { acceptsCalls: 1, callsFrom: calls.callsFrom };
  }
  const idx = published?.index;
  if (idx?.acceptsCalls !== 1) return {};
  return { acceptsCalls: 1, callsFrom: callsFromChoice(idx.callsFrom) };
}

/**
 * "Show in search engines" (owner decision 2026-11-17, docs/voici-and-messages.md §2.7): an explicit change
 * (`search`, a boolean), else the value of the index it replaces. Absent = hidden; a first publish is hidden.
 */
export function carriedSearch(published, search) {
  const on = typeof search === "boolean" ? search : published?.index?.showInSearch === 1;
  return on ? { showInSearch: 1 } : {};
}

export async function buildVoiciIndex({ username, published, merged, images, signer, umk, now, rotate = false, calls, search, shareCard }) {
  const pageId = published?.index.pageId ?? randHex(16);
  const prevEpoch = published?.index.inboxEpoch ?? 1;
  const inboxEpoch = rotate && published ? prevEpoch + 1 : prevEpoch;
  const keys = ownerKeys(umk, pageId, inboxEpoch);
  const listed = new Map((published?.index.pieces ?? []).map((p) => [p.sha256, p]));
  // Capped server copy (§2.7a): `.com` holds the newest VOICI_COM_MAX_CHUNKS chunks, the older ones are phone-only. A
  // changed phone-only chunk is still uploaded, so the owner's phone can fetch it before `.com`'s sweep drops it; a
  // chunk this device doesn't hold goes out as its listed ref, with the card images no held chunk names.
  const phoneChunks = voiciPhoneChunksFor(merged.chunks.length);
  const carried = new Map((published?.carried ?? []).map((r) => [r.role, r]));
  const pieces = [];
  const uploads = [];
  const add = (role, bytes, sha, size, contentType) => {
    pieces.push({ role, sha256: sha, size });
    if (!listed.has(sha) && bytes) uploads.push({ role, sha256: sha, size, bytes, contentType });
  };
  const addJson = (role, value) => {
    const bytes = json(value);
    add(role, bytes, sha256Hex(bytes), bytes.length, "application/json");
  };
  const addImage = (role, sha) => {
    const known = listed.get(sha);
    if (known) return add(role, null, sha, known.size, "image/jpeg");
    const bytes = images?.get(sha);
    if (!bytes || !isVoiciJpeg(bytes)) throw new VoiciError("missing-image");
    add(role, bytes, sha, bytes.length, "image/jpeg");
  };
  addJson("profile", merged.profile);
  if (merged.profile.avatar) addImage("avatar", merged.profile.avatar);
  const cards = new Set();
  merged.chunks.forEach((posts, i) => {
    const role = `chunk-${i}`;
    const keep = carried.get(role);
    if (keep && posts.length === 0) return add(role, null, keep.sha256, keep.size, "application/json");
    const bytes = json({ v: 1, chunk: i, posts });
    add(role, bytes, sha256Hex(bytes), bytes.length, "application/json");
    for (const p of posts) for (const l of p.links) if (l.card?.image) cards.add(l.card.image);
  });
  for (const sha of [...cards].sort()) addImage(voiciCardRole(sha), sha);
  // The card images of chunks this device carries without holding them: kept as listed.
  if (carried.size) {
    for (const p of published.index.pieces) if (p.role.startsWith("card-") && !cards.has(p.sha256)) add(p.role, null, p.sha256, p.size, "image/jpeg");
  }
  // The share card (§2.10): a freshly drawn one, else the listed one when the name, photo and theme are unchanged.
  const share = shareCard ?? carriedShareCard(published, merged);
  if (share) add("share", share.bytes, share.sha256, share.size, "image/jpeg");
  const body = {
    username,
    pageId,
    seq: (published?.index.seq ?? 0) + 1,
    issuedAt: now,
    acceptsMessages: merged.acceptsMessages ? 1 : 0,
    // Every publish carries the calls setting of the index it replaces (docs/voici-calls.md §6: v2 only while calls
    // are on), so an edit from this device never turns calls off.
    ...carriedCalls(published, calls),
    inboxEpoch,
    inboxPub: hex(keys.inbox.publicKey),
    ownerSignPub: hex(keys.sign.publicKey),
    pieces: sortPieces(pieces),
    signerKind: signer.kind,
    signerPub: signer.pub,
    // Like calls, every publish keeps the search setting of the index it replaces.
    ...carriedSearch(published, search),
    ...(phoneChunks > 0 ? { phoneChunks } : {}),
  };
  const signature = await signer.sign(canonicalVoiciPageIndex(body));
  const stillCarried = [...carried.values()].filter((r) => pieces.some((p) => p.role === r.role && p.sha256 === r.sha256));
  return { index: { kind: "VoiciPage", version: body.acceptsCalls !== undefined ? 2 : 1, ...body, signature }, uploads, carried: stillCarried };
}

function sortPieces(pieces) {
  const key = (p) => `${p.role}:${p.sha256}:${p.size}`;
  return [...pieces].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

/** The piece-upload signature rides in headers (the iOS client's wire, spec §3 "D:"): `x-flagship-page-id`,
 *  `-sha256`, `-size`, `-issued-at`, `-signer-pub`, `-signature`; the body is the piece's bytes. */
async function uploadPiece(username, pageId, piece, signer, c) {
  const issuedAt = c.now();
  const signature = await signer.sign(canonicalVoiciPieceUpload({ username, pageId, sha256: piece.sha256, size: piece.size, issuedAt }));
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/pieces`, {
    method: "POST",
    headers: {
      "content-type": "application/octet-stream",
      "x-flagship-page-id": pageId,
      "x-flagship-sha256": piece.sha256,
      "x-flagship-size": String(piece.size),
      "x-flagship-issued-at": String(issuedAt),
      "x-flagship-signer-pub": signer.pub,
      "x-flagship-signature": signature,
    },
    body: piece.bytes,
  });
  if (!r.ok) throw await readError(r);
}

/**
 * A new share card when the page needs one (§2.10), or null to carry the listed one. Never blocks a publish: when the
 * card can't be drawn (no canvas, a decode failure) the page goes up without a new one. `deps.renderShareCard` is a
 * seam for tests.
 */
async function drawnShareCard(published, merged, username, images, deps) {
  if (!shareCardStale(published, merged)) return null;
  try {
    const render = deps.renderShareCard ?? renderShareCard;
    const bytes = await render({ profile: merged.profile, username, avatar: merged.profile.avatar ? images.get(merged.profile.avatar) : null });
    return bytes ? { sha256: sha256Hex(bytes), size: bytes.length, bytes } : null;
  } catch {
    return null;
  }
}

/**
 * A brand-new page's first post (docs/social-tabs.md): an ordinary post-add, plain text with no link, dated just
 * before the page's other new posts so it stays the first.
 */
export function firstPostOp(text, ops = [], { deviceId, now = Date.now() } = {}) {
  const added = ops.filter((o) => o.op === "post-add" && Number.isSafeInteger(o.post?.createdAt)).map((o) => o.post.createdAt);
  const at = Math.min(now, (added.length ? Math.min(...added) : now + 1) - 1);
  return makeDraftOp("post-add", { post: { id: randHex(16), createdAt: at, editedAt: null, text, links: [] } }, { deviceId, now: at });
}

/**
 * Publishes `ops` (draft ops: this device's and other devices') on top of the current page. On a seq conflict it
 * reads the newer page, merges again and retries, at most 3 times (§5.3). Returns the new published model.
 * `firstPost`: the text a page that was never published (nor removed) starts with; never added to a page that exists.
 */
export async function publishVoiciPage({ ops = [], images = new Map(), rotate = false, calls, search, firstPost }, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const umk = umkOf(c);
  const signer = deps.signer ?? (await ownPageSigner(deps));
  if (!signer) throw new VoiciError("not-admin");
  let published = deps.published !== undefined ? deps.published : await loadPublishedPage(username, deps);
  // A page the owner removed: its content lives on this device (removedSnapshotBase) and the pieces are gone from
  // `.com`, so every piece is uploaded again under the same pageId, one step up the seq ladder.
  if (!published && deps.removed) published = deps.removed;
  for (let attempt = 0; attempt < 3; attempt++) {
    const base = published ?? newVoiciPageBase(username);
    const first = !published && firstPost ? [firstPostOp(firstPost, ops, { deviceId: deps.deviceId, now: c.now() })] : [];
    const merged = mergeVoiciPage(base, [...first, ...ops]);
    const allImages = new Map([...(published?.pieces ?? new Map()), ...images]);
    // A first publish turns calls on (callers who let the owner call them back); any other carries the index it replaces.
    const callsNow = calls ?? (published ? undefined : { acceptsCalls: VOICI_FIRST_PUBLISH.acceptsCalls, callsFrom: VOICI_FIRST_PUBLISH.callsFrom });
    const shareCard = await drawnShareCard(published, merged, username, allImages, deps);
    const { index, uploads, carried } = await buildVoiciIndex({ username, published, merged, images: allImages, signer, umk, now: c.now(), rotate, calls: callsNow, search, shareCard });
    for (const u of uploads) await uploadPiece(username, index.pageId, u, signer, c);
    const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/publish`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ index }),
    });
    if (r.ok) {
      const pieces = new Map(allImages);
      for (const u of uploads) pieces.set(u.sha256, u.bytes);
      return { index, profile: merged.profile, acceptsMessages: index.acceptsMessages, chunks: merged.chunks, issuedAt: index.issuedAt, pieces, carried };
    }
    const err = await readError(r);
    if (err.code !== "seq-conflict") throw err;
    if (err.body?.removed === true) published = removedLadderBase(err.body, base);
    else published = err.body?.index ? await verifyPublishedIndex(username, err.body.index, deps) : await loadPublishedPage(username, deps);
  }
  throw new VoiciError("publish-conflict");
}

/**
 * A publish base for a removed page: `content` (this device's copy, else the default profile) under the ladder `.com`
 * answered with (its stored pageId and seq, the stored index's inbox epoch) and no listed pieces, so all are uploaded.
 */
export function removedLadderBase(body, content) {
  const epoch = Number.isSafeInteger(body?.index?.inboxEpoch) ? body.index.inboxEpoch : content?.index?.inboxEpoch ?? 1;
  return {
    profile: content.profile,
    acceptsMessages: content.acceptsMessages,
    chunks: content.chunks,
    issuedAt: content.issuedAt ?? 0,
    pieces: content.pieces ?? new Map(),
    index: { pageId: body.pageId, seq: body.seq, inboxEpoch: epoch, pieces: [] },
  };
}

/**
 * The owner takes the page off voi.ci (§3.3): a removal one step up the seq ladder, signed by the sensitive key. A
 * seq conflict (another admin device published meanwhile) retries on the stored seq; a page that is already gone
 * answers `{removed: true}` without a new removal. Returns `{pageId, seq}` of the page as `.com` now holds it.
 */
export async function removeVoiciPage({ published }, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const signer = deps.signer ?? (await ownPageSigner(deps));
  if (!signer) throw new VoiciError("not-admin");
  if (!published?.index) throw new VoiciError("not-found");
  const pageId = published.index.pageId;
  let seq = published.index.seq;
  for (let attempt = 0; attempt < 3; attempt++) {
    const body = { username, pageId, seq: seq + 1, issuedAt: c.now() };
    const signature = await signer.sign(canonicalVoiciPageRemove(body));
    const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/remove`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "VoiciPageRemove", version: 1, ...body, signerKind: signer.kind, signerPub: signer.pub, signature }),
    });
    if (r.ok) {
      const ok = await r.json();
      return { pageId: ok.pageId ?? pageId, seq: ok.seq ?? body.seq };
    }
    const err = await readError(r);
    if (err.code === "not-found") return { pageId, seq: null, already: true };
    if (err.code !== "seq-conflict" || !Number.isSafeInteger(err.body?.seq)) throw err;
    if (err.body.removed === true) return { pageId, seq: err.body.seq, already: true };
    seq = err.body.seq;
  }
  throw new VoiciError("publish-conflict");
}

// ── draft ops (§5.2) ──────────────────────────────────────────────────────

/** A new draft op from this device. `field` is the op's payload ({post}, {postId}, {profile}, {accepts}). */
export function makeDraftOp(op, field, { deviceId, now = Date.now(), images } = {}) {
  const out = { v: 1, opId: randHex(16), op, at: now, deviceId: deviceId || "webapp", ...field };
  if (images?.length) out.images = images.map((bytes) => ({ sha256: sha256Hex(bytes), data: b64Encode(bytes) }));
  return out;
}

/** The images a list of ops carries, sha256 → bytes. */
export function opImages(ops) {
  const m = new Map();
  for (const o of ops) for (const im of o.images ?? []) m.set(im.sha256, b64Decode(im.data));
  return m;
}

/** This device's own grant (from `GET /api/users/<u>/device-grants`, read token), for a draft's `cred`. */
async function ownDeviceGrant(c, username, devicePub) {
  const r = await c.readFetch(`${c.apex}/api/users/${encodeURIComponent(username)}/device-grants`, { cache: "no-store" }, { username });
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  const list = Array.isArray(body) ? body : body.grants ?? body.deviceGrants ?? [];
  for (const g of list) {
    const grant = g.grant ?? g;
    const sig = g.grantSignature ?? g.signatureHex ?? grant.signatureHex;
    if (String(grant.devicePubHex ?? "").toLowerCase() === devicePub && typeof sig === "string") {
      const clean = { ...grant };
      delete clean.signatureHex;
      delete clean.signerRoot;
      return { grant: clean, grantSignature: sig.toLowerCase() };
    }
  }
  throw new VoiciError("no-device-grant");
}

async function deviceSeed(c) {
  if (c.deviceSeed instanceof Uint8Array) return c.deviceSeed;
  const p = c.profile;
  if (!/^[0-9a-f]{32}$/.test(p?.deviceId ?? "")) throw new VoiciError("no-device-key");
  return deriveAccountDeviceSeedFromSeed(accountKeyOf(c), p.accountId, p.deviceId);
}

/**
 * Hands one op to the admin device: sealed under the drafts key, signed by this device's account key, delivered
 * straight to the admin phone when it holds its bare name, and always deposited in the `.com` drafts lane so every
 * device of the account shows it grayed (F: the lane is written even after a direct delivery; the admin device's
 * consume clears both).
 */
export async function sendDraftOp(op, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const seed = await deviceSeed(c);
  const devicePub = hex(ed25519PublicKey(seed));
  const cred = deps.grant ?? (await ownDeviceGrant(c, username, devicePub));
  const body = sealVoiciDraft(deriveVoiciDraftsKey(umkOf(c)), username, op);
  const seqKey = `flagship.voici.draftSeq.${username}.${devicePub}`;
  let seq = 1;
  try {
    seq = (Number(localStorage.getItem(seqKey)) || 0) + 1;
    localStorage.setItem(seqKey, String(seq));
  } catch {
    seq = Math.max(1, Math.floor(c.now() / 1000));
  }
  const envelope = signWebEnvelopeEd25519(
    { v: 1, kind: "voici-draft", audience: username, conv: "", from: devicePub, msgId: op.opId, seq, sentAt: c.now(), bodyB64: b64Encode(body), cred },
    seed,
  );
  const direct = await deliverDirect(username, envelope, c).catch(() => false);
  const r = await c.fetch(`${c.apex}/api/accounts/${encodeURIComponent(username)}/voici-drafts`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(await deviceHeaders(c, "POST", `/api/accounts/${username}/voici-drafts`)) },
    body: JSON.stringify({ envelope }),
  });
  if (!r.ok) throw await readError(r);
  return { envelope, direct };
}

/** The phone endpoint's live ping (2 s), then one deliver; true when it answered with an ack. */
async function deliverDirect(username, envelope, c) {
  const base = `https://${username}.${dataApex()}`;
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 2000);
  let live;
  try {
    const r = await c.fetch(`${base}${PHONE_LIVE_PATH}`, { signal: ac.signal, cache: "no-store" });
    live = r.ok ? parsePhoneLiveAnswer(await r.json()) : null;
  } finally {
    clearTimeout(t);
  }
  if (!live || live.account !== username) return false;
  const r = await c.fetch(`${base}${PHONE_DELIVER_PATH}`, { method: "POST", headers: { "content-type": PHONE_ENVELOPE_CONTENT_TYPE }, body: JSON.stringify(envelope) });
  if (!r.ok) return false;
  const ack = await r.json().catch(() => null);
  return !!(ack?.ack ?? ack)?.signature;
}

/** The account-directory request headers (as `/profile`) for `method` and `path` under `/api/accounts/`. */
export async function deviceHeaders(c, method, path) {
  const p = c.profile;
  const seed = await deviceSeed(c);
  const request = {
    accountId: String(p.accountId),
    deviceId: p.deviceId,
    signerPubHex: hex(ed25519PublicKey(seed)),
    method,
    path,
    requestId: randHex(16),
    issuedAt: c.now(),
  };
  return {
    "x-flagship-device-id": p.deviceId,
    "x-flagship-device-pub": request.signerPubHex,
    "x-flagship-request-id": request.requestId,
    "x-flagship-issued-at": String(request.issuedAt),
    "x-flagship-signature": ed25519SignHex(canonicalDirectoryRequest(request), seed),
  };
}

/**
 * Every pending draft op in the `.com` lane, opened and checked: `[{op, envelope}]`. Each envelope must be signed by
 * a device whose grant verifies under the account's admin root (or its account key, which signs member grants).
 */
export async function loadDraftOps(deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const r = await c.readFetch(`${c.apex}/api/accounts/${encodeURIComponent(username)}/voici-drafts`, { cache: "no-store" }, { username });
  if (r.status === 404) return [];
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  const list = Array.isArray(body) ? body : body.drafts ?? body.ops ?? [];
  const keys = deps.accountKeys ?? (await fetchAccountKeys(username, deps));
  const signers = [keys.adminRootPub, keys.irkPub].filter((k) => /^[0-9a-f]{64}$/.test(k ?? ""));
  const draftsKey = deriveVoiciDraftsKey(umkOf(c));
  const out = [];
  for (const item of list) {
    const raw = item?.envelope ?? item;
    const checked = checkVoiciDraft(raw, {
      username,
      checkGrant: (grant, sig, devicePub) => {
        if (String(grant?.devicePubHex ?? "").toLowerCase() !== devicePub || String(grant?.username ?? "").toLowerCase() !== username) return false;
        let bytes;
        try {
          bytes = deviceGrantCanonicalBytes(grant);
        } catch {
          return false;
        }
        return signers.some((pub) => ed25519VerifyHex(sig, bytes, pub));
      },
    });
    if (!checked.ok) continue;
    const op = openVoiciDraft(draftsKey, username, checked.envelope.msgId, b64Decode(checked.envelope.bodyB64));
    if (op) out.push({ op, envelope: checked.envelope });
  }
  return out;
}

export const TAG_VOICI_DRAFTS_CONSUME = "flagship/voici-drafts-consume/v1";

/** `flagship/voici-drafts-consume/v1|<u>|<opIds sorted, joined ,>|<issuedAt>` (the iOS and Android wire). */
export function canonicalDraftsConsume(username, opIds, issuedAt) {
  const ids = [...opIds].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return new TextEncoder().encode([TAG_VOICI_DRAFTS_CONSUME, String(username).toLowerCase(), ids.join(","), String(issuedAt)].join("|"));
}

/** Deletes the drafts an admin device just published; signed by the sensitive key. Body `{opIds, issuedAt, signerPub, signature}`. */
export async function consumeDraftOps(opIds, deps = {}) {
  if (!opIds.length) return;
  const c = ctx(deps);
  const username = usernameOf(c);
  const signer = deps.signer ?? (await ownPageSigner(deps));
  if (!signer) throw new VoiciError("not-admin");
  const issuedAt = c.now();
  const signature = await signer.sign(canonicalDraftsConsume(username, opIds, issuedAt));
  const r = await c.fetch(`${c.apex}/api/accounts/${encodeURIComponent(username)}/voici-drafts/consume`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ opIds, issuedAt, signerPub: signer.pub, signature }),
  });
  if (!r.ok) throw await readError(r);
}

// ── the Messages state blob (§10.1) ───────────────────────────────────────

/** `{state, version}`: the account's sealed state, opened (an empty one at version 0 when there is none). */
export async function loadMessagesState(deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const r = await c.readFetch(`${c.apex}/api/accounts/${encodeURIComponent(username)}/messages-state`, { cache: "no-store" }, { username });
  if (r.status === 404) return { state: emptyMessagesState(), version: 0 };
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  const blob = body?.state === undefined ? body : body.state;
  if (!blob) return { state: emptyMessagesState(), version: 0 };
  const state = openMessagesState(deriveMessagesStateKey(umkOf(c)), username, blob);
  if (!state) throw new VoiciError("state-unreadable");
  return { state, version: blob.version };
}

/**
 * Applies `change(state)` (returns the new state) and writes it with `version = stored + 1`; on a conflict it
 * merges with the stored state and retries (at most 3 times). Returns `{state, version}`.
 */
export async function updateMessagesState(change, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const key = deriveMessagesStateKey(umkOf(c));
  let cur = deps.current ?? (await loadMessagesState(deps));
  for (let attempt = 0; attempt < 3; attempt++) {
    const next = change(structuredClone(cur.state));
    const version = cur.version + 1;
    const blob = sealMessagesState(key, username, version, next);
    const path = `/api/accounts/${username}/messages-state`;
    const r = await c.fetch(`${c.apex}${path}`, {
      method: "PUT",
      headers: { "content-type": "application/json", ...(await deviceHeaders(c, "PUT", path)) },
      body: JSON.stringify(blob),
    });
    if (r.ok) return { state: next, version };
    const err = await readError(r);
    if (r.status !== 409) throw err;
    const storedBlob = err.body?.state ?? err.body?.stored ?? null;
    const stored = storedBlob ? openMessagesState(key, username, storedBlob) : null;
    // Merge what this device knew with what was stored, then apply the change once more on top.
    cur = stored ? { state: mergeMessagesState(cur.state, stored), version: storedBlob.version } : await loadMessagesState(deps);
  }
  throw new VoiciError("state-conflict");
}

// ── the inbox (§7, §8.3, §12.1) ───────────────────────────────────────────

/** The CA keys `.com`'s blessing authorizes (attestations are checked against them); empty until one is verified. */
export function caKeysNow(trust = serverTrust) {
  const v = trust.verdict;
  return v?.trusted && typeof v.caPubkey === "string" ? [v.caPubkey] : [];
}

/**
 * Reads the inbox and opens every message to this page: `{conversations, blocks, revoked, cursor}`. A conversation
 * is `{conv, pseudonymPub, threadPub, messages:[{msgId, seq, sentAt, mine, text, envelope, fetchedAt, direct}]}`
 * sorted by (sentAt, msgId). Anything that fails a check (§12.1) is dropped without logging its content. History is
 * checked for signatures only (A §7.3), so the attestation and the delegation are taken as of the message's sentAt.
 */
export async function loadInbox(page, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const r = await c.readFetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/inbox?since=${encodeURIComponent(deps.since ?? "")}`, { cache: "no-store" }, { username });
  if (r.status === 404) return { conversations: [], blocks: [], revoked: [], cursor: "" };
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  return openInbox(page, body, { umk: umkOf(c), caKeys: deps.caKeys ?? caKeysNow(), origin: deps.origin ?? voiciWebOrigin() });
}

/** Pure part of {@link loadInbox}: verify and open an inbox answer. */
export function openInbox(page, body, { umk, caKeys, origin }) {
  const pageId = page.index.pageId;
  const blocks = new Set((Array.isArray(body?.blocks) ? body.blocks : []).filter((x) => typeof x === "string"));
  const revoked = new Set((Array.isArray(body?.revoked) ? body.revoked : []).filter((x) => typeof x === "string"));
  const epochs = new Map();
  const keysFor = (epoch) => {
    if (!epochs.has(epoch)) epochs.set(epoch, ownerKeys(umk, pageId, epoch));
    return epochs.get(epoch);
  };
  // Keys derive from the UMK and the epoch, so an inbox rotation keeps the older messages readable here.
  const allKeys = [];
  for (let e = page.index.inboxEpoch; e >= 1; e--) allKeys.push(keysFor(e));
  const signPubs = new Set(allKeys.map((k) => hex(k.sign.publicKey)));
  const open = (env) => {
    for (const k of allKeys) {
      const o = openVoiciBodyAny(b64Decode(env.bodyB64), { conv: env.conv, msgId: env.msgId }, k.inbox.seed);
      if (o.ok || o.code !== "no-wrap") return o;
    }
    return { ok: false, code: "no-wrap" };
  };
  const convs = new Map();
  const conv = (id) => {
    if (!convs.has(id)) convs.set(id, { conv: id, pseudonymPub: null, threadPub: null, messages: [], controlSeqs: [], control: null, ringBack: false });
    return convs.get(id);
  };
  const seen = new Set();
  const items = Array.isArray(body?.items) ? body.items : Array.isArray(body?.messages) ? body.messages : [];
  for (const item of items) {
    const raw = item?.envelope ?? item;
    const meta = { fetchedAt: typeof item?.fetchedAt === "number" ? item.fetchedAt : null, direct: item?.direct === true };
    if (raw?.kind === "voici-message") {
      const at = typeof raw.sentAt === "number" ? raw.sentAt : 0;
      const m = checkVoiciMessage(raw, { pageId, acceptsMessages: true, origin, caKeys, now: at, revoked });
      if (!m.ok) continue;
      const env = m.envelope;
      if (seen.has(`${env.conv}|${env.msgId}`)) continue;
      const opened = open(env);
      if (!opened.ok) continue;
      seen.add(`${env.conv}|${env.msgId}`);
      const cv = conv(env.conv);
      cv.pseudonymPub = env.from;
      if (typeof item?.ringBack === "boolean") cv.ringBack = item.ringBack;
      if (opened.control) {
        // A reveal or an unreveal (docs/voici-calls.md, "Reveal who I am"): the newest wins; it is checked against
        // the caller's page key before anything shows (checkConversationReveal).
        cv.controlSeqs.push(env.seq);
        if (!cv.control || opened.control.issuedAt >= cv.control.issuedAt) cv.control = opened.control;
        continue;
      }
      if (!cv.threadAt || m.cred.threadStmt.issuedAt >= cv.threadAt) {
        cv.threadPub = m.cred.threadStmt.threadPub;
        cv.threadAt = m.cred.threadStmt.issuedAt;
      }
      cv.messages.push({ msgId: env.msgId, seq: env.seq, sentAt: env.sentAt, mine: false, text: opened.plaintext.text, envelope: env, ...meta });
    } else if (raw?.kind === "voici-reply") {
      const from = typeof raw.from === "string" && signPubs.has(raw.from) ? raw.from : "";
      const m = checkVoiciReply(raw, { pageId, ownerSignPub: from });
      if (!m.ok) continue;
      const env = m.envelope;
      if (seen.has(`${env.conv}|${env.msgId}`)) continue;
      const opened = open(env);
      if (!opened.ok) continue;
      seen.add(`${env.conv}|${env.msgId}`);
      if (!opened.plaintext) continue;
      conv(env.conv).messages.push({ msgId: env.msgId, seq: env.seq, sentAt: env.sentAt, mine: true, text: opened.plaintext.text, envelope: env, ...meta });
    }
  }
  const conversations = [];
  for (const cv of convs.values()) {
    if (!cv.pseudonymPub) continue;
    cv.messages.sort((a, b) => a.sentAt - b.sentAt || (a.msgId < b.msgId ? -1 : 1));
    // A gap in a sender's seq shows "Some messages haven't arrived yet" until it fills (§7.3).
    const theirs = [...cv.messages.filter((m) => !m.mine).map((m) => m.seq), ...cv.controlSeqs].sort((a, b) => a - b);
    delete cv.controlSeqs;
    cv.gap = theirs.some((s, i) => s !== i + 1);
    delete cv.threadAt;
    conversations.push(cv);
  }
  conversations.sort((a, b) => lastAt(b) - lastAt(a));
  const anonBlocks = (Array.isArray(body?.anonBlocks) ? body.anonBlocks : []).filter((x) => typeof x === "string" && /^[0-9a-f]{32}$/.test(x));
  return { conversations, blocks: [...blocks], revoked: [...revoked], anonBlocks, cursor: typeof body?.cursor === "string" ? body.cursor : "" };
}

const lastAt = (cv) => cv.messages[cv.messages.length - 1]?.sentAt ?? 0;

/** A conversation is a request until the owner replied or tapped Accept (§11.1). */
export function isRequest(cv, state) {
  return !cv.messages.some((m) => m.mine) && !state.accepted.includes(cv.conv);
}

/** Unread: the newest message from the visitor is after the read mark. */
export function isUnread(cv, state) {
  const theirs = cv.messages.filter((m) => !m.mine);
  const last = theirs[theirs.length - 1];
  if (!last) return false;
  const mark = state.readUpTo[cv.conv];
  if (!mark) return true;
  const i = cv.messages.findIndex((m) => m.msgId === mark);
  return i < 0 || cv.messages.indexOf(last) > i;
}

/** Signs and posts a reply to one conversation (§7.4). Returns the envelope. */
export async function sendReply(page, cv, text, deps = {}) {
  const c = ctx(deps);
  const umk = umkOf(c);
  const keys = ownerKeys(umk, page.index.pageId, page.index.inboxEpoch);
  if (!cv.threadPub) throw new VoiciError("no-thread-key");
  const msgId = randHex(16);
  const sentAt = c.now();
  const ownerSignPub = hex(keys.sign.publicKey);
  const mine = cv.messages.filter((m) => m.mine && m.envelope.from === ownerSignPub);
  const seq = mine.reduce((n, m) => Math.max(n, m.seq), 0) + 1;
  const body = sealVoiciBody({
    conv: cv.conv,
    msgId,
    sentAt,
    fromPub: ownerSignPub,
    recipients: [hexToBytes(cv.threadPub), keys.inbox.publicKey],
    plaintext: { v: 1, text, replyTo: null },
  });
  const envelope = signWebEnvelopeEd25519(
    { v: 1, kind: "voici-reply", audience: page.index.pageId, conv: cv.conv, from: ownerSignPub, msgId, seq, sentAt, bodyB64: b64Encode(body), cred: { pageSeq: page.index.seq } },
    keys.sign.seed,
  );
  const r = await c.fetch(`${c.apex}/api/voici/web/send`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ envelope, direct: false }) });
  if (!r.ok) throw await readError(r);
  return envelope;
}

/** The signed `.com` filter for one pseudonym (§9.1). */
export async function postBlock(page, pseudonymPub, op, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const block = { pageId: page.index.pageId, pseudonymPub, op, issuedAt: c.now() };
  const signature = signVoiciBlock(block, keys.sign.seed);
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(usernameOf(c))}/block`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ block, signature }),
  });
  if (!r.ok) throw await readError(r);
}

/**
 * Reports one message (§9.2). The webapp never attaches the text: sealing it to Flagship's abuse key is not in
 * client code (F), so `attached` is always null here.
 */
export async function postMessageReport(page, envelope, reason, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const report = { kind: "message", pageId: page.index.pageId, envelope, reason, attached: null, issuedAt: c.now() };
  const signature = signVoiciMessageReport(report, keys.sign.seed);
  const r = await c.fetch(`${c.apex}/api/voici/reports`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ report, signature }),
  });
  if (!r.ok) throw await readError(r);
}

/**
 * The page's missed calls since a cursor (docs/voici-calls.md §6), each opened under the inbox keys of every epoch
 * and checked: `{calls:[{id, callId, conv, pseudonymPub, reason, ringingAt, endedAt, video}], cursor}`. Anything
 * that fails to open or check is dropped.
 */
export async function loadMissedCalls(page, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const r = await c.readFetch(`${c.apex}/api/voici/pages/${encodeURIComponent(username)}/calls?since=${encodeURIComponent(deps.since ?? "")}`, { cache: "no-store" }, { username });
  if (r.status === 404) return { calls: [], cursor: "" };
  if (!r.ok) throw await readError(r);
  return openMissedCalls(page, await r.json(), { umk: umkOf(c), caKeys: deps.caKeys ?? caKeysNow(), origin: deps.origin ?? voiciWebOrigin() });
}

/** Pure part of {@link loadMissedCalls}. */
export function openMissedCalls(page, body, { umk, caKeys, origin }) {
  const pageId = page.index.pageId;
  const seeds = [];
  for (let e = page.index.inboxEpoch; e >= 1; e--) seeds.push(ownerKeys(umk, pageId, e).inbox.seed);
  const calls = [];
  for (const item of Array.isArray(body?.items) ? body.items : []) {
    if (typeof item?.callId !== "string" || typeof item?.sealed !== "string") continue;
    let sealed;
    try {
      sealed = b64Decode(item.sealed);
    } catch {
      continue;
    }
    if (!sealed) continue;
    for (const seed of seeds) {
      const m = openVoiciMissedCall(seed, item.callId, sealed, { pageId, origin, caKeys });
      if (!m) continue;
      calls.push({ id: item.id, callId: item.callId, conv: m.request.conv, pseudonymPub: m.request.from ?? null, anonymous: m.request.kind === "voici-call-request-anon", reason: m.reason, ringingAt: m.ringingAt, endedAt: m.endedAt, video: m.request.media === "audio,video" });
      break;
    }
  }
  calls.sort((a, b) => a.ringingAt - b.ringingAt);
  return { calls, cursor: typeof body?.cursor === "string" ? body.cursor : "" };
}

/** The owner's "may call" / "may not call" for one conversation (flagship/voici-call-allow/v1, §6). */
export async function postCallAllow(page, conv, op, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const allow = { pageId: page.index.pageId, conv, op, issuedAt: c.now() };
  const signature = signVoiciCallAllow(allow, keys.sign.seed);
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(usernameOf(c))}/call-allow`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ allow, signature }),
  });
  if (!r.ok) throw await readError(r);
}

// ── reveal, delete, anonymous blocks (docs/voici-calls.md, 2026-11-16) ────────

/**
 * The caller's reveal, checked: the page key `.com` serves for the revealed username must have signed it. Answers
 * {displayName, username} for the pill, or null (no reveal, an unreveal, or anything that fails: nothing shows).
 */
export async function checkConversationReveal(cv, deps = {}) {
  const r = cv?.control;
  if (!r || r.kind !== "voici-reveal") return null;
  try {
    const c = ctx(deps);
    const res = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(r.username)}`, { cache: "no-store" });
    if (!res.ok) return null;
    const keys = deps.accountKeys ?? (await fetchAccountKeys(r.username, deps));
    const idx = checkVoiciPageIndex((await res.json())?.index, { username: r.username, sensitiveKind: keys.kind, sensitivePub: keys.pub });
    if (!idx.ok) return null;
    const ok = checkVoiciReveal(r, { conv: cv.conv, pageSignPub: idx.index.ownerSignPub });
    return ok.ok ? { displayName: ok.reveal.displayName, username: ok.reveal.username } : null;
  } catch {
    return null;
  }
}

/** Delete = forget: the owner's signed delete; `.com` drops the conversation's rows at once. */
export async function postConversationDelete(page, conv, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const body = signVoiciConvDeleteOwner({ pageId: page.index.pageId, conv, issuedAt: c.now() }, keys.sign.seed);
  const r = await c.fetch(`${c.apex}/api/voici/web/conv-delete`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) throw await readError(r);
}

/** Blocks (or unblocks) an anonymous caller's conversation (flagship/voici-anon-block/v1). */
export async function postAnonBlock(page, conv, op, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const block = { pageId: page.index.pageId, conv, op, issuedAt: c.now() };
  const signature = signVoiciAnonBlock(block, keys.sign.seed);
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(usernameOf(c))}/anon-block`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ block, signature }) });
  if (!r.ok) throw await readError(r);
}

/**
 * Rings a caller back (docs/voici-calls.md): only for a conversation whose caller allowed it (`cv.ringBack`). The
 * hint is sealed to the caller's thread key, so only the caller's own app or tab learns which page is calling; the
 * caller dials out to this page and the owner's phones ring as for any call. Answers {pushed}.
 */
export async function postRing(page, cv, media = "audio", deps = {}) {
  if (!cv.threadPub) throw new VoiciError("no-thread-key");
  const c = ctx(deps);
  const keys = ownerKeys(umkOf(c), page.index.pageId, page.index.inboxEpoch);
  const issuedAt = c.now();
  const ringId = randHex(16);
  const hint = voiciRingHintB64(sealVoiciRingHint(hexToBytes(cv.threadPub), { pageId: page.index.pageId, username: usernameOf(c), conv: cv.conv, ringId, media, issuedAt }));
  const ring = { pageId: page.index.pageId, conv: cv.conv, ringId, hint, media, issuedAt };
  // The address names only the ring; `.com` finds the account from the page the signed ring names (privacy §2.12).
  const r = await c.fetch(`${c.apex}/api/voici/rings/${ringId}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ ring, signature: signVoiciRing(ring, keys.sign.seed) }),
  });
  if (!r.ok) throw await readError(r);
  return r.json();
}

// ── the owner's call hours: sealed, synced between the owner's devices, never on the page (option c) ──

/** {settings, version}: the account's call settings ({hours: null} when none were saved). */
export async function loadCallSettings(deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const r = await c.readFetch(`${c.apex}/api/accounts/${encodeURIComponent(username)}/voici-call-settings`, { cache: "no-store" }, { username });
  if (r.status === 404) return { settings: { v: 1, hours: null, updatedAt: 0 }, version: 0 };
  if (!r.ok) throw await readError(r);
  const blob = await r.json();
  const settings = openVoiciCallSettings(deriveVoiciCallSettingsKey(umkOf(c)), username, blob);
  if (!settings) throw new VoiciError("state-unreadable");
  return { settings, version: blob.version };
}

/** Saves the hours (null: calls ring any time); a version conflict retries on the stored version. */
export async function saveCallHours(hours, deps = {}) {
  const c = ctx(deps);
  const username = usernameOf(c);
  const key = deriveVoiciCallSettingsKey(umkOf(c));
  let cur = deps.current ?? (await loadCallSettings(deps));
  for (let attempt = 0; attempt < 3; attempt++) {
    const next = { v: 1, hours, updatedAt: Math.max(c.now(), cur.settings.updatedAt + 1) };
    const version = cur.version + 1;
    const path = `/api/accounts/${username}/voici-call-settings`;
    const r = await c.fetch(`${c.apex}${path}`, {
      method: "PUT",
      headers: { "content-type": "application/json", ...(await deviceHeaders(c, "PUT", path)) },
      body: JSON.stringify(sealVoiciCallSettings(key, username, version, next)),
    });
    if (r.ok) return { settings: next, version };
    const err = await readError(r);
    if (r.status !== 409) throw err;
    const stored = err.body?.settings ?? null;
    const opened = stored ? openVoiciCallSettings(key, username, stored) : null;
    cur = opened ? { settings: opened, version: stored.version } : await loadCallSettings(deps);
  }
  throw new VoiciError("state-conflict");
}

// ── after a rename (docs/naming-recovery-and-name-change.md §5) ────────────

/**
 * The renaming device, once `.com` moved the account to `newName` (the session already holds it): the page's index,
 * still signed for `oldName`, is signed again for the new name one seq up (same pageId, keys and pieces; the share
 * card, which shows the old name, is left out until the next edit), and the sealed Messages state and call hours are
 * sealed again for the new name. Each step is skipped when already done (a resume), and never throws: returns what
 * was done, `{page, state, calls}`.
 */
export async function carryVoiciToNewName({ oldName, newName }, deps = {}) {
  const c = ctx(deps);
  const o = String(oldName).toLowerCase();
  const n = String(newName).toLowerCase();
  const out = { page: false, state: false, calls: false };
  try {
    out.page = await republishRenamedPage(o, n, c, deps);
  } catch {
    /* the page stays dark at the new name until the owner's next publish */
  }
  try {
    out.state = await resealRenamed(c, n, "messages-state", deriveMessagesStateKey(umkOf(c)), (k, u, b) => openMessagesState(k, u, b), (k, u, v, s) => sealMessagesState(k, u, v, s), o);
  } catch {
    /* unreadable under the new name until sealed again */
  }
  try {
    out.calls = await resealRenamed(c, n, "voici-call-settings", deriveVoiciCallSettingsKey(umkOf(c)), (k, u, b) => openVoiciCallSettings(k, u, b), (k, u, v, s) => sealVoiciCallSettings(k, u, v, s), o);
  } catch {
    /* calls ring any time until the hours are saved again */
  }
  return out;
}

async function republishRenamedPage(o, n, c, deps) {
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(n)}`, { cache: "no-store" });
  if (r.status === 404) return false;
  if (!r.ok) throw await readError(r);
  const raw = (await r.json())?.index;
  if (raw?.username === n) return false;
  const keys = deps.accountKeys ?? (await fetchAccountKeys(n, deps));
  const checked = checkVoiciPageIndex(raw, { username: o, sensitiveKind: keys.kind, sensitivePub: keys.pub });
  if (!checked.ok) throw new VoiciError("page-unverified", { reason: checked.code });
  const signer = deps.signer ?? (await ownPageSigner(deps));
  if (!signer || signer.kind !== keys.kind || signer.pub !== keys.pub) return false;
  const { kind: _kind, version: _version, signature: _sig, ...prev } = checked.index;
  const body = { ...prev, username: n, seq: prev.seq + 1, issuedAt: c.now(), pieces: prev.pieces.filter((p) => p.role !== "share"), signerKind: signer.kind, signerPub: signer.pub };
  const signature = await signer.sign(canonicalVoiciPageIndex(body));
  const index = { kind: "VoiciPage", version: body.acceptsCalls !== undefined ? 2 : 1, ...body, signature };
  const p = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(n)}/publish`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ index }),
  });
  if (!p.ok) throw await readError(p);
  return true;
}

/** Opens the blob at `/api/accounts/<n>/<lane>` sealed for the old name and seals it for the new one, version + 1. */
async function resealRenamed(c, n, lane, key, open, seal, o) {
  const r = await c.readFetch(`${c.apex}/api/accounts/${encodeURIComponent(n)}/${lane}`, { cache: "no-store" }, { username: n });
  if (r.status === 404) return false;
  if (!r.ok) throw await readError(r);
  const body = await r.json();
  const blob = body?.state === undefined ? body : body.state;
  if (!blob || open(key, n, blob)) return false;
  const value = open(key, o, blob);
  if (!value) return false;
  const path = `/api/accounts/${n}/${lane}`;
  const w = await c.fetch(`${c.apex}${path}`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...(await deviceHeaders(c, "PUT", path)) },
    body: JSON.stringify(seal(key, n, blob.version + 1, value)),
  });
  if (!w.ok) throw await readError(w);
  return true;
}
