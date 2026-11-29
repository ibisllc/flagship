/**
 * voi.ci pages (docs/voici-and-messages.md §2, §3, §5): the signed index of content-addressed pieces, the piece
 * schemas and caps, anti-rollback, the piece-upload signature, the one-namespace key, post chunking and the
 * two-admin-device merge. Shared vectors: packages/protocol/test-vectors/voici/.
 *
 *   flagship/voici-page/v1|<username>|<pageId>|<seq>|<issuedAt>|<acceptsMessages 0|1>|<inboxEpoch>|<inboxPub>
 *     |<ownerSignPub>|<pieces>|<signerKind admin-root|irk>|<signerPub>
 *   pieces = "<role>:<sha256>:<size>" sorted (code-unit order), joined by ","; role "profile", "avatar", "share",
 *            "chunk-<n>" (n decimal, 0-based, contiguous) or "card-<first 16 hex of its sha256>".
 *   flagship/voici-piece-upload/v1|<u>|<pageId>|<sha256>|<size>|<issuedAt>
 * Both are Ed25519 by the account's sensitive key (admin root; the IRK only when the account pins none).
 * Envelope: {kind:"VoiciPage", version:1, username, pageId, seq, issuedAt, acceptsMessages, inboxEpoch, inboxPub,
 * ownerSignPub, pieces:[{role, sha256, size}], signerKind, signerPub, signature}; acceptsMessages is 0 or 1.
 *
 * Version 2 (voi.ci calls, docs/voici-calls.md §6) adds the call setting after acceptsMessages:
 *   flagship/voici-page/v2|<username>|<pageId>|<seq>|<issuedAt>|<acceptsMessages>|<acceptsCalls 0|1>
 *     |<callsFrom accepted|signed-in|anyone|callback>|<inboxEpoch>|<inboxPub>|<ownerSignPub>|<pieces>|<signerKind>|<signerPub>
 * with `version: 2, acceptsCalls, callsFrom` in the envelope. A v1 index means calls are off. Writers sign v2 only
 * while calls are on, so pages without calls stay readable by v1 readers.
 *
 * Search engines (owner decision 2026-11-17, docs/voici-and-messages.md §2.7): either version may carry
 * `showInSearch: 1`, appended as the last field of the canonical bytes (`…|<signerKind>|<signerPub>|1`). Absent means
 * the page is hidden from search engines (voi.ci sends `noindex`); 1 is the only value written or accepted, so a hidden
 * page has one encoding and an index without the field reads exactly as before. Writers add it only while the owner's
 * "Show in search engines" switch is on.
 *
 * Capped server copy (0.4, docs/voici-and-messages.md §2.7a): either version may carry `phoneChunks: <n>` (1 ≤ n <
 * the number of chunks): chunks 0..n-1 are held only by the owner's phone. It is the last canonical field, written
 * `phone:<n>` (after the optional search `1`). Absent = every chunk is on `.com`. `.com` holds at most
 * VOICI_COM_MAX_CHUNKS chunks; writers set n = voiciPhoneChunksFor(chunks).
 *
 * Pieces are canonical JSON (webEnvelope.ts `canonicalJson`) or JPEG:
 *   profile  {v:1, displayName, bio, avatar:<sha256>|null, theme, links:[{url, label, site:<id>|null}]}  ≤ 16 KiB
 *   chunk    {v:1, chunk:<n>, posts:[{id, createdAt, editedAt|null, text, links:[{url, card|null}]}]}    ≤ 256 KiB
 *            a post may add comments:1 and one of repost / quote: {u, pageId, postId, chunk, sha256} (§15.1)
 *   card     {title, site, description, image:<sha256>|null}
 *   images   JPEG (FF D8 FF), avatar ≤ 150 KiB, card image ≤ 40 KiB.
 *
 * Exported API: TAG_VOICI_PAGE, TAG_VOICI_PIECE_UPLOAD, VOICI_* caps, VOICI_THEMES, VoiciTheme, VoiciProfile,
 * VoiciProfileLink, VoiciPost, VoiciPostLink, VoiciCard, VoiciChunk, VoiciPieceRef, VoiciPageIndexBody,
 * VoiciPageIndex, VoiciSignerKind, isVoiciJpeg, voiciJpegHasMetadata, parseVoiciProfile,
 * parseVoiciProfilePiece, parseVoiciPost, parseVoiciChunkPiece, voiciCardRole, canonicalVoiciPageIndex,
 * signVoiciPageIndex, parseVoiciPageIndex, VoiciPageRefusal, checkVoiciPageIndex, checkVoiciPublish,
 * voiciPageShowsInSearch, voiciPieceRefsOk, canonicalVoiciPieceUpload, signVoiciPieceUpload, verifyVoiciPieceUpload, VoiciPageState,
 * chunkVoiciPosts, mergeVoiciPage.
 */
import { hex } from "./canonicalBase.js";
import { ed } from "./edSync.js";
import type { Bytes } from "./types.js";
import type { VoiciDraftOp } from "./voiciMessages.js";
import { checkVoiciLinkUrl, checkVoiciText, VOICI_LINK_SITES } from "./voiciText.js";
import { canonicalJson, ed25519VerifyHex, isLowerHex } from "./webEnvelope.js";

export const TAG_VOICI_PAGE = "flagship/voici-page/v1";
export const TAG_VOICI_PAGE_V2 = "flagship/voici-page/v2";
/** "anyone": anyone on the internet, no account needed; "callback": signed-in callers who allow a ring-back in their
 *  conversation (owner decision, docs/voici-calls.md "Who may call a page"). "accepted" and "signed-in" are the
 *  earlier rules, still read. */
export const VOICI_CALLS_FROM_VALUES = ["accepted", "signed-in", "anyone", "callback"] as const;
export type VoiciPageCallsFrom = (typeof VOICI_CALLS_FROM_VALUES)[number];
/**
 * What a page carries on its first publish (owner decision 2026-11-16, docs/voici-and-messages.md §5.4): messages on,
 * and calls on from people signed in with Flagship (never anonymous). Every app's first publish signs these unless
 * the owner switched one off before publishing; a later publish carries the choices of the index it replaces.
 */
export const VOICI_FIRST_PUBLISH: Readonly<{ acceptsMessages: 1; acceptsCalls: 1; callsFrom: VoiciPageCallsFrom }> = Object.freeze({
  acceptsMessages: 1,
  acceptsCalls: 1,
  callsFrom: "signed-in",
});
export const TAG_VOICI_PIECE_UPLOAD = "flagship/voici-piece-upload/v1";

export const VOICI_PROFILE_MAX_BYTES = 16 * 1024;
export const VOICI_CHUNK_MAX_BYTES = 256 * 1024;
export const VOICI_CHUNK_MAX_POSTS = 20;
export const VOICI_AVATAR_MAX_BYTES = 150 * 1024;
export const VOICI_CARD_IMAGE_MAX_BYTES = 40 * 1024;
/** The share card (owner decision 2026-11-17, docs/voici-and-messages.md §2.10): role "share", a 1200×630 JPEG with no
 *  metadata that link previews show (og:image). */
export const VOICI_SHARE_IMAGE_MAX_BYTES = 256 * 1024;
export const VOICI_SHARE_IMAGE_WIDTH = 1200;
export const VOICI_SHARE_IMAGE_HEIGHT = 630;
export const VOICI_INDEX_MAX_BYTES = 300 * 1024;
export const VOICI_INDEX_MAX_PIECES = 2000;
/** The newest chunks `.com` keeps of a page (§2.7a): 10 chunks = the newest 200 posts. Older ones are phone-only. */
export const VOICI_COM_MAX_CHUNKS = 10;
export const VOICI_PROFILE_MAX_LINKS = 12;
export const VOICI_POST_MAX_LINKS = 3;
/** issuedAt must be within this of `.com`'s clock at upload / publish. */
export const VOICI_INDEX_SKEW_MS = 10 * 60_000;
export const VOICI_THEMES = ["classic", "ink", "sea"] as const;
export type VoiciTheme = (typeof VOICI_THEMES)[number];
export type VoiciSignerKind = "admin-root" | "irk";

export interface VoiciProfileLink {
  url: string;
  label: string;
  site: string | null;
}
export interface VoiciProfile {
  v: 1;
  displayName: string;
  bio: string;
  avatar: string | null;
  theme: VoiciTheme;
  links: VoiciProfileLink[];
}
export interface VoiciCard {
  title: string;
  site: string;
  description: string;
  image: string | null;
}
export interface VoiciPostLink {
  url: string;
  card: VoiciCard | null;
}
/** A repost's or quote's reference to the original post (§15.1). */
export interface VoiciPostRef {
  u: string;
  pageId: string;
  postId: string;
  chunk: number;
  sha256: string;
}
export interface VoiciPost {
  id: string;
  createdAt: number;
  editedAt: number | null;
  text: string;
  links: VoiciPostLink[];
  /** §15.1: comments are open (1 is the only value; absent = closed). */
  comments?: 1;
  /** §15.1: a plain repost (text "", no links, no comments). */
  repost?: VoiciPostRef;
  /** §15.1: a quote post. */
  quote?: VoiciPostRef;
}
export interface VoiciChunk {
  v: 1;
  chunk: number;
  posts: VoiciPost[];
}
export interface VoiciPieceRef {
  role: string;
  sha256: string;
  size: number;
}

const enc = (s: string): Bytes => new TextEncoder().encode(s);
const isTime = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const PAGE_ID = /^[0-9a-f]{32}$/;
const USERNAME = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SITE_IDS = new Set(VOICI_LINK_SITES.map((s) => s.id));
function exactKeys(r: Record<string, unknown>, keys: string[]): boolean {
  const ks = Object.keys(r);
  return ks.length === keys.length && keys.every((k) => k in r);
}

export function isVoiciJpeg(b: Bytes): boolean {
  return b.length >= 4 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
}

/** True when a JPEG carries an APP1 (EXIF/XMP) or APP2 (ICC) segment before its scan: the re-encode must drop both. */
export function voiciJpegHasMetadata(b: Bytes): boolean {
  if (!isVoiciJpeg(b)) return false;
  let i = 2;
  while (i + 4 <= b.length && b[i] === 0xff) {
    const m = b[i + 1]!;
    if (m === 0xda || m === 0xd9) return false;
    if (m === 0xe1 || m === 0xe2) return true;
    i += 2 + ((b[i + 2]! << 8) | b[i + 3]!);
  }
  return false;
}

function parseJsonPiece(bytes: Bytes, max: number): Record<string, unknown> | null {
  if (bytes.length > max) return null;
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const v = JSON.parse(text);
    return isObj(v) && canonicalJson(v) === text ? v : null;
  } catch {
    return null;
  }
}

export function parseVoiciProfile(v: unknown): VoiciProfile | null {
  if (!isObj(v) || !exactKeys(v, ["v", "displayName", "bio", "avatar", "theme", "links"]) || v.v !== 1) return null;
  if (checkVoiciText("displayName", v.displayName) || checkVoiciText("bio", v.bio)) return null;
  if (v.avatar !== null && !isLowerHex(v.avatar, 32)) return null;
  if (!VOICI_THEMES.includes(v.theme as VoiciTheme)) return null;
  if (!Array.isArray(v.links) || v.links.length > VOICI_PROFILE_MAX_LINKS) return null;
  const links: VoiciProfileLink[] = [];
  let mail = 0;
  for (const l of v.links) {
    if (!isObj(l) || !exactKeys(l, ["url", "label", "site"])) return null;
    if (checkVoiciLinkUrl(l.url, true) || checkVoiciText("linkLabel", l.label)) return null;
    if ((l.url as string).startsWith("mailto:") && ++mail > 1) return null;
    if (l.site !== null && !(typeof l.site === "string" && SITE_IDS.has(l.site))) return null;
    links.push({ url: l.url as string, label: l.label as string, site: l.site as string | null });
  }
  return { v: 1, displayName: v.displayName as string, bio: v.bio as string, avatar: v.avatar as string | null, theme: v.theme as VoiciTheme, links };
}

/** A profile piece's bytes: size, canonical JSON, schema. */
export function parseVoiciProfilePiece(bytes: Bytes): VoiciProfile | null {
  const v = parseJsonPiece(bytes, VOICI_PROFILE_MAX_BYTES);
  return v ? parseVoiciProfile(v) : null;
}

function parseCard(v: unknown): VoiciCard | null {
  if (!isObj(v) || !exactKeys(v, ["title", "site", "description", "image"])) return null;
  if (checkVoiciText("cardTitle", v.title) || checkVoiciText("cardSite", v.site) || checkVoiciText("cardDescription", v.description)) return null;
  if (v.image !== null && !isLowerHex(v.image, 32)) return null;
  return { title: v.title as string, site: v.site as string, description: v.description as string, image: v.image as string | null };
}

/** A §15.1 ref, or null. */
export function parseVoiciPostRef(v: unknown): VoiciPostRef | null {
  if (!isObj(v) || !exactKeys(v, ["u", "pageId", "postId", "chunk", "sha256"])) return null;
  if (typeof v.u !== "string" || !USERNAME.test(v.u) || !isLowerHex(v.pageId, 16) || !isLowerHex(v.postId, 16)) return null;
  if (!isTime(v.chunk) || !isLowerHex(v.sha256, 32)) return null;
  return { u: v.u, pageId: v.pageId, postId: v.postId, chunk: v.chunk, sha256: v.sha256 };
}

const POST_KEYS = ["id", "createdAt", "editedAt", "text", "links"];
const POST_OPTIONAL = ["comments", "repost", "quote"];

export function parseVoiciPost(v: unknown): VoiciPost | null {
  if (!isObj(v)) return null;
  const ks = Object.keys(v);
  if (!POST_KEYS.every((k) => k in v) || !ks.every((k) => POST_KEYS.includes(k) || POST_OPTIONAL.includes(k))) return null;
  if (!isLowerHex(v.id, 16) || !isTime(v.createdAt) || (v.editedAt !== null && !isTime(v.editedAt))) return null;
  if ("comments" in v && v.comments !== 1) return null;
  if ("repost" in v && "quote" in v) return null;
  const repost = "repost" in v ? parseVoiciPostRef(v.repost) : undefined;
  const quote = "quote" in v ? parseVoiciPostRef(v.quote) : undefined;
  if (repost === null || quote === null) return null;
  if (repost) {
    // A plain repost carries nothing of its own: the card and the comments are the original's.
    if (v.text !== "" || !Array.isArray(v.links) || v.links.length !== 0 || "comments" in v) return null;
    const out: VoiciPost = { id: v.id, createdAt: v.createdAt, editedAt: v.editedAt as number | null, text: "", links: [], repost };
    return out;
  }
  if (checkVoiciText("postText", v.text)) return null;
  if (!Array.isArray(v.links) || v.links.length > VOICI_POST_MAX_LINKS) return null;
  const links: VoiciPostLink[] = [];
  for (const l of v.links) {
    if (!isObj(l) || !exactKeys(l, ["url", "card"]) || checkVoiciLinkUrl(l.url)) return null;
    const card = l.card === null ? null : parseCard(l.card);
    if (l.card !== null && !card) return null;
    links.push({ url: l.url as string, card });
  }
  const out: VoiciPost = { id: v.id, createdAt: v.createdAt, editedAt: v.editedAt as number | null, text: v.text as string, links };
  if (v.comments === 1) out.comments = 1;
  if (quote) out.quote = quote;
  return out;
}

/** A chunk piece's bytes; `n` is the chunk number its role names. Post ids must be unique in the chunk. */
export function parseVoiciChunkPiece(bytes: Bytes, n: number): VoiciChunk | null {
  const v = parseJsonPiece(bytes, VOICI_CHUNK_MAX_BYTES);
  if (!v || !exactKeys(v, ["v", "chunk", "posts"]) || v.v !== 1 || v.chunk !== n || !Array.isArray(v.posts) || v.posts.length > VOICI_CHUNK_MAX_POSTS) return null;
  const posts: VoiciPost[] = [];
  const ids = new Set<string>();
  for (const p of v.posts) {
    const q = parseVoiciPost(p);
    if (!q || ids.has(q.id)) return null;
    ids.add(q.id);
    posts.push(q);
  }
  return { v: 1, chunk: n, posts };
}

export function voiciCardRole(sha256: string): string {
  return `card-${sha256.slice(0, 16)}`;
}

// ── the index ──────────────────────────────────────────────────────────────

export interface VoiciPageIndexBody {
  username: string;
  pageId: string;
  seq: number;
  issuedAt: number;
  acceptsMessages: 0 | 1;
  /** Present (with callsFrom) only on a v2 index. */
  acceptsCalls?: 0 | 1;
  callsFrom?: VoiciPageCallsFrom;
  inboxEpoch: number;
  inboxPub: string;
  ownerSignPub: string;
  pieces: VoiciPieceRef[];
  signerKind: VoiciSignerKind;
  signerPub: string;
  /** Present (always 1) only while the owner shows the page in search engines; absent = hidden (noindex). */
  showInSearch?: 1;
  /** Present only when the oldest chunks are phone-only (§2.7a): chunks 0..phoneChunks-1 are not on `.com`. */
  phoneChunks?: number;
}

export interface VoiciPageIndex extends VoiciPageIndexBody {
  kind: "VoiciPage";
  version: 1 | 2;
  signature: string;
}

const isV2 = (b: VoiciPageIndexBody) => b.acceptsCalls !== undefined || b.callsFrom !== undefined;

/** Whether search engines may list the page: only an index that says `showInSearch: 1`. */
export function voiciPageShowsInSearch(b: Pick<VoiciPageIndexBody, "showInSearch"> | null | undefined): boolean {
  return b?.showInSearch === 1;
}

/** The number of chunks an index lists. */
export function voiciChunkCount(b: Pick<VoiciPageIndexBody, "pieces">): number {
  return b.pieces.filter((p) => p.role.startsWith("chunk-")).length;
}

/** The phoneChunks a writer signs for a page of `chunks` chunks: the oldest beyond the cap (0 = omit the field). */
export function voiciPhoneChunksFor(chunks: number): number {
  return Math.max(0, chunks - VOICI_COM_MAX_CHUNKS);
}

/** True when `role` is a chunk the index says only the owner's phone holds. */
export function voiciIsPhoneChunk(b: Pick<VoiciPageIndexBody, "phoneChunks">, role: string): boolean {
  const m = /^chunk-(\d+)$/.exec(role);
  return !!m && Number(m[1]) < (b.phoneChunks ?? 0);
}

/** Calls on (a v2 index with acceptsCalls 1); a v1 index never takes calls. */
export function voiciPageAcceptsCalls(b: VoiciPageIndexBody): boolean {
  return b.acceptsCalls === 1;
}

const ROLE = /^(profile|avatar|share|chunk-(0|[1-9][0-9]{0,5})|card-[0-9a-f]{16})$/;

function piecesProblem(pieces: VoiciPieceRef[]): string | null {
  if (!Array.isArray(pieces) || pieces.length > VOICI_INDEX_MAX_PIECES) return "pieces";
  const roles = new Set<string>();
  let chunks = 0;
  for (const p of pieces) {
    if (!isObj(p) || !exactKeys(p as unknown as Record<string, unknown>, ["role", "sha256", "size"])) return "piece shape";
    if (typeof p.role !== "string" || !ROLE.test(p.role) || !isLowerHex(p.sha256, 32) || !isTime(p.size) || p.size < 1) return "piece field";
    if (roles.has(p.role)) return "duplicate role";
    roles.add(p.role);
    if (p.role.startsWith("card-") && p.role !== voiciCardRole(p.sha256)) return "card role";
    if (p.role.startsWith("chunk-")) chunks++;
    const cap = p.role === "profile" ? VOICI_PROFILE_MAX_BYTES : p.role === "avatar" ? VOICI_AVATAR_MAX_BYTES : p.role === "share" ? VOICI_SHARE_IMAGE_MAX_BYTES : p.role.startsWith("card-") ? VOICI_CARD_IMAGE_MAX_BYTES : VOICI_CHUNK_MAX_BYTES;
    if (p.size > cap) return "piece size";
  }
  if (!roles.has("profile")) return "no profile";
  for (let i = 0; i < chunks; i++) if (!roles.has(`chunk-${i}`)) return "chunks not contiguous";
  const keys = pieces.map((p) => `${p.role}:${p.sha256}:${p.size}`);
  for (let i = 1; i < keys.length; i++) if (!(keys[i - 1]! < keys[i]!)) return "pieces not sorted";
  return null;
}

export function canonicalVoiciPageIndex(b: VoiciPageIndexBody): Bytes {
  const bad = (f: string) => new Error(`${TAG_VOICI_PAGE}: bad ${f}`);
  if (typeof b.username !== "string" || !USERNAME.test(b.username)) throw bad("username");
  if (typeof b.pageId !== "string" || !PAGE_ID.test(b.pageId)) throw bad("pageId");
  if (!isTime(b.seq) || b.seq < 1 || !isTime(b.issuedAt)) throw bad("seq/issuedAt");
  if (b.acceptsMessages !== 0 && b.acceptsMessages !== 1) throw bad("acceptsMessages");
  const v2 = isV2(b);
  if (v2 && ((b.acceptsCalls !== 0 && b.acceptsCalls !== 1) || !VOICI_CALLS_FROM_VALUES.includes(b.callsFrom as VoiciPageCallsFrom))) throw bad("calls");
  if (!isTime(b.inboxEpoch) || b.inboxEpoch < 1) throw bad("inboxEpoch");
  if (!isLowerHex(b.inboxPub, 1216) || !isLowerHex(b.ownerSignPub, 32)) throw bad("keys");
  const pp = piecesProblem(b.pieces);
  if (pp) throw bad(pp);
  if (b.signerKind !== "admin-root" && b.signerKind !== "irk") throw bad("signerKind");
  if (!isLowerHex(b.signerPub, 32)) throw bad("signerPub");
  if (b.showInSearch !== undefined && b.showInSearch !== 1) throw bad("showInSearch");
  if (b.phoneChunks !== undefined && (!isTime(b.phoneChunks) || b.phoneChunks < 1 || b.phoneChunks >= voiciChunkCount(b))) throw bad("phoneChunks");
  return enc(
    [
      v2 ? TAG_VOICI_PAGE_V2 : TAG_VOICI_PAGE,
      b.username,
      b.pageId,
      String(b.seq),
      String(b.issuedAt),
      String(b.acceptsMessages),
      ...(v2 ? [String(b.acceptsCalls), b.callsFrom as string] : []),
      String(b.inboxEpoch),
      b.inboxPub,
      b.ownerSignPub,
      b.pieces.map((p) => `${p.role}:${p.sha256}:${p.size}`).join(","),
      b.signerKind,
      b.signerPub,
      ...(b.showInSearch === 1 ? ["1"] : []),
      ...(b.phoneChunks !== undefined ? [`phone:${b.phoneChunks}`] : []),
    ].join("|"),
  );
}

/**
 * Sorts the pieces, then signs with the sensitive key's seed (whose public key must be `signerPub`). A body with
 * acceptsCalls / callsFrom signs a v2 index.
 */
export function signVoiciPageIndex(body: Omit<VoiciPageIndexBody, "signerPub">, signerSeed: Bytes): VoiciPageIndex {
  const pieces = [...body.pieces].map((p) => ({ role: p.role, sha256: p.sha256, size: p.size }));
  pieces.sort((a, b) => {
    const x = `${a.role}:${a.sha256}:${a.size}`;
    const y = `${b.role}:${b.sha256}:${b.size}`;
    return x < y ? -1 : x > y ? 1 : 0;
  });
  const full: VoiciPageIndexBody = { ...body, pieces, signerPub: hex(ed.getPublicKey(signerSeed)) };
  return { kind: "VoiciPage", version: isV2(full) ? 2 : 1, ...full, signature: hex(ed.sign(canonicalVoiciPageIndex(full), signerSeed)) };
}

const INDEX_KEYS = ["kind", "version", "username", "pageId", "seq", "issuedAt", "acceptsMessages", "inboxEpoch", "inboxPub", "ownerSignPub", "pieces", "signerKind", "signerPub", "signature"];
const INDEX_KEYS_V2 = [...INDEX_KEYS, "acceptsCalls", "callsFrom"];

/** Strict shape of an untrusted index (JSON text ≤ 300 KiB or a parsed value); no signature check. */
export function parseVoiciPageIndex(input: unknown): VoiciPageIndex | null {
  let v = input;
  if (typeof input === "string") {
    if (enc(input).length > VOICI_INDEX_MAX_BYTES) return null;
    try {
      v = JSON.parse(input);
    } catch {
      return null;
    }
  }
  if (!isObj(v) || v.kind !== "VoiciPage" || !isLowerHex(v.signature, 64)) return null;
  const search = [...("showInSearch" in v ? ["showInSearch"] : []), ...("phoneChunks" in v ? ["phoneChunks"] : [])];
  if (!(v.version === 1 && exactKeys(v, [...INDEX_KEYS, ...search])) && !(v.version === 2 && exactKeys(v, [...INDEX_KEYS_V2, ...search]))) return null;
  if ("showInSearch" in v && v.showInSearch !== 1) return null;
  const r = v as unknown as VoiciPageIndex;
  try {
    canonicalVoiciPageIndex(r);
  } catch {
    return null;
  }
  return {
    kind: "VoiciPage",
    version: r.version,
    username: r.username,
    pageId: r.pageId,
    seq: r.seq,
    issuedAt: r.issuedAt,
    acceptsMessages: r.acceptsMessages,
    ...(r.version === 2 ? { acceptsCalls: r.acceptsCalls, callsFrom: r.callsFrom } : {}),
    inboxEpoch: r.inboxEpoch,
    inboxPub: r.inboxPub,
    ownerSignPub: r.ownerSignPub,
    pieces: r.pieces.map((p) => ({ role: p.role, sha256: p.sha256, size: p.size })),
    signerKind: r.signerKind,
    signerPub: r.signerPub,
    ...(r.showInSearch === 1 ? { showInSearch: 1 as const } : {}),
    ...(r.phoneChunks !== undefined ? { phoneChunks: r.phoneChunks } : {}),
    signature: r.signature,
  };
}

export type VoiciPageRefusal = "malformed" | "wrong-username" | "not-sensitive-key" | "bad-signature" | "rolled-back" | "stale" | "seq-conflict" | "wrong-page" | "too-many-chunks";

/**
 * A reader's check (voi.ci, the apps): shape, the username asked for, `signerPub` = the account's current sensitive
 * key (`sensitivePub`, with its kind: admin root, or the IRK when the account pins none), the signature, and
 * anti-rollback: `seq` must not be lower than `highestSeenSeq` for this pageId (§2.9).
 */
export function checkVoiciPageIndex(
  input: unknown,
  o: { username: string; sensitiveKind: VoiciSignerKind; sensitivePub: string; highestSeenSeq?: number; pageId?: string },
): { ok: true; index: VoiciPageIndex } | { ok: false; code: VoiciPageRefusal } {
  const idx = parseVoiciPageIndex(input);
  if (!idx) return { ok: false, code: "malformed" };
  if (idx.username !== o.username) return { ok: false, code: "wrong-username" };
  if (idx.signerKind !== o.sensitiveKind || idx.signerPub !== o.sensitivePub) return { ok: false, code: "not-sensitive-key" };
  if (!ed25519VerifyHex(idx.signature, canonicalVoiciPageIndex(idx), idx.signerPub)) return { ok: false, code: "bad-signature" };
  if (o.pageId !== undefined && idx.pageId !== o.pageId) return { ok: false, code: "wrong-page" };
  if (o.highestSeenSeq !== undefined && idx.seq < o.highestSeenSeq) return { ok: false, code: "rolled-back" };
  return { ok: true, index: idx };
}

/**
 * `.com`'s publish check (§3) after the reader's: `issuedAt` within 10 minutes of `now`, `seq` = stored + 1 (stored 0
 * when none), the pageId unchanged from the stored index, and at most VOICI_COM_MAX_CHUNKS chunks held on `.com`
 * (`too-many-chunks`, §2.7a). Piece presence and parsing are `.com`'s (storage).
 */
export function checkVoiciPublish(
  input: unknown,
  o: { username: string; sensitiveKind: VoiciSignerKind; sensitivePub: string; storedSeq: number; storedPageId: string | null; now: number },
): { ok: true; index: VoiciPageIndex } | { ok: false; code: VoiciPageRefusal } {
  const r = checkVoiciPageIndex(input, { username: o.username, sensitiveKind: o.sensitiveKind, sensitivePub: o.sensitivePub });
  if (!r.ok) return r;
  if (Math.abs(r.index.issuedAt - o.now) > VOICI_INDEX_SKEW_MS) return { ok: false, code: "stale" };
  if (r.index.seq !== o.storedSeq + 1) return { ok: false, code: "seq-conflict" };
  if (o.storedPageId !== null && r.index.pageId !== o.storedPageId) return { ok: false, code: "wrong-page" };
  if (voiciChunkCount(r.index) - (r.index.phoneChunks ?? 0) > VOICI_COM_MAX_CHUNKS) return { ok: false, code: "too-many-chunks" };
  return r;
}

/**
 * The pieces the content names are the pieces the index lists: profile.avatar ↔ the avatar role (or neither), every
 * card image ↔ a card role with that hash, and chunk count ↔ chunk roles. No unreferenced image roles.
 */
export function voiciPieceRefsOk(index: VoiciPageIndexBody, profile: VoiciProfile, chunks: VoiciChunk[]): boolean {
  const byRole = new Map(index.pieces.map((p) => [p.role, p.sha256]));
  if ((profile.avatar ?? null) !== (byRole.get("avatar") ?? null)) return false;
  const nChunks = index.pieces.filter((p) => p.role.startsWith("chunk-")).length;
  if (chunks.length !== nChunks || chunks.some((c, i) => c.chunk !== i)) return false;
  const cards = new Set<string>();
  for (const c of chunks) for (const p of c.posts) for (const l of p.links) if (l.card?.image) cards.add(l.card.image);
  const listed = index.pieces.filter((p) => p.role.startsWith("card-"));
  return listed.length === cards.size && listed.every((p) => cards.has(p.sha256));
}

// ── piece upload ───────────────────────────────────────────────────────────

export interface VoiciPieceUpload {
  username: string;
  pageId: string;
  sha256: string;
  size: number;
  issuedAt: number;
}

export function canonicalVoiciPieceUpload(u: VoiciPieceUpload): Bytes {
  if (typeof u.username !== "string" || typeof u.pageId !== "string" || !USERNAME.test(u.username) || !PAGE_ID.test(u.pageId) || !isLowerHex(u.sha256, 32) || !isTime(u.size) || u.size < 1 || !isTime(u.issuedAt)) {
    throw new Error(`${TAG_VOICI_PIECE_UPLOAD}: bad field`);
  }
  return enc([TAG_VOICI_PIECE_UPLOAD, u.username, u.pageId, u.sha256, String(u.size), String(u.issuedAt)].join("|"));
}

export function signVoiciPieceUpload(u: VoiciPieceUpload, signerSeed: Bytes): string {
  return hex(ed.sign(canonicalVoiciPieceUpload(u), signerSeed));
}

export function verifyVoiciPieceUpload(u: VoiciPieceUpload, signature: string, signerPub: string): boolean {
  try {
    return ed25519VerifyHex(signature, canonicalVoiciPieceUpload(u), signerPub);
  } catch {
    return false;
  }
}

// ── chunking and the merge (§5.3) ──────────────────────────────────────────

export interface VoiciPageState {
  profile: VoiciProfile;
  acceptsMessages: 0 | 1;
  /** Chunk n holds posts in creation order; chunk 0 the oldest. */
  chunks: VoiciPost[][];
  /** The published index's issuedAt (0 for a page never published): the time published profile fields carry. */
  issuedAt: number;
}

const byCreation = (a: VoiciPost, b: VoiciPost) => a.createdAt - b.createdAt || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
const stamp = (p: VoiciPost) => p.editedAt ?? p.createdAt;

/** Posts (any order) into fresh chunks of at most 20, creation order: for a first publish. */
export function chunkVoiciPosts(posts: VoiciPost[]): VoiciPost[][] {
  const sorted = [...posts].sort(byCreation);
  const out: VoiciPost[][] = [];
  for (let i = 0; i < sorted.length; i += VOICI_CHUNK_MAX_POSTS) out.push(sorted.slice(i, i + VOICI_CHUNK_MAX_POSTS));
  return out;
}

/**
 * Applies pending draft ops to a published state, the loser's side of a seq conflict (and every admin publish):
 * ops in (at, opId) order. post-add of a new id appends to the last chunk (a new chunk when it holds 20); of an
 * existing id, the newer (editedAt ?? createdAt) wins. post-edit replaces only a newer version of a post still
 * present (a delete beats an edit). post-delete removes it (its chunk stays, maybe empty). profile and
 * accept-messages win when op.at > the state's time (published issuedAt, then the last applied op). Each touched
 * chunk is kept in creation order. Pure; the input is not changed.
 */
export function mergeVoiciPage(published: VoiciPageState, ops: readonly VoiciDraftOp[]): VoiciPageState {
  const chunks = published.chunks.map((c) => [...c]);
  let profile = published.profile;
  let profileAt = published.issuedAt;
  let accepts = published.acceptsMessages;
  let acceptsAt = published.issuedAt;
  const find = (id: string): [number, number] | null => {
    for (let c = 0; c < chunks.length; c++) {
      const i = chunks[c]!.findIndex((p) => p.id === id);
      if (i >= 0) return [c, i];
    }
    return null;
  };
  const sorted = [...ops].sort((a, b) => a.at - b.at || (a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0));
  for (const op of sorted) {
    if ((op.op === "post-add" || op.op === "post-edit") && op.post) {
      const at = find(op.post.id);
      if (at) {
        const cur = chunks[at[0]]![at[1]]!;
        if (stamp(op.post) > stamp(cur)) {
          chunks[at[0]]![at[1]] = op.post;
          chunks[at[0]]!.sort(byCreation);
        }
      } else if (op.op === "post-add") {
        if (chunks.length === 0 || chunks[chunks.length - 1]!.length >= VOICI_CHUNK_MAX_POSTS) chunks.push([]);
        chunks[chunks.length - 1]!.push(op.post);
        chunks[chunks.length - 1]!.sort(byCreation);
      }
    } else if (op.op === "post-delete" && op.postId) {
      const at = find(op.postId);
      if (at) chunks[at[0]]!.splice(at[1], 1);
    } else if (op.op === "profile" && op.profile && op.at > profileAt) {
      profile = op.profile;
      profileAt = op.at;
    } else if (op.op === "accept-messages" && op.accepts !== undefined && op.at > acceptsAt) {
      accepts = op.accepts;
      acceptsAt = op.at;
    }
  }
  return { profile, acceptsMessages: accepts, chunks, issuedAt: published.issuedAt };
}
