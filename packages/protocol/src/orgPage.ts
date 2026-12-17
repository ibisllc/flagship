/**
 * An organization's helpdesk page (docs/voici-helpdesk.md §3, §9). Two signed records: the index here (what callers
 * seal to and how the queue behaves; one org admin signs) and the content (orgPageContent.ts; an admin or the page
 * editor). And the note a waiting caller seals to the desk.
 *
 *   flagship/org-page/v1|<orgId>|<account>|<version>|<sha256 of the settings' canonical JSON>|<oarVersion>|<issuedAt>
 *
 * The note is a hybrid (X-Wing) seal to `inboxPubHex`, purpose flagship/desk-note/v1, context [account, callId].
 */
import { sha256 } from "@noble/hashes/sha256";
import { canonicalJson } from "./webEnvelope.js";
import { hex } from "./canonicalBase.js";
import { OrgAuthorityError, verifyOrgRecordedApprovals, type OrgApproval, type OrgAuthorityState, type OrgSeatBook } from "./orgAuthority.js";
import { hybridOpen, hybridSealWithRandomness, HYBRID_SEAL_RANDOMNESS_LEN } from "./pqHybrid.js";
import type { Bytes } from "./types.js";
import { parseVoiciCallHours, type VoiciCallHours } from "./voiciCallSettings.js";

export const TAG_ORG_PAGE = "flagship/org-page/v1";
export const TAG_DESK_NOTE = "flagship/desk-note/v1";
export const ORG_PAGE_CONTENT_MAX_BYTES = 256 * 1024;

export interface OrgPageSettings {
  displayName: string;
  /** The desk inbox X-Wing public key, hex. */
  inboxPubHex: string;
  /** When callers may join the line; null = always. */
  hours: VoiciCallHours | null;
  maxQueue: number;
  maxWaitMin: number;
  smsDailyMax: number;
  powBits: number;
  /** The company's country code ("+237" when absent). Numbers starting with it are local. */
  smsCountry?: string;
  /** Texts a day to numbers elsewhere, inside `smsDailyMax`; see `orgSmsAbroadDailyMax` when absent. */
  smsAbroadDailyMax?: number;
}

export const ORG_SMS_DEFAULT_COUNTRY = "+237";
/** Travellers can reach a company; a run of expensive foreign numbers cannot drain it. */
export const ORG_SMS_ABROAD_DEFAULT = 20;
export const orgSmsAbroadDailyMax = (s: Pick<OrgPageSettings, "smsDailyMax" | "smsAbroadDailyMax">): number =>
  Math.min(s.smsAbroadDailyMax ?? ORG_SMS_ABROAD_DEFAULT, s.smsDailyMax);

export interface OrgPageIndex {
  orgId: string;
  account: string;
  version: number;
  settings: OrgPageSettings;
  oarVersion: number;
  issuedAt: number;
}

export interface OrgPageField {
  id: string;
  label: string;
  kind: "text" | "phone" | "consent";
}
export interface OrgPageSlide {
  id: string;
  layout: "cover" | "picture" | "list" | "form" | "closing";
  title: string;
  body?: string;
  image?: string;
  bullets?: string[];
  fields?: OrgPageField[];
}
export interface OrgPageBody {
  v: 1;
  bio: string;
  theme: "classic" | "ink" | "sea";
  layout: "comments" | "slideshow";
  deck: OrgPageSlide[];
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const only = (o: Record<string, unknown>, keys: string[]) => Object.keys(o).every((k) => keys.includes(k));
const text = (v: unknown, max: number): v is string => typeof v === "string" && v.length >= 1 && v.length <= max;
const int = (v: unknown, min: number, max: number): boolean => Number.isSafeInteger(v) && (v as number) >= min && (v as number) <= max;
const ID = /^[a-z0-9-]{1,32}$/;
const IMAGE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/;

export function parseOrgPageSettings(v: unknown): OrgPageSettings | null {
  if (!isObj(v) || !only(v, ["displayName", "inboxPubHex", "hours", "maxQueue", "maxWaitMin", "smsDailyMax", "powBits", "smsCountry", "smsAbroadDailyMax"])) return null;
  if (!text(v.displayName, 80) || typeof v.inboxPubHex !== "string" || !/^[0-9a-f]{2432}$/.test(v.inboxPubHex)) return null;
  if (v.hours !== null && !parseVoiciCallHours(v.hours)) return null;
  if (!int(v.maxQueue, 1, 100) || !int(v.maxWaitMin, 1, 240) || !int(v.smsDailyMax, 0, 10_000) || !int(v.powBits, 12, 24)) return null;
  if (v.smsCountry !== undefined && !(typeof v.smsCountry === "string" && /^\+[1-9]\d{0,3}$/.test(v.smsCountry))) return null;
  if (v.smsAbroadDailyMax !== undefined && !int(v.smsAbroadDailyMax, 0, 10_000)) return null;
  return v as unknown as OrgPageSettings;
}

function isSlide(s: unknown): boolean {
  if (!isObj(s) || !only(s, ["id", "layout", "title", "body", "image", "bullets", "fields"])) return false;
  if (typeof s.id !== "string" || !ID.test(s.id) || !text(s.title, 80)) return false;
  if (!["cover", "picture", "list", "form", "closing"].includes(s.layout as string)) return false;
  if (s.body !== undefined && !text(s.body, 600)) return false;
  if (s.image !== undefined && !(typeof s.image === "string" && IMAGE.test(s.image))) return false;
  if (s.layout === "list") return Array.isArray(s.bullets) && s.bullets.length >= 1 && s.bullets.length <= 8 && s.bullets.every((b) => text(b, 160));
  if (s.layout === "form") {
    return Array.isArray(s.fields) && s.fields.length >= 1 && s.fields.length <= 12 && s.fields.every((f) =>
      isObj(f) && only(f, ["id", "label", "kind"]) && typeof f.id === "string" && ID.test(f.id) && text(f.label, 160) && ["text", "phone", "consent"].includes(f.kind as string));
  }
  return true;
}

export function parseOrgPageBody(v: unknown): OrgPageBody | null {
  if (!isObj(v) || !only(v, ["v", "bio", "theme", "layout", "deck"]) || v.v !== 1) return null;
  if (typeof v.bio !== "string" || v.bio.length > 300) return null;
  if (!["classic", "ink", "sea"].includes(v.theme as string) || !["comments", "slideshow"].includes(v.layout as string)) return null;
  if (!Array.isArray(v.deck) || v.deck.length > 30 || !v.deck.every(isSlide)) return null;
  if (new Set(v.deck.map((s) => (s as OrgPageSlide).id)).size !== v.deck.length) return null;
  return v as unknown as OrgPageBody;
}

/** What the content record's `contentSha256` is taken over. */
export const orgPageBodyBytes = (body: OrgPageBody): Bytes => new TextEncoder().encode(canonicalJson(body));

export function canonicalOrgPage(p: OrgPageIndex): Bytes {
  if (!/^[0-9a-f]{32}$/.test(p.orgId)) throw new OrgAuthorityError("malformed", "orgId");
  if (!/^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$/.test(p.account)) throw new OrgAuthorityError("malformed", "account");
  for (const k of ["version", "issuedAt"] as const) if (!int(p[k], 1, Number.MAX_SAFE_INTEGER)) throw new OrgAuthorityError("malformed", k);
  // 0 is the genesis record: a company that has changed nothing about its admins yet.
  if (!int(p.oarVersion, 0, Number.MAX_SAFE_INTEGER)) throw new OrgAuthorityError("malformed", "oarVersion");
  if (!parseOrgPageSettings(p.settings)) throw new OrgAuthorityError("malformed", "settings");
  const settings = hex(sha256(new TextEncoder().encode(canonicalJson(p.settings))));
  return new TextEncoder().encode([TAG_ORG_PAGE, p.orgId, p.account, p.version, settings, p.oarVersion, p.issuedAt].join("|"));
}

/** Throws unless one of the org's admins signed it. A page editor cannot: this record names the key callers seal to. */
export function verifyOrgPage(state: OrgAuthorityState, book: OrgSeatBook, page: OrgPageIndex, approvals: readonly OrgApproval[], now: number): void {
  if (page.orgId !== state.orgId) throw new OrgAuthorityError("wrong-org");
  verifyOrgRecordedApprovals(state, book, canonicalOrgPage(page), approvals, page.oarVersion, now);
}

const noteContext = (account: string, callId: string) => [new TextEncoder().encode(account), new TextEncoder().encode(callId)];

export function sealDeskNoteWithRandomness(inboxPub: Bytes, account: string, callId: string, note: string, issuedAt: number, eseed: Bytes): Bytes {
  return hybridSealWithRandomness(inboxPub, { purpose: TAG_DESK_NOTE, senderKeyId: new Uint8Array(32), issuedAt }, noteContext(account, callId), new TextEncoder().encode(note), eseed);
}

export const sealDeskNote = (inboxPub: Bytes, account: string, callId: string, note: string, issuedAt: number): Bytes =>
  sealDeskNoteWithRandomness(inboxPub, account, callId, note, issuedAt, crypto.getRandomValues(new Uint8Array(HYBRID_SEAL_RANDOMNESS_LEN)));

export function openDeskNote(inboxSecret: Bytes, account: string, callId: string, sealed: Bytes): string {
  return new TextDecoder().decode(hybridOpen(inboxSecret, TAG_DESK_NOTE, noteContext(account, callId), sealed).plaintext);
}
