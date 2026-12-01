/**
 * Marketplace listing handlers (docs/marketplace.md).
 *
 * A listing is metadata plus the app's code as one bundle (`flagship/marketplace-bundle/v1`) the creator's server
 * uploads first; the signed listing pins the bundle's SHA-256 and tree digest. `.com` keeps the bundle in R2 under the
 * listing, serves exactly those bytes to installing servers and to the scanner, and drops it on a delist or takedown.
 * Never user data. Signers: the creator's account key or a non-revoked server key of the creator's account.
 *
 * Routes:
 *   PUT    /api/marketplace/<creator>/<slug>/bundle       → store a bundle (signed upload, headers)
 *   POST   /api/marketplace/list                          → upsert listing (pins an uploaded bundle)
 *   GET    /api/marketplace/<creator>/<slug>              → single listing
 *   GET    /api/marketplace/<creator>/<slug>/bundle       → the pinned bundle bytes
 *   DELETE /api/marketplace/<creator>/<slug>              → signed delist
 *   POST   /api/marketplace/<creator>/<slug>/report       → anyone reports a listing
 *   POST   /api/marketplace/<creator>/<slug>/scan         → the scanner's signed grade
 *   GET    /api/marketplace/search?q=&cat=&sort=&...      → list
 *   /api/admin/marketplace/...                            → reports, takedown, restore, dismiss
 */

import {
  verifyMarketplaceList,
  verifyMarketplaceScanResult,
  verifyMarketplaceBundleUpload,
  verifyMarketplaceDelist,
  APP_ONELINER_MAX_LEN,
  MARKETPLACE_BUNDLE_MAX_BYTES,
  type MarketplaceListRequest,
  type MarketplaceScanResult,
  type MarketplaceBundleUpload,
  type MarketplaceDelistRequest,
} from "@flagship/protocol";
import { computeMarketplaceRank } from "@flagship/storage";
import type {
  MarketplaceListingRecord,
  MarketplaceReportReason,
  MarketplaceSearchQuery,
  MarketplaceStorage,
  ServerStorage,
  UsernameStorage,
} from "@flagship/storage";
import { sha256 } from "@noble/hashes/sha256";
import { hmac } from "@noble/hashes/hmac";
import { bytesToHex, equalHex, hexToBytes } from "./hex.js";
import { constantTimeEqual } from "./customDomainRedirections.js";
import { forbidden, malformed, notFound, ok, type HandlerResponse } from "./types.js";

export type ScanGrade = "A" | "B" | "C" | "D" | "F";

/** The install-gate outcome for a listing's scan grade.
 *   - "allow":   A–C (or any grade not on the block list) → normal install.
 *   - "caution": NULL / ungraded → allowed, but the client MUST surface a
 *                "not yet security-scanned" caution on the confirm.
 *   - "block":   a blocked grade (F by default) → install refused unless the
 *                caller passes an explicit override (a distinct "install
 *                anyway" action, never the normal install tap). */
export type InstallGate = "allow" | "caution" | "block";

/**
 * Grades that BLOCK install by default. F is the scanner's fail-closed
 * grade: a scan that could not complete, a no-ship custom-check failure,
 * OR a CRITICAL CVE all resolve to F (see the scanner's grade policy), so
 * blocking F blocks both a graded-F listing AND a hard-failed scan.
 * Conservative by design — only the worst grade blocks; A–D install
 * normally. Override the set per-deployment via
 * MARKETPLACE_INSTALL_BLOCKED_GRADES (a comma list, e.g. "D,F").
 */
export const DEFAULT_BLOCKED_INSTALL_GRADES: readonly ScanGrade[] = ["F"];

/** Parse the configurable blocked-grade set. Empty/garbage ⇒ the default. */
export function parseBlockedInstallGrades(csv: string | undefined): ScanGrade[] {
  if (!csv) return [...DEFAULT_BLOCKED_INSTALL_GRADES];
  const out: ScanGrade[] = [];
  for (const raw of csv.split(",")) {
    const g = raw.trim().toUpperCase();
    if (g === "A" || g === "B" || g === "C" || g === "D" || g === "F") {
      if (!out.includes(g)) out.push(g);
    }
  }
  return out.length > 0 ? out : [...DEFAULT_BLOCKED_INSTALL_GRADES];
}

/**
 * Pure install-gate policy. Deterministic given (grade, blocked-set) so
 * the server enforces it and the clients mirror it for their confirm UX.
 */
export function installGateDecision(
  grade: ScanGrade | null | undefined,
  blocked: readonly ScanGrade[] = DEFAULT_BLOCKED_INSTALL_GRADES,
): InstallGate {
  if (grade == null) return "caution"; // never security-scanned
  return blocked.includes(grade) ? "block" : "allow";
}


/** Where `.com` keeps a listing's bundle; per listing, so a delist or takedown can delete it outright. */
export function marketplaceBundleKey(creator: string, slug: string, sha256Hex: string): string {
  return `bundles/${creator}/${slug}/${sha256Hex}.json.gz`;
}

/** The bundle store (`MARKETPLACE_BUNDLES` R2 bucket in the Worker; a map in tests). */
export interface MarketplaceBundleStore {
  put(key: string, bytes: Uint8Array): Promise<void>;
  head(key: string): Promise<{ size: number } | null>;
  delete(key: string): Promise<void>;
}

export interface MarketplaceDeps {
  marketplace: MarketplaceStorage;
  usernames: UsernameStorage;
  /** Registered servers; a listing signed by a non-revoked server key of the creator's account is accepted. */
  servers?: ServerStorage;
  /** The bundle store. Absent ⇒ listing and bundle routes answer 503 (not configured). */
  bundles?: MarketplaceBundleStore;
  /** Grades that block an install (the clients mirror this for their confirm). Defaults to ["F"]. */
  blockedInstallGrades?: readonly ScanGrade[];
  freshnessMs?: number;
  now?: () => number;
  /** Cap descriptionMd at this many chars. Default 10_000. */
  maxDescriptionLength?: number;
  /** Cap tagline at this many chars. Default APP_ONELINER_MAX_LEN (30). */
  maxTaglineLength?: number;
  /** Max screenshots. Default 5. */
  maxScreenshots?: number;
}

const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TAG_RE = /^[a-z0-9-]{1,32}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const TREE_RE = /^tree:[0-9a-f]{64}$/;

const takenDown = (): HandlerResponse => ({
  status: 410,
  body: { error: "This app was taken down from the marketplace.", code: "taken-down" },
});

/** True when `verify(pub)` holds for the creator's account key or a non-revoked server key of the account. */
async function creatorSigned(
  deps: Pick<MarketplaceDeps, "usernames" | "servers">,
  creator: string,
  verify: (pub: Uint8Array) => boolean,
): Promise<boolean | "unknown-creator"> {
  const userRec = await deps.usernames.get(creator);
  if (!userRec) return "unknown-creator";
  try {
    if (verify(hexToBytes(userRec.irkPubHex))) return true;
  } catch {
    // fall through to the servers
  }
  if (!deps.servers) return false;
  for (const s of await deps.servers.listForUser(creator)) {
    if (s.revokedAt) continue;
    try {
      if (verify(hexToBytes(s.identityPubKeyHex))) return true;
    } catch {
      continue;
    }
  }
  return false;
}

function fresh(deps: Pick<MarketplaceDeps, "freshnessMs" | "now">, issuedAt: number): boolean {
  const now = (deps.now ?? (() => Date.now()))();
  return Math.abs(now - issuedAt) <= (deps.freshnessMs ?? 5 * 60_000);
}

/**
 * `PUT /api/marketplace/<creator>/<slug>/bundle`: the body is the gzipped bundle; the signed
 * `MarketplaceBundleUpload` rides in the `x-flagship-request` header (JSON) and `x-flagship-signature` (hex).
 */
export async function handleMarketplaceBundleUpload(
  deps: MarketplaceDeps,
  creator: string,
  slug: string,
  requestHeader: string | null,
  signatureHex: string | null,
  bytes: Uint8Array,
): Promise<HandlerResponse> {
  if (!deps.bundles) return { status: 503, body: { error: "marketplace bundles not configured" } };
  if (!SLUG_RE.test(creator) || !SLUG_RE.test(slug)) return malformed("invalid creator or slug");
  let r: Partial<MarketplaceBundleUpload>;
  try {
    r = JSON.parse(requestHeader ?? "") as Partial<MarketplaceBundleUpload>;
  } catch {
    return malformed("malformed x-flagship-request");
  }
  if (
    r.creator !== creator || r.slug !== slug ||
    typeof r.bundleSha256Hex !== "string" || !SHA256_RE.test(r.bundleSha256Hex) ||
    typeof r.bundleBytes !== "number" || typeof r.issuedAt !== "number" || typeof signatureHex !== "string"
  ) {
    return malformed("malformed bundle upload");
  }
  if (bytes.length > MARKETPLACE_BUNDLE_MAX_BYTES) return { status: 413, body: { error: "bundle too large", code: "bundle-too-large" } };
  if (bytes.length !== r.bundleBytes) return malformed("bundle length does not match the signed length");
  if (!equalHex(bytesToHex(sha256(bytes)), r.bundleSha256Hex)) return malformed("bundle does not match the signed SHA-256");
  if (!fresh(deps, r.issuedAt)) return forbidden("stale request");
  const claim = r as MarketplaceBundleUpload;
  let sig: Uint8Array;
  try {
    sig = hexToBytes(signatureHex);
  } catch {
    return malformed("invalid hex");
  }
  const signed = await creatorSigned(deps, creator, (pub) => verifyMarketplaceBundleUpload(claim, sig, pub));
  if (signed === "unknown-creator") return notFound("creator username not registered");
  if (!signed) return forbidden("invalid signature");
  const existing = await deps.marketplace.get(creator, slug);
  if (existing?.takenDownAt !== undefined) return takenDown();
  await deps.bundles.put(marketplaceBundleKey(creator, slug, claim.bundleSha256Hex), bytes);
  return ok({ ok: true, bundleSha256Hex: claim.bundleSha256Hex });
}

interface ListBody {
  request?: Partial<MarketplaceListRequest>;
  signature?: string;
}

export async function handleMarketplaceList(
  deps: MarketplaceDeps,
  body: ListBody | undefined,
): Promise<HandlerResponse> {
  if (!deps.bundles) return { status: 503, body: { error: "marketplace bundles not configured" } };
  const r = body?.request;
  if (!r || typeof body?.signature !== "string") return malformed("malformed body");
  const required = [
    r.creator, r.slug, r.name, r.tagline, r.descriptionMd, r.category, r.tagsCsv,
    r.manifestHashHex, r.manifestJson, r.bundleSha256Hex, r.bundleTreeDigest, r.status,
  ];
  if (required.some((x) => typeof x !== "string")) return malformed("missing required string field");
  if (typeof r.issuedAt !== "number" || typeof r.bundleBytes !== "number") return malformed("issuedAt and bundleBytes must be numbers");
  if (!Array.isArray(r.screenshotKeys)) return malformed("screenshotKeys must be an array");

  if (!SLUG_RE.test(r.slug!)) return malformed("invalid slug");
  if (!SLUG_RE.test(r.creator!)) return malformed("invalid creator");
  if (!SHA256_RE.test(r.bundleSha256Hex!) || !TREE_RE.test(r.bundleTreeDigest!)) return malformed("invalid bundle digest");
  if (r.tagline!.length > (deps.maxTaglineLength ?? APP_ONELINER_MAX_LEN)) return malformed("tagline too long");
  if (r.descriptionMd!.length > (deps.maxDescriptionLength ?? 10_000)) return malformed("description too long");
  if (r.screenshotKeys.length > (deps.maxScreenshots ?? 5)) return malformed("too many screenshots");
  for (const t of (r.tagsCsv ?? "").split(",").filter(Boolean)) {
    if (!TAG_RE.test(t.trim())) return malformed(`invalid tag ${JSON.stringify(t)}`);
  }
  if (r.status !== "listed" && r.status !== "private") return malformed("status must be listed|private");

  const claim: MarketplaceListRequest = {
    creator: r.creator!,
    slug: r.slug!,
    name: r.name!,
    tagline: r.tagline!,
    descriptionMd: r.descriptionMd!,
    category: r.category!,
    tagsCsv: r.tagsCsv!,
    manifestHashHex: r.manifestHashHex!,
    manifestJson: r.manifestJson!,
    bundleSha256Hex: r.bundleSha256Hex!,
    bundleTreeDigest: r.bundleTreeDigest!,
    bundleBytes: r.bundleBytes,
    screenshotKeys: r.screenshotKeys,
    status: r.status as "listed" | "private",
    issuedAt: r.issuedAt,
  };
  let sig: Uint8Array;
  try {
    sig = hexToBytes(body.signature);
  } catch {
    return malformed("invalid hex");
  }
  const signed = await creatorSigned(deps, claim.creator, (pub) => verifyMarketplaceList(claim, sig, pub));
  if (signed === "unknown-creator") return notFound("creator username not registered");
  if (!signed) return forbidden("invalid signature");

  // The manifest rides beside the signature, bound through its hash.
  const manifestHash = bytesToHex(sha256(new TextEncoder().encode(claim.manifestJson)));
  if (!equalHex(manifestHash, claim.manifestHashHex)) return malformed("manifest_json does not match manifest_hash_hex");
  if (!fresh(deps, claim.issuedAt)) return forbidden("stale request");

  const existing = await deps.marketplace.get(claim.creator, claim.slug);
  if (existing?.takenDownAt !== undefined) return takenDown();
  const stored = await deps.bundles.head(marketplaceBundleKey(claim.creator, claim.slug, claim.bundleSha256Hex));
  if (!stored || stored.size !== claim.bundleBytes) {
    return { status: 409, body: { error: "upload the bundle before listing it", code: "bundle-missing" } };
  }

  const now = (deps.now ?? (() => Date.now()))();
  // A grade belongs to the bundle it graded: a new bundle is ungraded until the scanner sees it.
  const sameBundle = existing?.bundleSha256Hex === claim.bundleSha256Hex;
  const next: MarketplaceListingRecord = {
    creator: claim.creator,
    slug: claim.slug,
    name: claim.name,
    tagline: claim.tagline,
    descriptionMd: claim.descriptionMd,
    category: claim.category,
    tagsCsv: claim.tagsCsv,
    canonicalUrl: "",
    manifestHashHex: claim.manifestHashHex,
    manifestJson: claim.manifestJson,
    screenshotKeysJson: JSON.stringify(claim.screenshotKeys),
    status: claim.status,
    ...(sameBundle && existing?.scanGrade ? { scanGrade: existing.scanGrade } : {}),
    ...(sameBundle && existing?.scanReportKey ? { scanReportKey: existing.scanReportKey } : {}),
    ...(sameBundle && existing?.scanCompletedAt !== undefined ? { scanCompletedAt: existing.scanCompletedAt } : {}),
    ...(existing?.featuredUntil !== undefined ? { featuredUntil: existing.featuredUntil } : {}),
    rankScore: 0,
    installCount: existing?.installCount ?? 0,
    publicDistribution: false,
    listedAt: existing?.listedAt ?? now,
    updatedAt: now,
    irkSignatureHex: body.signature,
    bundleSha256Hex: claim.bundleSha256Hex,
    bundleTreeDigest: claim.bundleTreeDigest,
    bundleBytes: claim.bundleBytes,
  };
  next.rankScore = computeMarketplaceRank(next);
  await deps.marketplace.upsert(next);
  if (existing?.bundleSha256Hex && !sameBundle) {
    await deps.bundles.delete(marketplaceBundleKey(claim.creator, claim.slug, existing.bundleSha256Hex)).catch(() => {});
  }
  return ok({ ok: true, listing: serializeListing(next, deps.blockedInstallGrades) });
}

/** A listing a visitor may see: listed, with a bundle, not taken down. */
function visible(rec: MarketplaceListingRecord | undefined): rec is MarketplaceListingRecord {
  return !!rec && rec.status === "listed" && !!rec.bundleSha256Hex;
}

export async function handleMarketplaceGet(
  deps: MarketplaceDeps,
  creator: string,
  slug: string,
): Promise<HandlerResponse> {
  const rec = await deps.marketplace.get(creator, slug);
  if (rec?.takenDownAt !== undefined) return takenDown();
  if (!visible(rec)) return notFound("listing not found");
  return ok({ listing: serializeListing(rec, deps.blockedInstallGrades) });
}

/**
 * The pinned bundle a `GET .../bundle` streams: the listing's current bundle key, or an error. Counts an install
 * (best effort: a download is the only install signal `.com` sees, and it names no account).
 */
export async function resolveMarketplaceBundle(
  deps: MarketplaceDeps,
  creator: string,
  slug: string,
): Promise<{ ok: true; key: string; sha256Hex: string; size: number } | { ok: false; res: HandlerResponse }> {
  const rec = await deps.marketplace.get(creator, slug);
  if (rec?.takenDownAt !== undefined) return { ok: false, res: takenDown() };
  if (!visible(rec)) return { ok: false, res: notFound("listing not found") };
  await deps.marketplace.recordInstall(creator, slug);
  return {
    ok: true,
    key: marketplaceBundleKey(creator, slug, rec.bundleSha256Hex!),
    sha256Hex: rec.bundleSha256Hex!,
    size: rec.bundleBytes ?? 0,
  };
}

export async function handleMarketplaceSearch(
  deps: MarketplaceDeps,
  query: MarketplaceSearchQuery,
): Promise<HandlerResponse> {
  const results = await deps.marketplace.search(query);
  return ok({
    listings: results.map((l) => serializeListing(l, deps.blockedInstallGrades)),
    pagination: { limit: query.limit ?? 30, offset: query.offset ?? 0, count: results.length },
  });
}

/** `DELETE /api/marketplace/<creator>/<slug>` with a signed `MarketplaceDelistRequest`. */
export async function handleMarketplaceRemove(
  deps: MarketplaceDeps,
  creator: string,
  slug: string,
  body: { request?: Partial<MarketplaceDelistRequest>; signature?: string } | undefined,
): Promise<HandlerResponse> {
  const r = body?.request;
  if (!r || r.creator !== creator || r.slug !== slug || typeof r.issuedAt !== "number" || typeof body?.signature !== "string") {
    return malformed("malformed body");
  }
  if (!fresh(deps, r.issuedAt)) return forbidden("stale request");
  let sig: Uint8Array;
  try {
    sig = hexToBytes(body.signature);
  } catch {
    return malformed("invalid hex");
  }
  const claim = r as MarketplaceDelistRequest;
  const signed = await creatorSigned(deps, creator, (pub) => verifyMarketplaceDelist(claim, sig, pub));
  if (signed === "unknown-creator") return notFound("creator not found");
  if (!signed) return forbidden("invalid signature");
  const rec = await deps.marketplace.get(creator, slug);
  if (!rec) return notFound("listing not found");
  await deps.marketplace.remove(creator, slug);
  if (rec.bundleSha256Hex && deps.bundles) {
    await deps.bundles.delete(marketplaceBundleKey(creator, slug, rec.bundleSha256Hex)).catch(() => {});
  }
  return ok({ ok: true });
}

// ──────────────────────────────────────────────────────────────────────
// Reports and takedowns
// ──────────────────────────────────────────────────────────────────────

export const MARKETPLACE_REPORT_REASONS: readonly MarketplaceReportReason[] = ["malware", "scam", "illegal", "abuse", "copyright", "other"];
/** Distinct reporting networks that take a listing down until an admin looks (`MARKETPLACE_REPORT_THRESHOLD`). */
export const DEFAULT_MARKETPLACE_REPORT_THRESHOLD = 5;

export interface MarketplaceReportDeps {
  marketplace: MarketplaceStorage;
  bundles?: MarketplaceBundleStore;
  /** HMAC key for reporter networks (`MARKETPLACE_REPORT_SALT`); absent ⇒ reports answer 503. */
  reporterSalt?: string;
  threshold?: number;
  now?: () => number;
  randomId?: () => string;
}

/** The reporting network: an IPv4 address's /24 or an IPv6 address's /48, so one network counts once. */
export function reporterNetwork(ip: string): string {
  if (ip.includes(":")) return ip.toLowerCase().split(":").slice(0, 3).join(":");
  return ip.split(".").slice(0, 3).join(".");
}

export async function handleMarketplaceReport(
  deps: MarketplaceReportDeps,
  creator: string,
  slug: string,
  body: { reason?: unknown; note?: unknown } | undefined,
  clientIp: string | null,
): Promise<HandlerResponse> {
  if (!deps.reporterSalt) return { status: 503, body: { error: "reports not configured" } };
  const reason = body?.reason;
  if (typeof reason !== "string" || !MARKETPLACE_REPORT_REASONS.includes(reason as MarketplaceReportReason)) {
    return malformed(`reason must be one of ${MARKETPLACE_REPORT_REASONS.join("|")}`);
  }
  const note = typeof body?.note === "string" ? body.note.slice(0, 1000) : "";
  const rec = await deps.marketplace.get(creator, slug);
  if (rec?.takenDownAt !== undefined) return ok({ ok: true }); // already down: nothing more to do
  if (!visible(rec)) return notFound("listing not found");
  const now = (deps.now ?? (() => Date.now()))();
  const reporterHash = bytesToHex(
    hmac(sha256, new TextEncoder().encode(deps.reporterSalt), new TextEncoder().encode(reporterNetwork(clientIp ?? "unknown"))),
  );
  await deps.marketplace.addReport({
    reportId: (deps.randomId ?? (() => bytesToHex(crypto.getRandomValues(new Uint8Array(16)))))(),
    creator,
    slug,
    bundleSha256Hex: rec.bundleSha256Hex!,
    reason: reason as MarketplaceReportReason,
    note,
    reporterHash,
    createdAt: now,
  });
  const n = await deps.marketplace.countOpenReporters(creator, slug, rec.bundleSha256Hex!);
  if (n >= (deps.threshold ?? DEFAULT_MARKETPLACE_REPORT_THRESHOLD)) {
    // Down until an admin looks; the bundle stays so a restore needs no republish.
    await deps.marketplace.setTakedown(creator, slug, now, "reports");
  }
  return ok({ ok: true });
}

export interface MarketplaceAdminBody {
  creator?: unknown;
  slug?: unknown;
  reason?: unknown;
}

/** Admin: take a listing down (deletes its bundle), restore it, or dismiss its open reports. */
export async function handleMarketplaceAdmin(
  deps: MarketplaceReportDeps,
  action: "takedown" | "restore" | "dismiss",
  body: MarketplaceAdminBody | undefined,
): Promise<HandlerResponse> {
  const creator = body?.creator;
  const slug = body?.slug;
  if (typeof creator !== "string" || typeof slug !== "string") return malformed("creator and slug required");
  const rec = await deps.marketplace.get(creator, slug);
  if (!rec) return notFound("listing not found");
  const now = (deps.now ?? (() => Date.now()))();
  if (action === "takedown") {
    const reason = typeof body?.reason === "string" && body.reason ? body.reason.slice(0, 200) : "admin";
    await deps.marketplace.setTakedown(creator, slug, now, reason);
    const resolved = await deps.marketplace.resolveReports(creator, slug, "taken-down", now);
    if (rec.bundleSha256Hex && deps.bundles) {
      await deps.bundles.delete(marketplaceBundleKey(creator, slug, rec.bundleSha256Hex)).catch(() => {});
    }
    return ok({ ok: true, resolvedReports: resolved });
  }
  if (action === "restore") {
    await deps.marketplace.setTakedown(creator, slug, null, null);
    const resolved = await deps.marketplace.resolveReports(creator, slug, "dismissed", now);
    const bundleKept = !!(rec.bundleSha256Hex && deps.bundles &&
      (await deps.bundles.head(marketplaceBundleKey(creator, slug, rec.bundleSha256Hex))));
    // A listing taken down by an admin lost its bundle: it stays out of search until the creator publishes again.
    return ok({ ok: true, resolvedReports: resolved, bundleKept });
  }
  const resolved = await deps.marketplace.resolveReports(creator, slug, "dismissed", now);
  return ok({ ok: true, resolvedReports: resolved });
}

export async function handleMarketplaceAdminReports(
  deps: MarketplaceReportDeps,
  q: { creator?: string; slug?: string; all?: boolean },
): Promise<HandlerResponse> {
  const reports = await deps.marketplace.listReports({
    ...(q.creator ? { creator: q.creator } : {}),
    ...(q.slug ? { slug: q.slug } : {}),
    openOnly: !q.all,
  });
  return ok({ reports });
}

// ──────────────────────────────────────────────────────────────────────
// Scanning
// ──────────────────────────────────────────────────────────────────────

/**
 * Receive a scanner-signed scan result. `.com` verifies it against the scanner's key and stores the grade only while
 * the listing still points at the bundle the scanner graded.
 */
export interface MarketplaceScanDeps {
  marketplace: MarketplaceStorage;
  /** Ed25519 pubkey of the Flagship-operated scanner. */
  scannerPubkey: Uint8Array;
  freshnessMs?: number;
  now?: () => number;
}

export async function handleMarketplaceScanResult(
  deps: MarketplaceScanDeps,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const freshnessMs = deps.freshnessMs ?? 60 * 60_000; // scans run async
  const b = body as { request?: Record<string, unknown>; signature?: unknown };
  const r = b?.request ?? {};
  if (
    typeof r.creator !== "string" ||
    typeof r.slug !== "string" ||
    typeof r.grade !== "string" ||
    typeof r.reportKey !== "string" ||
    typeof r.bundleSha256Hex !== "string" ||
    typeof r.scannedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (!["A", "B", "C", "D", "F"].includes(r.grade)) return malformed("grade must be A|B|C|D|F");
  if (Math.abs(now() - r.scannedAt) > freshnessMs) return forbidden("stale scan result");
  let sig: Uint8Array;
  try {
    sig = hexToBytes(b.signature);
  } catch {
    return malformed("invalid signature hex");
  }
  const claim: MarketplaceScanResult = {
    creator: r.creator,
    slug: r.slug,
    grade: r.grade as ScanGrade,
    reportKey: r.reportKey,
    bundleSha256Hex: r.bundleSha256Hex,
    scannedAt: r.scannedAt,
  };
  if (!verifyMarketplaceScanResult(claim, sig, deps.scannerPubkey)) return forbidden("invalid scanner signature");
  const updated = await deps.marketplace.setScanResult(r.creator, r.slug, claim.grade, r.reportKey, r.scannedAt, r.bundleSha256Hex);
  if (!updated) return notFound("listing not found, or it has a newer bundle");
  return ok({ ok: true, grade: r.grade });
}

/**
 * GET /api/internal/marketplace-scan-queue?staleDays=N: listings never scanned or scanned more than N days ago (30),
 * for the nightly scanner. Constant-time bearer like the other internal routes.
 */
export interface MarketplaceScanQueueDeps {
  marketplace: MarketplaceStorage;
  now?: () => number;
}

export async function handleMarketplaceScanQueue(
  deps: MarketplaceScanQueueDeps,
  presentedSecret: string | null,
  expectedSecret: string | undefined,
  staleDays: number | undefined,
): Promise<HandlerResponse> {
  if (!expectedSecret) return { status: 503, body: { error: "scan-queue not configured" } };
  if (!presentedSecret || !constantTimeEqual(presentedSecret, expectedSecret)) {
    return { status: 401, body: { error: "unauthorized" } };
  }
  const now = (deps.now ?? (() => Date.now()))();
  const days = Number.isFinite(staleDays) && (staleDays as number) > 0 ? (staleDays as number) : 30;
  const listings = await deps.marketplace.listNeedingScan(now - days * 24 * 60 * 60_000);
  return ok({
    staleDays: days,
    queue: listings.map((l) => ({
      creator: l.creator,
      slug: l.slug,
      bundleSha256Hex: l.bundleSha256Hex,
      bundleTreeDigest: l.bundleTreeDigest,
      bundleBytes: l.bundleBytes,
      manifestHashHex: l.manifestHashHex,
      scanCompletedAt: l.scanCompletedAt ?? null,
    })),
  });
}

export function serializeListing(r: MarketplaceListingRecord, blocked: readonly ScanGrade[] = DEFAULT_BLOCKED_INSTALL_GRADES) {
  return {
    creator: r.creator,
    slug: r.slug,
    name: r.name,
    tagline: r.tagline,
    description_md: r.descriptionMd,
    category: r.category,
    tags: r.tagsCsv.split(",").filter(Boolean),
    manifest_hash: r.manifestHashHex,
    manifest_json: r.manifestJson ?? "",
    bundle_sha256: r.bundleSha256Hex ?? null,
    bundle_tree_digest: r.bundleTreeDigest ?? null,
    bundle_bytes: r.bundleBytes ?? null,
    screenshots: JSON.parse(r.screenshotKeysJson) as string[],
    status: r.status,
    scan_grade: r.scanGrade ?? null,
    /** allow | caution (never scanned) | block (a blocked grade): what the install confirm shows. */
    install_gate: installGateDecision(r.scanGrade ?? null, blocked),
    install_count: r.installCount,
    featured: r.featuredUntil != null && r.featuredUntil > Date.now(),
    rank_score: Math.round(r.rankScore * 100) / 100,
    listed_at: r.listedAt,
    updated_at: r.updatedAt,
  };
}
