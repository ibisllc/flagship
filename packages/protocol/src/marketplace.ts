/**
 * Marketplace domain: the signed listing and its code bundle, the creator's delist, the owner's install order and
 * the scanner's signed grade (docs/marketplace.md). The listing, scan and delist formats moved to v2 / were added in
 * 0.5, before the marketplace first opened; nothing signed the v1 forms in production.
 */
import { ed } from "./edSync.js";
import { integerFieldGuard, validateNoSepCtrl } from "./canonicalBase.js";
import type { Bytes, Keypair } from "./types.js";

const TAG_MARKETPLACE_SCAN_RESULT = "flagship/marketplace-scan-result/v2";

/**
 * Result of the marketplace security scan, posted by the scanner service to .com. Signed by the Flagship-operated
 * scanner's key (`.com` holds its public half as MARKETPLACE_SCANNER_PUBKEY_HEX). A grade names the exact bundle it
 * graded: `.com` keeps it only while the listing still points at that bundle, so a republish is ungraded until scanned.
 */
export interface MarketplaceScanResult {
  creator: string;
  slug: string;
  grade: "A" | "B" | "C" | "D" | "F";
  /** R2 object key for the full report. */
  reportKey: string;
  /** SHA-256 (hex) of the bundle bytes scanned (`MarketplaceListRequest.bundleSha256Hex`). */
  bundleSha256Hex: string;
  scannedAt: number;
}

export function canonicalMarketplaceScanResult(r: MarketplaceScanResult): Bytes {
  for (const k of ["creator", "slug", "grade", "reportKey", "bundleSha256Hex"] as const) validateNoSepCtrl(k, r[k]);
  integerFieldGuard("scannedAt", r.scannedAt);
  return new TextEncoder().encode(
    [TAG_MARKETPLACE_SCAN_RESULT, r.creator, r.slug, r.grade, r.reportKey, r.bundleSha256Hex, r.scannedAt].join("|"),
  );
}

export function signMarketplaceScanResult(r: MarketplaceScanResult, scanner: Keypair): Bytes {
  return ed.sign(canonicalMarketplaceScanResult(r), scanner.privateKey);
}
export function verifyMarketplaceScanResult(r: MarketplaceScanResult, sig: Bytes, scannerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalMarketplaceScanResult(r), scannerPub);
  } catch {
    return false;
  }
}

// ──────────────────────────────────────────────────────────────────────
// Marketplace listing (v2: the app's code travels as a pinned bundle)
// ──────────────────────────────────────────────────────────────────────

/** Largest bundle `.com` stores (bytes of the gzipped bundle). */
export const MARKETPLACE_BUNDLE_MAX_BYTES = 20 * 1024 * 1024;

/**
 * A listing, signed by the creator's server (its box key) or the creator's account key. The app's code is a bundle
 * (`flagship/marketplace-bundle/v1`, see marketplaceBundle.ts) the creator's server uploaded to `.com` first; the
 * listing pins it twice: `bundleSha256Hex` (the stored bytes) and `bundleTreeDigest` (the files inside, the same
 * digest a box records for an app it built). Installs, the scanner and takedowns all act on that one bundle.
 *
 * `manifestJson` is the bundle's `flagship.app.json`, carried for display; it is not in the canonical bytes but bound
 * through `manifestHashHex`, which `.com` checks against it.
 */
export interface MarketplaceListRequest {
  creator: string;
  slug: string;
  name: string;
  tagline: string;
  descriptionMd: string;
  category: string;
  tagsCsv: string;
  manifestHashHex: string;
  manifestJson: string;
  bundleSha256Hex: string;
  bundleTreeDigest: string;
  bundleBytes: number;
  screenshotKeys: string[];
  status: "listed" | "private";
  issuedAt: number;
}

const TAG_MARKETPLACE_LIST = "flagship/marketplace-list/v2";

export function canonicalMarketplaceList(r: MarketplaceListRequest): Bytes {
  // descriptionMd is markdown (tables use '|', paragraphs newlines); every other field refuses the separator, so
  // the one free field between them still splits one way only.
  for (const k of ["creator", "slug", "name", "tagline", "category", "tagsCsv", "manifestHashHex", "bundleSha256Hex", "bundleTreeDigest", "status"] as const) {
    validateNoSepCtrl(k, r[k]);
  }
  for (const key of r.screenshotKeys) validateNoSepCtrl("screenshotKeys", key);
  integerFieldGuard("bundleBytes", r.bundleBytes);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode(
    [
      TAG_MARKETPLACE_LIST,
      r.creator,
      r.slug,
      r.name,
      r.tagline,
      r.descriptionMd,
      r.category,
      r.tagsCsv,
      r.manifestHashHex,
      r.bundleSha256Hex,
      r.bundleTreeDigest,
      r.bundleBytes,
      r.screenshotKeys.join(","),
      r.status,
      r.issuedAt,
    ].join("|"),
  );
}

export function signMarketplaceList(r: MarketplaceListRequest, signer: Keypair): Bytes {
  return ed.sign(canonicalMarketplaceList(r), signer.privateKey);
}

export function verifyMarketplaceList(r: MarketplaceListRequest, sig: Bytes, signerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalMarketplaceList(r), signerPub);
  } catch {
    return false;
  }
}

/**
 * The creator's server uploading a bundle (`PUT /api/marketplace/<creator>/<slug>/bundle`): signed by the same signer
 * set as a listing, over the bundle's SHA-256 and length, so `.com` stores only bytes a creator's server vouched for.
 */
export interface MarketplaceBundleUpload {
  creator: string;
  slug: string;
  bundleSha256Hex: string;
  bundleBytes: number;
  issuedAt: number;
}

const TAG_MARKETPLACE_BUNDLE = "flagship/marketplace-bundle-upload/v1";

export function canonicalMarketplaceBundleUpload(r: MarketplaceBundleUpload): Bytes {
  for (const k of ["creator", "slug", "bundleSha256Hex"] as const) validateNoSepCtrl(k, r[k]);
  integerFieldGuard("bundleBytes", r.bundleBytes);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode(
    [TAG_MARKETPLACE_BUNDLE, r.creator, r.slug, r.bundleSha256Hex, r.bundleBytes, r.issuedAt].join("|"),
  );
}

export function verifyMarketplaceBundleUpload(r: MarketplaceBundleUpload, sig: Bytes, signerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalMarketplaceBundleUpload(r), signerPub);
  } catch {
    return false;
  }
}

/** The creator taking their own listing down (`DELETE /api/marketplace/<creator>/<slug>`), same signer set. */
export interface MarketplaceDelistRequest {
  creator: string;
  slug: string;
  issuedAt: number;
}

const TAG_MARKETPLACE_DELIST = "flagship/marketplace-delist/v1";

export function canonicalMarketplaceDelist(r: MarketplaceDelistRequest): Bytes {
  validateNoSepCtrl("creator", r.creator);
  validateNoSepCtrl("slug", r.slug);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode([TAG_MARKETPLACE_DELIST, r.creator, r.slug, r.issuedAt].join("|"));
}

export function verifyMarketplaceDelist(r: MarketplaceDelistRequest, sig: Bytes, signerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalMarketplaceDelist(r), signerPub);
  } catch {
    return false;
  }
}

/**
 * The owner ordering their own server to install a listing (`POST /api/screens/marketplace/install` on that server).
 * Signed by the owner's account key, the same authority as any app install. It pins the bundle the owner saw, so the
 * server installs exactly that code or nothing: a listing changed since is refused, never installed silently.
 */
export interface MarketplaceInstallOrder {
  serverId: string;
  creator: string;
  slug: string;
  bundleSha256Hex: string;
  issuedAt: number;
}

const TAG_MARKETPLACE_INSTALL = "flagship/marketplace-install/v1";

export function canonicalMarketplaceInstall(r: MarketplaceInstallOrder): Bytes {
  for (const k of ["serverId", "creator", "slug", "bundleSha256Hex"] as const) validateNoSepCtrl(k, r[k]);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode(
    [TAG_MARKETPLACE_INSTALL, r.serverId, r.creator, r.slug, r.bundleSha256Hex, r.issuedAt].join("|"),
  );
}

export function signMarketplaceInstall(r: MarketplaceInstallOrder, owner: Keypair): Bytes {
  return ed.sign(canonicalMarketplaceInstall(r), owner.privateKey);
}

export function verifyMarketplaceInstall(r: MarketplaceInstallOrder, sig: Bytes, ownerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalMarketplaceInstall(r), ownerPub);
  } catch {
    return false;
  }
}

// ──────────────────────────────────────────────────────────────────────
// Creator self-serve pricing (#15)
// ──────────────────────────────────────────────────────────────────────

/**
 * Creator-signed price change for their OWN listing. Signed by the
 * creator's account IRK (phone) OR a non-revoked server identity key of
 * the creator's account (box-originated) — the SAME signer set `.com`
 * already accepts for `MarketplaceListRequest`. `.com` gates the handler
 * to the listing's creator and caps `priceUsdCents` at MAX_APP_PRICE_CENTS.
 * `0` makes the app free.
 */
export interface SetAppPriceRequest {
  creator: string;
  slug: string;
  priceUsdCents: number;
  issuedAt: number;
}

const TAG_MARKETPLACE_SET_PRICE = "flagship/marketplace-set-price/v1";

function canonicalSetAppPrice(r: SetAppPriceRequest): Bytes {
  validateNoSepCtrl("creator", r.creator);
  validateNoSepCtrl("slug", r.slug);
  integerFieldGuard("priceUsdCents", r.priceUsdCents);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode(
    [
      TAG_MARKETPLACE_SET_PRICE,
      r.creator,
      r.slug,
      r.priceUsdCents,
      r.issuedAt,
    ].join("|"),
  );
}

export function signSetAppPrice(r: SetAppPriceRequest, signer: Keypair): Bytes {
  return ed.sign(canonicalSetAppPrice(r), signer.privateKey);
}

export function verifySetAppPrice(r: SetAppPriceRequest, sig: Bytes, signerPub: Bytes): boolean {
  try {
    return ed.verify(sig, canonicalSetAppPrice(r), signerPub);
  } catch {
    return false;
  }
}

// ──────────────────────────────────────────────────────────────────────
// Developer console — signed read of a creator's own sales ledger (#15)
// ──────────────────────────────────────────────────────────────────────

/**
 * A creator's signed proof-of-ownership for reading their OWN payout
 * ledger (`GET /api/developer/sales/:creator`). The sales/revenue data is
 * sensitive, so unlike the public purchases list this read is gated: the
 * creator signs `creator|issuedAt` with their account IRK (or a
 * non-revoked server identity of their account), and `.com` verifies it +
 * freshness-checks `issuedAt` before returning the ledger.
 */
export interface DeveloperSalesReadRequest {
  creator: string;
  issuedAt: number;
}

const TAG_DEVELOPER_SALES_READ = "flagship/developer-sales-read/v1";

function canonicalDeveloperSalesRead(r: DeveloperSalesReadRequest): Bytes {
  validateNoSepCtrl("creator", r.creator);
  integerFieldGuard("issuedAt", r.issuedAt);
  return new TextEncoder().encode(
    [TAG_DEVELOPER_SALES_READ, r.creator, r.issuedAt].join("|"),
  );
}

export function signDeveloperSalesRead(r: DeveloperSalesReadRequest, signer: Keypair): Bytes {
  return ed.sign(canonicalDeveloperSalesRead(r), signer.privateKey);
}

export function verifyDeveloperSalesRead(
  r: DeveloperSalesReadRequest,
  sig: Bytes,
  signerPub: Bytes,
): boolean {
  try {
    return ed.verify(sig, canonicalDeveloperSalesRead(r), signerPub);
  } catch {
    return false;
  }
}
