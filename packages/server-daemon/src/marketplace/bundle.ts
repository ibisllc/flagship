/**
 * Pack an app built on this box into a marketplace bundle, and unpack one (docs/marketplace.md "The bundle"). The
 * bundle is the app's working tree exactly as an edit would start from it: the text files and the binaries, without
 * the box's own build files or dependency folders.
 */
import { createHash } from "node:crypto";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import {
  decodeMarketplaceBundle,
  encodeMarketplaceBundle,
  MARKETPLACE_BUNDLE_MAX_BYTES,
  MARKETPLACE_BUNDLE_MAX_DECODED_BYTES,
  type MarketplaceBundleTree,
} from "@flagship/protocol";
import { treeDigest } from "../appLineage.js";
import { readCarriedBinaries, readServiceSource } from "../llm/serviceSource.js";

export interface PackedBundle {
  bytes: Uint8Array;
  sha256Hex: string;
  treeDigest: string;
  manifestJson: string;
}

export const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

/** Why an app can't be listed, in words for its owner, or null. */
export function unlistableReason(manifestJson: string): string | null {
  let m: { runtime?: { base?: unknown; image?: unknown } };
  try {
    m = JSON.parse(manifestJson);
  } catch {
    return "Its flagship.app.json isn't valid JSON.";
  }
  // A listed app is built from source on the installing server's runtime base; an app that brings its own image or
  // Dockerfile can't be, and the scanner could not see what it runs.
  if (typeof m.runtime?.base !== "string" || !m.runtime.base) {
    return "Only apps that name a runtime (runtime.base) can be published.";
  }
  return null;
}

export async function packServiceBundle(
  workingDir: string,
  serviceId: string,
): Promise<{ ok: true; bundle: PackedBundle } | { ok: false; reason: string }> {
  const src = await readServiceSource(workingDir, serviceId);
  if (!src.ok) return src;
  const manifestJson = src.files["flagship.app.json"]!;
  const refused = unlistableReason(manifestJson);
  if (refused) return { ok: false, reason: refused };
  const binaries = await readCarriedBinaries(join(workingDir, serviceId));
  let encoded: Uint8Array;
  try {
    encoded = encodeMarketplaceBundle({ files: src.files, binaries });
  } catch (e) {
    return { ok: false, reason: (e as Error).message };
  }
  const bytes = new Uint8Array(gzipSync(encoded, { level: 9 }));
  if (bytes.length > MARKETPLACE_BUNDLE_MAX_BYTES) {
    return { ok: false, reason: `The app is too large to publish (${Math.ceil(bytes.length / 1048576)} MB packed; the limit is ${MARKETPLACE_BUNDLE_MAX_BYTES / 1048576} MB).` };
  }
  return {
    ok: true,
    bundle: { bytes, sha256Hex: sha256Hex(bytes), treeDigest: treeDigest(src.files, binaries), manifestJson },
  };
}

export function unpackBundle(gz: Uint8Array): { ok: true; tree: MarketplaceBundleTree; treeDigest: string } | { ok: false; reason: string } {
  let raw: Buffer;
  try {
    raw = gunzipSync(gz, { maxOutputLength: MARKETPLACE_BUNDLE_MAX_DECODED_BYTES });
  } catch {
    return { ok: false, reason: "the bundle is not a readable gzip file, or too large" };
  }
  const decoded = decodeMarketplaceBundle(new Uint8Array(raw));
  if (!decoded.ok) return decoded;
  return { ok: true, tree: decoded.tree, treeDigest: treeDigest(decoded.tree.files, decoded.tree.binaries) };
}
