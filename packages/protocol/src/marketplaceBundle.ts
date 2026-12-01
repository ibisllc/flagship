/**
 * A marketplace app's code as it travels (docs/marketplace.md "The bundle"): the creator's working tree, text files
 * and binaries, with `flagship.app.json` at its root, as one deterministic JSON document. Callers gzip it (Node's
 * zlib) for upload; the listing signs the SHA-256 of those gzipped bytes and the tree digest of the files inside.
 *
 * The same tree, decoded, is what an installing server builds from its runtime base and what the scanner reads.
 */

import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

export const MARKETPLACE_BUNDLE_KIND = "flagship/marketplace-bundle/v1";
/** Largest decoded bundle (bytes of the JSON); a gzip bomb stops here. */
export const MARKETPLACE_BUNDLE_MAX_DECODED_BYTES = 64 * 1024 * 1024;
export const MARKETPLACE_BUNDLE_MAX_FILES = 2000;

export interface MarketplaceBundleTree {
  /** UTF-8 text files by path. */
  files: Record<string, string>;
  /** Other files by path. */
  binaries: Record<string, Uint8Array>;
}

const SEGMENT = /^[A-Za-z0-9._@+-][A-Za-z0-9._@+ -]*$/;

/** A relative path with plain segments: no `..`, no absolute path, no backslash, no control characters. */
export function isSafeBundlePath(p: string): boolean {
  if (p.length === 0 || p.length > 512 || p.startsWith("/")) return false;
  return p.split("/").every((seg) => seg !== "." && seg !== ".." && SEGMENT.test(seg));
}

function toBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

function fromBase64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The bundle document, keys sorted, so the same tree always gives the same bytes. */
export function encodeMarketplaceBundle(tree: MarketplaceBundleTree): Uint8Array {
  const paths = [...Object.keys(tree.files), ...Object.keys(tree.binaries)];
  if (paths.length > MARKETPLACE_BUNDLE_MAX_FILES) throw new Error(`a bundle holds at most ${MARKETPLACE_BUNDLE_MAX_FILES} files`);
  if (new Set(paths).size !== paths.length) throw new Error("a path is both a text file and a binary");
  for (const p of paths) if (!isSafeBundlePath(p)) throw new Error(`unsafe path in bundle: ${JSON.stringify(p)}`);
  if (typeof tree.files["flagship.app.json"] !== "string") throw new Error("a bundle needs flagship.app.json at its root");
  const files: Record<string, string> = {};
  for (const p of Object.keys(tree.files).sort()) files[p] = tree.files[p]!;
  const binaries: Record<string, string> = {};
  for (const p of Object.keys(tree.binaries).sort()) binaries[p] = toBase64(tree.binaries[p]!);
  return new TextEncoder().encode(JSON.stringify({ kind: MARKETPLACE_BUNDLE_KIND, files, binaries }));
}

export type DecodedBundle = { ok: true; tree: MarketplaceBundleTree } | { ok: false; reason: string };

/** Parse and check a decoded (gunzipped) bundle document. */
export function decodeMarketplaceBundle(bytes: Uint8Array): DecodedBundle {
  if (bytes.length > MARKETPLACE_BUNDLE_MAX_DECODED_BYTES) return { ok: false, reason: "bundle too large" };
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return { ok: false, reason: "bundle is not JSON" };
  }
  const d = doc as { kind?: unknown; files?: unknown; binaries?: unknown };
  if (!d || typeof d !== "object" || d.kind !== MARKETPLACE_BUNDLE_KIND) return { ok: false, reason: "not a marketplace bundle" };
  if (!d.files || typeof d.files !== "object" || !d.binaries || typeof d.binaries !== "object") {
    return { ok: false, reason: "bundle has no files" };
  }
  const files: Record<string, string> = {};
  const binaries: Record<string, Uint8Array> = {};
  let count = 0;
  for (const [p, v] of Object.entries(d.files as Record<string, unknown>)) {
    if (!isSafeBundlePath(p) || typeof v !== "string") return { ok: false, reason: `bad file in bundle: ${JSON.stringify(p)}` };
    files[p] = v;
    count++;
  }
  for (const [p, v] of Object.entries(d.binaries as Record<string, unknown>)) {
    if (!isSafeBundlePath(p) || typeof v !== "string" || p in files) return { ok: false, reason: `bad file in bundle: ${JSON.stringify(p)}` };
    try {
      binaries[p] = fromBase64(v);
    } catch {
      return { ok: false, reason: `bad file in bundle: ${JSON.stringify(p)}` };
    }
    count++;
  }
  if (count > MARKETPLACE_BUNDLE_MAX_FILES) return { ok: false, reason: "bundle has too many files" };
  if (typeof files["flagship.app.json"] !== "string") return { ok: false, reason: "bundle has no flagship.app.json" };
  return { ok: true, tree: { files, binaries } };
}

/**
 * The tree digest of a bundle's files: SHA-256 over the sorted paths, each with the SHA-256 of its bytes. Byte for
 * byte the digest a box records for an app it built (server-daemon appLineage.ts `treeDigest`), so the listing, the
 * installing server and the scanner all name the same files the same way.
 */
export function marketplaceTreeDigest(tree: MarketplaceBundleTree): string {
  const enc = new TextEncoder();
  const entries = new Map<string, Uint8Array>();
  for (const [p, c] of Object.entries(tree.files)) entries.set(p, enc.encode(c));
  for (const [p, b] of Object.entries(tree.binaries)) entries.set(p, b);
  const h = sha256.create().update(enc.encode("flagship/app-tree/v1\n"));
  for (const p of [...entries.keys()].sort()) {
    h.update(enc.encode(`${p}\0${bytesToHex(sha256(entries.get(p)!))}\n`));
  }
  return `tree:${bytesToHex(h.digest())}`;
}
