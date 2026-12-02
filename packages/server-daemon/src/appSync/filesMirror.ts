/**
 * The app's files folder kept close behind the primary (docs/app-sync-and-failover.md §5). Every round the standby
 * reads the primary's manifest (path, kind, size, mtime, mode), compares it with the manifest it last applied, asks for
 * an archive of what changed, unpacks it into its own folder and removes what the primary no longer has. Files are not
 * transactional: a file being written during a round is caught on the next one. Each step runs in a one-off helper
 * container with the app's volume as its only mount (no network, read-only root).
 */
import { assertNoHostPathInDockerArgs } from "../serviceRunner.js";
import { FILES_HELPER_IMAGE } from "../volumeDump.js";
import { isSafeRelativePath } from "./wire.js";

export interface FileEntry {
  /** "f" file, "l" symlink. */
  kind: "f" | "l";
  size: number;
  /** Seconds since the epoch, as find prints it (fractional). */
  mtime: string;
  mode: string;
}
export type FilesManifest = Record<string, FileEntry>;

/** Most files a manifest may list, and most bytes one archive round may carry. */
export const MANIFEST_MAX_ENTRIES = 500_000;
export const ROUND_MAX_BYTES = 1024 * 1024 * 1024;
export const ROUND_MAX_PATHS = 20_000;

function helper(volume: string, readonly: boolean, entrypoint: string, args: string[], stdin = false): string[] {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(volume)) throw new Error("app-sync: bad volume");
  const out = [
    "run",
    ...(stdin ? ["-i"] : []),
    "--rm",
    "--network",
    "none",
    "--cap-drop",
    "ALL",
    ...(readonly ? ["--cap-add", "DAC_READ_SEARCH"] : ["--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "FSETID"]),
    "--security-opt",
    "no-new-privileges",
    "--read-only",
    "--user",
    "0:0",
    "--mount",
    `type=volume,src=${volume},dst=/data${readonly ? ",readonly" : ""}`,
    "--entrypoint",
    entrypoint,
    FILES_HELPER_IMAGE,
    ...args,
  ];
  assertNoHostPathInDockerArgs(out);
  return out;
}

/** List every file and symlink: `kind \t size \t mtime \t mode \t path \0`. */
export function manifestArgs(volume: string): string[] {
  return helper(volume, true, "find", ["/data", "-xdev", "(", "-type", "f", "-o", "-type", "l", ")", "-printf", "%y\\t%s\\t%T@\\t%m\\t%P\\0"]);
}

/** Archive the NUL-separated paths read from stdin. */
export function archiveArgs(volume: string): string[] {
  return helper(volume, true, "tar", ["--numeric-owner", "-cf", "-", "-C", "/data", "--null", "--no-recursion", "--verbatim-files-from", "-T", "-"], true);
}

/** Unpack an archive from stdin into the folder. */
export function unpackArgs(volume: string): string[] {
  return helper(volume, false, "tar", ["--numeric-owner", "-xpf", "-", "-C", "/data"], true);
}

/** Remove the NUL-separated paths read from stdin (relative to the folder). */
export function removeArgs(volume: string): string[] {
  return helper(volume, false, "sh", ["-c", "cd /data && xargs -0 -r rm -f --"], true);
}

export function parseManifest(out: string): FilesManifest {
  const m: FilesManifest = {};
  let n = 0;
  for (const rec of out.split("\0")) {
    if (rec === "") continue;
    if (++n > MANIFEST_MAX_ENTRIES) throw new Error("the app's files folder has too many files to sync");
    const parts = rec.split("\t");
    if (parts.length < 5) continue;
    const [kind, size, mtime, mode] = parts as [string, string, string, string];
    const path = parts.slice(4).join("\t");
    if ((kind !== "f" && kind !== "l") || !isSafeRelativePath(path)) continue;
    const s = Number(size);
    if (!Number.isSafeInteger(s) || s < 0 || !/^\d+(\.\d+)?$/.test(mtime) || !/^[0-7]{1,4}$/.test(mode)) continue;
    m[path] = { kind, size: s, mtime, mode };
  }
  return m;
}

export function parseManifestJson(v: unknown): FilesManifest | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const out: FilesManifest = {};
  let n = 0;
  for (const [path, e] of Object.entries(v as Record<string, unknown>)) {
    if (++n > MANIFEST_MAX_ENTRIES || !isSafeRelativePath(path)) return null;
    const r = e as Record<string, unknown> | null;
    if (!r || (r.kind !== "f" && r.kind !== "l") || typeof r.size !== "number" || !Number.isSafeInteger(r.size) || r.size < 0) return null;
    if (typeof r.mtime !== "string" || !/^\d+(\.\d+)?$/.test(r.mtime) || typeof r.mode !== "string" || !/^[0-7]{1,4}$/.test(r.mode)) return null;
    out[path] = { kind: r.kind, size: r.size, mtime: r.mtime, mode: r.mode };
  }
  return out;
}

/** What a round moves: changed paths (batched under the round limits) and paths to remove. */
export function planRound(applied: FilesManifest, primary: FilesManifest): { fetch: string[]; remove: string[]; bytes: number; more: boolean } {
  const fetch: string[] = [];
  let bytes = 0;
  let more = false;
  for (const [path, e] of Object.entries(primary)) {
    const had = applied[path];
    if (had && had.kind === e.kind && had.size === e.size && had.mtime === e.mtime && had.mode === e.mode) continue;
    // One file larger than the round still goes, alone.
    if (fetch.length > 0 && (bytes + e.size > ROUND_MAX_BYTES || fetch.length >= ROUND_MAX_PATHS)) {
      more = true;
      continue;
    }
    fetch.push(path);
    bytes += e.size;
  }
  const remove = Object.keys(applied).filter((p) => !(p in primary));
  return { fetch, remove, bytes, more };
}

/** The manifest after a round: what was removed is gone, what was fetched now matches the primary. */
export function afterRound(applied: FilesManifest, primary: FilesManifest, fetched: string[], removed: string[]): FilesManifest {
  const next: FilesManifest = { ...applied };
  for (const p of removed) delete next[p];
  for (const p of fetched) if (primary[p]) next[p] = primary[p]!;
  return next;
}

/** The NUL-joined request body for an archive, every path checked. */
export function pathsBody(paths: string[]): Buffer {
  for (const p of paths) if (!isSafeRelativePath(p) || p.includes("\n")) throw new Error("app-sync: unsafe path");
  return Buffer.from(paths.join("\0"), "utf8");
}

export function parsePathsBody(body: Buffer): string[] | null {
  if (body.length === 0) return [];
  const paths = body.toString("utf8").split("\0");
  if (paths.length > ROUND_MAX_PATHS) return null;
  return paths.every((p) => isSafeRelativePath(p)) ? paths : null;
}
