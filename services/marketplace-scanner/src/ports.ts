/**
 * Injected ports — every real-world side effect (git clone, npm
 * audit, trivy fs, semgrep, R2 upload, the signed HTTP postback) sits
 * behind one of these interfaces so the pure scan core
 * (`scanner.ts`) is unit-testable with deterministic fakes and the
 * vitest gate NEVER execs git/npm/trivy/semgrep/docker or touches the
 * network. The concrete implementations live in `adapters.ts` and are
 * exercised only at the live/operator edge.
 */

import type {
  NpmAuditResult,
  SemgrepResult,
  TrivyVulnerability,
} from "./grade.js";

/** What the scanner is asked to scan: a listing's pinned code bundle (docs/marketplace.md). */
export interface ScanTarget {
  creator: string;
  slug: string;
  /** SHA-256 of the bundle bytes the listing pins; the runner downloads them and checks this first. */
  bundleSha256Hex: string;
  /** The listing's tree digest of the files inside (`tree:<hex>`); the runner checks it after unpacking. */
  bundleTreeDigest: string;
  manifestHashHex: string;
}

/**
 * One completed scan of a checked-out source tree. A runner returns
 * this ONLY when the clone-at-hash succeeded and every tool ran to
 * completion. Any failure path MUST throw `ScanRunnerError` (never
 * return a partial/clean result) so the core fails closed.
 */
export interface ScanArtifacts {
  /** The tree digest of the files the runner unpacked and scanned (`tree:<hex>`); the core checks it against the
   *  listing's, so a grade never names files it didn't see. */
  treeDigest: string;
  /** Parsed flagship.app.json from the bundle (or undefined). */
  manifest: unknown;
  /** `trivy fs` findings, severity-tagged. */
  trivy: TrivyVulnerability[];
  /** `npm audit --json` rolled up by severity. */
  npmAudit: NpmAuditResult;
  /** `semgrep --config=p/owasp-top-ten --json` rolled up by severity. */
  semgrep: SemgrepResult;
  /** Free-form raw tool output kept verbatim in the report for audit. */
  raw: {
    trivy?: unknown;
    npmAudit?: unknown;
    semgrep?: unknown;
  };
}

/**
 * Thrown by a `ScanRunner` when scanning could not complete: the download failed or did not match the listing, a tool
 * errored or timed out, the sandbox broke. The core turns this
 * into the fail-closed `SCAN_ERROR_GRADE` — it is NEVER a silent
 * pass.
 */
export class ScanRunnerError extends Error {
  constructor(
    message: string,
    /** Stable reason slug for the report (e.g. "clone-hash-mismatch"). */
    public readonly reason: string,
  ) {
    super(message);
    this.name = "ScanRunnerError";
  }
}

/**
 * Downloads the pinned bundle, unpacks it into a throwaway folder and runs the tool chain. The ONLY contract: resolve
 * with `ScanArtifacts` iff everything completed and the bundle matched; otherwise reject with `ScanRunnerError`. It must NOT swallow errors into a
 * clean result.
 */
export interface ScanRunner {
  run(target: ScanTarget): Promise<ScanArtifacts>;
}

/** Uploads the JSON report to R2 and returns the object key. */
export interface ReportStore {
  /** Returns the stored object key (the envelope's `reportKey`). */
  put(key: string, json: string): Promise<string>;
}

/** Posts the signed `{request, signature}` body to `.com`. */
export interface ResultPoster {
  post(creator: string, slug: string, body: unknown): Promise<void>;
}

/** Source of listings that need a scan (the landed scan-queue endpoint). */
export interface QueueSource {
  list(): Promise<ScanTarget[]>;
}

/** Injectable clock for deterministic `scannedAt` in tests. */
export type Clock = () => number;
