/**
 * Pure scan-orchestration core. NO I/O of its own — every side
 * effect goes through an injected port (`ScanRunner`, `ReportStore`,
 * `ResultPoster`, `Clock`). This is the unit-tested deliverable; the
 * concrete adapters in `adapters.ts` are the live/operator edge.
 *
 * Flow per listing:
 *   1. runner.run(target)   — download the pinned bundle + tool chain (sandboxed)
 *   2. fold npm-audit/semgrep into the Trivy tallies + custom checks
 *   3. computeGrade()       — deterministic A–F policy (worst-dominates)
 *   4. assemble a deterministic JSON report
 *   5. reportStore.put()    — upload to R2 → reportKey
 *   6. sign + poster.post() — scanner-signed MarketplaceScanResult
 *
 * FAIL-CLOSED: if step 1 throws (download/tool/timeout/hash-mismatch/
 * sandbox), we DO NOT skip and we DO NOT pass. We grade the listing
 * `SCAN_ERROR_GRADE` (= "F"), still upload an error report, and still
 * post the *signed* result so `.com` records the failure. There is no
 * code path that yields a passing grade without a completed scan, and
 * no unsigned/bypass post path.
 */

import {
  computeGrade,
  foldSourceFindings,
  gradeScanError,
  summarizeTrivy,
  type GradeBreakdown,
} from "./grade.js";
import { runCustomChecks } from "./grade.js";
import {
  ScanRunnerError,
  type Clock,
  type ReportStore,
  type ResultPoster,
  type ScanArtifacts,
  type ScanRunner,
  type ScanTarget,
} from "./ports.js";
import { signScanResult, type ScanResult } from "./scanResult.js";
import type { Keypair } from "@flagship/protocol";

export interface ScanReport {
  schema: "flagship.marketplace-scan-report/v1";
  creator: string;
  slug: string;
  bundleSha256Hex: string;
  manifestHashHex: string;
  treeDigest: string;
  grade: GradeBreakdown["grade"];
  reasons: string[];
  scanError: string | null;
  trivy: GradeBreakdown["trivy"];
  customChecks: GradeBreakdown["customChecks"];
  tools: {
    npmAudit: ScanArtifacts["npmAudit"] | null;
    semgrep: ScanArtifacts["semgrep"] | null;
    raw: ScanArtifacts["raw"] | null;
  };
  scannedAt: number;
}

export interface ScanCoreDeps {
  runner: ScanRunner;
  reportStore: ReportStore;
  poster: ResultPoster;
  scanner: Keypair;
  now?: Clock;
  /** When true, compute + assemble but do NOT upload or post. */
  dryRun?: boolean;
}

export interface ScanOutcome {
  result: ScanResult;
  report: ScanReport;
  /** The signed body that was (or, in dry-run, would be) posted. */
  signedBody: { request: ScanResult; signature: string };
  posted: boolean;
}

/** Deterministic report key: one per (creator, slug, bundle), so a rescan of the same bundle overwrites it. */
export function reportKeyFor(creator: string, slug: string, bundleSha256Hex: string): string {
  return `${creator}/${slug}/${bundleSha256Hex}.json`;
}

/**
 * Build the grade + report for a target. Pure given its artifacts:
 * the same artifacts always produce the same report (modulo the
 * injected clock). On a `ScanRunnerError` it returns the fail-closed
 * grade — it can never produce a passing grade here.
 */
export function assess(
  target: ScanTarget,
  artifactsOrError: ScanArtifacts | ScanRunnerError,
  scannedAt: number,
): { breakdown: GradeBreakdown; report: ScanReport } {
  const failed = (reason: string, detail: string) => {
    const breakdown = gradeScanError(`${reason}: ${detail}`);
    const report: ScanReport = {
      schema: "flagship.marketplace-scan-report/v1",
      creator: target.creator,
      slug: target.slug,
      bundleSha256Hex: target.bundleSha256Hex,
      manifestHashHex: target.manifestHashHex,
      // No verified tree: name the one the listing pins, never an empty or forged digest.
      treeDigest: target.bundleTreeDigest,
      grade: breakdown.grade,
      reasons: breakdown.reasons,
      scanError: reason,
      trivy: breakdown.trivy,
      customChecks: breakdown.customChecks,
      tools: { npmAudit: null, semgrep: null, raw: null },
      scannedAt,
    };
    return { breakdown, report };
  };
  if (artifactsOrError instanceof ScanRunnerError) return failed(artifactsOrError.reason, artifactsOrError.message);
  const a = artifactsOrError;
  // Defence in depth: never grade files other than the ones the listing pins.
  if (a.treeDigest !== target.bundleTreeDigest) {
    return failed("bundle-tree-mismatch", `scanned ${a.treeDigest} but the listing pins ${target.bundleTreeDigest}`);
  }
  const baseChecks = runCustomChecks(a.manifest);
  const folded = foldSourceFindings(summarizeTrivy(a.trivy), a.npmAudit, a.semgrep, baseChecks);
  const breakdown = computeGrade(folded.trivy, folded.customChecks);
  const report: ScanReport = {
    schema: "flagship.marketplace-scan-report/v1",
    creator: target.creator,
    slug: target.slug,
    bundleSha256Hex: target.bundleSha256Hex,
    manifestHashHex: target.manifestHashHex,
    treeDigest: a.treeDigest,
    grade: breakdown.grade,
    reasons: breakdown.reasons,
    scanError: null,
    trivy: breakdown.trivy,
    customChecks: breakdown.customChecks,
    tools: { npmAudit: a.npmAudit, semgrep: a.semgrep, raw: a.raw },
    scannedAt,
  };
  return { breakdown, report };
}

/** Deterministic, stable JSON serialization of a report. */
export function serializeReport(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

/**
 * Scan one target end-to-end. Always produces a signed result and
 * (unless dryRun) posts it. Fail-closed: a runner error becomes an
 * F-grade signed post, never a skip and never a pass.
 */
export async function scanTarget(
  deps: ScanCoreDeps,
  target: ScanTarget,
): Promise<ScanOutcome> {
  const now = (deps.now ?? (() => Date.now()))();

  let artifactsOrError: ScanArtifacts | ScanRunnerError;
  try {
    artifactsOrError = await deps.runner.run(target);
  } catch (err) {
    artifactsOrError =
      err instanceof ScanRunnerError
        ? err
        : new ScanRunnerError(
            err instanceof Error ? err.message : String(err),
            "runner-threw",
          );
  }

  const { breakdown, report } = assess(target, artifactsOrError, now);
  const json = serializeReport(report);
  const key = reportKeyFor(target.creator, target.slug, target.bundleSha256Hex);

  const result: ScanResult = {
    creator: target.creator,
    slug: target.slug,
    grade: breakdown.grade,
    reportKey: key,
    bundleSha256Hex: target.bundleSha256Hex,
    scannedAt: now,
  };

  // Sign FIRST (pure) so even dry-run callers can inspect/round-trip
  // the exact bytes `.com` will verify.
  const signedBody = signScanResult(result, deps.scanner);

  if (deps.dryRun) {
    return { result, report, signedBody, posted: false };
  }

  // Upload the report; if R2 fails we still post the signed result
  // (with the computed reportKey) so `.com` records the grade — the
  // report URL just 404s until the next scan re-uploads. We never
  // upgrade the grade to compensate.
  try {
    await deps.reportStore.put(key, json);
  } catch {
    /* non-fatal: grade still posts; report re-uploads next cycle */
  }

  await deps.poster.post(target.creator, target.slug, signedBody);
  return { result, report, signedBody, posted: true };
}
