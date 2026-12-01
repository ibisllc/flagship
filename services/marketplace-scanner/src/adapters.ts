/**
 * THIN REAL ADAPTERS — the live/operator edge.
 *
 * These download bundles from `.com`, shell out to npm / trivy / semgrep and talk to R2 and
 * `.com`. They are deliberately NOT exercised by the vitest gate
 * (those binaries + network are not in CI); the pure core in
 * `scanner.ts` is the unit-tested deliverable. Every adapter
 * FAIL-CLOSES: any tool/IO failure throws `ScanRunnerError` (the core
 * turns that into the F grade) — none of them ever returns a clean
 * result on error.
 *
 * The bundle is unpacked and scanned inside a throwaway temp dir that is always removed; the nightly runs on a
 * GitHub-hosted runner (.github/workflows/marketplace-scan.yml), never on a box that holds anyone's data.
 */

import { execFile } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import {
  decodeMarketplaceBundle,
  marketplaceTreeDigest,
  MARKETPLACE_BUNDLE_MAX_DECODED_BYTES,
} from "@flagship/protocol";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import {
  ScanRunnerError,
  type QueueSource,
  type ReportStore,
  type ResultPoster,
  type ScanArtifacts,
  type ScanRunner,
  type ScanTarget,
} from "./ports.js";
import type { NpmAuditResult, SemgrepResult } from "./grade.js";
import {
  findingsToVulnerabilities,
  parseTrivyJson,
  type Finding,
  type TrivyRunner,
} from "./trivy.js";

const execFileP = promisify(execFile);
const STEP_TIMEOUT_MS = 10 * 60_000;

async function run(
  cmd: string,
  args: string[],
  cwd: string,
  reason: string,
): Promise<string> {
  try {
    const { stdout } = await execFileP(cmd, args, {
      cwd,
      timeout: STEP_TIMEOUT_MS,
      maxBuffer: 64 * 1024 * 1024,
      encoding: "utf8",
    });
    return stdout;
  } catch (err) {
    // npm audit / trivy / semgrep exit non-zero WHEN THEY FIND
    // issues — that is success-with-findings, and the stdout still
    // holds the JSON. Only a missing binary / timeout / no-stdout is
    // a genuine fail-closed error.
    const e = err as { stdout?: string; killed?: boolean; code?: string };
    if (e && typeof e.stdout === "string" && e.stdout.length > 0 && !e.killed) {
      return e.stdout;
    }
    throw new ScanRunnerError(
      `${cmd} failed: ${err instanceof Error ? err.message : String(err)}`,
      reason,
    );
  }
}

/**
 * REAL `TrivyRunner` — the injected container/source vulnerability
 * seam. Shells out to the `trivy` binary; the `imageRef` is either a
 * built container image ref (`trivy image <ref>`) or a local source
 * path (`trivy fs <path>`), discriminated by the `docker://` prefix.
 *
 * TODO(live): this is NOT exercised by the vitest gate — Trivy + Docker
 * are not present in CI / the dev sandbox. The pipeline tests inject
 * `FakeTrivyRunner` instead. Wire the real binary + its rootless/
 * no-net sandbox flags in the deployment unit, then smoke it against a
 * known-vulnerable image (e.g. an old `node:18` tag).
 */
export class ExecTrivyRunner implements TrivyRunner {
  constructor(private readonly cwd: string = process.cwd()) {}

  async scan(imageRef: string): Promise<Finding[]> {
    const isImage = imageRef.startsWith("docker://");
    const ref = isImage ? imageRef.slice("docker://".length) : imageRef;
    const args = isImage
      ? ["image", "--quiet", "--no-progress", "--format", "json", "--severity", "CRITICAL,HIGH,MEDIUM,LOW", ref]
      : ["fs", "--quiet", "--no-progress", "--format", "json", "--severity", "CRITICAL,HIGH,MEDIUM,LOW", ref];
    const out = await run("trivy", args, this.cwd, "trivy-failed");
    let parsed: unknown;
    try {
      parsed = JSON.parse(out);
    } catch {
      throw new ScanRunnerError("trivy produced non-JSON output", "trivy-parse-failed");
    }
    return parseTrivyJson(parsed);
  }
}

/** Downloads a listing's pinned bundle from `.com`; throws on anything but the exact bytes. */
export type BundleFetcher = (target: ScanTarget) => Promise<Uint8Array>;

export function httpBundleFetcher(apiBase: string): BundleFetcher {
  return async (t) => {
    const res = await fetch(`${apiBase}/api/marketplace/${encodeURIComponent(t.creator)}/${encodeURIComponent(t.slug)}/bundle`);
    if (!res.ok) throw new ScanRunnerError(`bundle download returned ${res.status}`, "bundle-download-failed");
    return new Uint8Array(await res.arrayBuffer());
  };
}

/**
 * Real ScanRunner: download the pinned bundle → check its SHA-256 → unpack it into a temp folder → check its tree
 * digest → `trivy fs` + `npm audit` (a lockfile is made first when the app has none, scripts never run) +
 * `semgrep p/owasp-top-ten`. Throws `ScanRunnerError` on ANY failure (the core fail-closes to F).
 */
export class ExecScanRunner implements ScanRunner {
  constructor(
    private readonly fetchBundle: BundleFetcher,
    private readonly trivy: TrivyRunner = new ExecTrivyRunner(),
  ) {}

  async run(target: ScanTarget): Promise<ScanArtifacts> {
    const gz = await this.fetchBundle(target);
    if (sha256Hex(gz) !== target.bundleSha256Hex) {
      throw new ScanRunnerError("the download did not match the listing's SHA-256", "bundle-sha-mismatch");
    }
    let raw: Buffer;
    try {
      raw = gunzipSync(gz, { maxOutputLength: MARKETPLACE_BUNDLE_MAX_DECODED_BYTES });
    } catch {
      throw new ScanRunnerError("the bundle is not a readable gzip file, or too large", "bundle-unreadable");
    }
    const decoded = decodeMarketplaceBundle(new Uint8Array(raw));
    if (!decoded.ok) throw new ScanRunnerError(decoded.reason, "bundle-invalid");
    const treeDigest = marketplaceTreeDigest(decoded.tree);
    if (treeDigest !== target.bundleTreeDigest) {
      throw new ScanRunnerError(`unpacked ${treeDigest}, the listing pins ${target.bundleTreeDigest}`, "bundle-tree-mismatch");
    }

    const work = await mkdtemp(join(tmpdir(), "flagship-scan-"));
    const app = join(work, "app");
    try {
      const entries: Array<[string, string | Uint8Array]> = [
        ...Object.entries(decoded.tree.files),
        ...Object.entries(decoded.tree.binaries),
      ];
      for (const [p, content] of entries) {
        const dest = join(app, p);
        await mkdir(dirname(dest), { recursive: true });
        await writeFile(dest, content);
      }
      let manifest: unknown;
      try {
        manifest = JSON.parse(decoded.tree.files["flagship.app.json"]!);
      } catch {
        manifest = undefined; // runCustomChecks fail-closes on this
      }

      const findings = await this.trivy.scan(app);
      const hasPackageJson = await access(join(app, "package.json")).then(() => true, () => false);
      let npmAudit: NpmAuditResult = { CRITICAL: 0, HIGH: 0, MODERATE: 0, LOW: 0 };
      if (hasPackageJson) {
        const hasLock = await access(join(app, "package-lock.json")).then(() => true, () => false);
        if (!hasLock) {
          await run("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], app, "npm-lock-failed");
        }
        npmAudit = parseNpmAudit(await run("npm", ["audit", "--json", "--audit-level=low"], app, "npm-audit-failed"));
      }
      const semgrep = parseSemgrep(
        await run("semgrep", ["--config=p/owasp-top-ten", "--json", "--quiet", "."], app, "semgrep-failed"),
      );
      return {
        treeDigest,
        manifest,
        trivy: findingsToVulnerabilities(findings),
        npmAudit,
        semgrep,
        raw: { trivy: findings, npmAudit, semgrep },
      };
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  }
}

function parseNpmAudit(out: string): NpmAuditResult {
  const parsed = JSON.parse(out) as {
    metadata?: { vulnerabilities?: Record<string, number> };
  };
  const v = parsed.metadata?.vulnerabilities ?? {};
  return {
    CRITICAL: v.critical ?? 0,
    HIGH: v.high ?? 0,
    MODERATE: v.moderate ?? 0,
    LOW: v.low ?? 0,
  };
}

function parseSemgrep(out: string): SemgrepResult {
  const parsed = JSON.parse(out) as {
    results?: Array<{ extra?: { severity?: string } }>;
  };
  const r: SemgrepResult = { ERROR: 0, WARNING: 0, INFO: 0 };
  for (const f of parsed.results ?? []) {
    const sev = (f.extra?.severity ?? "").toUpperCase();
    if (sev === "ERROR") r.ERROR++;
    else if (sev === "WARNING") r.WARNING++;
    else r.INFO++;
  }
  return r;
}

/**
 * Real R2 store via the S3-compatible HTTP PUT. Uses a presign-free
 * path: the deployment supplies a writeable bucket URL prefix (the
 * operator's R2 binding / signed proxy). Throws on non-2xx (the core
 * treats an upload failure as non-fatal-for-grade but still records
 * it; the grade is never upgraded to compensate).
 */
export class HttpReportStore implements ReportStore {
  constructor(private readonly bucketUrlPrefix: string) {}
  async put(key: string, json: string): Promise<string> {
    if (!this.bucketUrlPrefix) {
      throw new Error("R2 bucket URL prefix not configured");
    }
    // TODO(live): swap this presign-free PUT for the operator's actual
    // R2 path — either an aws4-signed S3 request to the bucket endpoint
    // or a `wrangler`/Worker-binding write proxy. The pipeline only
    // depends on the `ReportStore` contract (returns the object key),
    // so this is the single place the real R2 wiring lands.
    const res = await fetch(`${this.bucketUrlPrefix}/${key}`, {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: json,
    });
    if (!res.ok) throw new Error(`R2 upload failed: ${res.status}`);
    return key;
  }
}

/**
 * R2 through the S3 API with the AWS CLI (credentials and endpoint from the standard AWS_* variables), as the nightly
 * GitHub job runs it. The report is private; `.com` stores only its key.
 */
export class AwsCliReportStore implements ReportStore {
  constructor(private readonly bucket: string) {}
  async put(key: string, json: string): Promise<string> {
    const work = await mkdtemp(join(tmpdir(), "flagship-report-"));
    try {
      const file = join(work, "report.json");
      await writeFile(file, json);
      const endpoint = process.env["AWS_ENDPOINT_URL_S3"];
      await run(
        "aws",
        ["s3", "cp", file, `s3://${this.bucket}/${key}`, "--content-type", "application/json", ...(endpoint ? ["--endpoint-url", endpoint] : [])],
        work,
        "report-upload-failed",
      );
      return key;
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  }
}

/** Posts the signed envelope to `.com`. Throws on non-2xx. */
export class HttpResultPoster implements ResultPoster {
  constructor(private readonly apiBase: string) {}
  async post(creator: string, slug: string, body: unknown): Promise<void> {
    const res = await fetch(
      `${this.apiBase}/api/marketplace/${creator}/${slug}/scan`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      },
    );
    if (!res.ok) {
      throw new Error(`scan-result POST failed: ${res.status} ${await res.text()}`);
    }
  }
}

/**
 * Pulls the work queue from the LANDED scan-queue endpoint
 * (`GET /api/internal/marketplace-scan-queue`, bearer-auth), which
 * returns listed listings that are never-scanned or stale. This is
 * the contract `handleMarketplaceScanQueue` already serves — we do
 * not invent a `?ungradedOnly=` query.
 */
export class HttpQueueSource implements QueueSource {
  constructor(
    private readonly apiBase: string,
    private readonly bearer: string,
    private readonly staleDays?: number,
  ) {}
  async list(): Promise<ScanTarget[]> {
    const u = new URL(`${this.apiBase}/api/internal/marketplace-scan-queue`);
    if (this.staleDays) u.searchParams.set("staleDays", String(this.staleDays));
    const res = await fetch(u, { headers: { authorization: `Bearer ${this.bearer}` } });
    if (!res.ok) throw new Error(`scan-queue returned ${res.status}`);
    const body = (await res.json()) as {
      queue?: Array<{ creator: string; slug: string; bundleSha256Hex?: string; bundleTreeDigest?: string; manifestHashHex: string }>;
    };
    return (body.queue ?? [])
      .filter((q) => typeof q.bundleSha256Hex === "string" && typeof q.bundleTreeDigest === "string")
      .map((q) => ({
        creator: q.creator,
        slug: q.slug,
        bundleSha256Hex: q.bundleSha256Hex!,
        bundleTreeDigest: q.bundleTreeDigest!,
        manifestHashHex: q.manifestHashHex,
      }));
  }
}

/** sha256 hex of a buffer — used by the operator edge for misc digests. */
export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}
