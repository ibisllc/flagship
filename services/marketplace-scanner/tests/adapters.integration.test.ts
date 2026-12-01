/**
 * INTEGRATION scaffold for the real adapter edge (`ExecTrivyRunner`,
 * `ExecScanRunner`, `HttpReportStore`, `HttpResultPoster`,
 * `HttpQueueSource`).
 *
 * These exercise the ACTUAL git / npm / trivy / semgrep binaries + a
 * network, which are NOT present in CI or the dev sandbox — so the whole
 * suite is SKIPPED unless `FLAGSHIP_SCANNER_INTEGRATION=1` is set (and the
 * binaries are installed on the host). The pure grade/policy/orchestration
 * core is already exhaustively covered by the fake-port unit tests
 * (pipeline / scanner / grade / policy / imageRef); this file is the seam
 * an operator flips on to smoke the real edge on a Docker-equipped box.
 *
 * Run it live from the scanner package on a provisioned host:
 *   FLAGSHIP_SCANNER_INTEGRATION=1 \
 *   FLAGSHIP_SCANNER_TEST_IMAGE=node:18 \
 *   npx vitest run tests/adapters.integration.test.ts
 */

import { describe, expect, it } from "vitest";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { encodeMarketplaceBundle, marketplaceTreeDigest } from "@flagship/protocol";
import { ExecScanRunner, ExecTrivyRunner } from "../src/adapters.js";

const LIVE = process.env["FLAGSHIP_SCANNER_INTEGRATION"] === "1";
// A deliberately old image is a good smoke target — it should surface
// findings so the real Trivy path returns a non-empty list.
const TEST_IMAGE = process.env["FLAGSHIP_SCANNER_TEST_IMAGE"] ?? "node:18";

describe.skipIf(!LIVE)("marketplace-scanner real adapters (integration)", () => {
  it("ExecScanRunner unpacks a pinned bundle and runs the tool chain on it", { timeout: 10 * 60_000 }, async () => {
    const tree = {
      files: {
        "flagship.app.json": JSON.stringify({ name: "smoke", runtime: { base: "node-24" } }),
        "package.json": JSON.stringify({ name: "smoke", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }),
        "index.js": "console.log('hi');\n",
      },
      binaries: {},
    };
    const gz = new Uint8Array(gzipSync(encodeMarketplaceBundle(tree)));
    const target = {
      creator: "smoke",
      slug: "smoke",
      bundleSha256Hex: createHash("sha256").update(gz).digest("hex"),
      bundleTreeDigest: marketplaceTreeDigest(tree),
      manifestHashHex: "",
    };
    const artifacts = await new ExecScanRunner(async () => gz).run(target);
    expect(artifacts.treeDigest).toBe(target.bundleTreeDigest);
  });

  it(
    "ExecTrivyRunner.scan(docker://<image>) shells out to trivy and returns findings",
    { timeout: 10 * 60_000 },
    async () => {
      const runner = new ExecTrivyRunner();
      const findings = await runner.scan(`docker://${TEST_IMAGE}`);
      // We don't assert a specific count (the image's CVE tally drifts as
      // the DB updates) — only that the real binary ran and produced a
      // well-shaped list the fold/grade path can consume.
      expect(Array.isArray(findings)).toBe(true);
      for (const f of findings) {
        expect(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).toContain(f.severity);
        expect(typeof f.id).toBe("string");
      }
    },
  );

  // TODO(operator): extend with a live ExecScanRunner run against a small
  // known repo (git clone @ tree hash + npm audit + semgrep), and a
  // HttpReportStore round-trip against a scratch R2 bucket. Both need real
  // creds/binaries and so stay behind the same FLAGSHIP_SCANNER_INTEGRATION
  // gate.
});
