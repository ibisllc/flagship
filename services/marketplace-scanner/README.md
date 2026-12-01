# Flagship marketplace scanner

Grades every marketplace listing's code before people install it (docs/marketplace.md "Scanning"). A listing's code is
one bundle (`flagship/marketplace-bundle/v1`) that `.com` keeps in R2; the listing pins its SHA-256 and tree digest.
The scanner downloads exactly that bundle, checks both, unpacks it into a throwaway folder and runs:

- `trivy fs` over the files (dependency manifests of every language, secrets, misconfigurations);
- `npm audit`, after `npm install --package-lock-only --ignore-scripts` when the app has no lockfile (no install
  script ever runs);
- `semgrep --config=p/owasp-top-ten`;
- the custom manifest checks in `src/grade.ts` (POLICY.md).

The grade (A to F, worst finding dominates; POLICY.md) is signed with the scanner key as
`flagship/marketplace-scan-result/v2`, which names the bundle's SHA-256, and posted to
`POST /api/marketplace/<creator>/<slug>/scan`. `.com` keeps it only while the listing still points at that bundle, so a
republished app is ungraded until scanned again. The full report goes to R2 under `<creator>/<slug>/<sha256>.json`.

**Fail closed.** A download that doesn't match, an unreadable bundle, a tool error or a timeout grades F
(`SCAN_ERROR_GRADE`), with the reason in the report. There is no path from a failed scan to a passing grade.

## Code

- `src/scanner.ts`: the pure core (assess, report, sign, post), unit-tested with fakes.
- `src/adapters.ts`: the live edge: `httpBundleFetcher`, `ExecScanRunner` (download, check, unpack, tools),
  `ExecTrivyRunner`, `AwsCliReportStore` (R2 over the S3 API), `HttpResultPoster`, `HttpQueueSource`.
- `src/index.ts`: drains the queue once.

## Running it

The nightly GitHub job does (`.github/workflows/marketplace-scan.yml`, off while `release/version.json` has
`"marketplace": false`). By hand, with trivy, semgrep and the AWS CLI installed:

```sh
export FLAGSHIP_SCANNER_PRIV_HEX=…        # Ed25519 private key; its public half is .com's MARKETPLACE_SCANNER_PUBKEY_HEX
export FLAGSHIP_SCAN_QUEUE_BEARER=…       # .com's MARKETPLACE_SCAN_QUEUE_SECRET
export FLAGSHIP_R2_BUCKET=… AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=… AWS_ENDPOINT_URL_S3=…
npx tsx services/marketplace-scanner/src/index.ts          # --dry signs but posts and uploads nothing
```

Make the key pair once: `node -e 'const {ed}=require("@flagship/protocol");…'` or any Ed25519 tool; keep the private
half only as the repo secret and on the FlagshipKeys volume.

## Tests

`npx vitest run services/marketplace-scanner` runs everything but the live adapters, which need trivy, semgrep and npm:
`FLAGSHIP_SCANNER_INTEGRATION=1` turns them on.
