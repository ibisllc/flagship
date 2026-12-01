# The marketplace (0.5)

Status: built on `release/0.5` (2026-11-30, Chromebook session), switched off until the release turns it on
(`release/version.json` `"marketplace"`, `.com` `MARKETPLACE`). Owner decisions of 2026-11-30: a listed app's code is
kept in Flagship's storage, and 0.5 opens with **free apps only**. The older product spec is
`docs/services-marketplace.md`; this page is how it works now.

## Why it changed before opening

The 0.4 marketplace (in the code, never live) listed only metadata and a manifest. The manifest named an image that
exists only on the creator's server, so another server could not install a box-built app, the scanner could not see
its code (it scanned Docker images), and installs were never tied to what was listed. Three holes came with it: an
unsigned delist, a republish that undid a removal and kept the old grade, and an install-count route that took any
`?username=` as the buyer of a paid app.

## The bundle

A listing's code is one bundle, `flagship/marketplace-bundle/v1` (`packages/protocol/src/marketplaceBundle.ts`): the
app's working tree on the creator's server, text files and binaries with `flagship.app.json` at the root, as one
deterministic JSON document, gzipped. Dependency folders and the box's own build files are left out (the same reader
an edit starts from, `server-daemon/src/llm/serviceSource.ts`). Limits: 20 MB packed, 64 MB unpacked, 2,000 files,
plain relative paths only.

Two digests pin it: the SHA-256 of the gzipped bytes, and the **tree digest** of the files inside
(`marketplaceTreeDigest`, byte for byte the `treeDigest` a box records for an app it built).

Only apps that name a runtime (`runtime.base`: `node-24`, `python-3.13`, `static`) can be listed: they are built from
source on the installing server, and the scanner can read everything they run. Apps that bring an image or a
Dockerfile cannot be listed.

## Publishing (the creator's server)

`POST /api/screens/marketplace/publish` on the box (owner session) packs the app and:

1. `PUT /api/marketplace/<creator>/<slug>/bundle` on `.com`: the bytes, with `flagship/marketplace-bundle-upload/v1`
   (creator, slug, SHA-256, length, time) in `x-flagship-request` and its signature in `x-flagship-signature`.
2. `POST /api/marketplace/list`: `flagship/marketplace-list/v2`, which signs the metadata, the manifest hash, the
   bundle SHA-256, tree digest and length. `.com` lists it only if that exact bundle is stored.

Both are signed with the box key through keyd (purposes added to keyd's list) or by the creator's account key; `.com`
accepts the account key or a non-revoked server key of the creator's account. A server refuses to publish an app
another account built, or one it installed from the marketplace.

`.com` keeps bundles in R2 (`MARKETPLACE_BUNDLES`, bucket `flagship-marketplace`) under
`bundles/<creator>/<slug>/<sha256>.json.gz`. A new bundle replaces the old one (deleted) and clears the scan grade.

## Installing (the owner's server)

The app shows the listing (through `GET /api/screens/marketplace-browse`, which now carries `bundleSha256` and the
install gate) and the owner signs `flagship/marketplace-install/v1` (server, creator, slug, bundle SHA-256, time)
with the account key, the same authority as any install. `POST /api/screens/marketplace/install` on that server then:

1. checks the order (this server, fresh, signed by the account key or the admin root);
2. reads the listing from `.com`; refuses if it now points at another bundle (`listing-changed`), was taken down
   (`taken-down`) or failed its scan (`scan-blocked`);
3. downloads the bundle, checks its SHA-256 against the order, unpacks it, checks the tree digest and the manifest
   hash against the listing (`bundle-mismatch`, `bundle-damaged`);
4. builds it from source on its runtime base and installs it as the owner's own app (the same pipeline as an AI or git
   build), and records where it came from (`<dataDir>/data/marketplace-installs.json`).

An installed listing never pulls code from its creator afterwards. A new version is a new install, scanned like the
first (an "update available" from the recorded origin is future work).

## Scanning

`services/marketplace-scanner`, nightly in GitHub Actions (`.github/workflows/marketplace-scan.yml`): it drains
`GET /api/internal/marketplace-scan-queue`, downloads each pinned bundle, checks both digests, and runs `trivy fs`,
`npm audit` (a lockfile made without running scripts when the app has none) and semgrep OWASP top ten, plus the
manifest checks. Grade A to F (POLICY.md), signed as `flagship/marketplace-scan-result/v2` naming the bundle SHA-256;
`.com` keeps it only while the listing still points at that bundle. Anything that fails grades F. "Verified" search
means A or B.

Install gate (`MARKETPLACE_INSTALL_BLOCKED_GRADES`, default `F`): never scanned = caution (the confirm says so), a
blocked grade = refused by the installing server.

## Reports and takedowns

- Anyone can report a listing: `POST /api/marketplace/<creator>/<slug>/report` `{reason, note}`, reason one of
  malware, scam, illegal, abuse, copyright, other. No account; the reporter's network (IPv4 /24, IPv6 /48) is kept only
  as an HMAC under `MARKETPLACE_REPORT_SALT`, so one network counts once; rate limit 10 an hour per address.
- At `MARKETPLACE_REPORT_THRESHOLD` (default 5) distinct networks against the current bundle, the listing comes down
  until an admin looks (the bundle is kept, so a restore needs no republish).
- Admin (`x-admin-secret`): `GET /api/admin/marketplace/reports[?creator=&slug=&all=1]`,
  `POST /api/admin/marketplace/takedown|restore|dismiss` `{creator, slug, reason?}`; CLI `npm run marketplace-abuse`.
  An admin takedown deletes the bundle; a takedown (either kind) survives any republish until restored.
- A taken-down listing answers 410 `taken-down` to reads, bundle downloads, uploads and listing.
- The creator delists with `flagship/marketplace-delist/v1` (`DELETE /api/marketplace/<creator>/<slug>`), which also
  deletes the bundle.

## Paid apps

Off in 0.5 (owner, 2026-11-30): `.com` answers the price, checkout, purchases and developer-sales routes 404
`marketplace-paid-off` unless `MARKETPLACE_PAID = "on"`. The design for later: buyers pay in $1 vouchers
(docs/anonymous-vouchers.md), and creators need a payout system before it opens.

## Turning it on (release checklist)

Done 2026-12-01: R2 buckets `flagship-marketplace`, `flagship-marketplace-gym`, `flagship-marketplace-scans`; `.com`
secrets `MARKETPLACE_REPORT_SALT`, `MARKETPLACE_SCANNER_PUBKEY_HEX`, `MARKETPLACE_SCAN_QUEUE_SECRET` (production; salt
and pubkey on the gym); repo secrets `FLAGSHIP_SCANNER_PRIV_HEX`, `MARKETPLACE_SCAN_QUEUE_SECRET`,
`FLAGSHIP_R2_BUCKET`. The scanner's private key exists only as that repo secret: if it is lost, make a new pair and set
both halves again.

Left:
1. D1 **0173** (bundles, takedowns, reports) before the `.com` deploy that carries it.
2. An R2 API token limited to `flagship-marketplace-scans`, as repo secrets `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`,
   `R2_ENDPOINT_URL_S3` (scan reports; grades still post without them).
3. An endorsed box release (publish, install, the keyd purposes).
4. `release/version.json` `"marketplace": true`, `node scripts/check-versions.mjs --write`, `MARKETPLACE = "on"` in both
   wrangler files, the website's marketplace page back (findings doc §1), new store builds.

## Open

- The clients (webapp, iOS, Android) still install through `POST /api/services` with the manifest; they move to the
  signed install order and gain a Report button (next step on `release/0.5`).
- No listing screenshots upload route yet (the listing carries none).
- A gym group: publish from one box, install on another, scan, report, take down.
