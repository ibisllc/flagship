/**
 * The box's side of the marketplace (docs/marketplace.md):
 *   - publish: pack an app built here into a bundle, upload it to `.com` signed with the box key, then list it;
 *   - install: on the owner's signed order, fetch the listing's pinned bundle from `.com`, check it against the order
 *     and the listing, and build it from source on this server's runtime base, as the owner's own app.
 * An installed listing never pulls code from its creator afterwards: a new version is a new install from the
 * marketplace, scanned like the first.
 */
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import {
  canonicalMarketplaceBundleUpload,
  canonicalMarketplaceList,
  verifyMarketplaceInstall,
  type MarketplaceBundleUpload,
  type MarketplaceInstallOrder,
  type MarketplaceListRequest,
} from "@flagship/protocol";
import type { DeployArtifactArgs, DeployResult } from "../buildmodes/deployArtifact.js";
import { packServiceBundle, sha256Hex, unlistableReason, unpackBundle } from "./bundle.js";

type FetchLike = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
  arrayBuffer(): Promise<ArrayBuffer>;
}>;

export interface MarketplaceBoxDeps {
  controlPlaneBaseUrl: string;
  /** This account: the creator of what it publishes, the owner of what it installs. */
  username: string;
  serverFqdn: string;
  /** Where apps built here keep their working tree (`<dataDir>/data/app-clones`). */
  workingDir: string;
  signAsBox: (msg: Uint8Array) => Uint8Array;
  /** The keys whose signature makes an install the owner's (the account key, the box key): as POST /api/services. */
  ownerAuthorityPubs: () => Uint8Array[];
  /** Builds and installs a file tree (buildArtifactPipeline().deploy); null until the service platform is up. */
  deploy: () => ((args: DeployArtifactArgs) => Promise<DeployResult>) | null;
  /** The apps on this server. */
  installed: () => Array<{ serviceId: string; creator: string; slug: string }>;
  /** JSON file recording which listing each marketplace install came from. */
  originsFile: string;
  fetchImpl: FetchLike;
  now: () => number;
}

export type BoxResult = { status: number; body: Record<string, unknown> };

const err = (status: number, error: string, code?: string): BoxResult => ({ status, body: { error, ...(code ? { code } : {}) } });
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const base = (d: MarketplaceBoxDeps) => d.controlPlaneBaseUrl.replace(/\/+$/, "");

export interface MarketplaceOrigin {
  creator: string;
  slug: string;
  bundleSha256Hex: string;
  installedAt: number;
}

export async function readOrigins(file: string): Promise<Record<string, MarketplaceOrigin>> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as Record<string, MarketplaceOrigin>;
  } catch {
    return {};
  }
}

async function noteOrigin(file: string, serviceId: string, origin: MarketplaceOrigin): Promise<void> {
  const all = await readOrigins(file);
  all[serviceId] = origin;
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, JSON.stringify(all, null, 2), { mode: 0o600 });
}

/** `POST /api/screens/marketplace/publish` {serviceId} or {creator, slug}. */
export async function publishFromBox(
  deps: MarketplaceBoxDeps,
  body: { serviceId?: unknown; serviceCanonical?: unknown; creator?: unknown; slug?: unknown } | null,
): Promise<BoxResult> {
  const want = typeof body?.serviceId === "string" ? body.serviceId : typeof body?.serviceCanonical === "string" ? body.serviceCanonical : null;
  const wantCreator = typeof body?.creator === "string" ? body.creator : null;
  const wantSlug = typeof body?.slug === "string" ? body.slug : null;
  if (!want && !(wantCreator && wantSlug)) return err(400, "serviceId (or creator+slug) required");
  const match = deps.installed().find((s) =>
    wantCreator && wantSlug ? s.creator === wantCreator && s.slug === wantSlug : s.serviceId === want || s.slug === want,
  );
  if (!match) return err(404, "service not found on this box");
  if (match.creator !== deps.username) return err(403, "This server can publish only apps its own account built.", "not-creator");
  const origins = await readOrigins(deps.originsFile);
  if (origins[match.serviceId]) {
    return err(403, "This app came from the marketplace; only the account that built it can publish it.", "from-marketplace");
  }

  const packed = await packServiceBundle(deps.workingDir, match.serviceId);
  if (!packed.ok) return err(422, packed.reason, "unlistable");
  const b = packed.bundle;

  const upload: MarketplaceBundleUpload = {
    creator: match.creator,
    slug: match.slug,
    bundleSha256Hex: b.sha256Hex,
    bundleBytes: b.bytes.length,
    issuedAt: deps.now(),
  };
  const up = await deps.fetchImpl(`${base(deps)}/api/marketplace/${match.creator}/${match.slug}/bundle`, {
    method: "PUT",
    headers: {
      "content-type": "application/gzip",
      "x-flagship-request": JSON.stringify(upload),
      "x-flagship-signature": hex(deps.signAsBox(canonicalMarketplaceBundleUpload(upload))),
    },
    body: b.bytes,
  }).catch(() => null);
  if (!up) return err(502, "couldn't reach the marketplace");
  if (!up.ok) return err(502, `the marketplace refused the app's code: ${up.status} ${await up.text().catch(() => "")}`.trim());

  let manifest: { name?: unknown; description?: unknown; category?: unknown };
  try {
    manifest = JSON.parse(b.manifestJson);
  } catch {
    manifest = {};
  }
  const description = typeof manifest.description === "string" ? manifest.description : "";
  const request: MarketplaceListRequest = {
    creator: match.creator,
    slug: match.slug,
    name: typeof manifest.name === "string" && manifest.name ? manifest.name : match.slug,
    tagline: description.slice(0, 30),
    descriptionMd: description,
    category: typeof manifest.category === "string" && /^[a-z0-9-]{1,32}$/.test(manifest.category) ? manifest.category : "other",
    tagsCsv: "",
    manifestHashHex: createHash("sha256").update(b.manifestJson, "utf8").digest("hex"),
    manifestJson: b.manifestJson,
    bundleSha256Hex: b.sha256Hex,
    bundleTreeDigest: b.treeDigest,
    bundleBytes: b.bytes.length,
    screenshotKeys: [],
    status: "listed",
    issuedAt: deps.now(),
  };
  const listed = await deps.fetchImpl(`${base(deps)}/api/marketplace/list`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ request, signature: hex(deps.signAsBox(canonicalMarketplaceList(request))) }),
  }).catch(() => null);
  if (!listed) return err(502, "couldn't reach the marketplace");
  if (!listed.ok) return err(502, `the marketplace refused the listing: ${listed.status} ${await listed.text().catch(() => "")}`.trim());
  return { status: 200, body: { ok: true, creator: match.creator, slug: match.slug, bundleSha256Hex: b.sha256Hex } };
}

const SHA256_RE = /^[0-9a-f]{64}$/;

/** `POST /api/screens/marketplace/install` {request: MarketplaceInstallOrder, signature}. */
export async function installFromMarketplace(
  deps: MarketplaceBoxDeps,
  body: { request?: Partial<MarketplaceInstallOrder>; signature?: unknown } | null,
): Promise<BoxResult> {
  const r = body?.request;
  if (
    !r || typeof r.serverId !== "string" || typeof r.creator !== "string" || typeof r.slug !== "string" ||
    typeof r.bundleSha256Hex !== "string" || !SHA256_RE.test(r.bundleSha256Hex) || typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string"
  ) {
    return err(400, "malformed install order");
  }
  if (r.serverId !== deps.serverFqdn) return err(400, "This order is for another server.", "wrong-server");
  if (Math.abs(deps.now() - r.issuedAt) > 5 * 60_000) return err(403, "stale request");
  const order = r as MarketplaceInstallOrder;
  let sig: Uint8Array;
  try {
    sig = Buffer.from(body.signature as string, "hex");
  } catch {
    return err(400, "invalid signature hex");
  }
  if (!deps.ownerAuthorityPubs().some((pub) => verifyMarketplaceInstall(order, sig, pub))) {
    return err(403, "invalid signature (must be the owner's)");
  }
  const deploy = deps.deploy();
  if (!deploy) return err(503, "This server can't build apps right now.");

  const listingUrl = `${base(deps)}/api/marketplace/${encodeURIComponent(order.creator)}/${encodeURIComponent(order.slug)}`;
  const lr = await deps.fetchImpl(listingUrl, { method: "GET" }).catch(() => null);
  if (!lr) return err(502, "couldn't reach the marketplace");
  if (lr.status === 410) return err(410, "This app was taken down from the marketplace.", "taken-down");
  if (!lr.ok) return err(404, "This app is no longer in the marketplace.", "not-listed");
  const listing = ((await lr.json()) as { listing?: Record<string, unknown> }).listing ?? {};
  if (listing.bundle_sha256 !== order.bundleSha256Hex) {
    return err(409, "This app changed since you looked at it. Open it again to see the new version.", "listing-changed");
  }
  if (listing.install_gate === "block") {
    return err(403, "This app failed its security scan, so it can't be installed.", "scan-blocked");
  }

  const br = await deps.fetchImpl(`${listingUrl}/bundle`, { method: "GET" }).catch(() => null);
  if (!br) return err(502, "couldn't reach the marketplace");
  if (!br.ok) return err(502, `couldn't download the app: ${br.status}`);
  const gz = new Uint8Array(await br.arrayBuffer());
  if (sha256Hex(gz) !== order.bundleSha256Hex) return err(502, "The app's download didn't match the listing; nothing was installed.", "bundle-mismatch");
  const unpacked = unpackBundle(gz);
  if (!unpacked.ok) return err(502, `The app's download is damaged: ${unpacked.reason}`, "bundle-damaged");
  if (unpacked.treeDigest !== listing.bundle_tree_digest) return err(502, "The app's files didn't match the listing; nothing was installed.", "bundle-mismatch");
  const manifestJson = unpacked.tree.files["flagship.app.json"]!;
  if (createHash("sha256").update(manifestJson, "utf8").digest("hex") !== listing.manifest_hash) {
    return err(502, "The app's manifest didn't match the listing; nothing was installed.", "bundle-mismatch");
  }
  const refused = unlistableReason(manifestJson);
  if (refused) return err(422, refused, "unlistable");

  const binaries: Record<string, Buffer> = {};
  for (const [p, b] of Object.entries(unpacked.tree.binaries)) binaries[p] = Buffer.from(b);
  const result = await deploy({ files: unpacked.tree.files, binaries, serverFqdn: deps.serverFqdn, name: order.slug });
  if (!result.ok) return err(422, result.reason, "build-failed");
  await noteOrigin(deps.originsFile, result.serviceId, {
    creator: order.creator,
    slug: order.slug,
    bundleSha256Hex: order.bundleSha256Hex,
    installedAt: deps.now(),
  }).catch(() => {});
  return { status: 200, body: { ok: true, serviceId: result.serviceId, url: result.url } };
}
