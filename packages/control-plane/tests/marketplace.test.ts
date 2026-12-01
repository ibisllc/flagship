/**
 * The marketplace handlers (docs/marketplace.md): the signed bundle upload, a listing that pins it, the signed delist,
 * reports and takedowns, and the scanner's grade tied to a bundle.
 */
import { describe, expect, it } from "vitest";
import {
  canonicalMarketplaceBundleUpload,
  canonicalMarketplaceDelist,
  ed,
  signMarketplaceList,
  signMarketplaceScanResult,
  type Keypair,
  type MarketplaceBundleUpload,
  type MarketplaceListRequest,
} from "@flagship/protocol";
import { InMemoryMarketplaceStorage, InMemoryServerStorage, InMemoryUsernameStorage } from "@flagship/storage";
import { sha256 } from "@noble/hashes/sha256";
import {
  handleMarketplaceAdmin,
  handleMarketplaceBundleUpload,
  handleMarketplaceGet,
  handleMarketplaceList,
  handleMarketplaceRemove,
  handleMarketplaceReport,
  handleMarketplaceScanQueue,
  handleMarketplaceScanResult,
  handleMarketplaceSearch,
  installGateDecision,
  marketplaceBundleKey,
  parseBlockedInstallGrades,
  reporterNetwork,
  resolveMarketplaceBundle,
  type MarketplaceBundleStore,
} from "../src/marketplace.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const shaHex = (b: Uint8Array | string) => hex(sha256(typeof b === "string" ? new TextEncoder().encode(b) : b));

function keypair(): Keypair {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}

class MapBundles implements MarketplaceBundleStore {
  objects = new Map<string, Uint8Array>();
  async put(key: string, bytes: Uint8Array) {
    this.objects.set(key, bytes);
  }
  async head(key: string) {
    const b = this.objects.get(key);
    return b ? { size: b.length } : null;
  }
  async delete(key: string) {
    this.objects.delete(key);
  }
}

const MANIFEST = JSON.stringify({ name: "Habit Tracker", runtime: { base: "node-24" } });

async function world() {
  const usernames = new InMemoryUsernameStorage();
  const servers = new InMemoryServerStorage();
  const marketplace = new InMemoryMarketplaceStorage();
  const bundles = new MapBundles();
  const irk = keypair();
  const box = keypair();
  await usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: Date.now() });
  await servers.put({
    serverDomain: "home.alice.flagship.services",
    username: "alice",
    identityPubKeyHex: hex(box.publicKey),
    registeredAt: Date.now(),
  });
  const deps = { marketplace, usernames, servers, bundles };
  return { deps, irk, box, marketplace, bundles, servers };
}
type World = Awaited<ReturnType<typeof world>>;

async function upload(w: World, signer: Keypair, bytes: Uint8Array, slug = "habit-tracker") {
  const req: MarketplaceBundleUpload = {
    creator: "alice",
    slug,
    bundleSha256Hex: shaHex(bytes),
    bundleBytes: bytes.length,
    issuedAt: Date.now(),
  };
  const sig = hex(ed.sign(canonicalMarketplaceBundleUpload(req), signer.privateKey));
  return handleMarketplaceBundleUpload(w.deps, "alice", slug, JSON.stringify(req), sig, bytes);
}

function listing(bytes: Uint8Array, overrides: Partial<MarketplaceListRequest> = {}): MarketplaceListRequest {
  return {
    creator: "alice",
    slug: "habit-tracker",
    name: "Habit Tracker",
    tagline: "Track daily habit streaks",
    descriptionMd: "# Habits",
    category: "productivity",
    tagsCsv: "productivity,habits",
    manifestHashHex: shaHex(MANIFEST),
    manifestJson: MANIFEST,
    bundleSha256Hex: shaHex(bytes),
    bundleTreeDigest: `tree:${"ab".repeat(32)}`,
    bundleBytes: bytes.length,
    screenshotKeys: [],
    status: "listed",
    issuedAt: Date.now(),
    ...overrides,
  };
}

async function publish(w: World, bytes: Uint8Array, signer: Keypair = w.box) {
  expect((await upload(w, signer, bytes)).status).toBe(200);
  const claim = listing(bytes);
  return handleMarketplaceList(w.deps, { request: claim, signature: hex(signMarketplaceList(claim, signer)) });
}

const BUNDLE_A = new TextEncoder().encode("bundle-a");
const BUNDLE_B = new TextEncoder().encode("bundle-b");

describe("bundle upload", () => {
  it("stores the bytes under the listing when the creator's server signed them", async () => {
    const w = await world();
    expect((await upload(w, w.box, BUNDLE_A)).status).toBe(200);
    expect(w.bundles.objects.get(marketplaceBundleKey("alice", "habit-tracker", shaHex(BUNDLE_A)))).toEqual(BUNDLE_A);
  });

  it("refuses bytes that are not the signed ones, a stranger's signature and a stale request", async () => {
    const w = await world();
    const req = { creator: "alice", slug: "habit-tracker", bundleSha256Hex: shaHex(BUNDLE_A), bundleBytes: BUNDLE_A.length, issuedAt: Date.now() };
    const sig = hex(ed.sign(canonicalMarketplaceBundleUpload(req), w.box.privateKey));
    const other = new TextEncoder().encode("bundle-x");
    expect((await handleMarketplaceBundleUpload(w.deps, "alice", "habit-tracker", JSON.stringify(req), sig, other)).status).toBe(400);
    expect((await upload(w, keypair(), BUNDLE_A)).status).toBe(403);
    const stale = { ...req, issuedAt: Date.now() - 3_600_000 };
    const staleSig = hex(ed.sign(canonicalMarketplaceBundleUpload(stale), w.box.privateKey));
    expect((await handleMarketplaceBundleUpload(w.deps, "alice", "habit-tracker", JSON.stringify(stale), staleSig, BUNDLE_A)).status).toBe(403);
    expect(w.bundles.objects.size).toBe(0);
  });
});

describe("handleMarketplaceList", () => {
  it("lists a bundle the creator's server uploaded, and serves it", async () => {
    const w = await world();
    expect((await publish(w, BUNDLE_A)).status).toBe(200);
    const got = await handleMarketplaceGet(w.deps, "alice", "habit-tracker");
    expect(got.status).toBe(200);
    const l = (got.body as { listing: Record<string, unknown> }).listing;
    expect(l.bundle_sha256).toBe(shaHex(BUNDLE_A));
    expect(l.install_gate).toBe("caution");
    const resolved = await resolveMarketplaceBundle(w.deps, "alice", "habit-tracker");
    expect(resolved.ok && resolved.key).toBe(marketplaceBundleKey("alice", "habit-tracker", shaHex(BUNDLE_A)));
    expect((await w.marketplace.get("alice", "habit-tracker"))!.installCount).toBe(1);
  });

  it("accepts the creator's account key too", async () => {
    const w = await world();
    expect((await publish(w, BUNDLE_A, w.irk)).status).toBe(200);
  });

  it("refuses a listing whose bundle was never uploaded", async () => {
    const w = await world();
    const claim = listing(BUNDLE_A);
    const r = await handleMarketplaceList(w.deps, { request: claim, signature: hex(signMarketplaceList(claim, w.box)) });
    expect(r.status).toBe(409);
    expect((r.body as { code: string }).code).toBe("bundle-missing");
  });

  it("refuses a wrong signature, a manifest that is not the hashed one, and a revoked server", async () => {
    const w = await world();
    await upload(w, w.box, BUNDLE_A);
    const claim = listing(BUNDLE_A);
    expect((await handleMarketplaceList(w.deps, { request: claim, signature: hex(signMarketplaceList(claim, keypair())) })).status).toBe(403);
    const swapped = { ...claim, manifestJson: "{}" };
    expect((await handleMarketplaceList(w.deps, { request: swapped, signature: hex(signMarketplaceList(swapped, w.box)) })).status).toBe(400);
    await w.servers.revoke("home.alice.flagship.services", "decommissioned", Date.now());
    expect((await handleMarketplaceList(w.deps, { request: claim, signature: hex(signMarketplaceList(claim, w.box)) })).status).toBe(403);
  });

  it("keeps the grade for the same bundle, clears it for a new one and drops the old bundle", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    await w.marketplace.setScanResult("alice", "habit-tracker", "A", "r.json", Date.now(), shaHex(BUNDLE_A));
    await publish(w, BUNDLE_A);
    expect((await w.marketplace.get("alice", "habit-tracker"))!.scanGrade).toBe("A");
    await publish(w, BUNDLE_B);
    const rec = (await w.marketplace.get("alice", "habit-tracker"))!;
    expect(rec.scanGrade).toBeUndefined();
    expect(w.bundles.objects.has(marketplaceBundleKey("alice", "habit-tracker", shaHex(BUNDLE_A)))).toBe(false);
  });
});

describe("delist", () => {
  it("needs the creator's signature and drops the bundle", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    const req = { creator: "alice", slug: "habit-tracker", issuedAt: Date.now() };
    const forged = hex(ed.sign(canonicalMarketplaceDelist(req), keypair().privateKey));
    expect((await handleMarketplaceRemove(w.deps, "alice", "habit-tracker", { request: req, signature: forged })).status).toBe(403);
    expect((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).status).toBe(200);
    const sig = hex(ed.sign(canonicalMarketplaceDelist(req), w.irk.privateKey));
    expect((await handleMarketplaceRemove(w.deps, "alice", "habit-tracker", { request: req, signature: sig })).status).toBe(200);
    expect((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).status).toBe(404);
    expect(w.bundles.objects.size).toBe(0);
  });
});

describe("reports and takedowns", () => {
  const reportDeps = (w: World, threshold = 3) => ({
    marketplace: w.marketplace,
    bundles: w.bundles,
    reporterSalt: "salt",
    threshold,
  });

  it("counts one report per network and takes the listing down at the threshold", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    const d = reportDeps(w);
    // Two reports from one /24 count once.
    await handleMarketplaceReport(d, "alice", "habit-tracker", { reason: "malware" }, "203.0.113.5");
    await handleMarketplaceReport(d, "alice", "habit-tracker", { reason: "malware" }, "203.0.113.77");
    await handleMarketplaceReport(d, "alice", "habit-tracker", { reason: "scam" }, "198.51.100.1");
    expect((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).status).toBe(200);
    await handleMarketplaceReport(d, "alice", "habit-tracker", { reason: "scam" }, "2001:db8:1::5");
    expect((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).status).toBe(410);
    expect((await handleMarketplaceSearch(w.deps, {})).body).toMatchObject({ listings: [] });
    expect((await resolveMarketplaceBundle(w.deps, "alice", "habit-tracker")).ok).toBe(false);
  });

  it("refuses an unknown reason, and answers 503 without a salt", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    expect((await handleMarketplaceReport(reportDeps(w), "alice", "habit-tracker", { reason: "meh" }, "1.2.3.4")).status).toBe(400);
    expect((await handleMarketplaceReport({ marketplace: w.marketplace }, "alice", "habit-tracker", { reason: "scam" }, "1.2.3.4")).status).toBe(503);
  });

  it("an admin takedown survives a republish and deletes the bundle; a restore lets the creator publish again", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    const d = reportDeps(w);
    expect((await handleMarketplaceAdmin(d, "takedown", { creator: "alice", slug: "habit-tracker", reason: "malware" })).status).toBe(200);
    expect(w.bundles.objects.size).toBe(0);
    expect((await upload(w, w.box, BUNDLE_B)).status).toBe(410);
    expect((await handleMarketplaceAdmin(d, "restore", { creator: "alice", slug: "habit-tracker" })).status).toBe(200);
    expect((await publish(w, BUNDLE_B)).status).toBe(200);
    expect((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).status).toBe(200);
  });

  it("a network is its IPv4 /24 or IPv6 /48", () => {
    expect(reporterNetwork("203.0.113.5")).toBe("203.0.113");
    expect(reporterNetwork("2001:DB8:1:2::5")).toBe("2001:db8:1");
  });
});

describe("scanning", () => {
  it("takes a grade only for the bundle the listing points at", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    const scanner = keypair();
    const post = (bundleSha256Hex: string, grade: "A" | "F" = "A") => {
      const request = { creator: "alice", slug: "habit-tracker", grade, reportKey: "k.json", bundleSha256Hex, scannedAt: Date.now() };
      return handleMarketplaceScanResult(
        { marketplace: w.marketplace, scannerPubkey: scanner.publicKey },
        { request, signature: hex(signMarketplaceScanResult(request, scanner)) },
      );
    };
    expect((await post(shaHex(BUNDLE_B))).status).toBe(404);
    expect((await post(shaHex(BUNDLE_A), "F")).status).toBe(200);
    const l = ((await handleMarketplaceGet(w.deps, "alice", "habit-tracker")).body as { listing: Record<string, unknown> }).listing;
    expect(l.scan_grade).toBe("F");
    expect(l.install_gate).toBe("block");
  });

  it("queues listings that need a scan, with their bundle", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    expect((await handleMarketplaceScanQueue({ marketplace: w.marketplace }, null, "s", 30)).status).toBe(401);
    const r = await handleMarketplaceScanQueue({ marketplace: w.marketplace }, "s", "s", 30);
    expect((r.body as { queue: Array<{ bundleSha256Hex: string }> }).queue[0]!.bundleSha256Hex).toBe(shaHex(BUNDLE_A));
  });

  it("verified search means A or B", async () => {
    const w = await world();
    await publish(w, BUNDLE_A);
    await w.marketplace.setScanResult("alice", "habit-tracker", "C", "k", Date.now(), shaHex(BUNDLE_A));
    expect(((await handleMarketplaceSearch(w.deps, { verifiedOnly: true })).body as { listings: unknown[] }).listings).toHaveLength(0);
    await w.marketplace.setScanResult("alice", "habit-tracker", "B", "k", Date.now(), shaHex(BUNDLE_A));
    expect(((await handleMarketplaceSearch(w.deps, { verifiedOnly: true })).body as { listings: unknown[] }).listings).toHaveLength(1);
  });
});

describe("install gate", () => {
  it("ungraded cautions, F blocks by default, the set is configurable", () => {
    expect(installGateDecision(null)).toBe("caution");
    expect(installGateDecision("F")).toBe("block");
    expect(installGateDecision("D")).toBe("allow");
    expect(installGateDecision("D", parseBlockedInstallGrades("D,F"))).toBe("block");
    expect(parseBlockedInstallGrades("nonsense")).toEqual(["F"]);
  });
});
