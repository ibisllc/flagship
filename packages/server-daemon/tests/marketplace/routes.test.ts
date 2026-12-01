/**
 * The box's marketplace side (docs/marketplace.md): packing an app built here into a bundle, publishing it, and
 * installing a listing's pinned bundle on the owner's signed order.
 */
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  ed,
  marketplaceTreeDigest,
  signMarketplaceInstall,
  verifyMarketplaceBundleUpload,
  verifyMarketplaceList,
  type Keypair,
  type MarketplaceInstallOrder,
} from "@flagship/protocol";
import { treeDigest } from "../../src/appLineage.js";
import { packServiceBundle, unpackBundle } from "../../src/marketplace/bundle.js";
import { installFromMarketplace, publishFromBox, readOrigins, type MarketplaceBoxDeps } from "../../src/marketplace/routes.js";
import type { DeployArtifactArgs } from "../../src/buildmodes/deployArtifact.js";

const FQDN = "home.alice.flagship.services";
const keypair = (): Keypair => {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
};
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const MANIFEST = JSON.stringify({ name: "habits", description: "Track daily habits", runtime: { base: "node-24" } });

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "mkt-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

async function writeApp(serviceId: string, manifest = MANIFEST) {
  const root = join(dir, "clones", serviceId);
  await mkdir(join(root, "public"), { recursive: true });
  await mkdir(join(root, "node_modules", "x"), { recursive: true });
  await writeFile(join(root, "flagship.app.json"), manifest);
  await writeFile(join(root, "index.js"), "console.log('hi');\n");
  await writeFile(join(root, "public", "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3]));
  await writeFile(join(root, "node_modules", "x", "index.js"), "module.exports = 1;\n");
}

type Call = { url: string; method: string; headers: Record<string, string>; body?: string | Uint8Array };

function fakeCom(listing: Record<string, unknown> | null, bundle: Uint8Array | null, calls: Call[] = []) {
  const fetchImpl: MarketplaceBoxDeps["fetchImpl"] = async (url, init) => {
    calls.push({ url, method: init?.method ?? "GET", headers: init?.headers ?? {}, ...(init?.body !== undefined ? { body: init.body } : {}) });
    const respond = (status: number, body: unknown, raw?: Uint8Array) => ({
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
      text: async () => JSON.stringify(body),
      arrayBuffer: async () => (raw ?? new Uint8Array()).buffer.slice(0) as ArrayBuffer,
    });
    if (url.endsWith("/bundle") && (init?.method ?? "GET") === "GET") return bundle ? respond(200, null, bundle) : respond(404, {});
    if ((init?.method ?? "GET") === "GET") return listing ? respond(200, { listing }) : respond(404, {});
    return respond(200, { ok: true });
  };
  return fetchImpl;
}

function deps(over: Partial<MarketplaceBoxDeps> & { owner?: Keypair; box?: Keypair; deployed?: DeployArtifactArgs[] } = {}): MarketplaceBoxDeps {
  const owner = over.owner ?? keypair();
  const box = over.box ?? keypair();
  const deployed = over.deployed ?? [];
  return {
    controlPlaneBaseUrl: "https://flagshipserver.com",
    username: "alice",
    serverFqdn: FQDN,
    workingDir: join(dir, "clones"),
    signAsBox: (m) => ed.sign(m, box.privateKey),
    ownerAuthorityPubs: () => [owner.publicKey],
    deploy: () => async (args) => {
      deployed.push(args);
      return { ok: true, serviceId: `alice--${args.name}`, url: `https://${args.name}.${FQDN}`, image: "img" };
    },
    installed: () => [{ serviceId: "alice--habits", creator: "alice", slug: "habits" }],
    originsFile: join(dir, "marketplace-installs.json"),
    fetchImpl: fakeCom(null, null),
    now: () => Date.now(),
    ...over,
  };
}

describe("bundle", () => {
  it("packs the working tree without dependency folders, and unpacks to the same digest everywhere", async () => {
    await writeApp("alice--habits");
    const packed = await packServiceBundle(join(dir, "clones"), "alice--habits");
    expect(packed.ok).toBe(true);
    if (!packed.ok) return;
    const un = unpackBundle(packed.bundle.bytes);
    expect(un.ok).toBe(true);
    if (!un.ok) return;
    expect(Object.keys(un.tree.files).sort()).toEqual(["flagship.app.json", "index.js"]);
    expect(Object.keys(un.tree.binaries)).toEqual(["public/logo.png"]);
    expect(un.treeDigest).toBe(packed.bundle.treeDigest);
    expect(marketplaceTreeDigest(un.tree)).toBe(treeDigest(un.tree.files, un.tree.binaries));
  });

  it("refuses an app that names no runtime base", async () => {
    await writeApp("alice--habits", JSON.stringify({ name: "habits", runtime: { image: "ghcr.io/x/y:1" } }));
    const packed = await packServiceBundle(join(dir, "clones"), "alice--habits");
    expect(packed.ok).toBe(false);
  });

  it("refuses a damaged download", () => {
    expect(unpackBundle(new Uint8Array([1, 2, 3])).ok).toBe(false);
  });
});

describe("publish", () => {
  it("uploads the bundle signed by the box, then lists it signed by the box", async () => {
    await writeApp("alice--habits");
    const box = keypair();
    const calls: Call[] = [];
    const r = await publishFromBox(deps({ box, fetchImpl: fakeCom(null, null, calls) }), { serviceId: "alice--habits" });
    expect(r.status).toBe(200);
    const [put, list] = calls;
    expect(put!.method).toBe("PUT");
    const upload = JSON.parse(put!.headers["x-flagship-request"]!);
    expect(verifyMarketplaceBundleUpload(upload, Buffer.from(put!.headers["x-flagship-signature"]!, "hex"), box.publicKey)).toBe(true);
    expect(upload.bundleSha256Hex).toBe(sha(put!.body as Uint8Array));
    const { request, signature } = JSON.parse(list!.body as string);
    expect(verifyMarketplaceList(request, Buffer.from(signature, "hex"), box.publicKey)).toBe(true);
    expect(request.bundleSha256Hex).toBe(upload.bundleSha256Hex);
    expect(request.manifestHashHex).toBe(sha(request.manifestJson));
  });

  it("refuses an app another account built, and one this server installed from the marketplace", async () => {
    await writeApp("alice--habits");
    const d = deps({ installed: () => [{ serviceId: "bob--game", creator: "bob", slug: "game" }] });
    expect((await publishFromBox(d, { serviceId: "bob--game" })).status).toBe(403);
    await writeFile(join(dir, "marketplace-installs.json"), JSON.stringify({ "alice--habits": { creator: "bob", slug: "habits", bundleSha256Hex: "", installedAt: 1 } }));
    expect((await publishFromBox(deps(), { serviceId: "alice--habits" })).status).toBe(403);
  });
});

describe("install", () => {
  async function listedBundle() {
    await writeApp("src");
    const packed = await packServiceBundle(join(dir, "clones"), "src");
    if (!packed.ok) throw new Error(packed.reason);
    const b = packed.bundle;
    const listing = {
      creator: "bob",
      slug: "habits",
      bundle_sha256: b.sha256Hex,
      bundle_tree_digest: b.treeDigest,
      manifest_hash: sha(b.manifestJson),
      install_gate: "caution",
    };
    return { b, listing };
  }
  const order = (owner: Keypair, bundleSha256Hex: string, over: Partial<MarketplaceInstallOrder> = {}) => {
    const request: MarketplaceInstallOrder = { serverId: FQDN, creator: "bob", slug: "habits", bundleSha256Hex, issuedAt: Date.now(), ...over };
    return { request, signature: Buffer.from(signMarketplaceInstall(request, owner)).toString("hex") };
  };

  it("builds exactly the pinned bundle as the owner's own app and records where it came from", async () => {
    const { b, listing } = await listedBundle();
    const owner = keypair();
    const deployed: DeployArtifactArgs[] = [];
    const d = deps({ owner, deployed, fetchImpl: fakeCom(listing, b.bytes) });
    const r = await installFromMarketplace(d, order(owner, b.sha256Hex));
    expect(r.status).toBe(200);
    expect(deployed).toHaveLength(1);
    expect(deployed[0]!.name).toBe("habits");
    expect(deployed[0]!.files["index.js"]).toBe("console.log('hi');\n");
    expect(Object.keys(deployed[0]!.binaries ?? {})).toEqual(["public/logo.png"]);
    expect((await readOrigins(d.originsFile))["alice--habits"]).toMatchObject({ creator: "bob", slug: "habits", bundleSha256Hex: b.sha256Hex });
  });

  it("installs nothing when the order, the listing or the download disagree", async () => {
    const { b, listing } = await listedBundle();
    const owner = keypair();
    const deployed: DeployArtifactArgs[] = [];
    const run = (fetchImpl: MarketplaceBoxDeps["fetchImpl"], body = order(owner, b.sha256Hex)) =>
      installFromMarketplace(deps({ owner, deployed, fetchImpl }), body);

    expect((await run(fakeCom({ ...listing, bundle_sha256: "00".repeat(32) }, b.bytes))).body.code).toBe("listing-changed");
    const tampered = new Uint8Array(b.bytes);
    tampered[tampered.length - 1] ^= 1;
    expect((await run(fakeCom(listing, tampered))).body.code).toBe("bundle-mismatch");
    expect((await run(fakeCom({ ...listing, bundle_tree_digest: `tree:${"00".repeat(32)}` }, b.bytes))).body.code).toBe("bundle-mismatch");
    expect((await run(fakeCom({ ...listing, install_gate: "block" }, b.bytes))).body.code).toBe("scan-blocked");
    expect((await run(fakeCom(listing, b.bytes), order(keypair(), b.sha256Hex))).status).toBe(403);
    expect((await run(fakeCom(listing, b.bytes), order(owner, b.sha256Hex, { serverId: "other.alice.flagship.services" }))).body.code).toBe("wrong-server");
    expect(deployed).toHaveLength(0);
  });

  it("says when a listing was taken down", async () => {
    const owner = keypair();
    const fetchImpl: MarketplaceBoxDeps["fetchImpl"] = async () => ({
      ok: false,
      status: 410,
      json: async () => ({}),
      text: async () => "",
      arrayBuffer: async () => new ArrayBuffer(0),
    });
    const r = await installFromMarketplace(deps({ owner, fetchImpl }), order(owner, "ab".repeat(32)));
    expect(r.body.code).toBe("taken-down");
  });
});
