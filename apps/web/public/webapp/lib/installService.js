// Install + uninstall helpers.
//
// A marketplace install (docs/marketplace.md "Installing"): the owner signs `flagship/marketplace-install/v1` with the
// account key, naming the server and the listing's bundle SHA-256 they looked at, and the server
// (`POST /api/screens/marketplace/install`) downloads exactly that bundle from .com, checks it and builds it as the
// owner's own app. A listing that changed since refuses with `listing-changed`.

import { bytesToHex, signWithIrk } from "../keystore.js";
import { getPodBaseUrl, screensFetch } from "./api.js";
import { getSession } from "./state.js";

/** The canonical bytes of an owner's marketplace install order (packages/protocol/src/marketplace.ts). */
export function canonicalMarketplaceInstall({ serverId, creator, slug, bundleSha256Hex, issuedAt }) {
  for (const [k, v] of Object.entries({ serverId, creator, slug, bundleSha256Hex })) {
    if (typeof v !== "string" || /[|\u0000-\u001f\u007f]/.test(v)) throw new Error(`bad ${k}`);
  }
  if (!Number.isSafeInteger(issuedAt)) throw new Error("bad issuedAt");
  return new TextEncoder().encode(
    ["flagship/marketplace-install/v1", serverId, creator, slug, bundleSha256Hex, issuedAt].join("|"),
  );
}

function canonicalUninstallService({ serverId, creator, slug, issuedAt }) {
  return new TextEncoder().encode(
    [
      "flagship/uninstall-service/v1",
      serverId,
      creator,
      slug,
      issuedAt,
    ].join("|"),
  );
}

/**
 * Install a marketplace listing on the user's current server. `listing` is the browse entry (it carries the
 * `bundleSha256` the owner saw). Resolves with `{serviceId, url}`; throws with the server's sentence on a refusal.
 */
export async function installFromMarketplace(listing) {
  const session = getSession();
  if (!session.umk) throw new Error("unlock first");
  const baseUrl = getPodBaseUrl();
  if (!baseUrl) throw new Error("not paired to a pod yet");
  const bundleSha256Hex = listing?.bundleSha256;
  if (typeof bundleSha256Hex !== "string" || !/^[0-9a-f]{64}$/.test(bundleSha256Hex)) {
    throw new Error("marketplace listing has no code bundle");
  }
  const request = {
    serverId: new URL(baseUrl).host,
    creator: listing.creator,
    slug: listing.slug,
    bundleSha256Hex,
    issuedAt: Date.now(),
  };
  const sig = await signWithIrk(session.umk, canonicalMarketplaceInstall(request));
  return await screensFetch("/api/screens/marketplace/install", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ request, signature: bytesToHex(sig) }),
  });
}

/**
 * Uninstall an app from the user's pod. Idempotent on the daemon side.
 */
export async function uninstallService({ creator, slug }) {
  const session = getSession();
  if (!session.umk) throw new Error("unlock first");
  const baseUrl = getPodBaseUrl();
  if (!baseUrl) throw new Error("not paired to a pod yet");

  const serverId = new URL(baseUrl).host;
  const issuedAt = Date.now();
  const request = { serverId, creator, slug, issuedAt };
  const sig = await signWithIrk(session.umk, canonicalUninstallService(request));
  const serviceId = `${creator}--${slug}`;
  const r = await fetch(
    `${baseUrl.replace(/\/+$/, "")}/api/services/${encodeURIComponent(serviceId)}`,
    {
      method: "DELETE",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request, signature: bytesToHex(sig) }),
    },
  );
  if (!r.ok) {
    const text = await r.text().catch(() => "");
    throw new Error(`uninstall rejected: ${r.status} ${text}`.trim());
  }
}
