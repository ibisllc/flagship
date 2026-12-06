/**
 * keyd's box signing list must match what the daemon really signs with the box key: a tag the
 * daemon signs but keyd refuses breaks that path on every keyd box (as app-release and the
 * peer-backup v2 tags once did), and a tag on the list that nothing signs is authority keyd
 * hands out for nothing.
 */
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BOX_SIGN_PURPOSES } from "../src/policy.js";
import { findBoxSigningSites, stripComments } from "./boxSigningSites.js";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));

/** On the list but signed by no code on main yet; each is the box's own statement. */
const UNWIRED_BOX_PURPOSES = new Set([
  "flagship/pod-binding/v1",
  "flagship/mint-reservation/v1",
  "flagship/sibling-sync/v1",
  // An org box's registration: the org install path (install blob carrying the server code) is not built yet.
  "flagship/org-server-register/v1",
  // The box fetched an invite's signed create for the manual-approval finalize, which F4 closed until an
  // author-signed finalize exists (docs/service-access-gating.md "Manual approval"); that finalize signs it again.
  "flagship/service-invite-create-fetch/v1",
]);

/**
 * Signed through the PQ session's identity signer (pqChannel.ts hands keyd's sign.hybrid to
 * packages/protocol/src/pqSession.ts), which this scan cannot follow; the tests in
 * packages/server-daemon/tests/pqChannel.test.ts and keyd.test.ts cover them.
 */
const SESSION_BOX_PURPOSES = new Set(["flagship/pq-session-accept/v1", "flagship/pq-session-finish/v1"]);

/**
 * The rescue hello's bytes come from a canonical builder that takes its tag as an argument
 * (packages/protocol/src/rescue.ts), which this scan cannot follow; it was missing from this
 * list, so no keyd box could answer a rescue. packages/server-daemon/tests/rescue.test.ts checks
 * the tag is here and signs the hello through keyd's policy.
 */
const RESCUE_BOX_PURPOSES = new Set(["flagship/rescue-hello/v1"]);
/**
 * The certificate order is signed through signServingRecord, which takes its tag as an argument
 * (packages/server-daemon/src/acme/serviceIssuer.ts). Missing here, every keyd box refused to order
 * its certificates (gym 19); packages/server-daemon/tests/serviceIssuance.test.ts covers the order.
 */
const ISSUANCE_BOX_PURPOSES = new Set(["flagship/certificate-order/v1"]);
/**
 * The relay attachment's bytes come from canonicalBoxAttachment (packages/protocol/src/relayMesh.ts), which this scan
 * cannot follow (packages/server-daemon/src/tunnel/relayMesh.ts signs them); packages/server-daemon/tests/relayMesh.test.ts
 * signs one through keyd's policy.
 */
const MESH_BOX_PURPOSES = new Set(["flagship/relay-attachment/v1"]);
/**
 * The health timer's report is signed through keyd's `sign-health` command (keyd healthSign.ts, run by the bash
 * timer server-daemon healthReporter.ts writes), which this scan cannot follow; keyd tests/healthSign.test.ts signs one.
 */
const HEALTH_BOX_PURPOSES = new Set(["flagship/box-health/v1"]);
/**
 * An org box's KEM statement and its Activity log head are built by canonicalOrgBoxKem /
 * canonicalOrgBoxLogHead and signed through a signer callback (packages/server-daemon/src/orgBoxKeys.ts),
 * which this scan cannot follow;
 * packages/server-daemon/tests/orgBoxKeys.test.ts signs one through keyd's policy.
 */
const ORG_BOX_PURPOSES = new Set(["flagship/org-box-kem/v1", "flagship/org-box-log-head/v1"]);

/**
 * Live app sync (packages/server-daemon/src/appSync/service.ts): the sibling hello is signed through the service's
 * `signAsBox` callback over wire.ts's `syncHelloBytes`, and the crown request to `.com` through the hybrid
 * `crown.signHybrid` callback over `appSyncCrownRequestBytes`; the scan follows neither callback.
 * packages/keyd/tests/keyd.test.ts checks the crown request is hybrid only.
 */
const APP_SYNC_BOX_PURPOSES = new Set(["flagship/app-sync-hello/v1", "flagship/app-sync-crown-request/v1"]);

/**
 * The server join's bytes come from serverJoinMessage (packages/protocol/src/authState.ts), signed through the join's
 * `signAsServer` callback (packages/server-daemon/src/installJoin.ts), which this scan cannot follow;
 * packages/server-daemon/tests/installJoin.test.ts signs one through keyd's policy.
 */
const JOIN_BOX_PURPOSES = new Set(["flagship/server-join/v1"]);

/**
 * The tunnel hello's bytes come from canonicalTunnelHelloV3 (packages/protocol/src/tunnelHelloV3.ts), signed through
 * signTunnelHelloV3's callback (packages/server-daemon/src/tunnel/tunnelClient.ts), which this scan cannot follow;
 * packages/server-daemon/tests/tunnelHelloV3.test.ts signs one through keyd's policy and refuses another key's.
 */
const TUNNEL_HELLO_BOX_PURPOSES = new Set(["flagship/tunnel-hello/v3"]);

/**
 * The box's receive key (packages/protocol/src/boxKem.ts): signBoxKemBinding takes keyd's sign.hybrid as a callback
 * (packages/server-daemon/src/pqKeyBinding.ts ensureBoxKemBinding), which this scan cannot follow;
 * packages/keyd/tests/keyd.test.ts signs one through keyd's policy and refuses another key's.
 */
const RECEIVE_KEY_BOX_PURPOSES = new Set(["flagship/box-kem-binding/v1"]);

/**
 * A saved backup's rewrapped account wrap (packages/server-daemon/src/serverArchive/service.ts): the box signs
 * archiveRewrapStatement (packages/protocol/src/umkRotation.ts) through the service's `signAsBox` callback, which this
 * scan cannot follow; packages/server-daemon/tests/serverArchive/service.test.ts signs one through keyd's policy.
 */
const ARCHIVE_REWRAP_BOX_PURPOSES = new Set(["flagship/archive-rewrap/v1"]);

/**
 * Canonical bytes the box only hashes into a message it signs under another tag, never signs on their own: the
 * punch offer's SHA-256 is the last field of the app-copy fetch envelope (appCopy/wire.ts), so keyd sees
 * flagship/app-copy-fetch/v1. The scan follows the digest helper into the offer's builder and reads its tag.
 */
const HASHED_ONLY_TAGS = new Set(["flagship/overlay-punch-offer/v1"]);

/** Signed by the owner, an admin or the account key, never by the box: keyd must refuse them. */
const NOT_BOX_PURPOSES = [
  "flagship/membership/v1",
  "flagship/service-grant/v1",
  "flagship/entitlement/v1",
  "flagship/server-order/v1",
  "flagship/app-rank/v1",
  "flagship/service-access-mode/v2",
  "flagship/update-order/v1",
  "flagship/app-copy/v1",
  // The compact release-key binding is signed by the maintainers' YubiKey and the release ML-DSA seed, never by a box.
  "flagship/pq-key-binding/v2",
];

describe("box signing purposes", () => {
  const sites = findBoxSigningSites(ROOT);
  const signed = new Set(sites.flatMap((s) => s.tags));

  it("finds the daemon's box-signed messages", () => {
    for (const t of ["flagship/tunnel-hello/v2", "flagship/app-release/v1", "flagship/pb-checkin/v1", "flagship/pb-root-deposit/v1", "pb-put", "flagship/server-register/v1", "flagship/boot-auth/v1"]) {
      expect(signed, t).toContain(t);
    }
    expect(signed.size).toBeGreaterThanOrEqual(35);
  });

  it("keyd signs every tag the daemon signs with the box key", () => {
    const refused = (t: string) => !BOX_SIGN_PURPOSES.has(t) && !HASHED_ONLY_TAGS.has(t);
    const missing = sites.filter((s) => s.tags.some(refused));
    expect(missing.map((s) => `${s.file}:${s.line} ${s.tags.filter(refused).join(",")}`)).toEqual([]);
    for (const t of HASHED_ONLY_TAGS) expect(BOX_SIGN_PURPOSES.has(t), t).toBe(false);
  });

  it("lists nothing the box does not sign", () => {
    const idle = [...BOX_SIGN_PURPOSES].filter((t) => !signed.has(t) && !UNWIRED_BOX_PURPOSES.has(t) && !SESSION_BOX_PURPOSES.has(t) && !RESCUE_BOX_PURPOSES.has(t) && !ISSUANCE_BOX_PURPOSES.has(t) && !MESH_BOX_PURPOSES.has(t) && !HEALTH_BOX_PURPOSES.has(t) && !ORG_BOX_PURPOSES.has(t) && !APP_SYNC_BOX_PURPOSES.has(t) && !RECEIVE_KEY_BOX_PURPOSES.has(t) && !JOIN_BOX_PURPOSES.has(t) && !TUNNEL_HELLO_BOX_PURPOSES.has(t) && !ARCHIVE_REWRAP_BOX_PURPOSES.has(t));
    expect(idle).toEqual([]);
    for (const t of NOT_BOX_PURPOSES) expect(BOX_SIGN_PURPOSES.has(t), t).toBe(false);
  });

  it("strips comments without eating strings", () => {
    expect(stripComments(`a // it's\nb "//x" /* y's */ c`)).toBe(`a \nb "//x" ${" ".repeat(9)} c`);
  });
});
