// Service access gating — webapp view wiring (docs/service-access-gating.md).
//
// Structure-level tests over the EXACT static assets the production webapp
// loads (served via the Fastify app), mirroring inviteUxView.test.ts: the
// admin view + the friend redeem view register, wire the right endpoints/lib,
// and the shell (index.html + app.js) declares + inits them.

import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { buildServer } from "../src/server.js";

async function loadServiceAccessModule() {
  // The view module imports only lib helpers that are window/IndexedDB-free at
  // load time, so it imports clean under Node (no JSDOM in the repo). Cache-bust
  // so each test gets a fresh module instance.
  const bust = `?t=${Math.random().toString(36).slice(2)}`;
  const path = resolve(__dirname, "..", "public", "webapp", "views", "service-access.js");
  return await import(pathToFileURL(path).href + bust);
}

describe("service-access admin view", () => {
  it("/views/service-access.js registers a view + drives the access mode toggle and invite mgmt", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/views/service-access.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain('registerView("view-service-access")');
    // The two-way Open to all | Members only toggle is the access-mode control.
    expect(r.body).toContain('id="sa-mode" role="radiogroup"');
    expect(r.body).toContain('const MODE_LABEL = { open: tr("Open to all"), restricted: tr("Members only") }');
    expect(r.body).toContain("setServiceAccessMode");
    // Going members-only confirms how many people that leaves; a failure rolls the toggle back.
    expect(r.body).toContain("will be able to open it.");
    expect(r.body).toContain("setModeUi(current)");
    // Each member row has a rank picker that sends a signed flagship/app-rank/v1.
    expect(r.body).toContain('data-action="sa-role"');
    expect(r.body).toContain("setAppRank");
    // Account members: this account's devices and the co-managers, each with a rank.
    expect(r.body).toContain('id="sa-account-people"');
    expect(r.body).toContain('data-action="sa-acct-rank"');
    expect(r.body).toContain('data-action="sa-acct-refuse"');
    expect(r.body).toContain("fetchMembers");
    // Master wears the crown; the add card shows the app's one line per rank.
    expect(r.body).toContain("crownHtml(role)");
    expect(r.body).toContain("roleOptionsHtml(\"member\", true)");
    // Allow-list manager: add a person → mint an invite → show the link.
    expect(r.body).toContain("createInvite");
    expect(r.body).toContain("listInvites");
    expect(r.body).toContain("revokeInvite");
    // An admin removal is one withdraw command to the box. The Remove button carries the bound AID.
    expect(r.body).toContain("withdrawAppInvite");
    expect(r.body).toContain("data-aid=");
    // Identity derivations come from the keystore (AID + household).
    expect(r.body).toContain("deriveAccountIdFromSeed");
    expect(r.body).toContain("householdKey(session)");
    // Mode, prune and rank orders sign with the admin root (the sensitive
    // signer); a non-admin device's create/revoke with its account device key;
    // the .com list query with the AID.
    expect(r.body).toContain("signWithIrk: sensitiveSigner()");
    expect(r.body).toContain("signWithAccountDeviceKey");
    expect(r.body).toContain("signWithAccountId");
    // The withdraw also goes to the box, which prunes who joined through it.
    expect(r.body).toContain("withdrawInviteOnBox");
    // The copyable share-link + an inline QR + Web Share API + clipboard fallback.
    expect(r.body).toContain("navigator.share");
    expect(r.body).toContain("navigator.clipboard");
    expect(r.body).toContain("/qrEncoder.js");
    expect(r.body).toContain("renderQrSvg");
  });

  it("/views/service-access.js adds a person or a group, each with a role; no approve-first option (security report F4)", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/views/service-access.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("+ Add person");
    expect(r.body).toContain("+ Add group");
    // Approve-first invites and their finalize are off until an author-signed finalize exists.
    expect(r.body).not.toContain('id="sa-approve"');
    expect(r.body).not.toContain("sa-accept-go");
    expect(r.body).not.toContain("runFinalizeAccept");
    expect(r.body).not.toContain('approvalMode: manual');
    expect(r.body).toContain('id="sa-new-role"');
    expect(r.body).toContain("inviteTarget(r.inviteId)");
    // Group caps surfaced + threaded onto the create.
    expect(r.body).toContain("sa-maxn");
    expect(r.body).toContain("maxRedemptions");
    expect(r.body).toContain("expiresAt");
    expect(r.body).toContain("approvalMode");
    // The group entry shows one "k of N joined" line with a revoke.
    expect(r.body).toContain("{0} of {1} joined");
    expect(r.body).toContain('isGroup ? tr("Revoke") : tr("Remove")');
    expect(r.body).toContain("boundAIDs");
  });

  it("/lib/serviceInvite.js exposes the crypto-mirror + wire surface", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/lib/serviceInvite.js" });
    expect(r.statusCode).toBe(200);
    // Canonical-bytes tags MUST match @flagship/protocol.
    expect(r.body).toContain('"flagship/service-invite/create/v1"');
    expect(r.body).toContain('"flagship/service-invite/redeem/v1"');
    expect(r.body).toContain('"flagship/service-invite/revoke/v1"');
    expect(r.body).toContain('"flagship/service-invite/accept/v1"');
    expect(r.body).toContain('"flagship/service-access-mode/v1"');
    expect(r.body).toContain('"flagship/service-allow-remove/v1"');
    expect(r.body).toContain('"flagship/service-visit/v1"');
    expect(r.body).toContain('"flagship/service-invite-list/v1"');
    // AEAD bundle + canonical builders + wire helpers.
    expect(r.body).toContain("sealInviteBundle");
    expect(r.body).toContain("openInviteBundle");
    expect(r.body).toContain("serviceInviteId");
    expect(r.body).toContain("randomServiceInviteId");
    expect(r.body).toContain("buildInviteLink");
    expect(r.body).toContain("inviteSecretFromLocation");
    expect(r.body).toContain("inviteContextFromLocation");
    // v2 crypto surface: contact AID (re-export), accept loop, group caps.
    expect(r.body).toContain("deriveAppAccountId");
    expect(r.body).toContain("canonicalAcceptBytes");
    expect(r.body).toContain("signAcceptServiceInvite");
    expect(r.body).toContain("buildAcceptReply");
    expect(r.body).toContain("parseAcceptReply");
    expect(r.body).toContain("submitAccept");
    // .com routes for create / list / revoke.
    expect(r.body).toContain("/service-invites");
    expect(r.body).toContain("/service-invites/revoke");
    // The box redeem + owner set-mode + prune + the manual accept finalize.
    expect(r.body).toContain("/api/service-invites/redeem");
    expect(r.body).toContain("/api/service-access/invite-withdraw");
    expect(r.body).toContain("setAppMode");
    expect(r.body).toContain("removeAppMember");
    expect(r.body).toContain("/api/service-access/accept");
    expect(r.body).toContain("removeServiceAllow");
  });

  it("keystore.js exposes the AID + household-key + AID-signer derivations", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/keystore.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("deriveAccountIdFromSeed");
    expect(r.body).toContain("deriveHouseholdKeyFromSeed");
    expect(r.body).toContain("signWithAccountId");
    // The per-app identity + its signer.
    expect(r.body).toContain("deriveAppAccountIdFromSeed");
    expect(r.body).toContain("signWithAppAccountId");
    // The fixed HKDF infos (byte-identical to @flagship/protocol).
    expect(r.body).toContain("flagship/account-id/v1");
    expect(r.body).toContain("flagship/household-key/v1");
    expect(r.body).toContain("flagship/app-aid/v2");
  });
});

describe("service-access friend redeem view + deep-link", () => {
  it("/views/invite-redeem.js registers a view + redeems against the box with the AID", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/views/invite-redeem.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain('registerView("view-invite-redeem")');
    expect(r.body).toContain("redeemInvite");
    // Redeem under the per-app id (never the global AID); a link without the app is refused.
    expect(r.body).not.toContain("deriveAccountIdFromSeed");
    expect(r.body).toContain("OLD_INVITE_LINK");
    expect(r.body).toContain("deriveAppAccountIdFromSeed");
    expect(r.body).toContain("signWithAppAccountId");
    // The box (and owner AID from `a=`) is remembered so later knocks can sign with the per-app id.
    expect(r.body).toContain("rememberInviteOwner({ serverId: boxHost(), ownerAidHex: pendingAuthorAidHex");
    // Manual-approve: the friend emits an acceptance reply signed with the per-app id (+ QR).
    expect(r.body).toContain("signAcceptServiceInvite");
    expect(r.body).toContain("buildAcceptReply");
    expect(r.body).toContain("renderQrSvg");
    // Resume hooks consumed by the unlock/bootstrap detour.
    expect(r.body).toContain("hasPendingInviteRedeem");
    expect(r.body).toContain("resumePendingInviteRedeem");
  });

  it("deepLink.js resumes a pending invite redeem after the friend unlocks", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/lib/deepLink.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("hasPendingInviteRedeem");
    expect(r.body).toContain("resumePendingInviteRedeem");
  });

  it("app.js wires the /invite#… boot-handler (with the v2 context) + inits both views", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/app.js" });
    expect(r.statusCode).toBe(200);
    // v2: parse the full context (secret + author AID + inviteId) from the fragment.
    expect(r.body).toContain("inviteContextFromLocation");
    expect(r.body).toContain("enterInviteRedeem");
    expect(r.body).toContain("initServiceAccessView");
    expect(r.body).toContain("initInviteRedeemView");
    expect(r.body).toContain('"view-service-access": "apps"');
  });

  it("service-detail.js wires the 'Access control' row", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/views/service-detail.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("sd-access");
    expect(r.body).toContain("./service-access.js");
    expect(r.body).toContain("enterServiceAccess");
  });

  it("index.html declares the service-access + invite-redeem sections", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/index.html" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain('id="view-service-access"');
    expect(r.body).toContain('id="service-access-content"');
    expect(r.body).toContain('id="view-invite-redeem"');
    expect(r.body).toContain('id="invite-redeem-content"');
  });
});

// ──────────────────────────────────────────────────────────────────────
// runRemovePerson (dependency-injected, no DOM): an admin sends one withdraw
// command to the box; any other device uses the creator-signed two-leg path.
// ──────────────────────────────────────────────────────────────────────
describe("service-access — runRemovePerson", () => {
  const SERVICE = "alice-notes";
  const revoke = { inviteId: "inv-5", issuedAt: 1_700_000_000_000 };
  const deps = () => ({
    getSession: () => ({ username: "alice", umk: new Uint8Array(32).fill(0x0b) }),
    controlApex: () => "https://flagshipserver.com",
    podBaseUrl: () => "https://home.alice.flagship.services",
    revokeSigner: async () => new Uint8Array(64),
    humanError: (e: unknown) => String((e as Error)?.message ?? e),
    revokeInvite: vi.fn(async () => ({ revoked: true, revoke, signature: "cd".repeat(64) })),
    withdrawInviteOnBox: vi.fn(async () => ({ ok: true, pruned: 1 })),
    withdrawAppInvite: vi.fn(async () => ({ state: "done" })),
  });

  it("an admin sends one withdraw command to the box and nothing to .com", async () => {
    const mod = await loadServiceAccessModule();
    const d = deps();
    expect(await mod.runRemovePerson({ serviceRef: SERVICE, inviteId: "inv-5" }, d)).toEqual({ ok: true, prunedBox: true });
    expect(d.withdrawAppInvite).toHaveBeenCalledWith({ ref: SERVICE, inviteId: "inv-5", baseUrl: "https://home.alice.flagship.services" });
    expect(d.revokeInvite).not.toHaveBeenCalled();
    expect(d.withdrawInviteOnBox).not.toHaveBeenCalled();
  });

  it("a refused command surfaces to the caller", async () => {
    const mod = await loadServiceAccessModule();
    const d = { ...deps(), withdrawAppInvite: vi.fn(async () => { throw new Error("refused"); }) };
    await expect(mod.runRemovePerson({ serviceRef: SERVICE, inviteId: "inv-5" }, d)).rejects.toThrow("refused");
  });

  it("a non-admin device revokes on .com and hands the box the same signed revoke", async () => {
    const mod = await loadServiceAccessModule();
    const d = deps();
    expect(await mod.runRemovePerson({ serviceRef: SERVICE, inviteId: "inv-5", isAdmin: false }, d)).toEqual({ ok: true, prunedBox: true });
    expect(d.withdrawInviteOnBox).toHaveBeenCalledWith({ baseUrl: "https://home.alice.flagship.services", revoke, signature: "cd".repeat(64) });
    expect(d.withdrawAppInvite).not.toHaveBeenCalled();
    const failing = { ...deps(), withdrawInviteOnBox: vi.fn(async () => { throw new Error("request failed (403)"); }) };
    await expect(mod.runRemovePerson({ serviceRef: SERVICE, inviteId: "inv-5", isAdmin: false }, failing)).rejects.toMatchObject({ code: "box-prune-failed" });
  });
});

