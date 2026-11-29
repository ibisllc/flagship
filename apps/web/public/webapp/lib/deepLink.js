// Routes the user to the right view after a fresh unlock/bootstrap.
//
// Honours a `?view=<alias>&serverId=<sid>` query string set by:
//   1. service-worker.js notificationclick handler (#29 — Web Push
//      deep-link).
//   2. external links into the webapp (marketing site, mobile app).
//
// Lives outside views/* so it can pull every view's enter*() without
// creating a circular import through app.js. Falls through to enterHome()
// when there's no recognised alias.

import { parseViewQuery, clearViewQuery } from "./router.js";
import { MARKETPLACE_ENABLED, VOICI_COMMENTS_ENABLED } from "./buildInfo.js";
import { humanError } from "./humanError.js";
import { toast } from "./toast.js";
import { transferLinkFromLocation } from "./serverTransfer.js";
import { canAddServers, refuseAddServer } from "./addServerGate.js";

/** Strip the transfer `o=` param from the URL bar after we've ingested it, so
 *  a reload / re-dispatch can't re-open the claim sheet. Best-effort. */
function clearTransferQuery() {
  try {
    const u = new URL(window.location.href);
    if (u.searchParams.has("o")) {
      u.searchParams.delete("o");
      window.history.replaceState({}, "", u.toString());
    }
  } catch { /* old browsers — ignore */ }
}

export async function dispatchInitialView() {
  // A "Load into Flagship" voucher link kept from this load (app.js stashVoucherLinkFromLocation).
  try {
    const { takePendingVoucherLink } = await import("./voucherLink.js");
    const voucherLink = takePendingVoucherLink();
    if (voucherLink) {
      const { enterVoucherLink } = await import("../views/voucher-link.js");
      return enterVoucherLink(voucherLink);
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }

  try {
    const { takePendingShareLink } = await import("./serverShares.js");
    const link = takePendingShareLink();
    if (link) {
      const { enterShareAccept } = await import("../views/share-accept.js");
      await enterShareAccept(link);
      return;
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }

  // Take-over deep link: a `/transfer?o=<b64url>` universal link (a phone
  // Camera opening the offer in the browser, or an in-app deep link) routes
  // straight into the acquirer claim view. The offer is verified (signature +
  // expiry) inside the claim view BEFORE any severe confirm / claim. Runs
  // before the normal ?view dispatch; only fires when this load carried a
  // /transfer link (else null → fall through).
  try {
    const offer = transferLinkFromLocation();
    if (offer) {
      clearTransferQuery();
      // Taking over a box is for the account's admin devices only.
      if (!canAddServers()) return refuseAddServer({ home: true });
      const { enterTransferClaim } = await import("../views/transfer-claim.js");
      await enterTransferClaim(offer).catch((e) => {
        // A user-cancelled claim dialog is not an error.
        if (e?.code !== "cancelled") throw e;
      });
      return;
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }

  // App sign-in link: `/access#server=&svc=&ref=&page=`, handed over by the
  // open-in-app page. The view parses it and asks before signing anything.
  if (window.location.pathname.replace(/\/+$/, "") === "/access" && (window.location.hash || window.location.search)) {
    const raw = window.location.href;
    window.history.replaceState({}, "", "/");
    const { enterAccessAuthorize } = await import("../views/access-authorize.js");
    return enterAccessAuthorize(raw);
  }

  // A voi.ci sign-in link (`/voici-sign-in?s=&k=&p=&u=`, docs/voici-and-messages.md §6.5) handed over by the
  // open-in-app page: approve it here, on the slow tier (§9.5).
  if (window.location.pathname.replace(/\/+$/, "") === "/voici-sign-in") {
    const raw = window.location.href;
    window.history.replaceState({}, "", "/");
    const { parseVoiciSignInLink } = await import("./voiciSignIn.js");
    const link = parseVoiciSignInLink(raw);
    if (link) {
      const { enterVoiciSignIn } = await import("../views/voici-sign-in.js");
      return enterVoiciSignIn(link);
    }
  }

  // A repost or quote from voi.ci (`/app/voici-repost#u=&p=&i=&c=&h=&k=`, docs/voici-and-messages.md §15.7): the
  // page editor with the original as the card.
  if (VOICI_COMMENTS_ENABLED && window.location.pathname.replace(/\/+$/, "") === "/app/voici-repost") {
    const raw = window.location.href;
    window.history.replaceState({}, "", "/");
    const { parseRepostLink } = await import("./voiciCommentsOwner.js");
    const link = parseRepostLink(raw);
    if (link) {
      const { enterYourPage } = await import("../views/messages.js");
      await enterYourPage();
      const { openRepostSheet } = await import("../views/page-editor.js");
      return openRepostSheet(link);
    }
  }

  // An organization's seat invitation (`/org-join#o=&s=&k=`, docs/enterprise-accounts.md §7) handed over by the
  // open-in-app page: shown here, accepted on the phone.
  if (window.location.pathname.replace(/\/+$/, "") === "/org-join") {
    const raw = window.location.href;
    window.history.replaceState({}, "", "/");
    const { parseOrgJoinLink } = await import("./orgJoin.js");
    const link = parseOrgJoinLink(raw);
    if (link) {
      const { enterOrgJoin } = await import("../views/org-join.js");
      return enterOrgJoin(link);
    }
  }

  // A name the owner set aside, opened while signed in (lib/chooseName.js; the sign-up takes it otherwise).
  try {
    const { peekNameGrant } = await import("./chooseName.js");
    const grant = peekNameGrant();
    if (grant) {
      const { enterHome } = await import("../views/home.js");
      await enterHome();
      const { enterNameGrantForAccount } = await import("../views/choose-name.js");
      await enterNameGrantForAccount(grant);
      return;
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }

  // Service-access friend deep-link: if this load was a /invite#<secret>
  // landing that detoured through bootstrap/unlock/PIN/recovery to get the
  // friend's key, resume the redeem now instead of the normal dispatch
  // (docs/service-access-gating.md). Best-effort + non-fatal.
  try {
    const { hasPendingInviteRedeem, resumePendingInviteRedeem } = await import(
      "../views/invite-redeem.js"
    );
    if (hasPendingInviteRedeem()) {
      await resumePendingInviteRedeem();
      return;
    }
  } catch {
    /* invite-redeem not loaded / no pending redeem — fall through */
  }

  const q = parseViewQuery();
  clearViewQuery();
  if (!q?.view) {
    const { enterHome } = await import("../views/home.js");
    return enterHome();
  }
  try {
    if (q.view === "view-home") {
      const { enterHome } = await import("../views/home.js");
      return enterHome();
    }
    if (q.view === "view-services-list" || q.view === "view-apps-list") {
      const { enterServicesList } = await import("../views/services-list.js");
      return enterServicesList();
    }
    if (q.view === "view-messages") {
      const { enterMessages } = await import("../views/messages.js");
      return enterMessages({ side: "inbox" });
    }
    if (q.view === "view-page-editor") {
      const { enterYourPage } = await import("../views/messages.js");
      return enterYourPage();
    }
    if (q.view === "view-install-progress") {
      const { enterInstallProgress } = await import("../views/install-progress.js");
      return enterInstallProgress();
    }
    if (q.view === "view-recovery") {
      const { enterRecovery } = await import("../views/recovery.js");
      return enterRecovery();
    }
    if (q.view === "view-marketplace" && MARKETPLACE_ENABLED) {
      const { enterMarketplace } = await import("../views/marketplace.js");
      return enterMarketplace();
    }
    if (q.view === "view-server-detail") {
      const { enterServerDetail } = await import("../views/server-detail.js");
      return enterServerDetail();
    }
    if (q.view === "view-pod-pair") {
      const { enterPodPair } = await import("../views/pod-pair.js");
      return enterPodPair();
    }
    if (q.view === "view-create-server") {
      if (!canAddServers()) return refuseAddServer({ home: true });
      const { enterCreateServer } = await import("../views/create-server.js");
      return enterCreateServer();
    }
    if (q.view === "view-vibecode-chat" || q.view === "view-vibe-code-chat") {
      // W10 — a `vibecode-needs-you` push (the AI paused on a tool_use) cold-
      // starts the app at this session's build chat so the owner can answer
      // it, on the server the link names (else the one that holds it). iOS
      // consumes the same deep-link via `.vibeCodeChat(sessionId:)`. With no
      // session id there's nothing to open — fall through to Home.
      if (q.sessionId) {
        const { openVibeCodeSessionById } = await import("../views/vibe-code.js");
        return openVibeCodeSessionById(q.sessionId, { server: q.server || "" });
      }
    }
    if (q.view === "view-boot-approval") {
      const { enterBootApproval } = await import("../views/boot-approval.js");
      return enterBootApproval();
    }
    if (q.view === "view-activity") {
      const { show } = await import("./router.js");
      show("view-activity");
      return;
    }
    if (q.view === "view-account-audit") {
      const { enterAccountAudit } = await import("../views/account-audit.js");
      return enterAccountAudit();
    }
    if (q.view === "view-account-security" || q.view === "view-trusted-devices") {
      const { show } = await import("./router.js");
      show(q.view);
      return;
    }
    if (q.view === "view-settings" || q.view === "view-settings-tab") {
      const { show } = await import("./router.js");
      show("view-settings-tab");
      return;
    }
  } catch (e) {
    console.error(e);
    toast(humanError(e), "err");
  }
  const { enterHome } = await import("../views/home.js");
  return enterHome();
}
