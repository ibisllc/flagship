// Q01 P15 (plan-v2 P15 "the webapp with no UMK anywhere"): the flows P15 moved to sub-roots read no account key, and
// no new file starts reading one. Files still listed belong to later packages (P20 unlock, P22 shares, P24 backups,
// P27/P28 rotation and revocation, P29-P33 orders, P42 demo, P45 org seats); each package shrinks the list.
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const WEBAPP = join(__dirname, "../public/webapp");
const READS_UMK = /\b(session|getSession\(\)|c\.session|d\.session|_session)\??\.umk\b/;

/** Moved to sub-roots or credential commands by P15: no account key read at all. */
const P15_CLEAN = [
  "lib/subRoots.js", "lib/credentialDirectory.js", "lib/serviceInvite.js", "lib/knockIdentity.js", "lib/vault.js",
  "lib/voiciCallOut.js", "lib/voiciReplies.js", "lib/voiciWorld.js", "lib/voiciCommentsOwner.js", "lib/voiciOwner.js",
  "lib/browserSession.js", "views/invite-redeem.js", "views/access-authorize.js", "views/voici-sign-in.js",
  "views/messages.js", "views/plan.js",
];

/** The session-UMK readers left after P15, by the package that removes them (refreshed list in RESUME §10, P15). */
const LEFT = new Set([
  // demo profiles only (P42): the fallback every P15 derivation takes for an operator-held demo key
  "lib/sessionRoots.js", "lib/state.js",
  // P20 unlock and start-up
  "lib/autoPair.js", "lib/bootApproval.js", "lib/bootSuspension.js", "lib/firstContact.js", "lib/leases.js", "lib/podPair.js",
  "lib/pairingDeposit.js", "lib/studioConfirm.js", "lib/serverKeyCard.js", "views/boot-approval.js", "app.js",
  // P22 share credentials
  "lib/serverShares.js", "views/server-sharing.js", "views/share-accept.js", "views/shared-server.js",
  // P24 / P13 server backups and restore (admin phone or recovery surface)
  "views/import-backup.js", "views/restore-merge.js", "views/server-backups.js",
  // P27 / P28 rotation, revocation and the pre-0.5 device directory
  "lib/accountDirectory.js", "lib/accountKeyChange.js", "lib/accountKeyUpkeep.js", "lib/adminByGrant.js", "lib/adminKeyWarning.js",
  "lib/adminRoot.js", "lib/cgkDeposit.js", "lib/swkDeposit.js", "lib/recoveredDevice.js", "lib/resetAccountKeysUi.js",
  "lib/accountRead.js", "lib/memberRoles.js", "lib/freshUnlock.js", "views/rotateAccountKey.js", "views/trusted-devices.js",
  "views/account-security.js", "views/paired-sessions.js",
  // P29-P33 orders as credential commands (box and .com)
  "lib/abuseNotices.js", "lib/accessAlerts.js", "lib/accountGoneUi.js", "lib/browserGrantAlerts.js", "lib/chatAlerts.js",
  "lib/chooseName.js", "lib/debugAccess.js", "lib/deleteServer.js", "lib/directAccess.js", "lib/directName.js", "lib/freeAi.js",
  "lib/installService.js", "lib/noticeUi.js", "lib/overlayStranger.js", "lib/plan.js", "lib/push.js", "lib/pushSetting.js",
  "lib/recoveryTotp.js", "lib/securitySliver.js", "lib/serverOrder.js", "lib/servingAuthority.js", "lib/sliverUi.js",
  "lib/voiciName.js", "lib/voiciSignIn.js", "views/accelerators.js", "views/account-delete.js", "views/app-access.js",
  "views/app-db.js", "views/build-git.js", "views/build-key.js", "views/choose-name.js", "views/companion-requests.js",
  "views/create-server.js", "views/debug-access.js", "views/developer.js", "views/direct-access.js", "views/edit-service.js",
  "views/home.js", "views/local-ai.js", "views/name-dibs.js", "views/overlay-stranger.js", "views/release-this-box.js",
  "views/server-detail.js", "views/service-access.js", "views/service-detail.js", "views/service-env.js", "views/settings.js",
  "views/stack-switch.js", "views/transfer-claim.js", "views/vibe-code.js", "views/wizard.js",
  // P45 org seats
  "lib/orgSeat.js", "views/org-join.js", "views/orgPlan.js", "views/orgs.js",
]);

function files(dir: string, out: string[] = []): string[] {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) {
      if (f !== "vendor" && f !== "node_modules") files(p, out);
    } else if (p.endsWith(".js")) out.push(relative(WEBAPP, p));
  }
  return out;
}

describe("P15: no account key in the sub-root flows", () => {
  it("the P15 flows read no session UMK", () => {
    for (const f of P15_CLEAN) expect(READS_UMK.test(readFileSync(join(WEBAPP, f), "utf8")), f).toBe(false);
  });

  it("no file outside the refreshed list reads the session UMK", () => {
    const readers = files(WEBAPP).filter((f) => READS_UMK.test(readFileSync(join(WEBAPP, f), "utf8")));
    expect(readers.filter((f) => !LEFT.has(f)).sort()).toEqual([]);
  });
});
