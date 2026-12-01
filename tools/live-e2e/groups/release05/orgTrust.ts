// org-trust: the org trust checks of 0.5 on the gym's `.com` (docs/enterprise-accounts.md §7): invitations that only
// the link key reads and accepts, withdrawn by an admin; founder-removal notices observed on `.com`'s clock, one at a
// time, vetoed inside their window; server codes bound to the recipe's enrolment key. All `.com`: no box, no UpCloud
// (lib/orgTrustFlow.ts; offline twin tests/orgTrust.test.ts).
//
// Not proven live: a removal applying after its 7-day wait (the offline twin moves the clock; the gym cannot).
// Leaves behind: one throwaway org (orgs are never deleted), its stand-in box revoked.
import { CONTROL, SERVICES } from "../../lib/harness.js";
import { orgTrustFlow } from "../../lib/orgTrustFlow.js";
import type { Group } from "../types.js";

export const orgTrust: Group = {
  name: "org-trust",
  title: "org trust: invite link-key proof on read and accept, withdraw; founder-removal notice observed, one at a time, early refused, vetoed; enrolment-key-bound server codes",
  needs: [],
  phase: 1,
  async run({ rec }) {
    const flow = orgTrustFlow({ control: `https://${CONTROL}`, servicesApex: SERVICES });
    if (!(await rec.check("a fresh org on .com (three admins and a board seat, genesis approved by all)", () => flow.createOrg()))) return;
    if (await rec.check("the offer reads only with the link's invite-key proof; every other read answers as an unknown seat", () => flow.inviteRead())) {
      if (await rec.check("the accept needs the invite key's signature: a squatter with the ids claims nothing", () => flow.inviteAccept())) {
        await rec.check("an admin withdraws the invitation: the link stops working, the seat id is never invited again", () => flow.inviteWithdraw());
      }
    }
    if (await rec.check("a founder-removal notice: observed on .com's clock, one open at a time, refused before its wait", () => flow.founderNotice())) {
      await rec.check("another admin vetoes it inside the window; the vetoed removal never applies; a new notice may open", () => flow.founderVeto());
    }
    await rec.check("server codes bound to an enrolment key: only the recipe's enrolment key registers the box", () => flow.enrolmentBound());
  },
};
