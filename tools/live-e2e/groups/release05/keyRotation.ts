// key-rotation: changing the account key (docs/account-key-rotation.md). Two accounts:
//   - a throwaway real account, no box (lib/keyRotationFlow.ts, offline twin tests/keyRotation.test.ts): the admin
//     key's recovery from the cloud escrow (a software passkey's record holding the wrapped admin root, the
//     passkey-checked fetch's proof, a request, an admin's veto, a new request whose release is refused during the
//     3-day wait, its cancel), then the hop built by the webapp's own rotator with one device removed: `.com` swaps the
//     keys, a replay applies nothing, the kept phone fetches its delivery device-signed, opens the new key and
//     acknowledges, the lost device gets nothing and holds no grant;
//   - the real account R and its box R1: the same hop, after which R1 replays the lane from its pin and reports the new
//     epoch as verified, no longer holding the account key, with its per-server re-keys due.
//
// Not driven here (SKIPs naming each): the re-keys themselves (CGK, SWK, the disk copy on `.com`, the disk keyslot
// through privd), which the apps send from webapp/lib/serverRekeys.js and the phones' twins; a share rollover and an
// app-AID rollover on another account's box; the admin root's release after the real 3-day wait (`.com` has no gym seam
// to shorten ADMIN_ROOT_RECOVERY_WAIT_MS). Runs late and alone (phase 12.7): R's keys change for good.
import { createRealAccount, pair } from "../../lib/fleet.js";
import { CONTROL, SkipError, assert, http, short, sleep } from "../../lib/harness.js";
import { keyRotationFlow } from "../../lib/keyRotationFlow.js";
import { accountReadHeaders } from "../../readToken.js";
import type { Group } from "../types.js";

export const keyRotation: Group = {
  name: "key-rotation",
  title: "account key rotation: the admin key's escrow request (passkey proof, veto, wait, cancel), the hop with a device removed, the kept device follows, the lost one cut out, the box replays the hop",
  needs: ["R1"],
  phase: 12.7,
  parallel: false,
  async run({ R, rec, box }) {
    const T = await createRealAccount();
    const flow = keyRotationFlow({
      control: `https://${CONTROL}`,
      controlApex: CONTROL,
      username: T.username,
      umk: T.keys.umk,
      irk: T.keys.irk,
      aid: T.keys.aid,
      adminRoot: T.keys.adminRoot,
      readHeaders: (k) => accountReadHeaders(CONTROL, T.username, k),
    });
    if (!(await rec.check(`a throwaway real account (${T.username}): this admin device, a phone, a device to lose`, () => flow.addDevices()))) return;
    await rec.check("the admin key's escrow: no proof 401, a request waits 3 days, an admin vetoes, a new request can't be released early, cancel", () => flow.adminRootRecovery());
    await rec.check("the admin root's release after the 3-day wait", async () => {
      throw new SkipError("needs the real 3-day wait: .com has no gym seam for ADMIN_ROOT_RECOVERY_WAIT_MS (the request, veto and cancel paths ran above)");
    });
    if (await rec.check("the hop with the lost device removed, from the webapp's rotator: keys swapped, a replay applies nothing", () => flow.rotate())) {
      await rec.check("the kept phone fetches its delivery (device-signed), opens the new account key, acknowledges", () => flow.keptFollows());
      await rec.check("the lost device gets no delivery and holds no live grant", () => flow.lostCutOut());
    }

    if (!R) return;
    const b = box("R1");
    const rflow = keyRotationFlow({
      control: `https://${CONTROL}`,
      controlApex: CONTROL,
      username: R.username,
      umk: R.keys.umk,
      irk: R.keys.irk,
      aid: R.keys.aid,
      adminRoot: R.keys.adminRoot,
      readHeaders: (k) => accountReadHeaders(CONTROL, R.username, k),
    });
    const status = async () => {
      let r = await http(`https://${b.fqdn}/api/screens/account-key/status`, { headers: { "x-flagship-session": await pair(R, b) } }).catch(() => null);
      if (!r || r.status === 401 || r.status === 403) {
        b.session = undefined; // the box ends every owner session when it adopts a hop
        r = await http(`https://${b.fqdn}/api/screens/account-key/status`, { headers: { "x-flagship-session": await pair(R, b) } });
      }
      return r.json?.status as { trustedEpoch: number | null; hintedEpoch: number | null; holdingOwnerKey: boolean; rekeyDue: string[] } | null;
    };
    const before = await rec.check("R1 reports the account key status (capability account-key-rotation/v1)", async () => {
      const s = await status();
      assert(s && s.trustedEpoch !== null, `status ${short(s)}`);
      return `trusted epoch ${s.trustedEpoch}`;
    });
    if (!before) return;
    if (!(await rec.check(`R (${R.username}): its own devices granted, then the hop with one removed`, async () => `${await rflow.addDevices()}; ${await rflow.rotate()}`))) return;
    await rec.check("R1 replays the lane from its pin: the new epoch verified, the owner key not held, its re-keys due", async () => {
      let last: unknown = null;
      for (let i = 0; i < 40; i++) {
        const s = await status().catch(() => null);
        last = s;
        if (s && s.trustedEpoch !== null && s.trustedEpoch >= 1 && !s.holdingOwnerKey) return `trusted epoch ${s.trustedEpoch}; re-keys due: ${(s.rekeyDue ?? []).join(", ") || "none"}`;
        await sleep(15_000);
      }
      throw new Error(`R1 did not adopt the hop in 10 min: ${short(last)}`);
    });
    await rec.check("R1's re-keys: CGK, SWK, the disk copy on .com, the disk keyslot through privd", async () => {
      throw new SkipError("the harness does not send the per-server re-keys yet (webapp/lib/serverRekeys.js and the phones' twins do)");
    });
    await rec.check("a share rollover and an app-AID rollover on another account's box", async () => {
      throw new SkipError("needs a share between R and A plus the rollover client (identityRollover) in the harness; not built yet");
    });
  },
};
