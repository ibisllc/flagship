// key-rotation: changing the account key (docs/account-key-rotation.md). Two accounts:
//   - a throwaway real account, no box (lib/keyRotationFlow.ts, offline twin tests/keyRotation.test.ts): the admin
//     key's recovery from the cloud escrow (a software passkey's record holding the wrapped admin root, the
//     passkey-checked fetch's proof, a request, an admin's veto, a new request whose release is refused during the
//     wait, its cancel), the release after the wait (the gym Worker shortens the 3-day wait with its gym-only
//     GYM_ADMIN_ROOT_RECOVERY_WAIT_MS; without it, a SKIP naming that), then the hop built by the webapp's own rotator
//     with one device removed: `.com` swaps the keys, a replay applies nothing, the kept phone fetches its delivery
//     device-signed, opens the new key and acknowledges, the lost device gets nothing and holds no grant;
//   - the real account R and its box R1, with a share of A's home and a member id on an app there: the same hop, after
//     which R1 replays the lane from its pin and reports the new epoch as verified, no longer holding the account key,
//     with its per-server re-keys due. The harness then sends them as an admin device does (lib/rekeyClient.ts: the
//     disk copy on `.com` sealed again to the new account key, the CGK, SWK and disk-keyslot carriers built by the
//     webapp's builders) and R1 reports none due; and R moves its share and its app id on A's home to the new
//     account key's keys (the share and app-AID rollovers, each with a rollover key `.com` attests to the kept phone).
// Runs late and alone (phase 12.7): R's keys change for good.
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex } from "@noble/hashes/utils";
import {
  deriveAppAccountId,
  deriveHouseholdKey,
  deriveShareMemberKey,
  sealInviteBundle,
  serviceInviteId,
  serviceInviteSecretHash,
  signCreateServiceInvite,
  signRedeemServiceInvite,
  type CreateServiceInvite,
  type Keypair,
} from "@flagship/protocol";
import { createRealAccount, pair, pods, rememberRealAccount, type Account, type Box } from "../../lib/fleet.js";
import { CONTROL, SkipError, assert, http, postJson, short, sleep } from "../../lib/harness.js";
import { keyRotationFlow } from "../../lib/keyRotationFlow.js";
import { appAidRolloverFor, appRolloverKeyPub, sendServerRekeys, shareRolloverFor, shareRolloverKeyPub, webappRekeyBuilders } from "../../lib/rekeyClient.js";
import { openShareSession, shareServerWith } from "../../lib/shareWith.js";
import { accountReadHeaders } from "../../readToken.js";
import { installWhoami, waitServing } from "../gating.js";
import { uninstall } from "../release03/util.js";
import type { Group } from "../types.js";

/** The longest admin-key wait the group sits through (the gym Worker's seam makes it about a minute). */
export const MAX_RELEASE_WAIT_MS = 15 * 60_000;
const APP_SLUG = "rollo";

/** `member` joins `owner`'s app on `b` through an invite the owner's admin root signed, under its per-app id. */
async function joinApp(owner: Account, b: Box, memberUmk: Uint8Array): Promise<{ appRef: string; zone: string; aidHex: string }> {
  const appRef = `${owner.username}--${APP_SLUG}`;
  const zone = b.fqdn.slice(b.fqdn.indexOf(".") + 1);
  const aid = deriveAppAccountId({ seed: memberUmk }, zone, appRef);
  const secret = randomBytes(32);
  const secretHash = serviceInviteSecretHash(secret);
  const inviteId = serviceInviteId(owner.keys.aid.publicKey, owner.keys.primaryDevice.publicKey, Date.now() % 1_000_000);
  const create: CreateServiceInvite = { inviteId, authorAID: owner.keys.aid.publicKey, serviceRef: appRef, secretHash, encryptedBundle: sealInviteBundle({ name: "Gym rollover" }, deriveHouseholdKey({ seed: owner.keys.umk }), inviteId), issuedAt: Date.now() };
  const c = await postJson(`https://${CONTROL}/api/users/${owner.username}/service-invites`, { request: { ...create, authorAID: bytesToHex(owner.keys.aid.publicKey) }, signature: bytesToHex(signCreateServiceInvite(create, owner.keys.adminRoot)) });
  assert(c.status === 200, `invite ${c.status}: ${short(c.text)}`);
  const redeemedAt = Date.now();
  const r = await postJson(`https://${b.fqdn}/api/service-invites/redeem`, {
    secret: bytesToHex(secret),
    visitorAID: bytesToHex(aid.publicKey),
    aidSig: bytesToHex(signRedeemServiceInvite({ secretHash, visitorAID: aid.publicKey, redeemedAt }, aid)),
    redeemedAt,
  });
  assert(r.status === 200 && r.json?.boundAID === bytesToHex(aid.publicKey), `redeem ${r.status}: ${short(r.text)}`);
  return { appRef, zone, aidHex: bytesToHex(aid.publicKey) };
}

export const keyRotation: Group = {
  name: "key-rotation",
  title: "account key rotation: the admin key's escrow (passkey proof, veto, wait, cancel, release), the hop with a device removed, the kept device follows, the lost one cut out, the box replays the hop, its re-keys, the share and app-id rollovers on another account's box",
  needs: ["R1", "A1"],
  phase: 12.7,
  parallel: false,
  async run({ A, R, rec, box }) {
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
      expectedRecoveryWaitMs: 60_000,
    });
    if (!(await rec.check(`a throwaway real account (${T.username}): this admin device, a phone, a device to lose`, () => flow.addDevices()))) return;
    const escrow = await rec.check("the admin key's escrow: no proof 401, a request waits, an admin vetoes, a new request can't be released early, cancel", () => flow.adminRootRecovery());
    if (escrow) {
      await rec.check("the admin root's release after the wait (the gym Worker's shortened wait); another key refused", async () => {
        try {
          return await flow.adminRootRelease({ maxWaitMs: MAX_RELEASE_WAIT_MS });
        } catch (e) {
          if ((e as { longWait?: boolean }).longWait) throw new SkipError(`${(e as Error).message}: the gym Worker needs GYM_ADMIN_ROOT_RECOVERY_WAIT_MS (the gym-0.5 branch's wrangler.gym.toml sets it)`);
          throw e;
        }
      });
    }
    if (await rec.check("the hop with the lost device removed, from the webapp's rotator: keys swapped, a replay applies nothing", () => flow.rotate())) {
      await rec.check("the kept phone fetches its delivery (device-signed), opens the new account key, acknowledges", () => flow.keptFollows());
      await rec.check("the lost device gets no delivery and holds no live grant", () => flow.lostCutOut());
    }

    if (!R) return;
    const b = box("R1");
    const a1 = box("A1");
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

    // R's relationships on A's home, made under R's account key before it changes.
    const oldUmk = R.keys.umk;
    const oldIrk: Keypair = R.keys.irk;
    let shareId: string | null = null;
    let app: { appRef: string; zone: string; aidHex: string } | null = null;
    await rec.check("before the change: A shares home with R (view), and R's per-app id joins an app on home through an invite", async () => {
      const sa = await pair(A, a1);
      const sh = await shareServerWith({ control: `https://${CONTROL}`, serverDomain: a1.fqdn, ownerAdminRoot: A.keys.adminRoot, ownerSession: sa, member: { username: R.username, umk: oldUmk, adminRoot: R.keys.adminRoot }, level: "view" });
      assert(sh.status === 200, `the share ${sh.status}: ${short(sh.text)}`);
      shareId = sh.shareId;
      const opened = await openShareSession(a1.fqdn, sh.shareId, deriveShareMemberKey({ seed: oldUmk }, sh.shareId));
      assert(opened.status === 200, `R's share session ${opened.status} ${opened.code}`);
      await uninstall(A, a1, APP_SLUG);
      await installWhoami(A, a1, APP_SLUG, { enabled: true });
      await waitServing(`https://${APP_SLUG}.${a1.fqdn}/`);
      const joined = await joinApp(A, a1, oldUmk);
      app = joined;
      return `share ${sh.shareId.slice(0, 8)}…; member of ${joined.appRef} as ${joined.aidHex.slice(0, 10)}…`;
    });

    if (!(await rec.check(`R (${R.username}): its own devices granted, then the hop with one removed`, async () => `${await rflow.addDevices()}; ${await rflow.rotate()}`))) return;
    // From here R's devices hold the new account key; the box takes its orders under it once it adopts the hop.
    const C = await webappRekeyBuilders();
    const aidSeed: Uint8Array = C.deriveAidSeed(rflow.newUmk);
    R.keys.irk = rflow.newIrk!;
    R.keys.umk = rflow.newUmk!;
    R.keys.aid = { privateKey: aidSeed, publicKey: ed25519.getPublicKey(aidSeed) };
    rememberRealAccount(R);

    let due: string[] = [];
    const adopted = await rec.check("R1 replays the lane from its pin: the new epoch verified, the owner key not held, its re-keys due", async () => {
      let last: unknown = null;
      for (let i = 0; i < 40; i++) {
        const s = await status().catch(() => null);
        last = s;
        if (s && s.trustedEpoch !== null && s.trustedEpoch >= 1 && !s.holdingOwnerKey) {
          due = s.rekeyDue ?? [];
          return `trusted epoch ${s.trustedEpoch}; re-keys due: ${due.join(", ") || "none"}`;
        }
        await sleep(15_000);
      }
      throw new Error(`R1 did not adopt the hop in 10 min: ${short(last)}`);
    });
    if (adopted) {
      await rec.check("R1's re-keys from an admin device: the disk copy on .com sealed to the new account key, then the CGK, SWK and disk keyslot through the lane; R1 reports none due", async () => {
        if (due.length === 0) throw new Error("R1 reported no re-keys due after the hop");
        const stk = String((await pods(R.username)).find((p: { serverDomain?: string }) => p.serverDomain === b.fqdn)?.identityPubKey ?? "");
        assert(/^[0-9a-f]{64}$/.test(stk), "no identityPubKey for R1");
        const sent = await sendServerRekeys({
          control: `https://${CONTROL}`,
          username: R.username,
          serverDomain: b.fqdn,
          stkHex: stk,
          toEpoch: rflow.toEpoch,
          oldUmk,
          newUmk: rflow.newUmk!,
          adminRootSeed: R.keys.adminRoot.privateKey,
          oldIrkSeed: oldIrk.privateKey,
          newIrkSeed: rflow.newIrk!.privateKey,
          families: due,
          readHeaders: () => accountReadHeaders(CONTROL, R.username, rflow.newIrk!),
        });
        let left: string[] = due;
        for (let i = 0; i < 48; i++) {
          const s = await status().catch(() => null);
          left = s?.rekeyDue ?? left;
          if (s && left.length === 0) return `due ${due.join(", ")}; sent ${sent.sent.join(", ")} (disk copy ${sent.diskCopy}); R1 reports none due`;
          await sleep(15_000);
        }
        throw new Error(`R1 still reports ${left.join(", ")} due 12 min after the re-keys (sent ${sent.sent.join(", ")}, disk copy ${sent.diskCopy})`);
      });
    }
    await rec.check("R moves its share of A's home to the new account key's member key (old, new and an attested rollover key sign); the old key no longer opens a session", async () => {
      assert(shareId, "no share was made before the change");
      const sid = shareId as string;
      const attestation = await rflow.attestRolloverKey(shareRolloverKeyPub(rflow.newUmk!, a1.fqdn, sid));
      const signed = shareRolloverFor({ serverDomain: a1.fqdn, shareId: sid, oldUmk, newUmk: rflow.newUmk!, attestation });
      const r = await postJson(`https://${a1.fqdn}/api/shares/rollover`, { rollover: signed });
      assert(r.status === 200 && r.json?.applied === true, `rollover ${r.status}: ${short(r.text)}`);
      const again = await postJson(`https://${a1.fqdn}/api/shares/rollover`, { rollover: signed });
      assert(again.status === 200 && again.json?.applied === false, `the same rollover again ${again.status}: ${short(again.text)}`);
      const fresh = await openShareSession(a1.fqdn, sid, deriveShareMemberKey({ seed: rflow.newUmk! }, sid));
      const stale = await openShareSession(a1.fqdn, sid, deriveShareMemberKey({ seed: oldUmk }, sid));
      assert(fresh.status === 200, `the new key's session ${fresh.status} ${fresh.code}`);
      assert(stale.status === 403, `the old key's session ${stale.status} ${stale.code}`);
      return `applied; again applied:false; new key session 200, old key ${stale.status} ${stale.code ?? ""}`;
    });
    await rec.check("R moves its id on A's app to the new account key's id (an attested rollover key); the same move again applies nothing", async () => {
      assert(app, "R joined no app before the change");
      const a = app as { appRef: string; zone: string; aidHex: string };
      const attestation = await rflow.attestRolloverKey(appRolloverKeyPub(rflow.newUmk!, a.zone, a.appRef));
      const signed = appAidRolloverFor({ accountZone: a.zone, appRef: a.appRef, oldUmk, newUmk: rflow.newUmk!, attestation });
      const r = await postJson(`https://${a1.fqdn}/api/service-access/aid-rollover`, { rollover: signed });
      assert(r.status === 200 && r.json?.applied === true, `aid rollover ${r.status}: ${short(r.text)}`);
      const again = await postJson(`https://${a1.fqdn}/api/service-access/aid-rollover`, { rollover: signed });
      assert(again.status === 200 && again.json?.applied === false, `the same move again ${again.status}: ${short(again.text)}`);
      return `${a.aidHex.slice(0, 10)}… → ${signed.rollover.newAidPubHex.slice(0, 10)}…; again applied:false`;
    });
    await uninstall(A, a1, APP_SLUG).catch(() => {});
  },
};
