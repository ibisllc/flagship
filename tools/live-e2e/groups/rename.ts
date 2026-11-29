// Rename an account that has servers (docs/naming-recovery-and-name-change.md §5, "Re-home as built"), on a fresh
// real account with two gym boxes: `home2` is powered off, the account is renamed (a name-change code, through the
// webapp's own lib/chooseName.js), `home` follows while it runs, `home2` re-homes when it starts again, and each
// serves under `<server>.<new>` after the phone (the harness) answers its entitlement request for the new name. The
// old names stop answering. Runs last: it provisions its own boxes and renames the account it made.
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { deriveAccountDeviceKeySeed, ed, signPhoneOrder, type Keypair, type PhoneOrder } from "@flagship/protocol";
import { Account, REAL_PRIMARY_DEVICE_ID, addBox, createRealAccount, pods, rememberRealAccount, waitOnline, type Box } from "../lib/fleet.js";
import { CONTROL, SERVICES, adminHeaders, assert, http, postJson, short, sleep, tryHttp } from "../lib/harness.js";
import { serverState } from "../lib/isoBox.js";
import { renamedBox } from "../lib/renamedBox.js";
import { startIfStopped } from "../lib/upcloudVm.js";
import { answerEntitlement } from "./migrate.js";
import type { Group } from "./types.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
const CHOOSE_JS = "../../../apps/web/public/webapp/lib/chooseName.js";

function keypair(seed: Uint8Array): Keypair {
  return { privateKey: seed, publicKey: ed.getPublicKey(seed) };
}

/** The webapp's io for lib/chooseName.js over the account's keys (as groups/chooseName.ts; no browser storage). */
function chooseIo(acct: Account) {
  const k = acct.keys;
  const kept = new Map<string, Uint8Array>();
  const m = new Map<string, string>();
  return {
    storage: { getItem: (x: string) => m.get(x) ?? null, setItem: (x: string, v: string) => void m.set(x, v), removeItem: (x: string) => void m.delete(x) },
    session: { umk: k.umk, username: acct.username },
    apex: `https://${CONTROL}`,
    fetch: (url: string, init?: RequestInit) => fetch(url, init),
    now: Date.now,
    randomUUID: () => crypto.randomUUID(),
    aidPubHex: bytesToHex(k.aid.publicKey),
    irkPubHex: bytesToHex(k.irk.publicKey),
    signAdmin: async (b: Uint8Array) => ed.sign(b, k.adminRoot.privateKey),
    signIrk: async (b: Uint8Array) => ed.sign(b, k.irk.privateKey),
    deriveAccountDeviceSeed: async (umk: Uint8Array, name: string, id: string) => kept.get(`${name}|${id}`) ?? deriveAccountDeviceKeySeed(umk, name, id),
    persistAccountDeviceSeed: async (_u: Uint8Array, name: string, id: string, seed: Uint8Array) => void kept.set(`${name}|${id}`, seed),
    deriveAccountDeviceKey: async (umk: Uint8Array, name: string, id: string) => keypair(kept.get(`${name}|${id}`) ?? deriveAccountDeviceKeySeed(umk, name, id)),
    reputProfiles: async () => {},
    moveLocalAccount: async () => {},
    mintReadToken: async () => {},
    buyPack: async () => ({ url: "about:blank" }),
    navigate: () => {},
    consumeShopReturn: () => "stripe",
    finishShopOrders: async () => ({ added: 0 }),
    takeVouchers: async () => [],
    voucherNullifier: () => "",
    dropSpentVouchers: async () => {},
  };
}

async function stkOf(fqdn: string): Promise<string> {
  return String((await http(`https://${CONTROL}/api/server/by-domain/${encodeURIComponent(fqdn)}`)).json?.identityPubKey ?? "").toLowerCase();
}

/** A box under its new name: the phone answers its entitlement request while it comes up, then it serves. */
async function followsTo(acct: Account, b: Box, stk: string, log: (s: string) => void): Promise<string> {
  const answered = answerEntitlement(acct, b.fqdn, stk, 25).then(
    (s) => s,
    (e: Error) => `no entitlement answer: ${e.message}`,
  );
  const online = await waitOnline(b, 25, log);
  return `${online}; ${await answered}`;
}

export const rename: Group = {
  name: "rename",
  title: "rename an account that has servers: home2 off through the rename, home follows at once, home2 re-homes at start-up, both serve under the new name, the old names stop",
  needs: [],
  phase: 14,
  parallel: false,
  async run({ rec, adopt }) {
    const Choose: Any = await import(CHOOSE_JS);
    let acct: Account | null = null;
    let renamed: Account | null = null;
    const boxes: Box[] = [];
    try {
      const up = await rec.check("a fresh real account with two servers online", async () => {
        acct = await createRealAccount();
        for (const name of ["home", "home2"]) {
          const b = await addBox(acct, name);
          adopt(acct, b);
          boxes.push(b);
        }
        const states = await Promise.all(boxes.map((b) => waitOnline(b, 25, (m) => rec.log(m))));
        return `${acct.username}: ${states.join(" / ")}`;
      });
      if (!up || !acct) return;
      const a: Account = acct;
      const [home, home2] = boxes as [Box, Box];
      const stks = [await stkOf(home.fqdn), await stkOf(home2.fqdn)];

      const off = await rec.check("home2 is powered off", async () => {
        const order: PhoneOrder = { type: "power-off", serverId: home2.fqdn, mode: "off", issuedAt: Date.now() };
        const p = await postJson(`https://${home2.fqdn}/api/power`, { request: order, signature: bytesToHex(signPhoneOrder(order, a.keys.adminRoot)) });
        assert(p.status === 200, `power off ${p.status}: ${short(p.text)}`);
        let state = "";
        for (const end = Date.now() + 5 * 60_000; home2.serverId && state !== "stopped" && Date.now() < end; await sleep(10_000)) {
          state = (await serverState(home2.serverId)).state;
        }
        assert(state === "stopped", `home2 is ${state || "unknown"}`);
        return "stopped";
      });
      if (!off) return;

      const newName = `gymrn${randomBytes(3).toString("hex")}`;
      const moved = await rec.check("the account is renamed with its servers (a name-change code)", async () => {
        const issue = await postJson(`https://${CONTROL}/api/admin/voucher/issue`, { kind: "name-change" }, adminHeaders());
        assert(issue.status === 200 && typeof issue.json?.code === "string", `voucher issue ${issue.status}: ${short(issue.text)}`);
        const q = await postJson(`https://${CONTROL}/api/account/name-change/quote`, { username: a.username, newUsername: newName });
        assert(q.json?.available === true, `quote with servers: ${short(q.json)}`);
        const out = await Choose.claimChosenName(
          { suggested: a.username, wanted: newName, method: "code", code: issue.json.code, stage: "quote", deviceId: REAL_PRIMARY_DEVICE_ID },
          chooseIo(a),
        );
        assert(out.ok === true, `rename: ${short(out)}`);
        renamed = new Account(newName, a.keys, false);
        rememberRealAccount(renamed);
        const now = await http(`https://${CONTROL}/api/server/by-domain/${encodeURIComponent(`home.${newName}.${SERVICES}`)}`);
        assert(now.status === 200, `the server under its new name ${now.status}`);
        return `${a.username} → ${newName}`;
      });
      if (!moved || !renamed) return;
      const r: Account = renamed;
      const [home1New, home2New] = [renamedBox(home, a.username, newName, SERVICES), renamedBox(home2, a.username, newName, SERVICES)];
      adopt(r, home1New);
      adopt(r, home2New);

      await rec.check("home, running through the rename, follows: it serves under its new name", async () => followsTo(r, home1New, stks[0]!, (m) => rec.log(m)));

      await rec.check("home2, off through the rename, re-homes when it starts and serves under its new name", async () => {
        let powered = "no server id";
        for (const end = Date.now() + 4 * 60_000; home2.serverId && powered !== "started" && powered !== "already running" && Date.now() < end; await sleep(5_000)) {
          powered = await startIfStopped(home2.serverId, 10_000);
        }
        rec.log(`home2 power: ${powered}`);
        return followsTo(r, home2New, stks[1]!, (m) => rec.log(m));
      });

      await rec.check("the account lists both servers under the new name, and the old names stop answering", async () => {
        const listed = (await pods(newName)).map((p: Any) => String(p.serverDomain));
        for (const b of [home1New, home2New]) assert(listed.includes(b.fqdn), `${b.fqdn} not in /pods (${listed.join(", ")})`);
        for (const b of [home, home2]) {
          const old = await tryHttp(`https://${b.fqdn}/`, {}, 15_000);
          assert(old.status !== 200, `${b.fqdn} still answers ${old.status}`);
        }
        return listed.join(", ");
      });
    } finally {
      const names = [(acct as Account | null)?.username, (renamed as Account | null)?.username].filter((x): x is string => !!x);
      if (names.length) {
        await http(`https://${CONTROL}/api/gym/teardown`, {
          method: "POST",
          headers: { "content-type": "application/json", ...adminHeaders() },
          body: JSON.stringify({ usernames: names }),
        }).catch(() => null);
      }
    }
  },
};
