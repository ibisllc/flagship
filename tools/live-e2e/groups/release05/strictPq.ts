// strict-pq: strict by default on a gym box (docs/architecture-v2/pq-suites.md §21). The harness plays the admin phone's
// pass (lib/strictPqFlow.ts, offline twin tests/strictPq.test.ts): the readiness `.com` checks (a passkey-carrying
// recovery record from a software passkey, the admin root and account key bound to ML-DSA keys, a companion on every
// device grant, the box's own STK binding and hybrid boot key), a classical-only strict change refused, then the
// default change for home's installation scope, hybrid by the admin root. Home replays the chain itself and refuses a
// classical-only phone order (a new paired session by the delegated key, no PQ channel); the paired browser session it
// already holds keeps working (the labelled browser exception the default acknowledges) and a signed backup-policy
// order still goes in over it. Leaving strict: a classical-only leave refused, the hybrid leave taken, and home takes
// classical phone orders again.
//
// What the harness can't do yet (each a SKIP naming it): the phones' honest paths under strict that need the
// pq-session device channel or a hybrid half the harness does not sign: a new pairing by an admin phone, an update order,
// a share accept, a decommission deposit with its pqSignature. Home stays strict only inside this group (phase 12.5,
// alone; the leave runs in `finally`).
import { randomBytes } from "node:crypto";
import { bytesToHex } from "@noble/hashes/utils";
import { backupPolicyOrderFor, signBackupPolicy, signPhoneOrder, type PhoneOrder } from "@flagship/protocol";
import { pair, pods } from "../../lib/fleet.js";
import { CONTROL, SkipError, assert, http, postJson, short, sleep } from "../../lib/harness.js";
import { strictPqFlow } from "../../lib/strictPqFlow.js";
import type { Group } from "../types.js";

export const strictPq: Group = {
  name: "strict-pq",
  title: "strict by default: readiness, a classical-only change refused, the default change hybrid by the admin root, home refuses classical phone orders, the browser session and its signed orders keep working, leaving strict",
  needs: ["A1"],
  phase: 12.5,
  parallel: false,
  async run({ A, rec, box }) {
    const b = box("A1");
    const scope = { kind: "installation" as const, id: b.fqdn.toLowerCase() };
    const s = { "x-flagship-session": await pair(A, b) };
    const flow = strictPqFlow({ control: `https://${CONTROL}`, controlApex: CONTROL, username: A.username, irkSeed: A.keys.irk.privateKey, adminRootSeed: A.keys.adminRoot.privateKey });
    let peers: string[] = [b.fqdn];
    const classicalOrder = async (): Promise<number> => {
      const order: PhoneOrder = { type: "add-paired-session", serverId: b.fqdn, token: bytesToHex(randomBytes(24)), issuedAt: Date.now() };
      const r = await postJson(`https://${b.fqdn}/api/orders-from-user`, { request: order, signature: bytesToHex(signPhoneOrder(order, b.ordersKey === "irk" ? A.keys.irk : A.keys.delegated)) });
      return r.status;
    };
    const until = async (want: (status: number) => boolean, what: string): Promise<number> => {
      let last = 0;
      for (let i = 0; i < 40; i++) {
        last = await classicalOrder();
        if (want(last)) return last;
        await sleep(15_000);
      }
      throw new Error(`${what}: the classical order still answers ${last} after 10 min`);
    };

    const ready = await rec.check("readiness: a recovery record with a passkey, the roots bound, a companion on every device grant", async () => {
      const notes = [await flow.recoveryWithPasskey(), await flow.bindRoots(), await flow.companions()];
      peers = (await pods(A.username)).map((p: { serverDomain?: string }) => String(p.serverDomain ?? "")).filter(Boolean);
      return notes.join("; ");
    });
    if (!ready) return;
    const prepared = await rec.check("home's scope is prepared: .com holds its STK binding and hybrid boot key, and sees the recovery checked", async () => {
      const { state, evidence } = await flow.state(scope);
      assert(evidence.recoveryChecked, "recovery not checked");
      assert(state.profile === "compatibility" && state.generation === 0, `home's scope was changed before: ${short(state)}`);
      return `rollout ${state.rollout}`;
    });
    if (!prepared) return;
    await rec.check("a classical-only strict change, and one under an unbound ML-DSA half, are refused", () => flow.classicalRefused(scope, peers));
    let strict = false;
    try {
      strict = await rec.check("the default strict change for home, hybrid by the admin root, is taken", () => flow.goStrict(scope, peers));
      if (!strict) return;
      await rec.check("home replays the chain and refuses a classical-only phone order (a new session by the delegated key)", async () => {
        const st = await until((x) => x >= 400, "home did not go strict");
        return `refused ${st}`;
      });
      await rec.check("honest under strict: the paired browser session reads and a signed backup-policy order goes in over it", async () => {
        const r = await http(`https://${b.fqdn}/api/screens/backup-policy`, { headers: s });
        assert(r.status === 200, `read ${r.status}: ${short(r.text)}`);
        const order = backupPolicyOrderFor({ serverDomain: b.fqdn, policy: "none", phoneReserveBytes: 0, vault: false, issuedAt: Date.now() });
        const p = await postJson(`https://${b.fqdn}/api/screens/backup-policy`, { order, signatureHex: bytesToHex(signBackupPolicy(order, A.keys.adminRoot)) }, s);
        assert(p.status === 200, `the signed order ${p.status}: ${short(p.text)}`);
        return "read 200, order 200 (the labelled browser path)";
      });
      await rec.check("honest under strict over the phones' PQ channel: pairing, an update order, a share, a decommission deposit with pqSignature", async () => {
        throw new SkipError("needs the pq-session device channel and hybrid deposit signing in the harness (the phones do both; not built for the gym yet)");
      });
    } finally {
      if (strict) {
        const left = await rec.check("leaving strict: a classical-only leave refused, the hybrid leave taken", () => flow.leaveStrict(scope, peers));
        if (left) await rec.check("home takes classical phone orders again", async () => `answered ${await until((x) => x === 200 || x === 204, "home stayed strict")}`);
      }
    }
  },
};
