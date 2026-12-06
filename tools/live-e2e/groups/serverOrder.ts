// Server order + leader acknowledgement (docs/server-order.md) across account A's two boxes: the owner's order is a
// `server.order` command (pq-suites.md §29.5) each box takes through its command gate; /pods carries the held order
// and every box acknowledges it (orderIssuedAt) -- then the order is reversed and acknowledged again.
import { setServerOrder, waitJoined } from "../lib/accountHistory.js";
import { assert, http, short, sleep, CONTROL } from "../lib/harness.js";
import { accountReadHeaders } from "../readToken.js";
import type { Group } from "./types.js";

export const serverOrder: Group = {
  name: "server-order",
  title: "server order command on both boxes, leader acknowledgement, reorder",
  needs: ["A1", "A2"],
  phase: 2,
  async run({ A, rec, box }) {
    const b1 = box("A1");
    const b2 = box("A2");
    const joined = await rec.check("both boxes joined the account history", async () => {
      await waitJoined(A, b1.fqdn);
      await waitJoined(A, b2.fqdn);
      return "both listed";
    });
    if (!joined) return;

    const apply = async (domains: string[], label: string): Promise<void> => {
      let issuedAt = 0;
      await rec.check(`${label}: each box takes the server.order command`, async () => {
        const o = await setServerOrder(A, [b1, b2], domains);
        issuedAt = o.issuedAt;
        const bad = o.results.filter((r) => r.status !== 200);
        assert(bad.length === 0, bad.map((r) => `${r.box.serverName} ${r.status} ${r.text}`).join("; "));
        return "both took it";
      });
      await rec.check(`${label}: /pods carries the order and both boxes acknowledge it (orderIssuedAt)`, async () => {
        const deadline = Date.now() + 6 * 60_000;
        let last = "";
        while (Date.now() < deadline) {
          const headers = await accountReadHeaders(CONTROL, A.username, A.keys.irk);
          const r = await http(`https://${CONTROL}/api/users/${A.username}/pods`, { headers });
          const held = r.json?.serverOrder?.command ?? r.json?.serverOrder;
          const list = (r.json?.pods ?? []) as Array<{ serverDomain: string; orderIssuedAt?: number }>;
          const acks = [b1, b2].map((b) => list.find((p) => p.serverDomain === b.fqdn)?.orderIssuedAt ?? 0);
          last = `held=${short(held, 120)} acks=${acks.join(",")}`;
          if (held && acks.every((a) => a >= issuedAt)) return `leader ${domains[0] === b1.fqdn ? "home" : "home2"} acknowledged`;
          await sleep(15_000);
        }
        throw new Error(`not acknowledged in 6 min (${last})`);
      });
    };
    await apply([b1.fqdn, b2.fqdn], "order home, home2");
    await apply([b2.fqdn, b1.fqdn], "reorder home2, home");
  },
};
