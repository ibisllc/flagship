// ohttp-community: a stand-in community OHTTP relay on the gym (docs/outbound-proxy.md "Community relays"). The harness
// runs the kit (infra/ohttp-relay/relay.mjs, community mode) with a fresh operator key, checks its signed health
// answer, registers it with the gym's `.com` (a forgery refused, pending, in the operators' list), and bans the
// operator at the end (the clean-up: the relay is banned, its next registration refused). lib/ohttpCommunityFlow.ts;
// offline twin tests/ohttpCommunity.test.ts runs every step, the cron's check and the day-later list included.
//
// What the live gym lacks for the middle steps (each a SKIP with this reason):
//   - `.com`'s check needs `.com` to reach the relay: a public HTTPS name in front of a kit run with the same key.
//     Set GYM_COMMUNITY_RELAY_URL (that name) and GYM_COMMUNITY_RELAY_KEY (the operator seed, hex) and the group
//     registers that relay instead of a local one. The check runs in `.com`'s `ohttp-community` cron (odd hours);
//     GYM_COMMUNITY_CHECK_WAIT_MIN (default 0) is how long the group waits for it.
//   - the CA-signed list takes a relay only after a day of passed checks, so the list and the client's sticky pick
//     need a relay registered a day earlier (GYM_COMMUNITY_RELAY_URL kept between runs); GYM_CA_KEYS (the gym's online
//     CA public key, hex) verifies the list. The gym Worker needs OHTTP_COMMUNITY = "on".
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ADMIN, CONTROL, SkipError, sleep } from "../../lib/harness.js";
import { ohttpCommunityFlow } from "../../lib/ohttpCommunityFlow.js";
import type { Group } from "../types.js";

export const ohttpCommunity: Group = {
  name: "ohttp-community",
  title: "community OHTTP relay: the kit's signed health answer, registration (forgery refused, pending, operators' list), .com's check, the CA-signed list, a client's sticky pick, ban",
  needs: [],
  phase: 1,
  async run({ rec }) {
    if (!ADMIN) {
      await rec.check("admin secret for the operators' list and the ban", async () => {
        throw new SkipError("FLAGSHIP_ADMIN_SECRET / GYM_ADMIN_SECRET is not set");
      });
      return;
    }
    const publicUrl = process.env.GYM_COMMUNITY_RELAY_URL?.trim();
    const seed = process.env.GYM_COMMUNITY_RELAY_KEY?.trim() || randomBytes(32).toString("hex");
    const relayUrl = publicUrl || `https://gym-community-${randomBytes(4).toString("hex")}.example.org/`;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let server: any = null;
    let relayFetch: typeof fetch | undefined;
    if (!publicUrl) {
      // The kit itself, in this process, in community mode; its public name is mapped onto the local port.
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const kit: any = await import(new URL("../../../../infra/ohttp-relay/relay.mjs", import.meta.url).href);
      const dir = mkdtempSync(join(tmpdir(), "gym-community-"));
      const keyFile = join(dir, "operator.key");
      writeFileSync(keyFile, `${seed}\n`, { mode: 0o600 });
      server = kit.createRelay(kit.relayConfigFromEnv({ PORT: "0", GATEWAY_URL: `https://${CONTROL}/api/ohttp/gateway`, RELAY_URL: relayUrl, OPERATOR_KEY_FILE: keyFile, ALLOWED_ORIGINS: "" }));
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
      const local = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      relayFetch = ((u: string, init?: RequestInit) => {
        const x = new URL(u);
        return fetch(`${local}${x.pathname}${x.search}`, init);
      }) as typeof fetch;
    }
    const caKeys = (process.env.GYM_CA_KEYS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const flow = ohttpCommunityFlow({ control: `https://${CONTROL}`, controlApex: CONTROL, relayUrl, operatorSeedHex: seed, relayFetch, adminSecret: ADMIN, caKeys });
    let registered = false;
    try {
      if (!(await rec.check(`the stand-in relay (${publicUrl ? "the gym's public kit" : "the kit, run here"}) answers a fresh challenge, signed by its operator key`, () => flow.kitHealth()))) return;
      registered = await rec.check("the operator registers it: a forgery 400, the relay pending, in the operators' list", async () => {
        try {
          return await flow.register();
        } catch (e) {
          if ((e as { off?: boolean }).off) throw new SkipError((e as Error).message);
          throw e;
        }
      });
      if (!registered) return;
      const checked = await rec.check(".com's check passes it (signed health, a probe through it, no caller headers passed on)", async () => {
        if (!publicUrl) throw new SkipError("the relay runs on this machine with no public name: set GYM_COMMUNITY_RELAY_URL + GYM_COMMUNITY_RELAY_KEY (covered offline)");
        const until = Date.now() + Number(process.env.GYM_COMMUNITY_CHECK_WAIT_MIN ?? 0) * 60_000;
        for (;;) {
          try {
            return await flow.checked();
          } catch (e) {
            if (Date.now() >= until) {
              if (/not checked yet/.test((e as Error).message)) throw new SkipError("not checked yet: .com checks in its ohttp-community cron (odd hours); raise GYM_COMMUNITY_CHECK_WAIT_MIN");
              throw e;
            }
          }
          await sleep(60_000);
        }
      });
      const inList = await rec.check("the CA-signed list names it", async () => {
        if (!checked) throw new SkipError("the relay has no passed check here (covered offline)");
        if (caKeys.length === 0) throw new SkipError("GYM_CA_KEYS (the gym's online CA public key) is not set");
        try {
          return await flow.inList();
        } catch (e) {
          if (/does not name the relay yet/.test((e as Error).message)) throw new SkipError(`${(e as Error).message}; keep GYM_COMMUNITY_RELAY_URL registered across runs`);
          throw e;
        }
      });
      await rec.check("a client's sticky pick takes it and keeps it within the epoch", async () => {
        if (!inList) throw new SkipError("the list does not name the relay here (covered offline)");
        return flow.stickyPick();
      });
    } finally {
      if (registered) await rec.check("ban: the relay is banned, the operator's next registration refused (the clean-up)", () => flow.ban());
      if (server) server.close();
    }
  },
};
