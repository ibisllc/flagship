// ohttp-community: a stand-in community OHTTP relay on the gym (docs/outbound-proxy.md "Community relays"). The relay is
// the kit (infra/ohttp-relay/relay.mjs, community mode): the gym's standing one on Fly when its operator key is here
// (`flagship-services-gym-ohttp-community`, infra/ohttp-relay/fly.gym-community.toml; docs/runbooks/gym-test-env.md
// "0.5 gym groups: one-time setup"), else one run in this process with a fresh key. The group checks the kit's signed
// health answer, registers it with the gym's `.com` (a forgery refused, pending, in the operators' list), has `.com`
// check it now (the gym Worker's gym-only `POST /api/gym/ohttp-community/check` runs the odd-hour cron job), reads the
// CA-signed list (the gym Worker lists a relay after one passed check, GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS, not
// after a day), takes a client's sticky pick, and bans the operator at the end (the clean-up; the next run lifts the
// ban first), after which the list leaves it out. lib/ohttpCommunityFlow.ts; offline twin tests/ohttpCommunity.test.ts
// runs every step, the cron's check and the day-later list included.
//
// Env: GYM_COMMUNITY_RELAY_URL / GYM_COMMUNITY_RELAY_KEY (a public relay and its operator seed, hex) override the
// standing relay; GYM_COMMUNITY_RELAY_KEY_FILE (default ~/.config/flagship/gym-ohttp-community.key) is where the
// standing relay's seed is read from; GYM_CA_KEYS (comma-separated) overrides the CA key the list is checked under
// (default: the key the gym Worker serves at /api/ca/cert); GYM_COMMUNITY_CHECK_WAIT_MIN is how long to wait for the
// cron on a Worker without the on-demand route.
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { ADMIN, CONTROL, SkipError, sleep } from "../../lib/harness.js";
import { ohttpCommunityFlow, servedCaKey } from "../../lib/ohttpCommunityFlow.js";
import type { Group } from "../types.js";

/** The gym's standing community relay (Fly app flagship-services-gym-ohttp-community). */
export const GYM_COMMUNITY_RELAY_URL = "https://flagship-services-gym-ohttp-community.fly.dev/";

/** The public relay and its operator seed for this run, or null (the kit runs in this process instead). */
export function standingRelay(env: NodeJS.ProcessEnv = process.env): { url: string; seed: string } | null {
  const url = env.GYM_COMMUNITY_RELAY_URL?.trim();
  let seed = env.GYM_COMMUNITY_RELAY_KEY?.trim();
  if (!seed) {
    const file = env.GYM_COMMUNITY_RELAY_KEY_FILE?.trim() || join(homedir(), ".config/flagship/gym-ohttp-community.key");
    if (existsSync(file)) seed = readFileSync(file, "utf8").trim();
  }
  if (!seed || !/^[0-9a-f]{64}$/i.test(seed)) return null;
  return { url: url || GYM_COMMUNITY_RELAY_URL, seed: seed.toLowerCase() };
}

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
    const standing = standingRelay();
    const seed = standing?.seed ?? randomBytes(32).toString("hex");
    const relayUrl = standing?.url ?? `https://gym-community-${randomBytes(4).toString("hex")}.example.org/`;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let server: any = null;
    let relayFetch: typeof fetch | undefined;
    if (!standing) {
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
    const envKeys = (process.env.GYM_CA_KEYS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const served = envKeys.length ? null : await servedCaKey(`https://${CONTROL}`);
    const caKeys = envKeys.length ? envKeys : served ? [served] : [];
    const flow = ohttpCommunityFlow({ control: `https://${CONTROL}`, controlApex: CONTROL, relayUrl, operatorSeedHex: seed, relayFetch, adminSecret: ADMIN, caKeys });
    let registered = false;
    try {
      if (!(await rec.check(`the stand-in relay (${standing ? `the gym's standing kit, ${relayUrl}` : "the kit, run here"}) answers a fresh challenge, signed by its operator key`, () => flow.kitHealth()))) return;
      registered = await rec.check("the operator registers it: a forgery 400, the relay pending, in the operators' list", async () => {
        // The previous run banned this operator as its clean-up.
        if (standing) await flow.unbanForRun();
        try {
          return await flow.register();
        } catch (e) {
          if ((e as { off?: boolean }).off) throw new SkipError(`${(e as Error).message}: the gym Worker needs OHTTP_COMMUNITY = "on"`);
          throw e;
        }
      });
      if (!registered) return;
      const checked = await rec.check(".com's check passes it (signed health, a probe through it, no caller headers passed on)", async () => {
        if (!standing) throw new SkipError("the relay runs on this machine with no public name: deploy the gym's standing relay or set GYM_COMMUNITY_RELAY_URL + GYM_COMMUNITY_RELAY_KEY (covered offline)");
        const now = await flow.checkNow();
        if (now) return `${await flow.checked()} (checked on demand: ${now.checked} relay(s); list of ${now.listed ?? "none"})`;
        const until = Date.now() + Number(process.env.GYM_COMMUNITY_CHECK_WAIT_MIN ?? 0) * 60_000;
        for (;;) {
          try {
            return await flow.checked();
          } catch (e) {
            if (Date.now() >= until) {
              if (/not checked yet/.test((e as Error).message)) throw new SkipError("not checked yet: this Worker has no on-demand check (the gym-0.5 branch's POST /api/gym/ohttp-community/check) and its cron runs at odd hours; raise GYM_COMMUNITY_CHECK_WAIT_MIN");
              throw e;
            }
          }
          await sleep(60_000);
        }
      });
      const inList = await rec.check("the CA-signed list names it", async () => {
        if (!checked) throw new SkipError("the relay has no passed check here (covered offline)");
        if (caKeys.length === 0) throw new SkipError("no CA key: the gym Worker served none at /api/ca/cert and GYM_CA_KEYS is not set");
        try {
          return await flow.inList();
        } catch (e) {
          if (/does not name the relay yet/.test((e as Error).message)) throw new SkipError(`${(e as Error).message}; the gym Worker lists a relay after one passed check only with GYM_OHTTP_COMMUNITY_LIST_AFTER_ONE_PASS = "1" (gym-0.5 branch)`);
          throw e;
        }
      });
      await rec.check("a client's sticky pick takes it and keeps it within the epoch", async () => {
        if (!inList) throw new SkipError("the list does not name the relay here (covered offline)");
        return flow.stickyPick();
      });
    } finally {
      if (registered) {
        const banned = await rec.check("ban: the relay is banned, the operator's next registration refused (the clean-up)", () => flow.ban());
        // The ban re-signs the list at once.
        if (banned && caKeys.length) await rec.check("after the ban the signed list leaves it out", () => flow.goneFromList());
      }
      if (server) server.close();
    }
  },
};
