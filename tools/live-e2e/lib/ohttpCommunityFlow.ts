// Community OHTTP relays end to end against a `.com` (docs/outbound-proxy.md "Community relays"): a stand-in
// volunteer relay (the kit in infra/ohttp-relay in community mode, with a fresh operator key) answers the signed
// health challenge; its operator registers it; `.com` keeps it pending, refuses a forged registration and lists it
// for the operators; `.com`'s check passes it; the CA-signed list names it once it has a day of checks; a client's
// sticky weighted pick (the protocol's pickCommunityRelays, which the phones' Swift/Kotlin twins match by vectors)
// takes it and keeps taking it in the same epoch; a ban takes it out (and refuses the operator's next registration).
//
// The `.com` check and the list need `.com` to reach the relay (a public HTTPS name) and its `ohttp-community` cron
// (every odd hour); the list takes a relay only after a day. Offline (tests/ohttpCommunity.test.ts) the relay runs
// in process and the cron is called with a moved clock; live those steps run only when the gym provides them.
import { randomBytes } from "node:crypto";
import {
  OHTTP_RELAY_HEALTH_PATH,
  OHTTP_RELAY_POLICY,
  communityRelayId,
  ed,
  pickCommunityRelays,
  signCommunityRegistration,
  verifyCommunityHealth,
  verifyCommunityList,
  type CommunityRelay,
} from "@flagship/protocol";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

export interface OhttpCommunityFlowOptions {
  /** `https://<control apex>` */
  control: string;
  controlApex: string;
  /** The relay's registered public URL (what `.com` will fetch). */
  relayUrl: string;
  /** The stand-in relay's operator key seed (hex); the kit signs its health answers with it. */
  operatorSeedHex: string;
  /** How the harness reaches the relay (in process offline; the public URL live). */
  relayFetch?: typeof fetch;
  fetchImpl?: typeof fetch;
  adminSecret: string;
  /** The online CA's public keys the list is signed under. */
  caKeys: readonly string[];
  now?: () => number;
}

type Json = { status: number; body: any };

export function ohttpCommunityFlow(o: OhttpCommunityFlowOptions) {
  const f = o.fetchImpl ?? ((...a) => fetch(...a));
  const rf = o.relayFetch ?? f;
  const now = o.now ?? (() => Date.now());
  const base = o.control.replace(/\/+$/, "");
  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Json> => {
    const r = await f(`${base}${path}`, {
      method,
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(30_000),
    });
    const text = await r.text();
    let parsed: unknown = text;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    return { status: r.status, body: parsed };
  };
  const admin = (body: unknown) => call("POST", "/api/admin/ohttp-relays", body, { "x-admin-secret": o.adminSecret });
  const priv = Uint8Array.from(Buffer.from(o.operatorSeedHex, "hex"));
  const operatorKey = hex(ed.getPublicKey(priv));
  const relayId = communityRelayId(o.relayUrl);
  const gateway = `https://${o.controlApex}/api/ohttp/gateway`;
  const status = async () => {
    const r = await call("GET", `/api/ohttp/relays/${relayId}`);
    if (r.status !== 200) throw new Error(`the relay's status: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`);
    return r.body as { state: string; healthy: boolean; lastCheck?: { ok: boolean; detail: string } | null; listed?: unknown };
  };
  let listed: CommunityRelay[] | null = null;

  return {
    relayId,

    /**
     * Before a run with the gym's standing relay: the last run banned its operator as its clean-up, so lift that (the
     * relay comes back as pending, its streak cleared). Harmless when nothing is banned.
     */
    async unbanForRun(): Promise<string> {
      const r = await admin({ op: "unban", operatorKey });
      if (r.status !== 200) throw new Error(`unban: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 120)}`);
      return "the operator may register again";
    },

    /**
     * `.com`'s check now, instead of at the odd-hour cron: the gym Worker's gym-only `POST /api/gym/ohttp-community/check`
     * runs the same cron job (check, then re-sign the list). Null when the Worker has no such route (not the gym-0.5
     * branch), so the caller falls back to waiting for the cron.
     */
    async checkNow(): Promise<{ checked: number; listed: number | null } | null> {
      const r = await call("POST", "/api/gym/ohttp-community/check", {}, { "x-admin-secret": o.adminSecret });
      // No such route: a 404, or the control plane's catch-all handing the path to the services host.
      if (r.status === 404 || r.status === 502) return null;
      if (r.status !== 200) throw new Error(`the on-demand check: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`);
      return r.body as { checked: number; listed: number | null };
    },
    operatorKey,

    /** The stand-in relay answers a fresh challenge, signed by its operator key, naming this `.com`'s gateway. */
    async kitHealth(): Promise<string> {
      const challenge = hex(randomBytes(16));
      const u = new URL(OHTTP_RELAY_HEALTH_PATH, o.relayUrl);
      u.searchParams.set("c", challenge);
      const r = await rf(u.toString(), { signal: AbortSignal.timeout(15_000) });
      if (r.status !== 200) throw new Error(`the relay's health answer: HTTP ${r.status} ${(await r.text()).slice(0, 120)}`);
      const v = verifyCommunityHealth(await r.json(), { url: o.relayUrl, challenge, gateway, operatorKey, now: now() });
      if (!v.ok) throw new Error(`the relay's health answer does not verify: ${v.code}`);
      return `signed by ${operatorKey.slice(0, 12)}…, gateway ${gateway}`;
    },

    /** The operator registers the relay; a forged registration is refused; `.com` keeps it pending. */
    async register(): Promise<string> {
      const reg = signCommunityRegistration({ url: o.relayUrl, operatorKey, contact: "", policy: OHTTP_RELAY_POLICY, issuedAt: now() }, priv);
      const forged = await call("POST", "/api/ohttp/relays/register", { ...reg, contact: "someone@example.org" });
      if (forged.status !== 400) throw new Error(`a forged registration: HTTP ${forged.status} ${JSON.stringify(forged.body).slice(0, 120)}`);
      const r = await call("POST", "/api/ohttp/relays/register", reg);
      if (r.status === 404 && r.body?.code === "community-relays-off") throw Object.assign(new Error("community relays are off on this .com (OHTTP_COMMUNITY)"), { off: true });
      if ((r.status !== 201 && r.status !== 200) || r.body?.relayId !== relayId) throw new Error(`the registration: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`);
      const s = await status();
      if (!["pending", "active"].includes(s.state)) throw new Error(`state ${s.state} after registering`);
      const list = await admin({ op: "list" });
      if (list.status !== 200) throw new Error(`the operators' list: HTTP ${list.status}`);
      const row = (list.body?.relays ?? []).find((x: { url?: string }) => x.url === o.relayUrl);
      if (!row) throw new Error("the operators' list does not show the relay");
      return `forgery 400; registered ${relayId} (${s.state}); in the operators' list`;
    },

    /** `.com`'s check passed the relay (its signed health answer and a probe through it, no caller headers passed on). */
    async checked(): Promise<string> {
      const s = await status();
      if (!s.lastCheck) throw new Error("not checked yet");
      if (!s.lastCheck.ok || s.state !== "active" || !s.healthy) throw new Error(`the check: ${JSON.stringify(s.lastCheck)} state ${s.state} healthy ${s.healthy}`);
      return `state ${s.state}, healthy, last check ${s.lastCheck.detail}`;
    },

    /** The served list verifies under the CA key and names the relay. */
    async inList(): Promise<string> {
      const r = await call("GET", "/api/ohttp/config");
      if (r.status !== 200) throw new Error(`the OHTTP config: HTTP ${r.status}`);
      if (!r.body?.community) throw new Error("no community list is served (OHTTP_COMMUNITY isn't \"on\", or none is signed yet)");
      listed = verifyCommunityList(r.body.community, { caKeys: o.caKeys, now: now(), controlApex: o.controlApex });
      if (!listed) throw new Error("the served list does not verify under the CA keys given");
      const mine = listed.find((x) => x.url === o.relayUrl);
      if (!mine) throw new Error(`the list (${listed.length} relays) does not name the relay yet (a relay is listed after a day of passed checks)`);
      if (mine.operatorKey !== operatorKey) throw new Error("the list names the relay under another operator key");
      return `${listed.length} relay(s), this one at weight ${mine.weight}`;
    },

    /** A client's sticky pick: stable for one seed in one epoch, only listed relays, and it takes the relay. */
    async stickyPick(): Promise<string> {
      if (!listed) throw new Error("no verified list");
      const urls = new Set(listed.map((x) => x.url));
      const t = now();
      let firstSeedWithMine: string | null = null;
      for (let i = 0; i < 64; i++) {
        const seed = hex(randomBytes(32));
        const a = pickCommunityRelays(listed, seed, t);
        const b = pickCommunityRelays(listed, seed, t + 60_000);
        if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error("the pick moved within one epoch");
        if (a.some((u) => !urls.has(u))) throw new Error("the pick named a relay outside the list");
        if (!firstSeedWithMine && a.includes(o.relayUrl)) firstSeedWithMine = seed;
      }
      if (!firstSeedWithMine) throw new Error("no client seed of 64 picked the relay");
      return `stable within the epoch; picked by a client (seed ${firstSeedWithMine.slice(0, 8)}…)`;
    },

    /** The operators ban the operator: the relay is banned and its next registration refused. Also the clean-up. */
    async ban(): Promise<string> {
      const r = await admin({ op: "ban", operatorKey, reason: "gym ohttp-community clean-up" });
      if (r.status !== 200) throw new Error(`ban: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 120)}`);
      const s = await status();
      if (s.state !== "banned") throw new Error(`state ${s.state} after the ban`);
      const again = await call("POST", "/api/ohttp/relays/register", signCommunityRegistration({ url: o.relayUrl, operatorKey, contact: "", policy: OHTTP_RELAY_POLICY, issuedAt: now() }, priv));
      if (again.status !== 403) throw new Error(`a banned operator registered again: HTTP ${again.status}`);
      return `banned; registering again 403 ${again.body?.code}`;
    },

    /** After the list is signed again, it no longer names the banned relay. */
    async goneFromList(): Promise<string> {
      const r = await call("GET", "/api/ohttp/config");
      const l = r.body?.community ? verifyCommunityList(r.body.community, { caKeys: o.caKeys, now: now(), controlApex: o.controlApex }) : [];
      if (l === null) throw new Error("the served list does not verify");
      if (l.some((x) => x.url === o.relayUrl)) throw new Error("the list still names the banned relay");
      return `the list (${l.length} relays) leaves it out`;
    },
  };
}

/** The online CA key the control plane serves (`GET /api/ca/cert`): the list's signer, when no key is given. */
export async function servedCaKey(control: string, f: typeof fetch = fetch): Promise<string | null> {
  const r = await f(`${control.replace(/\/+$/, "")}/api/ca/cert`, { signal: AbortSignal.timeout(30_000) }).catch(() => null);
  if (!r || !r.ok) return null;
  const k = String(((await r.json().catch(() => ({}))) as { pubKey?: string }).pubKey ?? "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(k) ? k : null;
}
