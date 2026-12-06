import { describe, expect, it } from "vitest";
import { deriveIRK, InMemoryCommandReplayStore } from "@flagship/protocol";
import { D1Storage, InMemoryAuthStateStorage, InMemoryStorage, type Storage } from "@flagship/storage";
import { createSqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import {
  VOICI_CHANGES_PER_ACCOUNT_DAY,
  VOICI_CLAIM_BUDGETS,
  VOICI_CORRECTION_MS,
  VOICI_NAME_INACTIVE_MS,
  VOICI_NAME_LIMITS,
  checkVoiciName,
  handleListVoiciNames,
  handleVoiciNameSet,
  releaseAccountLinks,
  runVoiciNamesMaintenance,
  voiciLinkState,
  type VoiciNamesDeps,
} from "../src/voiciNames.js";
import { resolveVoiciPath, type VoiciResolveDeps } from "../src/voici.js";
import type { DibsFetch } from "../src/nameDibs.js";
import type { AuthStateServiceDeps } from "../src/authStateService.js";
import { fixtureCommand, fixtureCredential, seedCredentialAccount } from "./support/credentialAccount.js";

type WriteDeps = VoiciNamesDeps & { authState: AuthStateServiceDeps };

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 10, 1);
const WINDOW = { start: Date.UTC(2026, 9, 15), end: Date.UTC(2027, 3, 15) };
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

const alice = deriveIRK({ seed: new Uint8Array(32).fill(1) });
const SVC = "alice--party";
const SVC2 = "alice--wiki";

/** A scripted internet: which `<name>.com` are registered. `failDns` errors every lookup. */
function dns(registered: string[] = [], failDns = false): DibsFetch {
  return async (url) => {
    const u = new URL(url);
    if (failDns) return { ok: false, status: 502, json: async () => ({}), text: async () => "" };
    const name = u.searchParams.get("name")!;
    const reg = registered.includes(name);
    return { ok: true, status: 200, text: async () => "", json: async () => (reg ? { Status: 0, Answer: [{ type: 2, data: "ns1." }] } : { Status: 3 }) };
  };
}

async function setup(opts: { registered?: string[]; failDns?: boolean; window?: { start?: number; end?: number }; tier?: "free" | "hobby" | "maker"; now?: () => number; storage?: Storage } = {}) {
  const s = opts.storage ?? new InMemoryStorage();
  await s.usernames.put({ username: "alice", irkPubHex: hex(alice.publicKey), claimedAt: 1 });
  await s.usernames.put({ username: "bob", irkPubHex: hex(deriveIRK({ seed: new Uint8Array(32).fill(2) }).publicKey), claimedAt: 1 });
  if (opts.tier && opts.tier !== "free") await s.tiers.put({ username: "alice", tier: opts.tier, updatedAt: 1 });
  const clock = { t: NOW };
  const store = new InMemoryAuthStateStorage();
  const replay = new InMemoryCommandReplayStore();
  await seedCredentialAccount(store, "alice");
  const deps: WriteDeps = {
    authState: { store, replay: () => replay },
    usernames: s.usernames,
    voiciLinks: s.voiciLinks,
    voiciNames: s.voiciNames,
    names: s.names,
    tiers: s.tiers,
    auditEvents: s.auditEvents,
    dibs: { claims: s.nameDibsClaims, window: opts.window ?? WINDOW, fetch: dns(opts.registered, opts.failDns) },
    now: opts.now ?? (() => clock.t),
  };
  return { s, deps, clock };
}

function order(name: string, ref = SVC, opts: Parameters<typeof fixtureCommand>[2] = {}) {
  return { command: fixtureCommand("com.voici-name", { name, ref, change: name ? "claim" : "release" }, { now: NOW, cred: fixtureCredential("browser"), ...opts }) };
}
const set = (d: WriteDeps, name: string, serviceId = SVC) =>
  handleVoiciNameSet(d, "alice", serviceId, order(name, serviceId, { now: d.now!() }));
const clear = (d: WriteDeps, serviceId = SVC) => set(d, "", serviceId);
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

describe("credential domain proof for a custom link", () => {
  it("binds both proof steps to the signed name and app before allowing the link claim", async () => {
    const { deps } = await setup({ registered: ["nike.com"] });
    const lookup = deps.dibs.fetch;
    let published: string | undefined;
    deps.dibs.fetch = (url, init) => {
      if (published && new URL(url).searchParams.get("name") === "_flagship-claim.nike.com") {
        return Promise.resolve({ ok: true, status: 200, text: async () => "", json: async () => ({ Status: 0, Answer: [{ type: 16, data: published }] }) });
      }
      return lookup(url, init);
    };
    const proofOrder = (change: string, claimNonce?: string) => ({ command: fixtureCommand("com.voici-name", {
      ref: SVC, name: "nike", change, ...(claimNonce ? { claimNonce } : {}),
    }, { now: NOW, cred: fixtureCredential("browser") }) });
    expect((await handleVoiciNameSet(deps, "alice", SVC2, proofOrder("dibs-start"))).status).toBe(403);
    expect((await handleVoiciNameSet(deps, "alice", SVC, proofOrder("dibs-verify"))).status).toBe(400);
    const request = proofOrder("dibs-start");
    const init = await handleVoiciNameSet(deps, "alice", SVC, request);
    expect(init.status).toBe(200);
    expect(await handleVoiciNameSet(deps, "alice", SVC, request)).toEqual(init);
    const { nonce, record } = init.body as { nonce: string; record: string };
    expect(await handleVoiciNameSet(deps, "alice", SVC, proofOrder("dibs-verify", "ff".repeat(32)))).toMatchObject({ status: 404 });
    expect(code(await handleVoiciNameSet(deps, "alice", SVC, proofOrder("dibs-verify", nonce)))).toBe("no-proof");
    published = record;
    expect(await handleVoiciNameSet(deps, "alice", SVC, proofOrder("dibs-verify", nonce))).toMatchObject({ status: 200, body: { verified: true, method: "dns" } });
    expect((await set(deps, "nike")).status).toBe(200);
  });
});

describe("checkVoiciName", () => {
  it("answers invalid (with the problem), taken for a reserved word, available and current", async () => {
    const { deps } = await setup();
    expect(await checkVoiciName(deps, "alice", SVC, "ab")).toEqual({ status: "invalid", problem: "too-short" });
    expect(await checkVoiciName(deps, "alice", SVC, "my party")).toEqual({ status: "invalid", problem: "characters" });
    expect(await checkVoiciName(deps, "alice", SVC, "my--party")).toEqual({ status: "invalid", problem: "hyphens" });
    expect(await checkVoiciName(deps, "alice", SVC, "x".repeat(31))).toEqual({ status: "invalid", problem: "too-long" });
    expect(await checkVoiciName(deps, "alice", SVC, "log-in")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "abc")).toEqual({ status: "available" });
    expect(await checkVoiciName(deps, "alice", SVC, "Halloween-Party")).toEqual({ status: "available" });
    await set(deps, "halloween-party");
    expect(await checkVoiciName(deps, "alice", SVC, "halloween-party")).toEqual({ status: "current" });
    // A look-alike of the service's own name is another name, and the registry refuses it.
    expect(await checkVoiciName(deps, "alice", SVC, "halloweenparty")).toEqual({ status: "taken" });
  });

  it("calls a name taken by another account, another service of the same account, or a random code", async () => {
    const { deps, s } = await setup();
    await s.voiciNames.claim({ key: "chess-club", display: "chess-club", username: "bob", serviceId: "bob--chess", state: "live", setAt: 1, lastActiveAt: 1, warned: 0 });
    await s.voiciLinks.insert({ code: "3k9x2q", username: "bob", serviceId: "bob--x", targetUrl: "https://x.example/", createdAt: 1 });
    expect(await checkVoiciName(deps, "alice", SVC, "chess-club")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "chessclub")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "chess-c1ub")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "3k9x2q")).toEqual({ status: "taken" });
    await set(deps, "mynotes", SVC);
    expect(await checkVoiciName(deps, "alice", SVC2, "mynotes")).toEqual({ status: "taken" });
  });

  it("calls a name taken when its safety key is a username's: voi.ci/<username> is the page (one namespace)", async () => {
    const { deps, s } = await setup();
    await s.usernames.put({ username: "plucky-avocet", irkPubHex: "11".repeat(32), claimedAt: 1 });
    expect(await checkVoiciName(deps, "alice", SVC, "pluckyavocet")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "plucky-avocet")).toEqual({ status: "taken" });
    expect(await checkVoiciName(deps, "alice", SVC, "p1ucky-avocet")).toEqual({ status: "taken" });
  });

  it("holds a name for its .com owner while dibs is open, and fails closed when the lookup fails", async () => {
    const reg = await setup({ registered: ["nike.com"] });
    expect(await checkVoiciName(reg.deps, "alice", SVC, "nike")).toEqual({ status: "dibs", domain: "nike.com", until: WINDOW.end });
    const down = await setup({ failDns: true });
    expect(await checkVoiciName(down.deps, "alice", SVC, "nike")).toEqual({ status: "dibs-unchecked", domain: "nike.com" });
  });

  it("lets the account that proved the domain take the name, and nobody else", async () => {
    const { deps, s } = await setup({ registered: ["nike.com"] });
    await s.nameDibsClaims.start({ name: "nike", username: "alice", irkPubHex: hex(alice.publicKey), nonce: "aa", createdAt: 1 });
    await s.nameDibsClaims.markVerified("nike", "alice", "dns", 2);
    expect((await checkVoiciName(deps, "alice", SVC, "nike")).status).toBe("available");
    expect((await checkVoiciName(deps, "bob", "bob--x", "nike")).status).toBe("dibs");
  });

  it("ignores .com registrations before and after the window", async () => {
    const early = await setup({ registered: ["nike.com"], window: { start: NOW + DAY, end: NOW + 2 * DAY } });
    expect((await checkVoiciName(early.deps, "alice", SVC, "nike")).status).toBe("available");
    const late = await setup({ registered: ["nike.com"], window: { start: NOW - 3 * DAY, end: NOW - DAY } });
    expect((await checkVoiciName(late.deps, "alice", SVC, "nike")).status).toBe("available");
    const off = await setup({ registered: ["nike.com"], window: {} });
    expect((await checkVoiciName(off.deps, "alice", SVC, "nike")).status).toBe("available");
  });

  it("checks the hyphenated label's .com too", async () => {
    const { deps } = await setup({ registered: ["halloween-party.com"] });
    expect(await checkVoiciName(deps, "alice", SVC, "halloween-party")).toEqual({ status: "dibs", domain: "halloween-party.com", until: WINDOW.end });
    expect((await checkVoiciName(deps, "alice", SVC, "halloweenparty")).status).toBe("available");
  });
});

describe("handleVoiciNameSet", () => {
  it("sets a name, shows it in the link state and writes an audit row", async () => {
    const { deps, s } = await setup();
    const r = await set(deps, "Halloween-Party");
    expect(r.status).toBe(200);
    expect((r.body as { link: { name: string } }).link.name).toBe("halloween-party");
    expect((await s.voiciNames.get("halloween-party"))?.state).toBe("live");
    const rows = await s.auditEvents.list("alice", 0, 10);
    expect(rows.map((r) => r.eventKind)).toContain("voici-name-set");
  });

  it("refuses a name for an app none of the account's servers runs, and still lets one be cleared", async () => {
    const { deps, s } = await setup();
    await set(deps, "halloweenparty");
    const gone: WriteDeps = { ...deps, appRunning: async (_u, sid) => sid !== SVC };
    const r = await set(gone, "springparty");
    expect(r.status).toBe(409);
    expect(code(r)).toBe("app-not-running");
    expect((await s.voiciNames.get("springparty"))).toBeUndefined();
    expect((await clear(gone)).status).toBe(200);
    expect((await set(gone, "springparty", SVC2)).status).toBe(200);
  });

  it("replaces a name: the old one is retired and the count stays the same", async () => {
    const { deps, s } = await setup();
    await set(deps, "firstname");
    const r = await set(deps, "secondname");
    expect(r.status).toBe(200);
    expect(await s.voiciNames.countLive("alice")).toBe(1);
    expect(await s.voiciNames.get("firstname")).toMatchObject({ state: "retired", releaseReason: "replaced" });
  });

  it("clears a name back to the code, and clearing nothing is fine", async () => {
    const { deps, s } = await setup();
    await set(deps, "mynotes");
    expect((await clear(deps)).status).toBe(200);
    expect((await s.voiciNames.get("mynotes"))?.releaseReason).toBe("cleared");
    expect((await clear(deps)).status).toBe(200);
    // The clear came within the correction window, so only the set counts; clearing nothing records nothing.
    expect(await s.voiciNames.changesForService("alice", SVC, 0)).toHaveLength(1);
  });

  it("setting the same name again changes nothing and counts nothing; a look-alike of it is taken", async () => {
    const { deps, s } = await setup();
    await set(deps, "mynotes");
    expect((await set(deps, "mynotes")).status).toBe(200);
    expect(await s.voiciNames.changesForService("alice", SVC, 0)).toHaveLength(1);
    expect(code(await set(deps, "my-notes"))).toBe("taken");
  });

  it("refuses an invalid name with its problem, and a reserved or taken one as taken", async () => {
    const { deps, s } = await setup();
    expect((await set(deps, "ab")).body).toMatchObject({ code: "invalid", problem: "too-short" });
    expect(code(await set(deps, "flagship"))).toBe("taken");
    expect(code(await set(deps, "f1agship"))).toBe("taken");
    await s.voiciNames.claim({ key: "chessclub", display: "chessclub", username: "bob", serviceId: "bob--chess", state: "live", setAt: 1, lastActiveAt: 1, warned: 0 });
    expect(code(await set(deps, "chess-club"))).toBe("taken");
  });

  it("refuses a name held for its .com, with the domain and the end of the window", async () => {
    const { deps } = await setup({ registered: ["nike.com"] });
    const r = await set(deps, "nike");
    expect(r.status).toBe(409);
    expect(r.body).toMatchObject({ code: "dibs", domain: "nike.com", until: WINDOW.end });
    const down = await setup({ failDns: true });
    expect(code(await set(down.deps, "nike"))).toBe("dibs-unchecked");
  });

  it("refuses a credential outside the account and legacy orders", async () => {
    const { deps } = await setup();
    const signed = order("mynotes", SVC, { cred: fixtureCredential("stranger") });
    const adminOnly = order("mynotes", SVC, { cred: fixtureCredential("admin-phone") });
    expect(code(await handleVoiciNameSet(deps, "alice", SVC, adminOnly))).toBe("permission-denied");
    expect(await handleVoiciNameSet(deps, "alice", SVC, signed)).toMatchObject({ status: 403, body: { code: "signer-unknown" } });
    expect(await handleVoiciNameSet(deps, "alice", SVC, { order: {}, signature: "" })).toMatchObject({
      status: 400, body: { code: "unsupported-version" },
    });
  });

  it("checks expiry, account and app binding, and returns the recorded result on retry", async () => {
    const { deps } = await setup();
    const stale = order("mynotes", SVC, { now: NOW - 10 * 60_000 });
    expect(code(await handleVoiciNameSet(deps, "alice", SVC, stale))).toBe("expired");
    const signed = order("mynotes");
    expect((await handleVoiciNameSet(deps, "bob", SVC, signed)).status).toBe(404);
    expect((await handleVoiciNameSet(deps, "alice", SVC2, signed)).status).toBe(403);
    const first = await handleVoiciNameSet(deps, "alice", SVC, signed);
    expect(first.status).toBe(200);
    expect(await handleVoiciNameSet(deps, "alice", SVC, signed)).toEqual(first);
    expect((await voiciLinkState(deps, "alice", SVC)).claimsLeft).toBe(VOICI_CLAIM_BUDGETS.free - 1);
  });

  it("holds each plan to its number of names: a new name needs a free slot, a replace needs to be within the limit", async () => {
    const { deps, s } = await setup();
    const free = VOICI_NAME_LIMITS.free;
    for (let i = 0; i < free; i++) {
      const r = await set(deps, `name${"abcdefghij"[i]}x${i}ab`, `alice--app${i}`);
      expect(r.status, String(i)).toBe(200);
    }
    const over = await set(deps, "onetoomany", "alice--extra");
    expect(over.status).toBe(409);
    expect(over.body).toMatchObject({ code: "name-limit", held: free, limit: free });
    // A replace at the limit is fine: the count doesn't move.
    expect((await set(deps, "swapped-name", "alice--app0")).status).toBe(200);
    expect(await s.voiciNames.countLive("alice")).toBe(free);
    // Clearing frees a slot at once.
    expect((await clear(deps, "alice--app1")).status).toBe(200);
    expect((await set(deps, "onetoomany", "alice--extra")).status).toBe(200);
  });

  it("parallel orders over the D1 adapter never hold more names than the plan allows (security report F4, §6)", async () => {
    const sqlite = createSqliteD1();
    try {
      const { deps, s } = await setup({ storage: new D1Storage(sqlite) });
      const free = VOICI_NAME_LIMITS.free;
      const res = await Promise.all(
        Array.from({ length: free + 3 }, (_, i) => set(deps, `para${"abcdefghijklmnop"[i]}llelname`, `alice--p${i}`)),
      );
      expect(res.filter((r) => r.status === 200).length).toBeLessThanOrEqual(free);
      expect(await s.voiciNames.countLive("alice")).toBeLessThanOrEqual(free);
    } finally {
      sqlite.close();
    }
  });

  it("after a downgrade the account keeps its names but can neither add nor replace until it is back within the limit", async () => {
    const { deps, s, clock } = await setup({ tier: "hobby" });
    for (let i = 0; i < 7; i++) {
      expect((await set(deps, `held${"abcdefg"[i]}name`, `alice--app${i}`)).status).toBe(200);
    }
    await s.tiers.put({ username: "alice", tier: "free", updatedAt: 2 });
    clock.t += 8 * DAY; // past the daily brake the seven sets used up, and each service's weekly cooldown
    expect(code(await set(deps, "brandnew", "alice--fresh"))).toBe("name-limit");
    expect(code(await set(deps, "swapped-it", "alice--app0"))).toBe("name-limit");
    expect((await clear(deps, "alice--app0")).status).toBe(200);
    expect((await clear(deps, "alice--app1")).status).toBe(200);
    // 5 held, limit 5: a replace works, a new name still does not.
    expect((await set(deps, "swapped-it", "alice--app2")).status).toBe(200);
    expect(code(await set(deps, "brandnew", "alice--fresh"))).toBe("name-limit");
    await clear(deps, "alice--app3");
    expect((await set(deps, "brandnew", "alice--fresh")).status).toBe(200);
  });

  it("allows one change to a service a week and three in 30 days, then says when the next one is allowed", async () => {
    const { deps, clock } = await setup();
    expect((await set(deps, "namea1x")).status).toBe(200);
    clock.t += DAY;
    const soon = await set(deps, "nameb2x");
    expect(soon.status).toBe(429);
    expect(soon.body).toMatchObject({ code: "change-limit", nextChangeAt: NOW + 7 * DAY });
    clock.t = NOW + 8 * DAY;
    expect((await set(deps, "nameb2x")).status).toBe(200);
    clock.t = NOW + 16 * DAY;
    expect((await set(deps, "namec3x")).status).toBe(200);
    clock.t = NOW + 24 * DAY;
    const r = await set(deps, "named4x");
    expect(r.status).toBe(429);
    expect(r.body).toMatchObject({ code: "change-limit", nextChangeAt: NOW + 30 * DAY });
    // Clearing is a change too.
    expect(code(await clear(deps))).toBe("change-limit");
    clock.t = NOW + 30 * DAY + 1;
    expect((await set(deps, "named4x")).status).toBe(200);
  });

  it("a change within 15 minutes of a set corrects it without counting, once", async () => {
    const { deps, s, clock } = await setup();
    expect((await set(deps, "hallowenparty")).status).toBe(200);
    expect((await voiciLinkState(deps, "alice", SVC)).correctionUntil).toBe(NOW + VOICI_CORRECTION_MS);
    clock.t += 5 * 60_000;
    expect((await set(deps, "halloweenparty")).status).toBe(200);
    // The typo is retired like any given-up name (D7).
    expect((await s.voiciNames.get("hallowenparty"))?.state).toBe("retired");
    expect(await s.voiciNames.changesForService("alice", SVC, 0)).toEqual([NOW]);
    const st = await voiciLinkState(deps, "alice", SVC);
    expect(st).toMatchObject({ name: "halloweenparty", correctionUntil: null, changesLeft: 0, nextChangeAt: NOW + 7 * DAY });
    clock.t += 60_000;
    expect(await set(deps, "halloween-bash")).toMatchObject({ status: 429, body: { code: "change-limit", nextChangeAt: NOW + 7 * DAY } });
  });

  it("after the correction window a change counts", async () => {
    const { deps, clock } = await setup();
    await set(deps, "mynotes");
    clock.t += VOICI_CORRECTION_MS;
    expect(await voiciLinkState(deps, "alice", SVC)).toMatchObject({ correctionUntil: null, changesLeft: 0, nextChangeAt: NOW + 7 * DAY });
    expect(code(await set(deps, "othernotes"))).toBe("change-limit");
  });

  it("giving up the name of an app no server runs any more is never limited", async () => {
    const { deps, s, clock } = await setup();
    let running = true;
    const d: WriteDeps = { ...deps, appRunning: async () => running };
    await set(d, "mynotes");
    clock.t += DAY;
    expect(code(await clear(d))).toBe("change-limit");
    running = false;
    expect((await clear(d)).status).toBe(200);
    expect((await s.voiciNames.get("mynotes"))?.state).toBe("retired");
    expect(await s.voiciNames.changesForService("alice", SVC, 0)).toEqual([NOW]);
  });

  it("holds the account to its plan's claims in 30 days, corrections included, and says when the next is allowed", async () => {
    const { deps, s, clock } = await setup();
    const budget = VOICI_CLAIM_BUDGETS.free;
    let n = 0;
    for (let i = 0; n < budget; i++) {
      // Two claims a day (a set and its correction) keep under the daily brake.
      clock.t = NOW + i * DAY;
      expect((await set(deps, `claimed${i}a`, `alice--c${i}`)).status).toBe(200);
      expect((await set(deps, `claimed${i}b`, `alice--c${i}`)).status).toBe(200);
      n += 2;
    }
    expect(await s.voiciNames.countLive("alice")).toBe(budget / 2);
    clock.t += 8 * DAY; // past every service's weekly cooldown: only the account's budget is left in the way
    const r = await set(deps, "onemoreclaim", "alice--c0");
    expect(r.status).toBe(429);
    expect(r.body).toMatchObject({ code: "change-limit", nextChangeAt: NOW + 30 * DAY, scope: "account" });
    expect((await voiciLinkState(deps, "alice", "alice--c0"))).toMatchObject({ claimsLeft: 0, claimBudget: budget, changesLeft: 0 });
    // A clear is not a claim.
    expect((await clear(deps, "alice--c1")).status).toBe(200);
    clock.t = NOW + 30 * DAY + 1;
    expect((await set(deps, "onemoreclaim", "alice--c0")).status).toBe(200);
  });

  it("the live gym's sequence (named-links): refusals count nothing, a 3-character name is valid, a quick replace is a correction, then the week's cooldown", async () => {
    const { deps } = await setup();
    expect((await set(deps, "gym-d6a338-link")).status).toBe(200);
    expect(code(await set(deps, "admin"))).toBe("taken");
    expect((await set(deps, "ab")).body).toMatchObject({ code: "invalid", problem: "too-short" });
    expect((await voiciLinkState(deps, "alice", SVC)).changesLeft).toBe(2);
    expect(await checkVoiciName(deps, "alice", SVC, "gym-d6a338-link")).toEqual({ status: "current" });
    expect(await checkVoiciName(deps, "alice", SVC, "gymd6a338link")).toEqual({ status: "taken" });
    // "abc" is a valid name (3 to 30): setting it is a real change, which is what run 32's group did by mistake.
    expect(await checkVoiciName(deps, "alice", SVC, "abc")).toEqual({ status: "available" });
    const corrected = await set(deps, "gym-d6a338-link-two");
    expect(corrected.status).toBe(200);
    expect((corrected.body as { link: { name: string | null; changesLeft: number } }).link).toMatchObject({ name: "gym-d6a338-link-two", changesLeft: 0 });
    const third = await set(deps, "gym-d6a338-link-three");
    expect(third.status).toBe(429);
    expect(third.body).toMatchObject({ code: "change-limit", nextChangeAt: NOW + 7 * DAY });
    expect(code(await clear(deps))).toBe("change-limit");
  });

  it("applies a brake of ten changes a day to the whole account", async () => {
    const { deps } = await setup({ tier: "maker" });
    for (let i = 0; i < VOICI_CHANGES_PER_ACCOUNT_DAY; i++) {
      expect((await set(deps, `dayname${i}x`, `alice--a${i}`)).status).toBe(200);
    }
    expect(code(await set(deps, "onetoomuch", "alice--zz"))).toBe("rate-limited");
  });

  it("nobody can take a given-up name ever again, the account that gave it up included (D7)", async () => {
    const { deps, s, clock } = await setup();
    await set(deps, "mynotes");
    await clear(deps);
    expect(code(await set(deps, "mynotes", SVC2))).toBe("taken");
    expect(await checkVoiciName({ ...deps }, "bob", "bob--x", "mynotes")).toEqual({ status: "taken" });
    clock.t += 400 * DAY;
    await runVoiciNamesMaintenance(deps, async () => true, { offset: 0, count: 10 });
    expect((await s.voiciNames.get("mynotes"))?.state).toBe("retired");
    expect((await checkVoiciName(deps, "bob", "bob--x", "mynotes")).status).toBe("taken");
  });
});

describe("voiciLinkState and the names list", () => {
  it("reports the name, the slots and the changes left", async () => {
    const { deps, clock } = await setup();
    expect(await voiciLinkState(deps, "alice", SVC)).toMatchObject({
      name: null, held: 0, limit: 5, changesLeft: 3, nextChangeAt: null, releasesAt: null, correctionUntil: null, claimsLeft: 10, claimBudget: 10,
    });
    await set(deps, "mynotes");
    clock.t += 8 * DAY;
    await set(deps, "othername");
    clock.t += 8 * DAY;
    await set(deps, "thirdname");
    clock.t += 8 * DAY;
    const st = await voiciLinkState(deps, "alice", SVC);
    expect(st).toMatchObject({ name: "thirdname", held: 1, changesLeft: 0, nextChangeAt: NOW + 30 * DAY, claimsLeft: 7 });
    expect(st.releasesAt).toBe(NOW + 16 * DAY + VOICI_NAME_INACTIVE_MS);
  });

  it("lists the account's live names", async () => {
    const { deps } = await setup();
    await set(deps, "mynotes", SVC);
    await set(deps, "thewiki", SVC2);
    await clear(deps, SVC2);
    const r = await handleListVoiciNames(deps, "alice");
    expect((r.body as { names: Array<{ name: string }> }).names.map((n) => n.name)).toEqual(["mynotes"]);
  });
});

describe("the voi.ci redirect (resolveVoiciPath)", () => {
  async function world() {
    const w = await setup();
    await w.s.voiciLinks.insert({ code: "3k9x2q", username: "alice", serviceId: SVC, targetUrl: "https://stored.example/", createdAt: 1 });
    await set(w.deps, "halloween-party");
    const resolve = (path: string, extra: Partial<VoiciResolveDeps> = {}) =>
      resolveVoiciPath({ names: w.s.names, pages: w.s.voici, now: () => NOW, ...extra }, `/${path}`);
    return { ...w, resolve };
  }

  it("sends the code and the name to the same place; capitals 301 to the lowercase name first (D13)", async () => {
    const { resolve } = await world();
    const canonical = { resolveCanonical: async (u: string, id: string) => `https://party.${u}.flagship.services/#${id}` };
    for (const p of ["3k9x2q", "halloween-party"]) {
      expect(await resolve(p, canonical), p).toEqual({ kind: "link", target: "https://party.alice.flagship.services/#alice--party" });
    }
    expect(await resolve("Halloween-Party", canonical)).toEqual({ kind: "redirect", location: "https://voi.ci/halloween-party" });
    // Exact names only: a look-alike is not the link.
    expect(await resolve("halloweenparty", canonical)).toEqual({ kind: "not-found" });
  });

  it("falls back to the box that runs the app, then to the stored target, and 404s a name with nowhere to go", async () => {
    const { resolve } = await world();
    expect(await resolve("3k9x2q", { resolveAppUrl: async () => "https://box.example/" })).toEqual({ kind: "link", target: "https://box.example/" });
    expect(await resolve("3k9x2q")).toEqual({ kind: "link", target: "https://stored.example/" });
    expect(await resolve("halloween-party")).toEqual({ kind: "not-found" });
  });

  it("answers 410 and redirects nowhere for a retired name", async () => {
    const { resolve, deps } = await world();
    await clear(deps);
    expect(await resolve("halloween-party", { resolveCanonical: async () => "https://party.alice.flagship.services/" })).toEqual({ kind: "gone" });
  });

  it("answers 410 for a retired code and 404 for one that never existed", async () => {
    const { resolve, s } = await world();
    await s.voiciLinks.retireByService("alice", SVC, 5);
    expect(await resolve("3k9x2q")).toEqual({ kind: "gone" });
    expect(await resolve("9zzzzz")).toEqual({ kind: "not-found" });
    expect(await resolve("no-such-name")).toEqual({ kind: "not-found" });
  });
});

describe("account deletion", () => {
  it("retires every name and every code", async () => {
    const { deps, s } = await setup();
    await s.voiciLinks.insert({ code: "3k9x2q", username: "alice", serviceId: SVC, targetUrl: "https://x.example/", createdAt: 1 });
    await set(deps, "mynotes");
    await releaseAccountLinks(deps, "alice");
    expect(await s.voiciNames.get("mynotes")).toMatchObject({ state: "retired", releaseReason: "deleted" });
    expect((await s.voiciLinks.get("3k9x2q"))?.retiredAt).toBe(NOW);
  });
});

describe("runVoiciNamesMaintenance", () => {
  const events: Array<{ kind: string; name: string }> = [];
  const hooks = { notify: async (e: { kind: string; name: string }) => void events.push({ kind: e.kind, name: e.name }) };

  it("keeps a name whose app runs, and counts its idle time from the last time it ran", async () => {
    const { deps, s, clock } = await setup();
    await set(deps, "mynotes");
    clock.t += 50 * DAY;
    await runVoiciNamesMaintenance(deps, async () => true, { offset: 0, count: 10 }, hooks);
    expect((await s.voiciNames.get("mynotes"))?.lastActiveAt).toBe(NOW + 50 * DAY);
    clock.t += 50 * DAY;
    const r = await runVoiciNamesMaintenance(deps, async () => false, { offset: 0, count: 10 }, hooks);
    expect(r.released).toBe(0);
    expect((await s.voiciNames.get("mynotes"))?.state).toBe("live");
  });

  it("warns 30 and 7 days before the release, once each, then releases at 60 days of idleness", async () => {
    events.length = 0;
    const { deps, s, clock } = await setup();
    await set(deps, "mynotes");
    const tick = async (days: number) => {
      clock.t = NOW + days * DAY;
      return runVoiciNamesMaintenance(deps, async () => false, { offset: 0, count: 10 }, hooks);
    };
    expect((await tick(10)).warned).toBe(0);
    expect((await tick(31)).warned).toBe(1);
    expect((await tick(40)).warned).toBe(0);
    expect((await tick(54)).warned).toBe(1);
    expect((await tick(58)).warned).toBe(0);
    const last = await tick(61);
    expect(last.released).toBe(1);
    expect(events.map((e) => e.kind)).toEqual(["warning", "warning", "released"]);
    expect(await s.voiciNames.get("mynotes")).toMatchObject({ state: "retired", releaseReason: "lapsed" });
  });

  it("walks windows of names in turn and wraps around", async () => {
    const { deps, s } = await setup({ tier: "maker" });
    for (const k of ["aaaa1", "bbbb2", "cccc3"]) await s.voiciNames.claim({ key: k, display: k, username: "alice", serviceId: `alice--${k}`, state: "live", setAt: 1, lastActiveAt: 1, warned: 0 });
    const seen: string[] = [];
    const running = async (_u: string, id: string) => (seen.push(id), true);
    await runVoiciNamesMaintenance(deps, running, { offset: 0, count: 2 });
    await runVoiciNamesMaintenance(deps, running, { offset: 2, count: 2 });
    await runVoiciNamesMaintenance(deps, running, { offset: 4, count: 2 });
    expect(seen).toEqual(["alice--aaaa1", "alice--bbbb2", "alice--cccc3", "alice--bbbb2", "alice--cccc3"]);
  });
});
