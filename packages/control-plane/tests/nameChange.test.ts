import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_PAYMENTS_CONFIG,
  finalizeVoucher,
  newVoucherRequest,
  voucherNullifier,
  type Voucher,
  deriveIRK,
  InMemoryCommandReplayStore,
  nameDibsChallenge,
  signNameDibsInitiate,
  signNameDibsVerify,
  signBlindedVoucher,
} from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryBlindVoucherStorage, InMemoryStorage, InMemoryVoucherStorage } from "@flagship/storage";
import { accountRenameCommand, lifecycleAccount, seedLifecycleAccount, type LifecycleCredential } from "./support/lifecycleAccount.js";
import { voucherSigningKeysFromEnv } from "../src/blindVouchers.js";
import { handleNameChange, handleNameChangeQuote, SIGNUP_RENAME_WINDOW_MS, type NameChangeDeps } from "../src/nameChange.js";
import { resolveVoiciPath } from "../src/voici.js";
import { handleIssueNameGrant, nameGrantHash } from "../src/nameGrant.js";
import { handleNameDibsInitiate, handleNameDibsVerify, type DibsFetch } from "../src/nameDibs.js";
import { issueVoucher } from "../src/voucher.js";

// One test per §5 ship-blocker (docs/naming-recovery-and-name-change.md) plus
// the refund-on-failure path, the dibs routes and the quote.

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const NOW = Date.UTC(2026, 10, 1);
const WINDOW = { start: Date.UTC(2026, 9, 15), end: Date.UTC(2027, 9, 15) };
const irk = deriveIRK({ seed: new Uint8Array(32).fill(1) });
const other = deriveIRK({ seed: new Uint8Array(32).fill(2) });
const AID = "ad".repeat(32);
const ACCOUNT = lifecycleAccount(NOW);

function dns(registered: string[], txt: Record<string, string[]> = {}): DibsFetch {
  return async (url) => {
    const u = new URL(url);
    const name = u.searchParams.get("name") ?? "";
    if (u.searchParams.get("type") === "NS") {
      const reg = registered.includes(name);
      return { ok: true, status: 200, text: async () => "", json: async () => (reg ? { Status: 0, Answer: [{ data: "ns." }] } : { Status: 3 }) };
    }
    const recs = txt[name];
    return { ok: true, status: 200, text: async () => "", json: async () => (recs ? { Status: 0, Answer: recs.map((d) => ({ data: d })) } : { Status: 3 }) };
  };
}

const here = dirname(fileURLToPath(import.meta.url));
const keyFile = JSON.parse(readFileSync(join(here, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const blindKeys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const blindKey = blindKeys[0]!.pub;

/** `n` blind $1 vouchers, issued and unblinded as an app does after a purchase. */
function mintBlind(n: number): Voucher[] {
  const reqs = Array.from({ length: n }, () => newVoucherRequest(blindKey));
  const sigs = reqs.map((q) => signBlindedVoucher(blindKeys[0]!.sk, q.blinded));
  return reqs.map((q, i) => finalizeVoucher(blindKey, q.pending, sigs[i]!));
}

async function setup(opts: { window?: typeof WINDOW | object; registered?: string[]; claimedAt?: number } = {}) {
  const storage = new InMemoryStorage();
  const vouchers = new InMemoryVoucherStorage();
  const blindStore = new InMemoryBlindVoucherStorage();
  await storage.usernames.put({ username: "fresh-poppy", irkPubHex: hex(irk.publicKey), claimedAt: opts.claimedAt ?? 1, aidPubHex: AID });
  const authStates = new InMemoryAuthStateStorage();
  await seedLifecycleAccount(authStates, "fresh-poppy", ACCOUNT, NOW);
  const replay = new InMemoryCommandReplayStore();
  // D1 moves the name → accountId binding in the rename's batch (account_ids); the in-memory stores are separate.
  const renameAccount = storage.nameChanges.renameAccount.bind(storage.nameChanges);
  storage.nameChanges.renameAccount = async (rec) => {
    const r = await renameAccount(rec);
    if (r.ok) await authStates.renameAccount(ACCOUNT.accountId, rec.newUsername.toLowerCase());
    return r;
  };
  const deps: NameChangeDeps = {
    authState: { store: authStates, replay: () => replay },
    usernames: storage.usernames,
    nameChanges: storage.nameChanges,
    vouchers,
    claims: storage.nameDibsClaims,
    servers: storage.servers,
    offers: storage.usernameOffers,
    aliases: storage.usernameAliases,
    names: storage.names,
    blind: { keys: blindKeys, config: DEFAULT_PAYMENTS_CONFIG, store: blindStore },
    auditEvents: storage.auditEvents,
    window: opts.window ?? WINDOW,
    fetch: dns(opts.registered ?? []),
    now: () => NOW,
  };
  const voucher = async (kind: "name-change" | "dibs-claim") => (await issueVoucher({ vouchers, now: () => NOW }, { kind })).code;
  return { storage, vouchers, blindStore, deps, voucher };
}

interface RenameOpts {
  cred?: LifecycleCredential;
  from?: string;
  now?: number;
}

/** A `com.account-rename` command (pq-suites.md §29.5) of the account, by its `order:lifecycle` phone unless told otherwise. */
function renameCommand(newUsername: string, o: RenameOpts = {}) {
  return accountRenameCommand(ACCOUNT, { from: o.from ?? "fresh-poppy", to: newUsername, now: o.now ?? NOW, ...(o.cred ? { cred: o.cred } : {}) });
}

function rename(newUsername: string, voucherCode: string, o: RenameOpts = {}) {
  return { command: renameCommand(newUsername, o), voucherCode };
}

function renameWithVouchers(newUsername: string, vouchers: Voucher[], o: RenameOpts = {}) {
  return { command: renameCommand(newUsername, o), vouchers };
}

const page = { removedAt: null, takenDownAt: null, indexJson: "{}" };
function voici(storage: InMemoryStorage, pagesOf: string[] = []) {
  return (path: string) =>
    resolveVoiciPath({ names: storage.names, pages: { getPage: async (u: string) => (pagesOf.includes(u) ? (page as never) : undefined) }, now: () => NOW }, path);
}

describe("POST /api/account/name-change", () => {
  it("renames with a name-change voucher, carrying the account's identity", async () => {
    const { storage, deps, voucher } = await setup();
    const r = await handleNameChange(deps, rename("acme-tools", await voucher("name-change")));
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, oldUsername: "fresh-poppy", newUsername: "acme-tools", kind: "name-change", previousUsernames: ["fresh-poppy"] });
    expect(await storage.usernames.get("fresh-poppy")).toBeUndefined();
    expect(await storage.usernames.get("acme-tools")).toMatchObject({ irkPubHex: hex(irk.publicKey), aidPubHex: AID });
    const events = await storage.auditEvents.list("acme-tools", 0, 10);
    expect(events.map((e) => e.eventKind)).toContain("account-renamed");
  });

  it("keeps the rename with the command's Ed25519 signature in the account's history", async () => {
    const { storage, deps, voucher } = await setup();
    const body = rename("acme-tools", await voucher("name-change"));
    expect((await handleNameChange(deps, body)).status).toBe(200);
    const [kept] = await storage.nameChanges.fromName("fresh-poppy");
    const { command, ...claim } = JSON.parse(kept!.requestJson!) as { command: { op: string; sig: { ed: string } } };
    expect(claim).toEqual({ aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme-tools", issuedAt: NOW });
    // The servers follow the rename on the command itself (accountRenameRehome.ts, Q01 P05R).
    expect(command.op).toBe("com.account-rename");
    expect(command.sig.ed).toBe(kept!.signatureHex);
    expect(kept!.signatureHex).toBe(body.command.sig!.ed);
  });

  it("refuses the old account-key-signed `{ request, signature }` form", async () => {
    const { storage, deps, voucher } = await setup();
    const request = { aidPubHex: AID, oldUsername: "fresh-poppy", newUsername: "acme-tools", issuedAt: NOW };
    const r = await handleNameChange(deps, { request, signature: "00".repeat(64), voucherCode: await voucher("name-change") } as never);
    expect(r).toMatchObject({ status: 400, body: { code: "unsupported-version" } });
    expect(await storage.usernames.get("fresh-poppy")).toBeDefined();
  });

  it("refuses a command that isn't a rename, or names no from/to", async () => {
    const { deps, voucher } = await setup();
    const code = await voucher("name-change");
    const notRename = { ...renameCommand("acme-tools"), op: "com.read-token" };
    expect(await handleNameChange(deps, { command: notRename, voucherCode: code })).toMatchObject({ status: 400, body: { code: "unsupported-version" } });
    expect(await handleNameChange(deps, { command: { op: "com.account-rename", payload: {} }, voucherCode: code })).toMatchObject({ status: 400 });
  });

  it("(1) needs an unused voucher of the right kind; a refusal changes nothing", async () => {
    const { storage, deps, voucher } = await setup();
    expect((await handleNameChange(deps, rename("acme-tools", "FLAG-NOPE-NOPE-NOPE-NOPE"))).status).toBe(402);
    const dibs = await voucher("dibs-claim");
    expect((await handleNameChange(deps, rename("acme-tools", dibs))).status).toBe(402);
    expect(await storage.usernames.get("fresh-poppy")).toBeDefined();
  });

  it("(1) two racing requests with one voucher yield exactly one rename", async () => {
    const { deps, voucher } = await setup();
    const code = await voucher("name-change");
    const [a, b] = await Promise.all([
      handleNameChange(deps, rename("acme-tools", code)),
      handleNameChange(deps, rename("acme-works", code)),
    ]);
    expect([a.status, b.status].sort()).toEqual([200, 402]);
  });

  it("(1) a failed rename puts the voucher back", async () => {
    const { deps, voucher, vouchers } = await setup();
    const code = await voucher("name-change");
    const failing: NameChangeDeps = {
      ...deps,
      nameChanges: { ...deps.nameChanges, renameAccount: async () => ({ ok: false, reason: "name already taken" }), countSince: async () => 0, history: async () => [] },
    };
    expect((await handleNameChange(failing, rename("acme-tools", code))).status).toBe(409);
    // The same code still pays for a later rename.
    expect((await handleNameChange(deps, rename("acme-tools", code))).status).toBe(200);
    expect(vouchers).toBeDefined();
  });

  it("drafts waiting for the page refuse with their own code; a rename drops the old name's page index", async () => {
    const { deps, voucher } = await setup();
    const code = await voucher("name-change");
    const drafts: NameChangeDeps = {
      ...deps,
      nameChanges: {
        ...deps.nameChanges,
        renameAccount: async () => ({ ok: false, reason: "drafts-pending: publish or discard the posts waiting for your voi.ci page first" }),
        countSince: async () => 0,
        history: async () => [],
      },
    };
    const r = await handleNameChange(drafts, rename("acme-tools", code));
    expect(r.status).toBe(409);
    expect(r.body).toMatchObject({ code: "voici-drafts-pending", error: "publish or discard the posts waiting for your voi.ci page first" });
    const after: string[] = [];
    const ok = await handleNameChange({ ...deps, afterRename: async (o, n) => void after.push(`${o}->${n}`) }, rename("acme-tools", code));
    expect(ok.status).toBe(200);
    expect(after).toEqual(["fresh-poppy->acme-tools"]);
  });

  it("(2) applies the grammar and the reserved list", async () => {
    const { deps, voucher } = await setup();
    expect((await handleNameChange(deps, rename("admin", await voucher("name-change")))).status).toBe(400);
    expect((await handleNameChange(deps, rename("e2e", await voucher("name-change")))).status).toBe(400);
    expect((await handleNameChange(deps, rename("Bad--Name", await voucher("name-change")))).status).toBe(400);
  });

  it("(2) refuses a taken name without consuming the voucher", async () => {
    const { storage, deps, voucher } = await setup();
    await storage.usernames.put({ username: "rapid-bison", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    const code = await voucher("name-change");
    expect((await handleNameChange(deps, rename("rapid-bison", code))).status).toBe(409);
    expect((await handleNameChange(deps, rename("acme-tools", code))).status).toBe(200);
  });

  it("(3) refuses a name currently offered to someone signing up", async () => {
    const { storage, deps, voucher } = await setup();
    await storage.usernameOffers.record("happy-otter-4821", "device-1", NOW - 60_000);
    expect((await handleNameChange(deps, rename("happy-otter-4821", await voucher("name-change")))).status).toBe(409);
  });

  it("(4) during the window a registered .com's name is held for its proven holder", async () => {
    const { deps, voucher } = await setup({ registered: ["acme.com"] });
    const r = await handleNameChange(deps, rename("acme", await voucher("name-change")));
    expect(r.status).toBe(409);
    expect((r.body as { error: string }).error).toMatch(/held for whoever controls acme\.com/);
  });

  it("(4) the proven holder pays with a dibs voucher (a name-change voucher isn't enough)", async () => {
    const { storage, deps, voucher } = await setup({ registered: ["acme.com"] });
    const dibsDeps = { usernames: storage.usernames, claims: storage.nameDibsClaims, window: WINDOW, fetch: deps.fetch, now: () => NOW, newNonce: () => "0".repeat(63) + "1" };
    const initReq = { username: "fresh-poppy", name: "acme", irkPubHex: hex(irk.publicKey), issuedAt: NOW };
    await handleNameDibsInitiate(dibsDeps, { request: initReq, signature: hex(signNameDibsInitiate(initReq, irk)) });
    const record = `flagship-claim:${nameDibsChallenge("acme", hex(irk.publicKey), "0".repeat(63) + "1")}`;
    dibsDeps.fetch = dns(["acme.com"], { "_flagship-claim.acme.com": [`"${record}"`] });
    const verReq = { username: "fresh-poppy", name: "acme", nonce: "0".repeat(63) + "1", issuedAt: NOW };
    expect((await handleNameDibsVerify(dibsDeps, { request: verReq, signature: hex(signNameDibsVerify(verReq, irk)) })).status).toBe(200);

    expect((await handleNameChange(deps, rename("acme", await voucher("name-change")))).status).toBe(402);
    const r = await handleNameChange(deps, rename("acme", await voucher("dibs-claim")));
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ kind: "dibs-claim", newUsername: "acme" });
  });

  it("(4) after the window a registered .com's name is open to anyone at the normal price", async () => {
    const { deps, voucher } = await setup({ registered: ["acme.com"], window: {} });
    expect((await handleNameChange(deps, rename("acme", await voucher("name-change")))).status).toBe(200);
  });

  it("(5) one rename per account per 30 days", async () => {
    const { deps, voucher } = await setup();
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change")))).status).toBe(200);
    const again = rename("acme-works", await voucher("name-change"), { from: "acme-tools" });
    expect((await handleNameChange(deps, again)).status).toBe(429);
  });

  it("refuses a credential the state doesn't hold, a stale command and a command naming another account", async () => {
    const { storage, deps, voucher } = await setup();
    await storage.usernames.put({ username: "rapid-bison", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change"), { cred: ACCOUNT.stranger }))).status).toBe(403);
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change"), { now: NOW - 10 * 60_000 }))).status).toBe(403);
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change"), { from: "rapid-bison" }))).status).toBe(403);
    expect(await storage.usernames.get("fresh-poppy")).toBeDefined();
    expect(await storage.usernames.get("rapid-bison")).toBeDefined();
  });

  it("only a credential holding order:lifecycle may rename (admin alone isn't enough)", async () => {
    const { deps, voucher } = await setup();
    expect(await handleNameChange(deps, rename("acme-tools", await voucher("name-change"), { cred: ACCOUNT.browser }))).toMatchObject({ status: 403, body: { code: "permission-denied" } });
    expect(await handleNameChange(deps, rename("acme-tools", await voucher("name-change"), { cred: ACCOUNT.keySurface }))).toMatchObject({ status: 403, body: { code: "permission-denied" } });
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change")))).status).toBe(200);
  });

  it("a command is executed once: a replay gets the stored reply and renames nothing more", async () => {
    const { storage, deps, voucher } = await setup();
    const body = rename("acme-tools", await voucher("name-change"));
    const first = await handleNameChange(deps, body);
    expect(first.status).toBe(200);
    expect(await handleNameChange(deps, body)).toEqual({ status: 200, body: first.body });
    expect(await storage.nameChanges.history(AID)).toHaveLength(1);
  });

  it("refuses a rename when .com has no authorization state configured, or the account has none", async () => {
    const { deps, voucher } = await setup();
    const { authState: _a, ...noState } = deps;
    expect((await handleNameChange(noState, rename("acme-tools", await voucher("name-change")))).status).toBe(503);
    const empty: NameChangeDeps = { ...deps, authState: { store: new InMemoryAuthStateStorage(), replay: () => new InMemoryCommandReplayStore() } };
    expect(await handleNameChange(empty, rename("acme-tools", await voucher("name-change")))).toMatchObject({ status: 404, body: { code: "auth-state-unknown" } });
  });

  it("renames an account with a live server, holding the old name (its servers' names were public), and refuses a demo account", async () => {
    const { storage, deps, voucher } = await setup();
    await storage.servers.put({ serverDomain: "home.fresh-poppy.flagship.services", username: "fresh-poppy", identityPubKeyHex: "aa".repeat(32), registeredAt: 1 });
    const r = await handleNameChange(deps, rename("acme-tools", await voucher("name-change")));
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ ok: true, oldNameReleased: false });

    const demo = await setup();
    await demo.storage.usernames.setDemo("fresh-poppy", true);
    expect((await handleNameChange(demo.deps, rename("acme-tools", await demo.voucher("name-change")))).status).toBe(403);
  });
});

describe("the names registry moves with the rename", () => {
  it("claims the new name (voi.ci/<new> serves its page) and holds the old one, redirecting, for 30 days", async () => {
    const { storage, deps, voucher } = await setup();
    const r = await handleNameChange(deps, rename("acme-tools", await voucher("name-change")));
    expect(r.body).toMatchObject({ ok: true, oldNameReleased: false });
    expect(await storage.names.activeUsername("acme-tools")).toMatchObject({ name: "acme-tools", status: "active" });
    const resolve = voici(storage, ["acme-tools"]);
    expect(await resolve("/acme-tools")).toMatchObject({ kind: "page", username: "acme-tools" });
    expect(await resolve("/fresh-poppy")).toEqual({ kind: "redirect", location: "https://voi.ci/acme-tools" });
    expect(await storage.names.isTaken("fresh-poppy")).toBe(true);
  });

  it("a first rename within the sign-up window releases the suggested name at once (no redirect)", async () => {
    const { storage, deps, voucher } = await setup({ claimedAt: NOW - 5 * 60_000 });
    const r = await handleNameChange(deps, rename("acme-tools", await voucher("name-change")));
    expect(r.body).toMatchObject({ ok: true, oldNameReleased: true });
    expect(await voici(storage)("/fresh-poppy")).toEqual({ kind: "not-found" });
    expect(await storage.names.isTaken("fresh-poppy")).toBe(false);
    // …and anyone may claim it again.
    expect(await storage.usernames.put({ username: "fresh-poppy", irkPubHex: hex(other.publicKey), claimedAt: NOW })).toMatchObject({ ok: true });
  });

  it("past the sign-up window the old name is held", async () => {
    const { storage, deps, voucher } = await setup({ claimedAt: NOW - SIGNUP_RENAME_WINDOW_MS - 1 });
    expect((await handleNameChange(deps, rename("acme-tools", await voucher("name-change")))).body).toMatchObject({ oldNameReleased: false });
    expect(await storage.names.isTaken("fresh-poppy")).toBe(true);
  });

  it("refuses a look-alike of a live name with code `taken`, keeping the payment", async () => {
    const { storage, deps, voucher } = await setup();
    await storage.usernames.put({ username: "rapid-bison", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    const code = await voucher("name-change");
    const r = await handleNameChange(deps, rename("rapidbis0n", code));
    expect(r).toMatchObject({ status: 409, body: { code: "taken" } });
    expect((await handleNameChange(deps, rename("acme-tools", code))).status).toBe(200);
  });

  it("the suggester no longer offers the new name or its look-alikes", async () => {
    const { storage, deps, voucher } = await setup();
    await handleNameChange(deps, rename("acme-tools", await voucher("name-change")));
    // randomUsername.ts drops a candidate the registry calls taken.
    expect(await storage.names.isTaken("acme-tools")).toBe(true);
    expect(await storage.names.isTaken("acmet00ls")).toBe(true);
  });

  it("a sign-up rename may take a look-alike of the suggested name itself", async () => {
    const { deps, voucher } = await setup({ claimedAt: NOW - 60_000 });
    expect((await handleNameChange(deps, rename("freshpoppy", await voucher("name-change")))).status).toBe(200);
  });
});

describe("paying with blind $1 vouchers", () => {
  it("10 vouchers pay a name change; they are spent once", async () => {
    const { storage, deps, blindStore } = await setup();
    const v = mintBlind(10);
    const r = await handleNameChange(deps, renameWithVouchers("acme-tools", v));
    expect(r.status).toBe(200);
    expect(await storage.usernames.get("acme-tools")).toBeDefined();
    expect((await blindStore.spend([{ nullifier: voucherNullifier(v[0]!), keyId: v[0]!.k }], "2026-11-01")).outcomes).toEqual(["spent"]);
  });

  it("refuses the wrong count, a bad voucher and a spent one, spending nothing", async () => {
    const { storage, deps, blindStore } = await setup();
    expect(await handleNameChange(deps, renameWithVouchers("acme-tools", mintBlind(9)))).toMatchObject({ status: 400, body: { code: "wrong-amount", units: 10 } });
    const forged = mintBlind(10);
    forged[3] = { ...forged[3]!, s: forged[4]!.s };
    expect(await handleNameChange(deps, renameWithVouchers("acme-tools", forged))).toMatchObject({ status: 400, body: { code: "bad-voucher" } });
    const v = mintBlind(10);
    await blindStore.spend([{ nullifier: voucherNullifier(v[9]!), keyId: v[9]!.k }], "2026-11-01");
    const r = await handleNameChange(deps, renameWithVouchers("acme-tools", v));
    expect(r).toMatchObject({ status: 409, body: { code: "voucher-spent", spent: [voucherNullifier(v[9]!)] } });
    // The other nine were put back.
    expect((await blindStore.spend([{ nullifier: voucherNullifier(v[0]!), keyId: v[0]!.k }], "2026-11-01")).outcomes).toEqual(["won"]);
    expect(await storage.usernames.get("fresh-poppy")).toBeDefined();
  });

  it("a failed rename puts the vouchers back", async () => {
    const { deps } = await setup();
    const v = mintBlind(10);
    const failing: NameChangeDeps = {
      ...deps,
      nameChanges: { ...deps.nameChanges, renameAccount: async () => ({ ok: false, reason: "name already taken" }), countSince: async () => 0, history: async () => [] },
    };
    expect(await handleNameChange(failing, renameWithVouchers("acme-tools", v))).toMatchObject({ status: 409, body: { code: "taken" } });
    expect((await handleNameChange(deps, renameWithVouchers("acme-tools", v))).status).toBe(200);
  });

  it("the quote names the voucher count, and two payments at once are refused", async () => {
    const { deps, voucher } = await setup();
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "acme-tools" })).body).toMatchObject({ priceUsd: 10, units: 10 });
    const both = { ...renameWithVouchers("acme-tools", mintBlind(10)), voucherCode: await voucher("name-change") };
    expect((await handleNameChange(deps, both)).status).toBe(400);
  });
});

describe("a name grant from the owner", () => {
  async function grant(vouchers: InMemoryVoucherStorage, name: string, opts: { free?: boolean; hours?: number } = {}) {
    const r = await handleIssueNameGrant({ vouchers, now: () => NOW }, { name, ...opts });
    expect(r.status).toBe(200);
    const b = r.body as { code: string; expiresAt: number; free: boolean };
    return { code: b.code, expiresAt: b.expiresAt };
  }

  it("lifts the dibs hold on exactly its name; a code still pays; the row is gone afterwards", async () => {
    const { storage, deps, vouchers, voucher } = await setup({ registered: ["acme.com"] });
    const g = await grant(vouchers, "acme");
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "acme", nameGrant: g })).body).toMatchObject({ available: true, priceUsd: 10 });
    const r = await handleNameChange(deps, { ...rename("acme", await voucher("name-change")), nameGrant: g });
    expect(r.status).toBe(200);
    expect(await storage.usernames.get("acme")).toBeDefined();
    // Nothing marks the account: the grant's row was deleted.
    expect(await vouchers.get(await nameGrantHash("acme", g.expiresAt, g.code))).toBeUndefined();
  });

  it("a free grant pays too, and is useless for any other name", async () => {
    const { storage, deps, vouchers } = await setup({ registered: ["acme.com", "acmy.com"] });
    const g = await grant(vouchers, "acme", { free: true });
    expect((await handleNameChange(deps, { ...rename("acmy", "unused"), voucherCode: undefined, nameGrant: g })).body).toMatchObject({ code: "grant-invalid" });
    const r = await handleNameChange(deps, { ...rename("acme", "unused"), voucherCode: undefined, nameGrant: g });
    expect(r.status).toBe(200);
    expect(await storage.usernames.get("acme")).toBeDefined();
  });

  it("keeps every other rule: taken and look-alike names, and a grant that doesn't pay needs payment", async () => {
    const { storage, deps, vouchers, voucher } = await setup();
    await storage.usernames.put({ username: "acme-tools", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    const g = await grant(vouchers, "acmetools", { free: true });
    const code = await voucher("name-change");
    expect(await handleNameChange(deps, { ...rename("acmetools", code), nameGrant: g })).toMatchObject({ status: 409, body: { code: "taken" } });
    // The grant was put back: it still checks out for a quote.
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "acmetools", nameGrant: g })).body).toMatchObject({ code: "taken" });
    const g2 = await grant(vouchers, "brand-new");
    expect(await handleNameChange(deps, { ...rename("brand-new", "x"), voucherCode: undefined, nameGrant: g2 })).toMatchObject({ status: 402, body: { code: "payment-required" } });
  });

  it("expires, and a failed rename returns it for a later try", async () => {
    const { deps, vouchers, voucher } = await setup({ registered: ["acme.com"] });
    const g = await grant(vouchers, "acme", { hours: 1 });
    const late = { ...deps, now: () => NOW + 2 * 3_600_000 };
    const req = (now: number) => ({ command: renameCommand("acme", { now }), nameGrant: g });
    expect(await handleNameChange(late, { ...req(NOW + 2 * 3_600_000), voucherCode: await voucher("name-change") })).toMatchObject({ status: 402, body: { code: "grant-expired" } });
    const failing: NameChangeDeps = {
      ...deps,
      nameChanges: { ...deps.nameChanges, renameAccount: async () => ({ ok: false, reason: "name already taken" }), countSince: async () => 0, history: async () => [] },
    };
    const code = await voucher("name-change");
    expect((await handleNameChange(failing, { ...req(NOW), voucherCode: code })).status).toBe(409);
    expect((await handleNameChange(deps, { ...req(NOW), voucherCode: code })).status).toBe(200);
  });

  it("the admin route refuses a bad name or too many hours", async () => {
    const vouchers = new InMemoryVoucherStorage();
    expect((await handleIssueNameGrant({ vouchers, now: () => NOW }, { name: "Bad--name" })).status).toBe(400);
    expect((await handleIssueNameGrant({ vouchers, now: () => NOW }, { name: "acme", hours: 24 * 365 })).status).toBe(400);
  });
});

describe("POST /api/account/name-change/quote", () => {
  it("prices an open name, explains a held one, and refuses a taken one", async () => {
    const { storage, deps } = await setup({ registered: ["acme.com"] });
    await storage.usernames.put({ username: "rapid-bison", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "acme-tools" })).body).toEqual({ available: true, kind: "name-change", priceUsd: 10, units: 10 });
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "acme" })).body).toMatchObject({ available: false, code: "dibs-held", heldUntil: WINDOW.end });
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "rapid-bison" })).body).toMatchObject({ available: false, reason: "that name is taken" });
  });
});

describe("the dibs hold names its .com", () => {
  it("a hyphenated name reports the de-hyphenated domain that holds it", async () => {
    const { deps } = await setup({ registered: ["cloudflare.com"] });
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "clou-dflare" })).body).toEqual({
      available: false,
      reason: expect.stringContaining("cloudflare.com"),
      code: "dibs-held",
      heldUntil: WINDOW.end,
      domain: "cloudflare.com",
    });
  });

  it("a failed lookup still holds the name, with checked:false", async () => {
    const { deps } = await setup();
    const failing: NameChangeDeps = { ...deps, fetch: async () => ({ ok: false, status: 502, json: async () => ({}), text: async () => "" }) };
    expect((await handleNameChangeQuote(failing, { username: "fresh-poppy", newUsername: "acme" })).body).toMatchObject({
      available: false,
      code: "dibs-held",
      heldUntil: WINDOW.end,
      domain: "acme.com",
      checked: false,
    });
    const r = await handleNameChange(failing, rename("acme", "unused"));
    expect(r).toMatchObject({ status: 409, body: { code: "dibs-held", domain: "acme.com", checked: false } });
  });

  it("the rename's refusal carries the domain too", async () => {
    const { deps, voucher } = await setup({ registered: ["acme.com"] });
    const r = await handleNameChange(deps, rename("acme", await voucher("name-change")));
    expect(r).toMatchObject({ status: 409, body: { code: "dibs-held", heldUntil: WINDOW.end, domain: "acme.com" } });
    expect((r.body as Record<string, unknown>).checked).toBeUndefined();
  });
});

describe("the quote's precheck (no username)", () => {
  it("answers about the name alone, in the same shape", async () => {
    const { storage, deps } = await setup({ registered: ["acme.com"] });
    await storage.usernames.put({ username: "rapid-bison", irkPubHex: hex(other.publicKey), claimedAt: 1 });
    expect((await handleNameChangeQuote(deps, { newUsername: "acme-tools" })).body).toEqual({ available: true, kind: "name-change", priceUsd: 10, units: 10 });
    expect((await handleNameChangeQuote(deps, { newUsername: "acme" })).body).toMatchObject({ available: false, code: "dibs-held", heldUntil: WINDOW.end, domain: "acme.com" });
    expect((await handleNameChangeQuote(deps, { newUsername: "rapid-bison" })).body).toMatchObject({ available: false, code: "taken" });
    expect((await handleNameChangeQuote(deps, { newUsername: "Bad--name" })).body).toMatchObject({ available: false, code: "invalid" });
  });

  it("skips the account's own checks: same name and live servers", async () => {
    const { deps } = await setup();
    // fresh-poppy is an existing account, so as a precheck it is simply taken (not "same-name").
    expect((await handleNameChangeQuote(deps, { newUsername: "fresh-poppy" })).body).toMatchObject({ available: false, code: "taken" });
    const withServers: NameChangeDeps = { ...deps, servers: { ...deps.servers, listForUser: async () => { throw new Error("precheck must not read servers"); } } };
    expect((await handleNameChangeQuote(withServers, { newUsername: "acme-tools" })).body).toMatchObject({ available: true });
  });

  it("a name grant lifts the hold; a grant for another name is refused", async () => {
    const { deps, vouchers } = await setup({ registered: ["acme.com", "acmy.com"] });
    const r = await handleIssueNameGrant({ vouchers, now: () => NOW }, { name: "acme" });
    const g = r.body as { code: string; expiresAt: number };
    const grant = { code: g.code, expiresAt: g.expiresAt };
    expect((await handleNameChangeQuote(deps, { newUsername: "acme", nameGrant: grant })).body).toMatchObject({ available: true, kind: "name-change", priceUsd: 10 });
    expect((await handleNameChangeQuote(deps, { newUsername: "acme" })).body).toMatchObject({ available: false, code: "dibs-held" });
    expect((await handleNameChangeQuote(deps, { newUsername: "acmy", nameGrant: grant })).body).toMatchObject({ available: false, code: "grant-invalid" });
  });

  it("old-shaped requests are unchanged: a username still runs the account's checks", async () => {
    const { deps } = await setup();
    expect((await handleNameChangeQuote(deps, { username: "fresh-poppy", newUsername: "fresh-poppy" })).body).toMatchObject({ code: "same-name" });
    expect((await handleNameChangeQuote(deps, { username: "nobody-here", newUsername: "acme-tools" })).status).toBe(404);
    expect((await handleNameChangeQuote(deps, { username: 7, newUsername: "acme-tools" })).status).toBe(400);
    expect((await handleNameChangeQuote(deps, { newUsername: 7 })).status).toBe(400);
    expect((await handleNameChangeQuote(deps, undefined)).status).toBe(400);
    const withServers: NameChangeDeps = { ...deps, servers: { ...deps.servers, listForUser: async () => [{ revokedAt: undefined } as never] } };
    // An account with servers renames too: its servers move with it (naming doc §5).
    expect((await handleNameChangeQuote(withServers, { username: "fresh-poppy", newUsername: "acme-tools" })).body).toMatchObject({ available: true });
  });
});
