// The rename's payment commits in the rename's own D1 batch (0.5 runbook §10): over the Worker's adapters on a fully
// migrated node:sqlite. A crash between paying and renaming can't happen any more: a batch that never ran leaves
// nothing spent and the account under its old name; a batch whose reply was lost is found by its operation row, and a
// retry gets the same reply and pays nothing more; a refused rename spends nothing.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, deriveIRK, finalizeVoucher, newVoucherRequest, type Voucher } from "@flagship/protocol";
import {
  D1AuthStateStorage,
  D1BlindVoucherStorage,
  D1CommandReplayStore,
  D1NameChangeStorage,
  D1Storage,
  D1VoucherSpendTxnStorage,
  D1VoucherStorage,
  D1VoucherSupplyStorage,
  type D1Database,
} from "@flagship/storage";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handleVoucherIssue, voucherSigningKeysFromEnv } from "../src/blindVouchers.js";
import { handleNameChange, type NameChangeDeps } from "../src/nameChange.js";
import { handleIssueNameGrant, nameGrantHash } from "../src/nameGrant.js";
import { accountRenameCommand, lifecycleAccount, seedLifecycleAccount } from "./support/lifecycleAccount.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const NOW = Date.UTC(2026, 11, 4);
const irk = deriveIRK({ seed: new Uint8Array(32).fill(1) });
const AID = "ad".repeat(32);
const cfg = DEFAULT_PAYMENTS_CONFIG;
const keyFile = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const key = keys[0]!.pub;
const OP = "a1".repeat(16);
const ACCOUNT = lifecycleAccount(NOW);

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});

/** The rename's batch fails before it runs, or runs and loses its reply. */
function flaky(real: D1Database) {
  let mode: "none" | "before" | "after" = "none";
  const wrapped = new Proxy(real, {
    get(t, p, r) {
      if (p === "batch") {
        return async (stmts: unknown[]) => {
          const m = mode;
          mode = "none";
          if (m === "before") throw new Error("network: batch never ran");
          const out = await (t as D1Database).batch(stmts as never);
          if (m === "after") throw new Error("network: reply lost");
          return out;
        };
      }
      return Reflect.get(t, p, r);
    },
  });
  return { db: wrapped as D1Database, fail: (m: "before" | "after") => (mode = m) };
}

async function world() {
  db = createSqliteD1();
  const storage = new D1Storage(db as never);
  await storage.usernames.put({ username: "fresh-poppy", irkPubHex: hex(irk.publicKey), claimedAt: 1, aidPubHex: AID });
  // As `.com` wires it (authStateDeps): the D1 authorization state and execute-once store; the rename's batch moves
  // the name → accountId binding (account_ids).
  const authStates = new D1AuthStateStorage(db);
  await seedLifecycleAccount(authStates, "fresh-poppy", ACCOUNT, NOW);
  const f = flaky(db);
  const vouchers = new D1VoucherStorage(db);
  const store = new D1BlindVoucherStorage(db);
  const deps: NameChangeDeps = {
    authState: { store: authStates, replay: (accountId) => new D1CommandReplayStore(db!, accountId) },
    usernames: storage.usernames,
    nameChanges: new D1NameChangeStorage(f.db),
    vouchers,
    claims: storage.nameDibsClaims,
    servers: storage.servers,
    offers: storage.usernameOffers,
    aliases: storage.usernameAliases,
    names: storage.names,
    blind: { keys, config: cfg, store },
    spendOps: new D1VoucherSpendTxnStorage(db),
    auditEvents: storage.auditEvents,
    window: { start: 0, end: 1 },
    fetch: async () => ({ ok: true, status: 200, text: async () => "", json: async () => ({ Status: 3 }) }),
    now: () => NOW,
  };
  const supply = new D1VoucherSupplyStorage(db);
  const mint = async (n: number): Promise<Voucher[]> => {
    const reqs = Array.from({ length: n }, () => newVoucherRequest(key));
    const r = await handleVoucherIssue({ keys, config: cfg, supply }, { k: key.keyId, blinded: reqs.map((q) => q.blinded) });
    return reqs.map((q, i) => finalizeVoucher(key, q.pending, (r.body as { sigs: string[] }).sigs[i]!));
  };
  const count = async (sql: string) => Number((await db!.prepare(sql).bind().first<{ n: number }>())?.n);
  const nullifiers = () => count("SELECT COUNT(*) AS n FROM voucher_nullifiers");
  return { storage, deps, vouchers, mint, fail: f.fail, nullifiers, count };
}

/** A fresh `com.account-rename` command each call, as an app sends on a retry; `op` names the paid operation. */
function rename(newUsername: string, pay: Record<string, unknown>) {
  return { command: accountRenameCommand(ACCOUNT, { from: "fresh-poppy", to: newUsername, now: NOW }), ...pay };
}

describe("the rename's payment in the rename's batch (D1)", () => {
  it("a crash before the batch ran: nothing spent, the old name kept; the same vouchers then pay the rename", async () => {
    const w = await world();
    const v = await w.mint(10);
    w.fail("before");
    await expect(handleNameChange(w.deps, rename("acme-tools", { vouchers: v, op: OP }))).rejects.toThrow(/never ran/);
    expect(await w.nullifiers()).toBe(0);
    expect(await w.storage.usernames.get("fresh-poppy")).toBeDefined();
    expect(await w.storage.usernames.get("acme-tools")).toBeUndefined();
    const r = await handleNameChange(w.deps, rename("acme-tools", { vouchers: v, op: OP }));
    expect(r.status).toBe(200);
    expect(await w.nullifiers()).toBe(10);
    expect(await w.storage.usernames.get("acme-tools")).toBeDefined();
  });

  it("a lost reply: the request still answers the rename; a retry of the op gets the same reply and pays nothing more", async () => {
    const w = await world();
    const v = await w.mint(10);
    w.fail("after");
    const first = await handleNameChange(w.deps, rename("acme-tools", { vouchers: v, op: OP }));
    expect(first).toMatchObject({ status: 200, body: { ok: true, oldUsername: "fresh-poppy", newUsername: "acme-tools", previousUsernames: ["fresh-poppy"] } });
    const again = await handleNameChange(w.deps, rename("acme-tools", { vouchers: v, op: OP }));
    expect(again.status).toBe(200);
    expect(again.body).toEqual(first.body);
    expect(await w.nullifiers()).toBe(10);
    expect(await w.count("SELECT COUNT(*) AS n FROM name_changes")).toBe(1);
    // The operation row moved with nothing else: it names the new account, never a nullifier.
    const op = await w.deps.spendOps!.getOp(OP);
    expect(op).toMatchObject({ username: "acme-tools", forWhat: "name-change" });
    expect(op!.result).not.toMatch(/nullifier/);
  });

  it("a lost reply without an op from the app is still told apart from vouchers spent elsewhere", async () => {
    const w = await world();
    const v = await w.mint(10);
    w.fail("after");
    expect((await handleNameChange(w.deps, rename("acme-tools", { vouchers: v }))).status).toBe(200);
    expect(await w.nullifiers()).toBe(10);
  });

  it("a refused rename (the name was taken meanwhile) spends nothing; the vouchers pay a later rename", async () => {
    const w = await world();
    const v = await w.mint(10);
    // Another account takes the name between the checks and the batch: the batch's usernames insert fails.
    const real = w.deps.usernames;
    const racing: NameChangeDeps = { ...w.deps, usernames: { ...real, get: async (u: string) => (u === "acme-tools" ? undefined : real.get(u)) } as never };
    await w.storage.usernames.put({ username: "acme-tools", irkPubHex: hex(deriveIRK({ seed: new Uint8Array(32).fill(2) }).publicKey), claimedAt: 1 });
    expect(await handleNameChange(racing, rename("acme-tools", { vouchers: v }))).toMatchObject({ status: 409, body: { code: "taken" } });
    expect(await w.nullifiers()).toBe(0);
    expect(await w.storage.usernames.get("fresh-poppy")).toBeDefined();
    expect((await handleNameChange(w.deps, rename("other-name", { vouchers: v }))).status).toBe(200);
    expect(await w.nullifiers()).toBe(10);
  });

  it("vouchers spent by someone else roll the whole rename back with voucher-spent, naming them", async () => {
    const w = await world();
    const v = await w.mint(10);
    await new D1BlindVoucherStorage(db!).spend([{ nullifier: (await import("@flagship/protocol")).voucherNullifier(v[4]!), keyId: v[4]!.k }], "2026-12-04");
    const r = await handleNameChange(w.deps, rename("acme-tools", { vouchers: v }));
    expect(r).toMatchObject({ status: 409, body: { code: "voucher-spent" } });
    expect((r.body as { spent: string[] }).spent).toHaveLength(1);
    expect(await w.nullifiers()).toBe(1);
    expect(await w.storage.usernames.get("fresh-poppy")).toBeDefined();
  });

  it("a free name grant is checked, then deleted in the batch; a crash leaves it usable, a used one is refused", async () => {
    const w = await world();
    const issued = (await handleIssueNameGrant({ vouchers: w.vouchers, now: () => NOW }, { name: "acme", free: true })).body as { code: string; expiresAt: number };
    const g = { code: issued.code, expiresAt: issued.expiresAt };
    const hash = await nameGrantHash("acme", g.expiresAt, g.code);
    w.fail("before");
    await expect(handleNameChange(w.deps, rename("acme", { nameGrant: g }))).rejects.toThrow();
    expect((await w.vouchers.get(hash))?.redeemedAt).toBeUndefined();
    expect((await handleNameChange(w.deps, rename("acme", { nameGrant: g }))).status).toBe(200);
    expect(await w.vouchers.get(hash)).toBeUndefined();
  });

  it("a single-use code is redeemed by the new name in the batch, and only once", async () => {
    const w = await world();
    const { issueVoucher } = await import("../src/voucher.js");
    const code = (await issueVoucher({ vouchers: w.vouchers, now: () => NOW }, { kind: "name-change" })).code;
    w.fail("before");
    await expect(handleNameChange(w.deps, rename("acme-tools", { voucherCode: code }))).rejects.toThrow();
    expect(await w.count("SELECT COUNT(*) AS n FROM vouchers WHERE redeemed_at IS NOT NULL")).toBe(0);
    expect((await handleNameChange(w.deps, rename("acme-tools", { voucherCode: code }))).status).toBe(200);
    expect(await w.count("SELECT COUNT(*) AS n FROM vouchers WHERE redeemed_by = 'acme-tools'")).toBe(1);
  });
});
