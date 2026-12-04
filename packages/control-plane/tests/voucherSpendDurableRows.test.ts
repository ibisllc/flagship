// Durable org seat and Vault block spends (0.5 runbook §11 B2, D1 0177 + 0180) over the Worker's adapters on a fully
// migrated node:sqlite: the nullifiers, the row's compare-and-set and the reply commit together; a retry of the same
// operation after a lost reply gets the same reply and spends nothing; a batch that never ran leaves nothing spent;
// two simultaneous spends both count.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, finalizeVoucher, newVoucherRequest, orgSeatUnitMs, type Voucher } from "@flagship/protocol";
import {
  D1BlindVoucherStorage,
  D1MeterStorage,
  D1OrgStorage,
  D1TierStorage,
  D1VaultStorage,
  D1VoucherSpendTxnStorage,
  D1VoucherSupplyStorage,
  InMemoryStorage,
  type D1Database,
} from "@flagship/storage";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handleVoucherIssue, handleVoucherRedeem, voucherSigningKeysFromEnv, type VoucherRedeemDeps } from "../src/blindVouchers.js";
import { handleOrgAuthorityAppend, handleOrgCreate } from "../src/orgs.js";

const V = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/org-authority/vectors.json"), "utf8"));
const resolveRefs = (v: unknown): any => {
  if (Array.isArray(v)) return v.map(resolveRefs);
  if (!v || typeof v !== "object") return v;
  const o = v as Record<string, unknown>;
  if (typeof o.$key === "string") return V.keys[o.$key].binding;
  if (typeof o.$approval === "number") return V.approvals[o.$approval];
  return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, resolveRefs(x)]));
};
const chain = resolveRefs(V.chains[0]);
const ORG = V.orgId as string;
const cfg = DEFAULT_PAYMENTS_CONFIG;
const DAY = 86_400_000;
const T0 = chain.entries[1].record.issuedAt + 3_600_000;
const keyFile = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const key = keys[0]!.pub;
const op = (c: string) => c.repeat(32);
const VAULT = "cd".repeat(16);

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});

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
  const clock = { now: T0 };
  const orgs = new D1OrgStorage(db as never);
  const od = { orgs, usernames: new InMemoryStorage().usernames, payments: cfg, now: () => clock.now };
  expect((await handleOrgCreate(od, { name: "acme", entry: chain.entries[0] })).status).toBe(200);
  expect((await handleOrgAuthorityAppend(od, ORG, { entry: chain.entries[1] })).status).toBe(200);
  const vaults = new D1VaultStorage(db as never);
  await vaults.create(VAULT, "ee".repeat(32), T0);
  const supply = new D1VoucherSupplyStorage(db);
  const f = flaky(db);
  const store = new D1BlindVoucherStorage(db);
  const spends = new D1VoucherSpendTxnStorage(f.db);
  const deps: VoucherRedeemDeps = {
    keys,
    config: cfg,
    store,
    tiers: new D1TierStorage(db),
    usernames: { async get() { return undefined; } },
    meter: new D1MeterStorage(db as never),
    orgs: od,
    vault: { vaults, config: cfg, voucherKeys: keys, includedKeys: [], store },
    spends,
    now: () => clock.now,
  };
  const mint = async (n: number): Promise<Voucher[]> => {
    const reqs = Array.from({ length: n }, () => newVoucherRequest(key));
    const r = await handleVoucherIssue({ keys, config: cfg, supply }, { k: key.keyId, blinded: reqs.map((q) => q.blinded) });
    return reqs.map((q, i) => finalizeVoucher(key, q.pending, (r.body as { sigs: string[] }).sigs[i]!));
  };
  const nullifiers = async () => Number((await db!.prepare("SELECT COUNT(*) AS n FROM voucher_nullifiers").bind().first<{ n: number }>())?.n);
  return { deps, orgs, vaults, mint, fail: f.fail, nullifiers };
}

const orgSpend = (d: VoucherRedeemDeps, vouchers: Voucher[], o: string) => handleVoucherRedeem(d, { v: 1, org: ORG, for: "business", seats: 3, vouchers, op: o });
const vaultSpend = (d: VoucherRedeemDeps, vouchers: Voucher[], o: string) => handleVoucherRedeem(d, { v: 1, vault: VAULT, for: "vault", blocks: 1, vouchers, op: o });

describe("durable org seat spends (D1)", () => {
  it("a lost reply: the retry gets the same reply and nothing is spent twice", async () => {
    const w = await world();
    const v = await w.mint(2);
    w.fail("after");
    const lost = await orgSpend(w.deps, v, op("a"));
    const again = await orgSpend(w.deps, v, op("a"));
    expect(again.status).toBe(200);
    expect(again.body).toEqual(lost.body);
    expect(again.body).toMatchObject({ credited: 2, paidUntil: T0 + 30 * DAY + 2 * orgSeatUnitMs(cfg, 3) });
    expect(lost.status === 200 ? lost.body : again.body).toEqual(again.body);
    expect((await w.orgs.getOrg(ORG))?.paidUntil).toBe(T0 + 30 * DAY + 2 * orgSeatUnitMs(cfg, 3));
    expect(await w.nullifiers()).toBe(2);
  });

  it("a batch that never ran is read again and spent once; a later retry of the operation changes nothing", async () => {
    const w = await world();
    const v = await w.mint(1);
    w.fail("before");
    const first = await orgSpend(w.deps, v, op("b"));
    expect(first.status).toBe(200);
    expect(await w.nullifiers()).toBe(1);
    expect((await orgSpend(w.deps, v, op("b"))).body).toEqual(first.body);
    expect(await w.nullifiers()).toBe(1);
  });

  it("two simultaneous spends both count", async () => {
    const w = await world();
    const [a, b] = await Promise.all([orgSpend(w.deps, await w.mint(1), op("c")), orgSpend(w.deps, await w.mint(2), op("d"))]);
    expect([a.status, b.status]).toEqual([200, 200]);
    expect((await w.orgs.getOrg(ORG))?.paidUntil).toBe(T0 + 30 * DAY + 3 * orgSeatUnitMs(cfg, 3));
    expect(await w.nullifiers()).toBe(3);
  });
});

describe("durable Vault block spends (D1)", () => {
  it("a lost reply: the retry gets the same reply; the same vouchers under another operation buy nothing", async () => {
    const w = await world();
    const v = await w.mint(2);
    w.fail("after");
    const first = await vaultSpend(w.deps, v, op("e"));
    const again = await vaultSpend(w.deps, v, op("e"));
    expect(again.body).toEqual(first.body);
    expect(again.status).toBe(200);
    const paid = (await w.vaults.get(VAULT))!;
    expect(paid.paidBlocks).toBe(1);
    expect(await w.nullifiers()).toBe(2);
    expect((await vaultSpend(w.deps, v, op("f"))).status).toBe(409);
    expect((await w.vaults.get(VAULT))!.paidUntil).toBe(paid.paidUntil);
  });

  it("two simultaneous spends both count", async () => {
    const w = await world();
    const [a, b] = await Promise.all([vaultSpend(w.deps, await w.mint(1), op("1")), vaultSpend(w.deps, await w.mint(1), op("2"))]);
    expect([a.status, b.status]).toEqual([200, 200]);
    expect(await w.nullifiers()).toBe(2);
    const one = await (async () => {
      const x = await world();
      await vaultSpend(x.deps, await x.mint(2), op("3"));
      return (await x.vaults.get(VAULT))!.paidUntil;
    })();
    expect((await w.vaults.get(VAULT))!.paidUntil).toBe(one);
  });
});
