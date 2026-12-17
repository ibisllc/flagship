// Cash top-up codes and helpdesk text credits (docs/voici-helpdesk.md §11).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, batchRequests, finalizeBatchVouchers, parseVoucherBatchKey, verifyVoucher } from "@flagship/protocol";
import { InMemoryMeterStore } from "@ibisllc/billing-metering";
import { D1PrepaidCounterStorage, InMemoryVoucherCashCodeStorage, InMemoryVoucherPaymentStorage } from "@flagship/storage";
import { createSqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { voucherSigningKeysFromEnv } from "../src/blindVouchers.js";
import { giveBackOrgText, orgTextsKey, orgTextsLeft, takeOrgText, textsPerVoucherFromEnv } from "../src/helpdeskTexts.js";
import { handleCashCodeCreate, handleCashCodeLookup, handleCashCodeVoid, handleCashIssue, type CashRailDeps } from "../src/voucherRails.js";

const here = dirname(fileURLToPath(import.meta.url));
const keyFile = JSON.parse(readFileSync(join(here, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const key = keys[0]!.pub;
const seed = new Uint8Array(32).fill(7);

const deps = (): CashRailDeps => ({
  keys,
  config: DEFAULT_PAYMENTS_CONFIG,
  payments: new InMemoryVoucherPaymentStorage(),
  codes: new InMemoryVoucherCashCodeStorage(),
});
const make = async (d: CashRailDeps, units = 3) => ((await handleCashCodeCreate(d, { units })).body as { code: string }).code;
const issue = (d: CashRailDeps, code: string, blinded: string[]) => handleCashIssue(d, { v: 1, code, k: key.keyId, blinded, from: 0 });

describe("cash top-up codes", () => {
  it("buys exactly its units, and a retry gets the same signatures", async () => {
    const d = deps();
    const code = await make(d);
    expect((await handleCashCodeLookup(d, { v: 1, code: code.toLowerCase() })).body).toEqual({ units: 3 });
    const { blinded } = batchRequests(key, seed, 3);
    const r = await issue(d, code, blinded);
    expect(r.status).toBe(200);
    const vouchers = finalizeBatchVouchers(key, seed, 0, (r.body as { sigs: string[] }).sigs);
    expect(vouchers.every((v) => verifyVoucher(key, v))).toBe(true);
    expect((await issue(d, code.replace(/-/g, ""), blinded)).body).toEqual(r.body);
  });

  it("refuses another count, a second claim, an unknown code and a cancelled one", async () => {
    const d = deps();
    const code = await make(d);
    expect((await issue(d, code, batchRequests(key, seed, 4).blinded)).body).toMatchObject({ code: "wrong-count", units: 3 });
    await issue(d, code, batchRequests(key, seed, 3).blinded);
    expect((await issue(d, code, batchRequests(key, new Uint8Array(32).fill(8), 3).blinded)).body).toMatchObject({ code: "payment-used" });
    expect((await issue(d, "FLAG-AAAAA-AAAAA-AAAAA-AAAAA", batchRequests(key, seed, 3).blinded)).body).toMatchObject({ code: "payment-invalid" });
    const other = await make(d);
    expect((await handleCashCodeVoid(d, { code: other })).status).toBe(200);
    expect((await handleCashCodeLookup(d, { v: 1, code: other })).body).toMatchObject({ code: "payment-refunded" });
    expect((await issue(d, other, batchRequests(key, seed, 3).blinded)).body).toMatchObject({ code: "payment-refunded" });
  });

  it("a normalised code is a batch key's session", () => {
    const b = { kind: "flagship-voucher-batch", v: 1, k: key.keyId, units: 3, seed: "00".repeat(32), session: `cash_FLAG${"A".repeat(20)}` };
    expect(parseVoucherBatchKey(b)).not.toBeNull();
    expect(parseVoucherBatchKey({ ...b, session: "cash_nope" })).toBeNull();
  });
});

describe("helpdesk text credits", () => {
  const ORG = "ab".repeat(16);

  it("are used one at a time and never past what was bought", async () => {
    const db = createSqliteD1(undefined, () => false);
    db.raw.exec("CREATE TABLE meter_counters (account TEXT, resource TEXT, period TEXT, amount INTEGER, updated_at INTEGER, PRIMARY KEY (account, resource, period))");
    const counters = new D1PrepaidCounterStorage(db);
    expect(await takeOrgText(counters, ORG, 1)).toBe(false);
    const k = orgTextsKey(ORG);
    db.raw.prepare("INSERT INTO meter_counters VALUES (?, ?, ?, 2, 0)").run(k.account, k.bought, k.period);
    const got = await Promise.all([1, 2, 3].map(() => takeOrgText(counters, ORG, 1)));
    expect(got.filter(Boolean)).toHaveLength(2);
    await giveBackOrgText(counters, ORG, 1);
    expect(await takeOrgText(counters, ORG, 1)).toBe(true);
    expect(await takeOrgText(counters, ORG, 1)).toBe(false);
  });

  it("counts what is left from the meter's counters", async () => {
    const meter = new InMemoryMeterStore();
    const k = orgTextsKey(ORG);
    await meter.add(k.account, k.bought, k.period, 10, 1);
    await meter.add(k.account, k.used, k.period, 4, 1);
    expect(await orgTextsLeft(meter, ORG)).toBe(6);
  });

  it("are not sold until the price is configured", () => {
    expect([undefined, "", "0", "-3", "abc"].map(textsPerVoucherFromEnv)).toEqual([0, 0, 0, 0, 0]);
    expect(textsPerVoucherFromEnv("20")).toBe(20);
  });
});
