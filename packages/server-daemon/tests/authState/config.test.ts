/** The recipe's auth-state pin in the box's config (config.ts; pq-suites §28.5). */
import { describe, expect, it } from "vitest";
import { parseConfig } from "../../src/config.js";

const base = { serverId: "s", userId: "alice", bakPublicKey: "11".repeat(32), irkPublicKey: "22".repeat(32) };
const pin = { accountId: "ab".repeat(16), authGenesisHash: "cd".repeat(32) };

describe("config: auth-state pin", () => {
  it("reads the account, the genesis and the recipe's head", () => {
    expect(parseConfig({ ...base, ...pin, authHeadVersion: 3, authHeadHash: "ef".repeat(32) }).authState).toEqual({
      accountId: pin.accountId,
      genesisHash: pin.authGenesisHash,
      headVersion: 3,
      headHash: "ef".repeat(32),
    });
    expect(parseConfig({ ...base, ...pin }).authState).toEqual({ accountId: pin.accountId, genesisHash: pin.authGenesisHash });
  });

  it("drops a malformed pin, or a head with only one of its two fields, without failing the load", () => {
    expect(parseConfig({ ...base, accountId: "AB".repeat(16), authGenesisHash: pin.authGenesisHash }).authState).toBeUndefined();
    expect(parseConfig({ ...base, ...pin, authHeadVersion: 3 }).authState).toBeUndefined();
    expect(parseConfig({ ...base, ...pin, authHeadVersion: 0, authHeadHash: "ef".repeat(32) }).authState).toBeUndefined();
    expect(parseConfig(base).authState).toBeUndefined();
  });
});
