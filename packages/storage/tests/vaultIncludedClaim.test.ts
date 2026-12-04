// Vault's included-space claim (migration 0178): one batch a month, the same batch again is a retry, another batch is
// refused, and a row from before 0178 matches no retry. InMemory and D1 over a fully migrated node:sqlite.
import { afterAll, describe, expect, it } from "vitest";
import { D1VaultStorage, InMemoryVaultStorage, type VaultStorage } from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});
const adapters: Array<[string, () => { s: VaultStorage; db?: SqliteD1 }]> = [
  ["InMemory", () => ({ s: new InMemoryVaultStorage() })],
  [
    "D1",
    () => {
      const db = createSqliteD1();
      handles.push(db);
      return { s: new D1VaultStorage(db), db };
    },
  ],
];

describe.each(adapters)("claimIncludedIssue (%s)", (_n, make) => {
  it("first, then retry for the same batch, other for another", async () => {
    const { s } = make();
    expect(await s.claimIncludedIssue("alice", "2026-12", "aa".repeat(32), 1)).toBe("first");
    expect(await s.claimIncludedIssue("alice", "2026-12", "aa".repeat(32), 2)).toBe("retry");
    expect(await s.claimIncludedIssue("alice", "2026-12", "bb".repeat(32), 3)).toBe("other");
    expect(await s.claimIncludedIssue("alice", "2027-01", "bb".repeat(32), 4)).toBe("first");
    expect(await s.claimIncludedIssue("bob", "2026-12", "aa".repeat(32), 5)).toBe("first");
  });
  it("a month claimed before the digest existed is never a retry", async () => {
    const { s } = make();
    expect(await s.markIncludedIssued("alice", "2026-12", 1)).toBe(true);
    expect(await s.claimIncludedIssue("alice", "2026-12", "aa".repeat(32), 2)).toBe("other");
  });
});
