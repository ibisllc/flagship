/**
 * Shared verdicts for the access journal's pure rules (entry shape, key, supersession, hash, digest): this file holds the
 * inputs, writes `test-vectors/access-journal.json` with the TypeScript verdicts when UPDATE_ACCESS_VECTORS=1, and otherwise
 * checks the file; rust/crates/flagship-core/tests/access_journal_vectors.rs must give the same verdicts.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AccessJournal, entryHash, entryKey, parseEntry, type AccessEntry } from "../src/accessJournal.js";

const FILE = new URL("../test-vectors/access-journal.json", import.meta.url);
const S = "a".repeat(128);
const S2 = "b".repeat(128);
const AID = "C".repeat(64);

const join_ = (inviteId: unknown, visitorAID: string, redeemedAt: number) => ({
  kind: "join",
  create: inviteId === undefined ? { x: 1 } : { inviteId },
  createSig: S,
  redeem: { secretHash: "h", visitorAID, redeemedAt, aidSig: S },
});
const accept = (inviteId: string, contactAID: string, acceptedAt: number) => ({
  kind: "accept",
  create: { inviteId },
  createSig: S,
  accept: { inviteId, serviceRef: "svc", contactAID, acceptedAt },
  acceptSig: S,
});
const withdraw = (inviteId: string, issuedAt: number) => ({ kind: "withdraw", revoke: { inviteId, issuedAt }, signature: S });
const share = (shareId: string, issuedAt: number, end?: unknown) => ({ kind: "share", grant: { shareId, issuedAt, level: "manage" }, signature: S, ...(end === undefined ? {} : { end }) });

const PARSE: Array<{ name: string; entry: unknown }> = [
  { name: "a join keys on the invite and the lower-cased visitor", entry: join_("inv1", AID, 100) },
  { name: "a join without an invite id keys on 'undefined'", entry: join_(undefined, AID, 100) },
  { name: "a join with no redeem is refused", entry: { kind: "join", create: {}, createSig: S } },
  { name: "an accept shares the join key space", entry: accept("inv1", AID, 100) },
  { name: "a withdraw", entry: withdraw("inv1", 9) },
  { name: "a share", entry: share("sh1", 3) },
  { name: "a share ended by a revoke", entry: share("sh1", 3, { kind: "revoke", revoke: { shareId: "sh1" }, signature: S }) },
  { name: "a share ended by a leave", entry: share("sh1", 3, { kind: "leave", leave: { shareId: "sh1" }, signature: S }) },
  { name: "a share with a null end is refused", entry: { ...share("sh1", 3), end: null } },
  { name: "a share end of another kind is refused", entry: share("sh1", 3, { kind: "explode", revoke: {}, signature: S }) },
  { name: "an unknown kind is refused", entry: { kind: "teleport" } },
  { name: "a string is refused", entry: "rank" },
  { name: "an array is refused", entry: [] },
  { name: "null is refused", entry: null },
];

const ADD: Array<{ name: string; entries: unknown[] }> = [
  { name: "a join already held is kept as it is, a lower-case duplicate too", entries: [join_("inv1", AID, 100), join_("inv1", AID.toLowerCase(), 50), join_("inv1", AID, 200)] },
  { name: "a withdraw already held is kept", entries: [withdraw("inv1", 9), withdraw("inv1", 3), withdraw("inv1", 12)] },
  { name: "a share's end is final", entries: [share("sh1", 3), share("sh1", 5), share("sh1", 4, { kind: "revoke", revoke: { shareId: "sh1" }, signature: S }), share("sh1", 9), share("sh1", 10, { kind: "leave", leave: { shareId: "sh1" }, signature: S2 })] },
];

const HASH: Array<{ name: string; entry: unknown }> = [
  { name: "nested values", entry: share("sh1", 3, { kind: "revoke", revoke: { shareId: "sh1", note: "q\"uote \\ and\nnewline" }, signature: S }) },
  { name: "a join", entry: join_("inv1", AID, 100) },
];

function verdicts() {
  return {
    about: "Shared verdicts for packages/server-daemon/src/accessJournal.ts: written by tests/accessJournalVectors.test.ts (UPDATE_ACCESS_VECTORS=1), read by rust/crates/flagship-core/tests/access_journal_vectors.rs.",
    parse: PARSE.map((c) => {
      const e = parseEntry(c.entry);
      return { ...c, expect: e ? { key: entryKey(e) } : null };
    }),
    hash: HASH.map((c) => ({ ...c, expect: entryHash(parseEntry(c.entry)!) })),
  };
}

async function addVerdicts() {
  const out: Array<{ name: string; entries: unknown[]; expect: { results: boolean[]; keys: string[]; digest: string } }> = [];
  for (const c of ADD) {
    const dir = mkdtempSync(join(tmpdir(), "accjv-"));
    const j = new AccessJournal(join(dir, "j.json"));
    const results: boolean[] = [];
    for (const raw of c.entries) {
      const e = parseEntry(raw) as AccessEntry;
      results.push(await j.add("svc", e));
    }
    out.push({ name: c.name, entries: c.entries, expect: { results, keys: [...j.keys("svc")].sort(), digest: j.digest("svc") } });
  }
  return out;
}

describe("access journal vectors (shared with flagship-core)", () => {
  it("reports a failed write and lets the same entry retry", async () => {
    const dir = mkdtempSync(join(tmpdir(), "accjv-write-"));
    const path = join(dir, "journal.json");
    const journal = new AccessJournal(path);
    const entry = parseEntry(join_("ab".repeat(16), AID, 10))!;
    try {
      mkdirSync(path);
      await expect(journal.add("svc", entry)).rejects.toThrow();
      expect(journal.entries("svc")).toEqual([]);
      rmSync(path, { recursive: true });
      await expect(journal.add("svc", entry)).resolves.toBe(true);
      const reopened = new AccessJournal(path);
      await reopened.load();
      expect(reopened.entries("svc")).toEqual([entry]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the file holds the TypeScript verdicts", async () => {
    const v = verdicts();
    const doc = { about: v.about, parse: v.parse, add: await addVerdicts(), hash: v.hash };
    if (process.env.UPDATE_ACCESS_VECTORS === "1") writeFileSync(FILE, `${JSON.stringify(doc, null, 2)}\n`);
    expect(JSON.parse(readFileSync(FILE, "utf8"))).toEqual(JSON.parse(JSON.stringify(doc)));
  });
});
