import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { CredentialFirstSeen, FIRST_SEEN_FILE } from "../src/rescue/firstSeen.js";

const A = "a".repeat(64);
const B = "b".repeat(64);
const head = (...ids: string[]) => ({ body: { credentials: ids.map((id) => ({ id })) } });

let dir = "";
afterEach(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
  dir = "";
});

describe("the box's first sight of a credential (rescue cooling)", () => {
  it("stamps a credential once, keeps it across a restart and forgets one the head drops", async () => {
    dir = await mkdtemp(join(tmpdir(), "first-seen-"));
    let t = 1000;
    const book = new CredentialFirstSeen({ dataDir: dir, now: () => t });
    await book.load();
    await book.observe(head(A));
    t = 5000;
    await book.observe(head(A, B));
    expect(book.firstSeenAt(A)).toBe(1000);
    expect(book.firstSeenAt(B)).toBe(5000);
    const again = new CredentialFirstSeen({ dataDir: dir, now: () => 9000 });
    await again.load();
    expect(again.firstSeenAt(A)).toBe(1000);
    await again.observe(head(B));
    expect(again.firstSeenAt(A)).toBeNull();
    // A credential removed and added back starts its cooling again.
    await again.observe(head(A, B));
    expect(again.firstSeenAt(A)).toBe(9000);
  });

  it("sets a damaged file aside and counts every credential as first seen now", async () => {
    dir = await mkdtemp(join(tmpdir(), "first-seen-"));
    await writeFile(join(dir, FIRST_SEEN_FILE), "{not json");
    const book = new CredentialFirstSeen({ dataDir: dir, now: () => 7000, log: () => {} });
    await book.load();
    expect(book.firstSeenAt(A)).toBeNull();
    await book.observe(head(A));
    expect(book.firstSeenAt(A)).toBe(7000);
  });
});
