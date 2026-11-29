import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { deriveIRK } from "@flagship/protocol";
import { buildMemberRolesHttp } from "../src/memberRoles.js";
import { RenamedMembers } from "../src/renamedMembers.js";
import { ServiceAccessStore } from "../src/serviceAccess.js";
import type { HttpRequest } from "../src/runtime.js";

// App members after a rename (docs/naming-recovery-and-name-change.md §5): the box notes who an app held when it
// applied the rename, and the member list marks them "link changed" so the apps offer a new invite.
const SERVICE = "alice-notes";
const BEFORE = "b1".repeat(32);
const AFTER = "a2".repeat(32);
const ownerIrk = deriveIRK({ seed: new Uint8Array(32).fill(0x2a) });
const get: HttpRequest = { method: "GET", path: `/api/screens/services/${SERVICE}/members`, headers: {}, body: Buffer.alloc(0) };

describe("members who joined before a rename", () => {
  it("are marked link changed; members who join again (new ids) are not; the note survives a restart", async () => {
    const dir = mkdtempSync(join(tmpdir(), "renamed-members-"));
    const store = new ServiceAccessStore(join(dir, "service-access.json"), { ownerAidHex: "0a".repeat(32) });
    await store.load();
    await store.addAllowed(SERVICE, BEFORE);
    const notes = new RenamedMembers(join(dir, "renamed-members.json"));
    await notes.load();
    await notes.note(5, "home.alice.flagship.services", "home.alice-home.flagship.services", store.allowLists());
    await store.addAllowed(SERVICE, AFTER);

    const again = new RenamedMembers(join(dir, "renamed-members.json"));
    await again.load();
    expect(again.lastRename()).toEqual({ at: 5, from: "home.alice.flagship.services", to: "home.alice-home.flagship.services" });
    const handle = buildMemberRolesHttp({
      serverDomain: "home.alice-home.flagship.services",
      ownerIrkPub: ownerIrk.publicKey,
      username: "alice-home",
      store,
      app: (id) => (id === SERVICE ? { manifest: { access: { enabled: true as const } } } : null),
      linkChanged: (id, aid) => again.linkChanged(id, aid),
    });
    const list = JSON.parse(String((await handle(get.path, "GET", get))!.body));
    const byAid = Object.fromEntries(list.members.map((m: { aid: string; linkChanged?: boolean }) => [m.aid, m.linkChanged ?? false]));
    expect(byAid).toEqual({ [BEFORE]: true, [AFTER]: false });
  });

  it("an unreadable note marks nobody", async () => {
    const dir = mkdtempSync(join(tmpdir(), "renamed-members-"));
    const { writeFileSync } = await import("node:fs");
    writeFileSync(join(dir, "renamed-members.json"), "{not json");
    const notes = new RenamedMembers(join(dir, "renamed-members.json"));
    await notes.load();
    expect(notes.linkChanged(SERVICE, BEFORE)).toBe(false);
  });
});
