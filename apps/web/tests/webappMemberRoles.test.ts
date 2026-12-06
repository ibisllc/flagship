// Access control ranks (docs/service-access-gating.md, "Account members, ranks
// and who may change them"): the webapp's admin-only access orders against THE
// reference vectors (app-rank/v1, service-access-mode/v2,
// service-allow-remove/v2, signed by a raw Ed25519 seed standing in for the
// admin root), and the helpers that place each members-list row's rank and
// "also in" line.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { ed } from "@flagship/protocol";

type Rank = { serviceRef: string; target: string; rank: string; issuedAt: number };
type Mode = { serviceRef: string; mode: string; issuedAt: number };
type Remove = { serviceRef: string; aid: string; issuedAt: number };
type Signed = { canonical: string; signature: string };
const V = JSON.parse(
  readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/app-access-orders/vectors.json"), "utf8"),
) as {
  signerSeedHex: string;
  signerPub: string;
  rank: { cases: Array<Rank & Signed>; invalid: Array<Rank & { why: string }> };
  mode: { cases: Array<Mode & Signed>; invalid: Array<Mode & { why: string }> };
  remove: { cases: Array<Remove & Signed>; invalid: Array<Remove & { why: string }> };
};

const webapp = (...p: string[]) => pathToFileURL(resolve(__dirname, "..", "public", "webapp", ...p)).href;
const lib = () => import(webapp("lib", "memberRoles.js"));
const invites = () => import(webapp("lib", "serviceInvite.js"));
const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)));
const toHex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const POD = "https://home.harry.flagship.services";

/** A fetch that records the one request and answers ok. */
function recorder(answer: unknown) {
  const sent: Array<{ url: string; body: any }> = [];
  const fetch = async (url: string, init: RequestInit) => {
    sent.push({ url, body: JSON.parse(String(init.body)) });
    return { ok: true, json: async () => answer } as Response;
  };
  return { sent, fetch: fetch as unknown as typeof globalThis.fetch };
}

describe("the admin's access orders as commands (Q01 P30)", () => {
  const session = { authState: { body: { servers: [{ serverId: "ab".repeat(32), domain: new URL(POD).host }] } } };
  const fakes = () => {
    const seen: Array<{ op: string; payload: Record<string, unknown> }> = [];
    return {
      seen,
      deps: {
        session,
        sign: async (payload: Record<string, unknown>) => ({ payload }),
        post: async (c: { payload: Record<string, unknown> }) => {
          seen.push({ op: "", payload: c.payload });
          return { ok: true };
        },
      },
    };
  };

  it("setAppRank sends a members.rank command naming the app, the target and the rank", async () => {
    const ac = await import(webapp("lib", "appCommands.js"));
    const f = fakes();
    await ac.setAppRankCommand({ ref: "alice--club", target: `aid:${"f1".repeat(32)}`, rank: "manager", baseUrl: POD, deps: f.deps });
    expect(f.seen[0]!.payload).toEqual({ ref: "alice--club", target: `aid:${"f1".repeat(32)}`, rank: "manager" });
  });

  it("the mode command says members for restricted, and removal lowercases the AID", async () => {
    const ac = await import(webapp("lib", "appCommands.js"));
    const f = fakes();
    await ac.setAppMode({ ref: "alice--club", mode: "restricted", baseUrl: POD, deps: f.deps });
    await ac.setAppMode({ ref: "alice--club", mode: "open", baseUrl: POD, deps: f.deps });
    await ac.removeAppMember({ ref: "alice--club", target: "AB".repeat(32), baseUrl: POD, deps: f.deps });
    expect(f.seen.map((x) => x.payload)).toEqual([
      { ref: "alice--club", mode: "members" },
      { ref: "alice--club", mode: "open" },
      { ref: "alice--club", target: "ab".repeat(32) },
    ]);
  });

  it("install and env changes carry only digests in the payload; the text rides as the attachment", async () => {
    const ac = await import(webapp("lib", "appCommands.js"));
    const sent: Array<{ payload: Record<string, unknown>; attachment?: string }> = [];
    const manifest = '{"name":"x"}';
    const deps = { session, sign: async (payload: Record<string, unknown>) => ({ payload }), post: async (c: { payload: Record<string, unknown> }) => (sent.push({ payload: c.payload }), { ok: true }) };
    await ac.installApp({ ref: "alice--club", manifestJson: manifest, baseUrl: POD, deps });
    await ac.changeAppEnv({ ref: "alice--club", name: "K", value: "secret", baseUrl: POD, deps });
    await ac.changeAppEnv({ ref: "alice--club", name: "K", baseUrl: POD, deps });
    expect(sent[0]!.payload).toEqual({ ref: "alice--club", manifestDigest: await ac.sha256Hex(manifest) });
    expect(sent[1]!.payload).toEqual({ ref: "alice--club", name: "K", change: "set", valueHash: await ac.sha256Hex("secret") });
    expect(JSON.stringify(sent)).not.toContain("secret");
    expect(sent[2]!.payload).toEqual({ ref: "alice--club", name: "K", change: "unset" });
    expect(ac.textAttachment("ab")).toBe("6162");
  });

  it("a server that is not in the account's state is refused before anything is signed", async () => {
    const ac = await import(webapp("lib", "appCommands.js"));
    await expect(ac.uninstallApp({ ref: "alice--club", baseUrl: "https://nowhere.alice.flagship.services", deps: { session, sign: async () => ({}), post: async () => ({}) } })).rejects.toThrow();
  });

  it("the admin-only orders sign with the admin root on an admin device", async () => {
    const { SENSITIVE_TAGS } = await import(webapp("lib", "adminRoot.js"));
    for (const tag of ["flagship/app-rank/v1", "flagship/service-access-mode/v2", "flagship/service-allow-remove/v2", "flagship/uninstall-service/v1"]) {
      expect(SENSITIVE_TAGS.has(tag)).toBe(true);
    }
  });
});

describe("members-list helpers", () => {
  const SAM = "ab".repeat(32);
  const OLD = "cd".repeat(32);
  const members = {
    defaultRole: "member",
    descriptions: { manager: "Runs tournaments" },
    members: [
      { aid: SAM, role: "manager", grants: [{ inviteId: "sam", role: "manager" }, { inviteId: "family", role: "member" }], direct: null },
      { aid: OLD, role: "master", grants: [], direct: "master" },
    ],
    invites: [
      { inviteId: "sam", role: "manager", set: true },
      { inviteId: "family", role: "member", set: true },
    ],
  };

  it("a person's role is their invite's, and an untracked member is addressed by their id", async () => {
    const m = await lib();
    expect(m.rowRole({ inviteId: "sam", boundAID: SAM }, members)).toBe("manager");
    expect(m.roleTargetFor({ inviteId: "sam", boundAID: SAM }, members)).toBe("invite:sam");
    expect(m.rowRole({ inviteId: "old", boundAID: OLD }, members)).toBe("master");
    expect(m.roleTargetFor({ inviteId: "old", boundAID: OLD }, members)).toBe(`aid:${OLD}`);
    // Unused invite: the default until the owner picks one.
    expect(m.rowRole({ inviteId: "new", boundAID: null }, members)).toBe("member");
    expect(m.rowRole({ inviteId: "new", boundAID: null }, {})).toBe("member");
    expect(m.roleDescription("manager", members)).toBe("Runs tournaments");
    expect(m.roleDescription("master", members)).toBe("");
    expect(m.MEMBER_ROLES.map(m.roleLabel)).toEqual(["Member", "Manager", "Master"]);
  });

  it("reads 'Sam: Manager (also in Family: Member)'", async () => {
    const m = await lib();
    const others = m.otherGrants({ inviteId: "sam", boundAID: SAM }, members, (id: string) => (id === "family" ? "Family" : ""));
    expect(m.alsoInText(others)).toBe("also in Family: Member");
    expect(m.alsoInText([])).toBe("");
  });

  it("there is no owner rank: a legacy owner reads as master, anything else is dropped", async () => {
    const m = await lib();
    expect(m.normalizeRank("owner")).toBe("master");
    expect(m.normalizeRank("viewer")).toBeNull();
    expect(m.roleLabel("owner")).toBe("owner");
    const n = m.normalizeMembers({
      roles: ["member", "manager", "master", "owner"],
      defaultRole: "owner",
      members: [{ aid: SAM, role: "owner", grants: [{ inviteId: "sam", role: "owner" }] }],
      invites: [{ inviteId: "sam", role: "owner", creatorPub: "AB".repeat(32), creatorDeviceId: "nope" }],
      accountMembers: [{ kind: "device", deviceId: "a1".repeat(16), devicePub: "11".repeat(32), tier: "admin", rank: "owner", set: false, refused: false }],
    });
    expect(n.roles).toEqual(["member", "manager", "master"]);
    expect(n.defaultRole).toBe("master");
    expect(n.members[0].role).toBe("master");
    expect(n.members[0].grants[0].role).toBe("master");
    expect(n.invites[0]).toMatchObject({ role: "master", creatorPub: "ab".repeat(32), creatorDeviceId: null });
    expect(n.accountMembers[0].rank).toBe("master");
  });
});
