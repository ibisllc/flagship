// "My account was renamed" (lib/accountRenamed.js): a browser whose account another device renamed asks `.com` with
// its device key for the old name, then carries its copy of the account to the new name, instead of showing "This
// account was removed".
import { describe, expect, it } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const LIB = resolve(__dirname, "../public/webapp/lib");
const imp = (f: string) => import(pathToFileURL(resolve(LIB, f)).href);
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const DEVICE = "0123456789abcdef0123456789abcdef";

function io(answer: () => Response | Promise<Response>) {
  const calls: Array<{ url: string; headers: Record<string, string> }> = [];
  const log: string[] = [];
  return {
    calls,
    log,
    umk: new Uint8Array(32).fill(1),
    apex: "https://flagshipserver.com",
    fetch: async (url: string, init: { headers: Record<string, string> }) => {
      calls.push({ url, headers: init.headers });
      return answer();
    },
    deviceHeaders: async (accountId: string, method: string, path: string) => ({ "x-signed-for": `${method} ${accountId} ${path}` }),
    deriveAccountDeviceSeed: async (_u: Uint8Array, accountId: string) => {
      log.push(`derive ${accountId}`);
      return new Uint8Array(32).fill(7);
    },
    persistAccountDeviceSeed: async (_u: Uint8Array, accountId: string, _d: string, seed: Uint8Array) => {
      log.push(`keep ${accountId} ${seed[0]}`);
    },
    moveLocalAccount: async (a: string, b: string) => {
      log.push(`move ${a} ${b}`);
    },
    mintReadToken: async (n: string) => {
      log.push(`token ${n}`);
    },
  };
}

describe("the account's servers under their new names", () => {
  it("carries the pins to <server>.<new> and keeps a pin the new name already had", async () => {
    const mem = new Map<string, string>();
    (globalThis as any).localStorage = { getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => void mem.set(k, v), removeItem: (k: string) => void mem.delete(k) };
    try {
      const pins = await imp("serverPins.js");
      const m = await imp("accountRenamed.js");
      pins.pinServerKey("home.brave-otter.flagship.services", "aa".repeat(32));
      pins.pinServerKey("home.bob.flagship.services", "bb".repeat(32));
      pins.pinServerKey("cabin.brave-otter.flagship.services", "cc".repeat(32));
      pins.pinServerKey("cabin.alice.flagship.services", "dd".repeat(32));
      const w = { ...io(() => json({})), carryServerPins: pins.carryServerPins };
      await m.adoptRenamedAccount({ oldName: "brave-otter", newName: "alice", deviceId: DEVICE }, w);
      expect(pins.pinnedStk("home.alice.flagship.services")).toBe("aa".repeat(32));
      expect(pins.pinnedStk("home.brave-otter.flagship.services")).toBe("aa".repeat(32));
      expect(pins.pinnedStk("cabin.alice.flagship.services")).toBe("dd".repeat(32));
      expect(pins.pinnedStk("home.alice.flagship.services".replace("home", "bob"))).toBeNull();
    } finally {
      delete (globalThis as any).localStorage;
    }
  });
});

describe("my account was renamed", () => {
  it("asks with the device key for the old name and adopts the new one", async () => {
    const m = await imp("accountRenamed.js");
    const w = io(() => json({ renamed: true, oldUsername: "brave-otter", username: "alice", names: ["brave-otter", "alice"] }));
    expect(await m.followRenamedAccount({ oldName: "Brave-Otter", deviceId: DEVICE }, w)).toBe(true);
    expect(w.calls[0]!.url).toBe("https://flagshipserver.com/api/accounts/brave-otter/renamed");
    expect(w.calls[0]!.headers).toEqual({ "x-signed-for": "GET brave-otter /api/accounts/brave-otter/renamed" });
    // The key .com knows was made under the old name: kept under the new one before anything moves.
    expect(w.log).toEqual(["derive brave-otter", "keep alice 7", "move brave-otter alice", "token alice"]);
  });

  it("a deleted account (or someone else's) stays gone, and nothing moves", async () => {
    const m = await imp("accountRenamed.js");
    for (const answer of [
      () => json({ error: "account-not-found", code: "account-not-found" }, 404),
      () => json({ renamed: true, username: "brave-otter" }),
      () => json({ renamed: true, username: "Not A Name!" }),
      () => {
        throw new Error("offline");
      },
    ]) {
      const w = io(answer);
      expect(await m.followRenamedAccount({ oldName: "brave-otter", deviceId: DEVICE }, w)).toBe(false);
      expect(w.log).toEqual([]);
    }
  });

  it("a locked browser can't ask (no account key to sign with)", async () => {
    const m = await imp("accountRenamed.js");
    const w = { ...io(() => json({ renamed: true, username: "alice" })), umk: null };
    expect(await m.followRenamedAccount({ oldName: "brave-otter", deviceId: DEVICE }, w)).toBe(false);
    expect(w.calls).toEqual([]);
  });

  it("the question is never answered locally as gone", async () => {
    const g = await imp("accountGone.js");
    g._resetAccountGoneForTests();
    g.setOwnAccountNames(() => ["brave-otter"]);
    g.markAccountGone("brave-otter");
    expect(g.answerIfAccountGone("https://flagshipserver.com/api/accounts/brave-otter/renamed")).toBeNull();
    expect(g.answerIfAccountGone("https://flagshipserver.com/api/users/brave-otter/pods")).not.toBeNull();
  });

  it("signs the rename orders of packages/protocol/test-vectors/name-change", async () => {
    const { canonicalNameChangeBytes } = await imp("nameChange.js");
    const { readFileSync } = await import("node:fs");
    const v = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/name-change/vectors.json"), "utf8"));
    for (const c of v.nameChanges) expect(new TextDecoder().decode(canonicalNameChangeBytes(c.request))).toBe(c.canonical);
  });
});
