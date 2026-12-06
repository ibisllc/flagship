/**
 * The owner-assignable front page (Q01 P30): GET and the apex redirect stay on the HTTP route; setting it is the
 * `server.front-page` command, whose effect `frontPageExecutor` is tested here (the gate that verifies the signature
 * and runs it once is the box command gate's own suite).
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import { buildFrontPageHttp, frontPageExecutor, FrontPageStore } from "../src/frontPage.js";
import type { HttpRequest } from "../src/runtime.js";

const FQDN = "home.alice.flagship.services";
const cmd = (label: string): Command => ({ v: 1, op: "server.front-page", payload: { label, opId: "a".repeat(32) } }) as unknown as Command;

async function rig(installed: string[] = ["notes"]) {
  const store = new FrontPageStore(join(mkdtempSync(join(tmpdir(), "front-")), "front-page.json"));
  await store.load();
  const resolveLabel = (l: string) => installed.includes(l);
  const run = frontPageExecutor({ store, resolveLabel });
  const http = buildFrontPageHttp({ serverId: FQDN, store, resolveLabel });
  const req = (method: string, path: string, host = FQDN) => ({ method, path, headers: { host }, body: Buffer.alloc(0) }) as unknown as HttpRequest;
  return { store, run, http, req };
}

describe("front page", () => {
  it("a command assigns an installed app and the apex redirects to it", async () => {
    const t = await rig();
    await t.run(cmd("notes"));
    expect(t.store.get()).toBe("notes");
    const r = await t.http(t.req("GET", "/"));
    expect(r?.status).toBe(302);
    expect(r?.headers.location).toBe(`https://notes.${FQDN}/`);
    expect(r?.headers["cache-control"]).toBe("no-store");
  });

  it("an empty label clears it, and an unknown or malformed label is refused", async () => {
    const t = await rig();
    await t.run(cmd("notes"));
    await t.run(cmd(""));
    expect(t.store.get()).toBeNull();
    await expect(t.run(cmd("nothing"))).rejects.toMatchObject({ code: "unknown-label" });
    await expect(t.run(cmd("Bad_Label"))).rejects.toMatchObject({ code: "bad-label" });
    expect(t.store.get()).toBeNull();
  });

  it("GET /api/front-page reports it; the old signed POST is gone (405)", async () => {
    const t = await rig();
    await t.run(cmd("notes"));
    const g = await t.http(t.req("GET", "/api/front-page"));
    expect(JSON.parse(g!.body as string)).toEqual({ label: "notes", active: true });
    expect((await t.http(t.req("POST", "/api/front-page")))?.status).toBe(405);
  });

  it("only the apex host redirects, and an uninstalled label falls back to the default page", async () => {
    const t = await rig();
    await t.run(cmd("notes"));
    expect(await t.http(t.req("GET", "/", "192.168.1.5"))).toBeNull();
    const t2 = await rig([]);
    t2.store.set("gone");
    expect(await t2.http(t2.req("GET", "/"))).toBeNull();
  });
});
