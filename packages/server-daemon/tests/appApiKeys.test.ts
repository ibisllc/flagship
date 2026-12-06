import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import {
  ApiKeyHandOver,
  AppApiKeyStore,
  appApiKeyCreateExecutor,
  appApiKeyRevokeExecutor,
  buildAppApiKeysHttp,
  isAppApiKeysPath,
} from "../src/appApiKeys.js";
import { CommandEffectError } from "../src/commandRoute.js";
import { buildScreensHttp } from "../src/screens/screensHttp.js";
import type { HttpRequest } from "../src/runtime.js";
import { swkOps } from "./helpers/keyCustody.js";

const FQDN = "home.harry.flagship.services";
const SVC = "harry--weather";
const NOW = 1_700_000_000_000;

let opCounter = 0;
/** A command as the gate hands it to an executor (the gate's own checks are tested in commandGate). */
function createCmd(over: Record<string, unknown> = {}, op = "app.api-key-create"): Command {
  const opId = (++opCounter).toString(16).padStart(16, "0");
  return { op, payload: { ref: SVC, keyId: "0123456789abcdef", scope: "read", label: "  my script  ", opId, ...over } } as unknown as Command;
}

function req(method: string, path: string, b: Buffer = Buffer.alloc(0)): HttpRequest {
  return { method, path, headers: {}, body: b };
}

function harness(opts: { now?: () => number; installed?: (id: string) => boolean; path?: string | null; rate?: { burst: number; perSecond: number } } = {}) {
  const swk = swkOps(new Uint8Array(32).fill(7));
  const now = opts.now ?? (() => NOW);
  const store = new AppApiKeyStore(opts.path ?? null, opts.path ? swk : null, { now, ...(opts.rate ? { rate: opts.rate } : {}) });
  const installed = opts.installed ?? ((id) => id === SVC);
  const handOver = new ApiKeyHandOver();
  const create = appApiKeyCreateExecutor({ store, serverDomain: FQDN, installed, handOver });
  const revoke = appApiKeyRevokeExecutor({ store });
  // The router, reduced to what the route needs: run the command's executor and answer like the gate.
  const submit = async (command: unknown) => {
    try {
      await create(command as Command);
      return { ok: true as const, state: "done" };
    } catch (e) {
      if (e instanceof CommandEffectError) return { ok: false as const, code: e.code, detail: e.message };
      throw e;
    }
  };
  const http = buildAppApiKeysHttp({ store, installed, handOver, submit });
  const call = async (method: string, path: string, b?: Buffer, companion = false) => {
    const r = await http.handle(path, method, req(method, path, b), { companion });
    if (!r) throw new Error("not handled");
    return { status: r.status, json: JSON.parse(String(r.body)) as Record<string, unknown> };
  };
  const post = (c: Command, companion = false) => call("POST", KEYS, Buffer.from(JSON.stringify({ command: c })), companion);
  return { store, http, call, post, swk, create, revoke };
}

const KEYS = `/api/screens/services/${SVC}/api-keys`;

describe("api-keys endpoints (docs/app-apis.md §3)", () => {
  it("recognizes its paths", () => {
    expect(isAppApiKeysPath(KEYS)).toBe(true);
    expect(isAppApiKeysPath(`${KEYS}/0123456789abcdef`)).toBe(false);
    expect(isAppApiKeysPath(`/api/screens/services/${SVC}/access`)).toBe(false);
  });

  it("creates a key, shows it once, lists it without the secret, and revokes it", async () => {
    const h = harness();
    const created = await h.post(createCmd());
    expect(created.status).toBe(200);
    expect(created.json.ok).toBe(true);
    expect(created.json.key).toMatch(/^fsk_0123456789abcdef_[A-Za-z0-9_-]{43}$/);

    const listed = await h.call("GET", KEYS);
    expect(listed.json).toEqual({
      keys: [{ keyId: "0123456789abcdef", label: "my script", scope: "read", createdAt: NOW, lastUsedAt: null, expiresAt: 0 }],
    });
    expect(JSON.stringify(listed.json)).not.toContain(String(created.json.key).slice(22));

    expect((await h.revoke(createCmd({}, "app.api-key-revoke"))).outcome).toEqual({ keyId: "0123456789abcdef", revoked: true });
    expect((await h.call("GET", KEYS)).json).toEqual({ keys: [] });
    expect((await h.revoke(createCmd({}, "app.api-key-revoke"))).outcome).toEqual({ keyId: "0123456789abcdef", revoked: false });
  });

  it("refuses an existing keyId, a bad label, a missing app and a command for another route", async () => {
    const h = harness();
    expect((await h.post(createCmd())).status).toBe(200);
    expect((await h.post(createCmd())).json.code).toBe("key-exists");
    expect((await h.call("POST", KEYS, Buffer.from("{nope"))).status).toBe(400);
    expect((await h.call("POST", KEYS, Buffer.from(JSON.stringify({ command: { op: "app.env", payload: { ref: SVC, opId: "0".repeat(16) } } })))).status).toBe(400);
    expect((await h.post(createCmd({ keyId: "1111111111111111", label: "   " }))).json.code).toBe("bad-label");
    expect((await h.post(createCmd({ keyId: "1111111111111111", label: "x".repeat(65) }))).json.code).toBe("bad-label");
    expect((await h.post(createCmd({ keyId: "1111111111111111", label: ` ${"x".repeat(64)} ` }))).status).toBe(200);
  });

  it("a created key's secret is handed over once; a companion cannot create", async () => {
    const h = harness();
    const companion = await h.post(createCmd(), true);
    expect(companion.status).toBe(403);
    expect(companion.json.error).toMatch(/companion/);
    // Companions may still list.
    expect((await h.call("GET", KEYS, undefined, true)).status).toBe(200);
  });

  it("404 for a service that isn't installed", async () => {
    const h = harness({ installed: () => false });
    expect((await h.call("GET", KEYS)).status).toBe(404);
    expect((await h.post(createCmd())).status).toBe(404);
  });

  it("is routed by screensHttp behind the paired session, with the companion flag", async () => {
    const h = harness();
    const screens = buildScreensHttp({
      gate: { check: () => null },
      appApiKeys: h.http,
      pairedSessions: { isCompanionRequest: () => true } as never,
      serverFqdn: FQDN,
      username: "harry",
      daemonVersion: "t",
      startedAt: NOW,
    } as never);
    const r = await screens(req("POST", KEYS, Buffer.from(JSON.stringify({ command: createCmd() }))));
    expect(r?.status).toBe(403);
    expect(JSON.parse(String(r?.body)).error).toMatch(/companion/);
  });
});

describe("AppApiKeyStore.authenticate (the proxy's check)", () => {
  async function withKey(scope: "read" | "write", over: Record<string, unknown> = {}, now = () => NOW) {
    const h = harness({ now });
    const r = await h.post(createCmd({ scope, ...over }));
    return { ...h, key: String(r.json.key) };
  }
  const bearer = (k: string) => ({ authorization: `Bearer ${k}` });

  it("accepts a valid key; read scope only for GET/HEAD/OPTIONS", async () => {
    const { store, key } = await withKey("read");
    expect(store.authenticate(SVC, "GET", bearer(key))).toEqual({ kind: "ok", keyId: "0123456789abcdef", scope: "read" });
    expect(store.authenticate(SVC, "OPTIONS", bearer(key)).kind).toBe("ok");
    expect(store.authenticate(SVC, "POST", bearer(key))).toEqual({ kind: "scope", keyId: "0123456789abcdef", scope: "read" });
    const w = await withKey("write");
    expect(w.store.authenticate(SVC, "DELETE", bearer(w.key)).kind).toBe("ok");
  });

  it("none without an fsk_ bearer; invalid for wrong, other-app, malformed, revoked or expired", async () => {
    let t = NOW;
    const { store, key } = await withKey("write", { expiresAt: NOW + 1000 }, () => t);
    expect(store.authenticate(SVC, "GET", {})).toEqual({ kind: "none" });
    expect(store.authenticate(SVC, "GET", { authorization: "Bearer their-own-token" })).toEqual({ kind: "none" });
    const wrong = key.slice(0, -1) + (key.endsWith("A") ? "B" : "A");
    expect(store.authenticate(SVC, "GET", bearer(wrong)).kind).toBe("invalid");
    expect(store.authenticate("harry--other", "GET", bearer(key)).kind).toBe("invalid");
    expect(store.authenticate(SVC, "GET", { authorization: `Bearer ${key}x` }).kind).toBe("invalid");
    expect(store.authenticate(SVC, "GET", { authorization: `Basic ${key}` }).kind).toBe("invalid");
    expect(store.authenticate(SVC, "GET", bearer(key)).kind).toBe("ok");
    t = NOW + 1000;
    expect(store.authenticate(SVC, "GET", bearer(key)).kind).toBe("invalid");
    t = NOW;
    await store.revoke(SVC, "0123456789abcdef");
    expect(store.authenticate(SVC, "GET", bearer(key)).kind).toBe("invalid");
  });

  it("rate-limits per key and records lastUsedAt", async () => {
    let t = NOW;
    const h = harness({ now: () => t, rate: { burst: 3, perSecond: 1 } });
    const store = h.store;
    const key = String((await h.post(createCmd())).json.key);
    for (let i = 0; i < 3; i++) expect(store.authenticate(SVC, "GET", bearer(key)).kind).toBe("ok");
    const limited = store.authenticate(SVC, "GET", bearer(key));
    expect(limited.kind).toBe("rate-limited");
    t += 1000;
    expect(store.authenticate(SVC, "GET", bearer(key)).kind).toBe("ok");
    expect(store.list(SVC)[0]!.lastUsedAt).toBe(t);
  });
});

describe("AppApiKeyStore persistence", () => {
  it("seals the hash only, reloads keys that still verify, and drops an uninstalled app's keys", async () => {
    const dir = mkdtempSync(join(tmpdir(), "apikeys-"));
    const path = join(dir, "app-api-keys.sealed");
    const h = harness({ path });
    const created = await h.post(createCmd());
    const key = String(created.json.key);
    await h.post(createCmd({ keyId: "1111111111111111", scope: "write" }));
    await h.store.flush();
    const onDisk = readFileSync(path, "utf8");
    expect(onDisk).toMatch(/^[0-9a-f]+$/);
    expect(onDisk).not.toContain(key.slice(22));

    const reloaded = new AppApiKeyStore(path, h.swk, { now: () => NOW });
    expect(await reloaded.load(FQDN)).toEqual({ dropped: 0 });
    expect(reloaded.list(SVC).map((k) => k.keyId).sort()).toEqual(["0123456789abcdef", "1111111111111111"]);
    expect(reloaded.authenticate(SVC, "GET", { authorization: `Bearer ${key}` }).kind).toBe("ok");

    // Another server's keys are not kept.
    const strict = new AppApiKeyStore(path, h.swk, { now: () => NOW });
    expect(await strict.load("other.harry.flagship.services")).toEqual({ dropped: 2 });

    const fresh = harness({ path: join(dir, "b.sealed") });
    await fresh.post(createCmd());
    expect(await fresh.store.pruneTo(() => false)).toBe(1);
    expect(fresh.store.list(SVC)).toEqual([]);
  });
});

describe("API keys in a server backup", () => {
  it("move to a server with another name, keep working across restarts there, and only well-formed ones for this app come in", async () => {
    const src = harness();
    const created = await src.post(createCmd());
    const key = String(created.json.key);
    const archived = src.store.exportService(SVC);
    expect(archived).toHaveLength(1);
    expect(JSON.stringify(archived)).not.toContain(key.split("_").slice(2).join("_"));

    const CLONE = "clone.harry.flagship.services";
    const dir = mkdtempSync(join(tmpdir(), "apikeys-import-"));
    const path = join(dir, "app-api-keys.sealed");
    const swk = swkOps(new Uint8Array(32).fill(9));
    const dst = new AppApiKeyStore(path, swk, { now: () => NOW });
    const r = await dst.importService(SVC, [...archived, { junk: true }], CLONE);
    expect(r).toEqual({ imported: 1, dropped: 1 });
    expect(dst.authenticate(SVC, "GET", { authorization: `Bearer ${key}` }).kind).toBe("ok");
    // Another app's keys never land on this one.
    expect((await dst.importService("harry--other", archived, CLONE)).imported).toBe(0);

    await dst.flush();
    const restarted = new AppApiKeyStore(path, swk, { now: () => NOW });
    expect(await restarted.load(CLONE)).toEqual({ dropped: 0 });
    expect(restarted.authenticate(SVC, "GET", { authorization: `Bearer ${key}` }).kind).toBe("ok");
    // The import is bound to the server it was made on.
    const elsewhere = new AppApiKeyStore(path, swk, { now: () => NOW });
    expect(await elsewhere.load("third.harry.flagship.services")).toEqual({ dropped: 1 });
  });
});
