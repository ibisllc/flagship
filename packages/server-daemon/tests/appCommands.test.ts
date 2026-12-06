/**
 * The effects of `app.install`, `app.uninstall` and `app.env` (Q01 P30): the box command gate has verified the
 * credential and the receipt by the time an executor runs, so these tests cover what the executors themselves bind:
 * the manifest and env value ride beside the command and must be the ones whose digest was signed; an install of an app
 * already here is an update; an uninstall is idempotent; no owner key signs anything.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ed, serviceEnvValueSha256, type Command, type Keypair } from "@flagship/protocol";
import { appEnvExecutor, appInstallExecutor, appUninstallExecutor } from "../src/appCommands.js";
import { CommandEffectError } from "../src/commandRoute.js";
import { ServicePlatform } from "../src/servicePlatform.js";
import { AppRunner, type CommandRunner } from "../src/serviceRunner.js";
import { InMemoryAppEnvStore } from "../src/serviceEnvStore.js";
import { swkOps } from "./helpers/keyCustody.js";

const HOST = "alice";
const FQDN = `home.${HOST}.flagship.services`;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const hexOf = (s: string) => Buffer.from(s, "utf8").toString("hex");
const manifest = (version = "0.1.0") =>
  JSON.stringify({
    schema_version: 1,
    name: "static",
    version,
    runtime: { image: "nginx:1.27", port: 80 },
    data: {},
    network: { subdomain: "static" },
    access: { enabled: true, default_role: "viewer" },
    migration: { portable: true, verification: "standard" },
  });

function rig() {
  const priv = new Uint8Array(32).fill(7);
  const key: Keypair = { privateKey: priv, publicKey: ed.getPublicKey(priv) };
  const cmd: CommandRunner = { run: async () => {}, capture: async () => ({ stdout: "", stderr: "" }) };
  const envStore = new InMemoryAppEnvStore();
  const platform = new ServicePlatform({
    host: { username: HOST, irkPub: key.publicKey },
    swk: swkOps(new Uint8Array(32).fill(3)),
    appRunner: new AppRunner(cmd),
    dataProvisioner: null,
    envStore,
  });
  const o = { platform: () => platform, serverFqdn: FQDN };
  const command = (op: string, payload: Record<string, unknown>): Command => ({ v: 1, op, issuedAt: Date.now(), payload: { ...payload, opId: "a".repeat(32) } }) as unknown as Command;
  return { platform, envStore, install: appInstallExecutor(o), uninstall: appUninstallExecutor(o), env: appEnvExecutor(o), command };
}

describe("app.install", () => {
  it("installs from the attached manifest when its digest is the signed one", async () => {
    const t = rig();
    const m = manifest();
    const x = await t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m) }), { attachment: hexOf(m) });
    expect(x.outcome).toMatchObject({ serviceId: "alice--static", urlLabel: "static" });
    expect(t.platform.byServiceId("alice--static")).toBeDefined();
  });

  it("a second install of the same app is an update in place", async () => {
    const t = rig();
    const m1 = manifest("0.1.0");
    const m2 = manifest("0.2.0");
    await t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m1) }), { attachment: hexOf(m1) });
    const x = await t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m2) }), { attachment: hexOf(m2) });
    expect(x.outcome).toEqual({ serviceId: "alice--static", updated: true });
    expect(t.platform.byServiceId("alice--static")!.manifest.version).toBe("0.2.0");
  });

  it("refuses a manifest that is not the signed one, a missing attachment and a bad ref; nothing installs", async () => {
    const t = rig();
    const m = manifest();
    await expect(t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m) }), { attachment: hexOf(manifest("9.9.9")) })).rejects.toMatchObject({ code: "attachment-mismatch" });
    await expect(t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m) }), {})).rejects.toMatchObject({ code: "attachment-missing" });
    await expect(t.install(t.command("app.install", { ref: "nohyphen", manifestDigest: sha(m) }), { attachment: hexOf(m) })).rejects.toBeInstanceOf(CommandEffectError);
    expect(t.platform.list()).toEqual([]);
  });

  it("reports the platform's own refusal (an invalid manifest) as install-failed", async () => {
    const t = rig();
    const bad = "{}";
    await expect(t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(bad) }), { attachment: hexOf(bad) })).rejects.toMatchObject({ code: "install-failed" });
  });
});

describe("app.uninstall", () => {
  it("removes the app, and is idempotent for one already gone", async () => {
    const t = rig();
    const m = manifest();
    await t.install(t.command("app.install", { ref: "alice--static", manifestDigest: sha(m) }), { attachment: hexOf(m) });
    expect((await t.uninstall(t.command("app.uninstall", { ref: "alice--static" }), {})).outcome).toEqual({ ref: "alice--static", alreadyGone: false });
    expect(t.platform.byServiceId("alice--static")).toBeUndefined();
    expect((await t.uninstall(t.command("app.uninstall", { ref: "alice--static" }), {})).outcome).toEqual({ ref: "alice--static", alreadyGone: true });
  });
});

describe("app.env", () => {
  it("binds the value to its signed hash and never answers with it", async () => {
    const t = rig();
    const v = "sk-live-DO-NOT-LEAK";
    const c = t.command("app.env", { ref: "alice--static", name: "KEY", change: "set", valueHash: serviceEnvValueSha256(v) });
    await expect(t.env(c, { attachment: hexOf("other") })).rejects.toMatchObject({ code: "attachment-mismatch" });
    const x = await t.env(c, { attachment: hexOf(v) });
    expect(JSON.stringify(x.outcome)).not.toContain(v);
    expect(await t.envStore.get("alice--static")).toEqual({ KEY: v });
    await t.env(t.command("app.env", { ref: "alice--static", name: "KEY", change: "unset" }), {});
    expect(await t.envStore.get("alice--static")).toEqual({});
  });
});
