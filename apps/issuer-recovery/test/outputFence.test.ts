import {hybridSigKeygen, entitlementKeyId, signIssuerDeployment} from "@flagship/protocol";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join, resolve} from "node:path";
import {build} from "esbuild";
import {Miniflare} from "miniflare";
import {describe, expect, it} from "vitest";

describe("issuer output fencing across private Worker bindings", () => {
  it("holds obsolete deployments and a stale restored prefix against the actual independent journal", async () => {
    const compile = (path: string) => build({entryPoints: [resolve(path)], bundle: true, format: "esm", platform: "browser", target: "es2022", external: ["cloudflare:workers"], write: false});
    const [issuer, journal] = await Promise.all([compile("apps/issuer-recovery/test/issuerFixture.ts"), compile("apps/issuer-recovery/src/index.ts")]);
    const persist = await mkdtemp(join(tmpdir(), "issuer-output-runtime-"));
    const key = (n: number) => hybridSigKeygen(new Uint8Array(32).fill(n), new Uint8Array(32).fill(n + 1));
    const root = key(81), old = key(83), next = key(85);
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const now = Date.now(), zero = "0".repeat(64);
    const certificate = (epoch: number, pub: Uint8Array, expectedSequence: number, expectedDigest: string) => signIssuerDeployment({version: 1, rootKeyId: entitlementKeyId(hex(root.publicKey)), epoch, deploymentPub: hex(pub), expectedSequence, expectedDigest, issuedAt: now - 1000, expiresAt: now + 120_000}, root.secretKey);
    const options = (epoch = 1, secret = old.secretKey) => ({durableObjectsPersist: persist, workers: [
      {name: "issuer", modules: true, compatibilityDate: "2026-05-01", script: issuer.outputFiles![0]!.text,
        bindings: {EPOCH: String(epoch), DEPLOYMENT_SECRET: hex(secret)}, durableObjects: {LOCAL: {className: "IssuerFixture", useSQLite: true}}, serviceBindings: {JOURNAL: {name: "journal", entrypoint: "AppendOnlyJournal"}}},
      {name: "journal", modules: true, compatibilityDate: "2026-05-01", script: journal.outputFiles![0]!.text,
        bindings: {ENTITLEMENT_ROOT_PUBLIC_KEYS: JSON.stringify([hex(root.publicKey)])}, durableObjects: {JOURNAL: {className: "RecoveryJournal", useSQLite: true}}},
      {name: "operator", modules: true, compatibilityDate: "2026-05-01", script: `export default {async fetch(request, env) {const b = await request.json(); return Response.json(b.op === "activate" ? await env.ADMIN.activate(b.certificate) : await env.ADMIN.readPage(b.target, b.after, 16));}}`, serviceBindings: {ADMIN: {name: "journal", entrypoint: "JournalDeployment"}}},
    ]});
    let mf = new Miniflare(options());
    const operator = async (body: unknown) => (await (await mf.getWorker("operator")).fetch("https://operator/", {method: "POST", body: JSON.stringify(body)})).json();
    const call = async (body: unknown, instance = "current") => (await mf.dispatchFetch("https://issuer/?instance=" + instance, {method: "POST", body: JSON.stringify(body)})).json();
    const row = {revision: 0, orgId: "ab".repeat(16), genesisHash: "11".repeat(32), authorityHead: "22".repeat(32), revocationHead: "33".repeat(32), rightsDigest: "44".repeat(32), rightsRevision: 1, admissionEpoch: 0, seatLimit: 10, activeUntil: now + 60_000, frozen: false, head: null, approval: null};
    try {
      expect(await operator({op: "activate", certificate: certificate(1, old.publicKey, 0, zero)})).toBe(true);
      expect(await call({op: "initialize", row})).toBe(true);
      expect(await call({op: "ack", orgId: row.orgId, revision: 0})).toBe(true);
      const first = await call({op: "head"}) as {sequence: number; digest: string}; expect(first.sequence).toBe(1);
      const records = await operator({op: "read", target: first, after: 0});
      expect(await operator({op: "activate", certificate: certificate(2, next.publicKey, first.sequence, first.digest)})).toBe(true);
      expect(await call({op: "ack", orgId: row.orgId, revision: 0})).toBe(false);
      await mf.dispose(); mf = new Miniflare(options());
      expect(await call({op: "ack", orgId: row.orgId, revision: 0})).toBe(false);
      await mf.dispose(); mf = new Miniflare(options(2, next.secretKey));
      expect(await call({op: "ack", orgId: row.orgId, revision: 0})).toBe(true);
      expect(await call({op: "replace", row: {...row, revision: 1}})).toBe(true);
      expect(await call({op: "ack", orgId: row.orgId, revision: 1})).toBe(true);
      expect((await call({op: "head"}) as {sequence: number}).sequence).toBe(2);
      expect(await call({op: "stale-restore", target: first, records}, "stale")).toEqual(first);
      // A locally enabled historical snapshot cannot certify the current global prefix.
      expect(await call({op: "ack", orgId: row.orgId, revision: 0}, "stale")).toBe(false);
      await mf.dispose(); mf = new Miniflare(options(2, next.secretKey));
      expect(await call({op: "ack", orgId: row.orgId, revision: 0}, "stale")).toBe(false);
      expect(await call({op: "ack", orgId: row.orgId, revision: 1})).toBe(true);
    } finally {await mf.dispose(); await rm(persist, {recursive: true, force: true});}
  }, 60_000);
});
