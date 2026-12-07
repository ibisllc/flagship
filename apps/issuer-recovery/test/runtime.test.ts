import { hybridSigKeygen, entitlementKeyId, signIssuerDeployment, signIssuerJournalAppend } from "@flagship/protocol";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { issuerRecoveryDigest } from "../../../packages/control-plane/src/orgAdmissionSqlite.js";

const caller = `export default { async fetch(request, env) {
  if (!env.JOURNAL) return new Response(null, {status: 403});
  const body = await request.json();
  if (new URL(request.url).pathname === "/head") return Response.json(await env.JOURNAL.currentHead(body.nonce));
  return Response.json(await env.JOURNAL.append(body.record, body.proof));
}}`;

describe("issuer recovery Worker in workerd", () => {
  it("allows only the named binding and persists the append-only SQLite history across restart", async () => {
    const compiled = await build({ entryPoints: [resolve("apps/issuer-recovery/src/index.ts")], bundle: true, format: "esm", platform: "browser", target: "es2022", external: ["cloudflare:workers"], write: false });
    const persist = await mkdtemp(join(tmpdir(), "issuer-recovery-runtime-"));
    const root = hybridSigKeygen(new Uint8Array(32).fill(71), new Uint8Array(32).fill(72));
    const oldKey = hybridSigKeygen(new Uint8Array(32).fill(73), new Uint8Array(32).fill(74));
    const newKey = hybridSigKeygen(new Uint8Array(32).fill(75), new Uint8Array(32).fill(76));
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const now = Date.now();
    const certificate = (epoch: number, pub: Uint8Array, sequence: number, digest: string) => signIssuerDeployment({ version: 1, rootKeyId: entitlementKeyId(hex(root.publicKey)), epoch, deploymentPub: hex(pub), expectedSequence: sequence, expectedDigest: digest, issuedAt: now - 1000, expiresAt: now + 120_000 }, root.secretKey);
    const options = {
      durableObjectsPersist: persist,
      workers: [
        { name: "issuer", modules: true, compatibilityDate: "2026-05-01", script: caller, serviceBindings: { JOURNAL: { name: "journal", entrypoint: "AppendOnlyJournal" } } },
        { name: "journal", modules: true, compatibilityDate: "2026-05-01", script: compiled.outputFiles![0]!.text, bindings: { ENTITLEMENT_ROOT_PUBLIC_KEYS: JSON.stringify([hex(root.publicKey)]) }, durableObjects: { JOURNAL: { className: "RecoveryJournal", useSQLite: true } } },
        { name: "operator", modules: true, compatibilityDate: "2026-05-01", script: `export default {async fetch(request, env) {const body = await request.json(); return Response.json(new URL(request.url).pathname === "/read" ? await env.ADMIN.readPage(body.target, body.after, body.limit) : await env.ADMIN.activate(body));}}`, serviceBindings: { ADMIN: { name: "journal", entrypoint: "JournalDeployment" } } },
        { name: "serving", modules: true, compatibilityDate: "2026-05-01", script: caller },
      ],
    };
    let mf = new Miniflare(options);
    const make = (sequence: number, previousDigest: string, payload: string) => ({ sequence, previousDigest, payload, digest: issuerRecoveryDigest(previousDigest, sequence, payload) });
    const first = make(1, "0".repeat(64), "synthetic first transaction");
    let epoch = 1, key = oldKey;
    const append = async (record: typeof first) => (await mf.dispatchFetch("http://issuer/append", { method: "POST", body: JSON.stringify({ record, proof: signIssuerJournalAppend(record, epoch, key.secretKey) }) })).json();
    const head = async (nonce: string) => (await mf.dispatchFetch("http://issuer/head", { method: "POST", body: JSON.stringify({ nonce }) })).json();
    const readPage = async (target: {sequence: number; digest: string}, after: number, limit = 16) =>
      (await (await mf.getWorker("operator")).fetch("http://operator/read", { method: "POST", body: JSON.stringify({target, after, limit}) })).json();
    const activate = async (cert: ReturnType<typeof certificate>) => (await (await mf.getWorker("operator")).fetch("http://operator/activate", {method: "POST", body: JSON.stringify(cert)})).json();
    try {
      expect((await (await mf.getWorker("journal")).fetch("http://journal/append", { method: "POST", body: JSON.stringify(first) })).status).toBe(404);
      expect((await (await mf.getWorker("serving")).fetch("http://serving/append", { method: "POST", body: JSON.stringify(first) })).status).toBe(403);
      expect(await append(first)).toBe(false);
      expect(await head("aa".repeat(32))).toBeNull();
      expect(await activate(certificate(1, oldKey.publicKey, 0, "0".repeat(64)))).toBe(true);
      expect(await head("aa".repeat(32))).toMatchObject({ nonce: "aa".repeat(32), epoch: 1, sequence: 0 });
      expect(await head("invalid nonce")).toBeNull();
      expect(await append(first)).toBe(true);
      expect(await append(first)).toBe(true);
      expect(await append(make(3, first.digest, "gap"))).toBe(false);
      expect(await activate(certificate(2, newKey.publicKey, 0, "0".repeat(64)))).toBe(false);
      expect(await activate(certificate(2, newKey.publicKey, 1, first.digest))).toBe(true);
      expect(await append(first)).toBe(false);
      expect(await head("bb".repeat(32))).toMatchObject({ nonce: "bb".repeat(32), epoch: 2, sequence: 1, digest: first.digest });
      epoch = 2;
      expect(await append(first)).toBe(false);
      key = newKey;
      await mf.dispose();
      mf = new Miniflare(options);
      expect(await activate(certificate(1, oldKey.publicKey, 0, "0".repeat(64)))).toBe(false);
      expect(await append(make(1, "0".repeat(64), "conflicting restored first transaction"))).toBe(false);
      expect(await append(first)).toBe(true);
      const second = make(2, first.digest, "synthetic second transaction");
      expect(await append(second)).toBe(true);
      const target = {sequence: second.sequence, digest: second.digest};
      expect(await readPage(target, 0, 1)).toEqual([first]);
      expect(await readPage(target, 1, 1)).toEqual([second]);
      expect(await readPage(target, 2)).toEqual([]);
      expect(await readPage({ ...target, digest: "ff".repeat(32) }, 0)).toBeNull();
      expect(await readPage({sequence: 3, digest: second.digest}, 0)).toBeNull();
      expect(await readPage(target, -1)).toBeNull();
      expect(await readPage(target, 3)).toBeNull();
      expect(await readPage(target, 0, 17)).toBeNull();
      expect(await readPage(target, 0, 0)).toBeNull();
      // A pinned prefix remains readable if later transactions arrive during recovery.
      expect(await readPage({sequence: 1, digest: first.digest}, 0)).toEqual([first]);
      expect(await readPage({sequence: 0, digest: "0".repeat(64)}, 0)).toEqual([]);
    } finally {
      await mf.dispose();
      await rm(persist, { recursive: true, force: true });
    }
  }, 60_000);
});
