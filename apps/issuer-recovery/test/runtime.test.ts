import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import { describe, expect, it } from "vitest";
import { issuerRecoveryDigest } from "../../../packages/control-plane/src/orgAdmissionSqlite.js";

const caller = `export default { async fetch(request, env) {
  if (!env.JOURNAL) return new Response(null, {status: 403});
  return Response.json(await env.JOURNAL.append(await request.json()));
}}`;

describe("issuer recovery Worker in workerd", () => {
  it("allows only the named binding and persists the append-only SQLite history across restart", async () => {
    const compiled = await build({ entryPoints: [resolve("apps/issuer-recovery/src/index.ts")], bundle: true, format: "esm", platform: "browser", target: "es2022", external: ["cloudflare:workers"], write: false });
    const persist = await mkdtemp(join(tmpdir(), "issuer-recovery-runtime-"));
    const options = {
      durableObjectsPersist: persist,
      workers: [
        { name: "issuer", modules: true, compatibilityDate: "2026-05-01", script: caller, serviceBindings: { JOURNAL: { name: "journal", entrypoint: "AppendOnlyJournal" } } },
        { name: "journal", modules: true, compatibilityDate: "2026-05-01", script: compiled.outputFiles![0]!.text, durableObjects: { JOURNAL: { className: "RecoveryJournal", useSQLite: true } } },
        { name: "serving", modules: true, compatibilityDate: "2026-05-01", script: caller },
      ],
    };
    let mf = new Miniflare(options);
    const make = (sequence: number, previousDigest: string, payload: string) => ({ sequence, previousDigest, payload, digest: issuerRecoveryDigest(previousDigest, sequence, payload) });
    const first = make(1, "0".repeat(64), "synthetic first transaction");
    const append = async (record: unknown) => (await mf.dispatchFetch("http://issuer/append", { method: "POST", body: JSON.stringify(record) })).json();
    try {
      expect((await (await mf.getWorker("journal")).fetch("http://journal/append", { method: "POST", body: JSON.stringify(first) })).status).toBe(404);
      expect((await (await mf.getWorker("serving")).fetch("http://serving/append", { method: "POST", body: JSON.stringify(first) })).status).toBe(403);
      expect(await append(first)).toBe(true);
      expect(await append(first)).toBe(true);
      expect(await append(make(3, first.digest, "gap"))).toBe(false);
      await mf.dispose();
      mf = new Miniflare(options);
      expect(await append(make(1, "0".repeat(64), "conflicting restored first transaction"))).toBe(false);
      expect(await append(first)).toBe(true);
      expect(await append(make(2, first.digest, "synthetic second transaction"))).toBe(true);
    } finally {
      await mf.dispose();
      await rm(persist, { recursive: true, force: true });
    }
  }, 60_000);
});
