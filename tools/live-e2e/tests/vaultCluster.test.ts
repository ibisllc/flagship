// The vault half of the vault-cluster group (lib/vaultFlow.ts), offline: the real Worker on a real D1 schema with the
// vault on, its bucket a stub S3 (multipart create/part/complete, GET, DELETE) behind the global fetch, so the presign
// and quota paths and the round trip all run here. Space is given in D1 directly (buying it is vault.test.ts's).
// The cluster half needs two boxes and runs only live.
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";
import { newWriterKey, vaultFlow } from "../lib/vaultFlow.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { vaultCluster } from "../groups/release05/vaultCluster.js";

const S3 = "https://s3.gym.example";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

/** Just enough S3 for the Worker's store and the presigned URLs (path style). */
function stubBucket() {
  const objects = new Map<string, Buffer>();
  const parts = new Map<string, Map<number, Buffer>>();
  let n = 0;
  return {
    objects,
    async fetch(url: URL, init: RequestInit = {}): Promise<Response> {
      const key = decodeURIComponent(url.pathname.split("/").slice(2).join("/"));
      const q = url.searchParams;
      const m = (init.method ?? "GET").toUpperCase();
      if (m === "POST" && q.has("uploads")) {
        const id = `up${++n}`;
        parts.set(id, new Map());
        return new Response(`<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`);
      }
      if (m === "PUT" && q.has("partNumber")) {
        const p = parts.get(q.get("uploadId") ?? "");
        if (!p || !q.has("X-Amz-Signature")) return new Response("<Error/>", { status: 403 });
        p.set(Number(q.get("partNumber")), Buffer.from(await new Response(init.body as never).arrayBuffer()));
        return new Response(null, { status: 200, headers: { etag: `"e${q.get("partNumber")}"` } });
      }
      if (m === "POST" && q.has("uploadId")) {
        const p = parts.get(q.get("uploadId")!);
        if (!p) return new Response("<Error/>", { status: 404 });
        objects.set(key, Buffer.concat([...p.entries()].sort((a, b) => a[0] - b[0]).map((x) => x[1])));
        return new Response("<CompleteMultipartUploadResult/>");
      }
      if (m === "GET") {
        const o = objects.get(key);
        return o ? new Response(o) : new Response("<Error/>", { status: 404 });
      }
      if (m === "DELETE") {
        objects.delete(key);
        return new Response(null, { status: 204 });
      }
      return new Response("<Error/>", { status: 400 });
    },
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("vault flow (the vault-cluster gym group's vault half)", () => {
  it("open, a writer, refused before space, then 64 MiB up and down through presigned URLs, counted, deleted", async () => {
    const sqlite = createSqliteD1();
    const env = {
      SERVICES_BASE_URL: "https://gym.flagship.services",
      ASSETS: { fetch: async () => new Response("asset") },
      DB: sqlite as never,
      RATE_LIMITS: memoryRateLimits().ns,
      VAULT: "on",
      VAULT_S3_ENDPOINT: S3,
      VAULT_S3_BUCKET: "gym-vault",
      VAULT_S3_ACCESS_KEY_ID: "id",
      VAULT_S3_SECRET_ACCESS_KEY: "secret",
    } as unknown as RouteEnv;
    const bucket = stubBucket();
    const real = globalThis.fetch;
    const f = (async (input: string | URL | Request, init?: RequestInit) => {
      const u = new URL(input instanceof Request ? input.url : String(input));
      if (u.origin === S3) return bucket.fetch(u, input instanceof Request ? { method: input.method, body: await input.arrayBuffer() } : init);
      if (u.hostname === "gym.flagshipserver.com") return route(new Request(String(u), init), env);
      return real(input as never, init);
    }) as typeof fetch;
    vi.stubGlobal("fetch", f);
    try {
      const flow = vaultFlow({ control: "https://gym.flagshipserver.com", umk: new Uint8Array(randomBytes(32)), fetchImpl: f });
      expect(await flow.open()).toMatch(/open; another owner key is refused \(vault-taken\)/);
      const writer = newWriterKey();
      const slot = flow.slotFor("home.gymvault.gym.flagship.services");
      const other = flow.slotFor("home2.gymvault.gym.flagship.services");
      await flow.addWriter(hex(writer.publicKey), slot);
      expect(await flow.fullBeforeSpace(writer, slot)).toMatch(/^upload-start refused vault-full/);
      await sqlite.prepare("UPDATE vaults SET paid_blocks = 1, paid_until = ?1 WHERE vault_id = ?2").bind(Date.now() + 30 * 86_400_000, flow.vaultId).run();
      expect(await flow.roundTrip(writer, slot, other)).toMatch(/SHA-256 matches\); used 67108864 B, then 0 B after delete; another slot not-your-slot/);
      expect(bucket.objects.size).toBe(0);
    } finally {
      sqlite.close();
    }
  });

  it("answers vault-off as a skip reason when the gym has no bucket", async () => {
    const env = { SERVICES_BASE_URL: "https://gym.flagship.services", ASSETS: { fetch: async () => new Response("asset") }, DB: createSqliteD1() as never, RATE_LIMITS: memoryRateLimits().ns } as unknown as RouteEnv;
    const flow = vaultFlow({ control: "https://gym.flagshipserver.com", umk: new Uint8Array(32).fill(3), fetchImpl: ((u: string, i?: RequestInit) => route(new Request(u, i), env)) as typeof fetch });
    await expect(flow.open()).rejects.toMatchObject({ off: true });
  });

  it("is registered once, in the 0.5 groups, on account A's two boxes", () => {
    expect(RELEASE_05_GROUPS).toContain(vaultCluster);
    expect(GROUPS.filter((g) => g.name === "vault-cluster")).toHaveLength(1);
    expect(vaultCluster.needs).toEqual(["A1", "A2"]);
  });
});
