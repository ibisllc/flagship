import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { InMemoryStorage } from "@flagship/storage";
import { handleGetBoxKem, handlePutBoxKem, handlePutPqKeyBinding } from "../src/pqKeyBindings.js";

// The box's receive key on `.com` (pq-suites.md §23), against packages/protocol/test-vectors/box-kem.
const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/box-kem/vectors.json"), "utf8"));
const HOST = V.serverDomain as string;
const NOW = V.binding.wire.issuedAt as number;

async function world(withStk = true) {
  const storage = new InMemoryStorage();
  await storage.servers.put({ serverDomain: HOST, username: "alice", identityPubKeyHex: V.stk.pubHex, registeredAt: 1 });
  const deps = { servers: storage.servers, pqTrust: storage.pqTrust, now: () => NOW };
  if (withStk) expect((await handlePutPqKeyBinding(deps, HOST, V.stk.binding)).status).toBe(200);
  return { storage, deps };
}

describe("the box's receive key on .com", () => {
  it("keeps the wire only under the stored STK binding, and serves it back", async () => {
    const { deps } = await world();
    expect((await handleGetBoxKem(deps, HOST)).status).toBe(404);
    expect((await handlePutBoxKem(deps, HOST, V.binding.wire)).status).toBe(200);
    const got = await handleGetBoxKem(deps, HOST);
    expect(got.status).toBe(200);
    expect(got.body).toEqual(V.binding.wire);
  });

  it("refuses a wire without the STK binding on file, a bad signature and another server", async () => {
    const bare = await world(false);
    expect((await handlePutBoxKem(bare.deps, HOST, V.binding.wire)).status).toBe(403);
    const { deps } = await world();
    for (const r of V.bindingRefusals) {
      if (r.useOtherStkBinding || r.serverDomain) continue; // valid wires checked against another binding / name
      const res = await handlePutBoxKem(deps, HOST, r.wire);
      expect(res.status, r.name).toBe(403);
      expect(String((res.body as { error?: string }).error), r.name).toContain(r.code);
    }
    expect((await handleGetBoxKem(deps, HOST)).status).toBe(404);
    expect((await handlePutBoxKem(deps, "work.alice.flagship.services", V.binding.wire)).status).toBe(404);
  });

  it("stops serving it once the server has another STK", async () => {
    const { storage, deps } = await world();
    expect((await handlePutBoxKem(deps, HOST, V.binding.wire)).status).toBe(200);
    await storage.servers.put({ serverDomain: HOST, username: "alice", identityPubKeyHex: "ab".repeat(32), registeredAt: 2 });
    expect((await handleGetBoxKem(deps, HOST)).status).toBe(404);
  });
});
