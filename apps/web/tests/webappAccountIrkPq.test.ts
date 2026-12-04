// The webapp's port of the account key's derived ML-DSA half (lib/accountIrkPq.js, pq-suites.md §25) against
// packages/protocol/test-vectors/account-irk-pq.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { accountIrkMldsaSeed, accountIrkSeeds, publishAccountIrkBinding, signAccountIrkBinding } from "../public/webapp/lib/accountIrkPq.js";
import { signPqKeyBinding } from "../public/webapp/lib/pqSign.js";
import { verifyPqKeyBinding } from "../public/webapp/lib/pqBinding.js";
import { ed25519 } from "@noble/curves/ed25519.js";

const ROOT = join(__dirname, "../../..");
const V = JSON.parse(readFileSync(join(ROOT, "packages/protocol/test-vectors/account-irk-pq/vectors.json"), "utf8"));
const b = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const hex = (x: Uint8Array) => Buffer.from(x).toString("hex");

describe("webapp account key ML-DSA half", () => {
  beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(readFileSync(join(ROOT, "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm")))));

  it("derives the vectors' seeds, and the web IRK's from the account root", async () => {
    for (const c of V.derivation) expect(hex(await accountIrkMldsaSeed(b(c.irkSeedHex)))).toBe(c.mldsaSeedHex);
    const web = V.chain.cases.find((c: { scheme: string }) => c.scheme === "web");
    const s = await accountIrkSeeds(b(V.chain.umkHex), 1);
    expect(hex(s.edSeed)).toBe(web.irkSeedHex);
    expect(hex(s.mldsaSeed)).toBe(web.mldsaSeedHex);
    await expect(accountIrkMldsaSeed(new Uint8Array(31))).rejects.toMatchObject({ code: "account-irk-seed" });
  });

  it("signs the vector binding byte for byte", async () => {
    const irk = b(V.binding.irkSeedHex);
    const wire = await signPqKeyBinding({ role: "account-irk", subjectId: "alice", issuedAt: V.binding.issuedAt }, irk, await accountIrkMldsaSeed(irk), { deterministic: true });
    expect(wire).toEqual(V.binding.wire);
  });

  it("publishes a binding .com can verify under the account key", async () => {
    const umk = b(V.chain.umkHex);
    const web = V.chain.cases.find((c: { scheme: string }) => c.scheme === "web");
    const irkPub = hex(ed25519.getPublicKey(b(web.irkSeedHex)));
    let sent: unknown = null;
    const ok = await publishAccountIrkBinding({
      control: "https://c.example", username: "Alice", umkSeed: umk, now: () => V.binding.issuedAt,
      fetchImpl: (async (_u: string, init: { body: string }) => { sent = JSON.parse(init.body); return new Response("{}", { status: 200 }); }) as unknown as typeof fetch,
    });
    expect(ok).toBe(true);
    expect(verifyPqKeyBinding(sent, { role: "account-irk", subjectId: "alice", ed25519PubHex: irkPub, now: V.binding.issuedAt }).mldsaPubHex.length).toBe(3904);
    const again = await signAccountIrkBinding(umk, "alice", V.binding.issuedAt, { deterministic: true });
    expect(again.mldsaPubHex).toBe((sent as { mldsaPubHex: string }).mldsaPubHex);
  });
});
