// The renaming browser's quantum-safe step (lib/renameQuantumSafe.js) against `.com`'s own handlers: it binds the
// admin root again under the new name with the same ML-DSA key and carries a strict server's chain, hybrid-signed.
import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  GENESIS_DIGEST,
  bootKeyBindingToWire,
  canonicalAssurancePolicyChange,
  canonicalNameChange,
  canonicalPqKeyBinding,
  ed,
  hybridSigKeygen,
  hybridSign,
  messagePurpose,
  signBootKeyBinding,
  signBootKeyBindingV2,
  type AssurancePolicyChange,
  type NameChange,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import {
  handleGetAssurancePolicy,
  handleGetAssurancePolicyCarries,
  handlePostAssurancePolicyChange,
  handlePutAccountPqKeyBinding,
} from "../../../packages/control-plane/src/accountPqTrust.js";
import { handlePutBootKey } from "../../../packages/control-plane/src/bootKeys.js";
import { handlePutPqKeyBinding } from "../../../packages/control-plane/src/pqKeyBindings.js";
import { setMldsaWasmBytesForTests } from "../public/webapp/lib/mldsaWasm.js";
import { carryQuantumSafeToNewName } from "../public/webapp/lib/renameQuantumSafe.js";

const WASM = readFileSync(join(__dirname, "../../..", "apps/web/public/webapp/vendor/mldsa-wasm/mldsa65.wasm"));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const T = Date.now();
const OLD = "brave-otter";
const NEW = "alice";
const S_OLD = `home.${OLD}.flagship.services`;
const S_NEW = `home.${NEW}.flagship.services`;
const AID = "11".repeat(32);
const seed = (n: number) => new Uint8Array(32).fill(n);
function identity(edN: number, pqN: number) {
  const sk = Uint8Array.from([...seed(edN), ...seed(pqN)]);
  return {
    pub: hex(ed.getPublicKey(seed(edN))),
    mldsa: hex(hybridSigKeygen(seed(edN), seed(pqN)).publicKey.subarray(32)),
    edSign: (m: Uint8Array) => ed.sign(m, seed(edN)),
    hybrid: (m: Uint8Array) => hex(hybridSign(sk, messagePurpose(m), m)),
  };
}
const irk = identity(1, 101);
const admin = identity(2, 102);
const stk = identity(4, 104);
const binding = (id: ReturnType<typeof identity>, role: "admin-root" | "box-stk", subjectId: string) => {
  const st = { role, subjectId, ed25519PubHex: id.pub, mldsaPubHex: id.mldsa, issuedAt: T };
  return { v: 1 as const, ...st, signature: id.hybrid(canonicalPqKeyBinding(st)) };
};

describe("the renaming browser carries the quantum-safe state", () => {
  beforeAll(() => setMldsaWasmBytesForTests(new Uint8Array(WASM)));

  it("binds the admin root under the new name and carries a strict chain", async () => {
    const storage = new InMemoryStorage();
    await storage.usernames.put({ username: OLD, irkPubHex: irk.pub, claimedAt: T, adminRootPubHex: admin.pub, aidPubHex: AID });
    await storage.servers.put({ serverDomain: S_OLD, username: OLD, identityPubKeyHex: stk.pub, registeredAt: T });
    const now = () => T;
    const deps = { usernames: storage.usernames, identities: storage.deviceIdentities, grants: storage.deviceCapabilityGrants, servers: storage.servers, pqTrust: storage.pqTrust, recovery: storage.webauthnRecovery, nameChanges: storage.nameChanges, now };
    expect((await handlePutPqKeyBinding({ servers: storage.servers, pqTrust: storage.pqTrust, now }, S_OLD, binding(stk, "box-stk", S_OLD))).status).toBe(200);
    const b = { serverDomain: S_OLD, bootPubHex: hex(ed.getPublicKey(seed(9))), issuedAt: T };
    const boot = bootKeyBindingToWire(b, signBootKeyBinding(b, stk.edSign), signBootKeyBindingV2(b, (m) => Buffer.from(stk.hybrid(m), "hex")));
    expect((await handlePutBootKey({ servers: storage.servers, serverBootKeys: storage.serverBootKeys, pqTrust: storage.pqTrust, now }, S_OLD, boot)).status).toBe(200);
    expect((await handlePutAccountPqKeyBinding(deps, OLD, binding(admin, "admin-root", OLD))).status).toBe(200);
    await storage.webauthnRecovery.upsert({
      username: OLD, credentialIdHex: "ab", wrappedUmkB64: "x", irkPubHex: irk.pub, createdAt: T, updatedAt: T,
      signed: { digestHex: "cd".repeat(32), generation: 1, signedClaimJson: "{}", signatureHex: "ef".repeat(64) },
      passkey: { coseHex: "a5", alg: -7 },
    } as never);
    const strict: AssurancePolicyChange = {
      account: OLD, scope: { kind: "installation", id: S_OLD }, prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST,
      affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: [], signerKind: "admin-root", signerKeyId: admin.pub, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: T,
    };
    expect((await handlePostAssurancePolicyChange(deps, OLD, { change: strict, signature: { suite: strict.suite, signature: admin.hybrid(canonicalAssurancePolicyChange(strict)) } })).status).toBe(200);

    // The rename, as the D1 batch moves these rows.
    const request: NameChange = { aidPubHex: AID, oldUsername: OLD, newUsername: NEW, issuedAt: T };
    await storage.nameChanges.renameAccount({ aidPubHex: AID, oldUsername: OLD, newUsername: NEW, at: T, requestJson: JSON.stringify(request), signatureHex: hex(admin.edSign(canonicalNameChange(request))) });
    await storage.servers.put({ serverDomain: S_NEW, username: NEW, identityPubKeyHex: stk.pub, registeredAt: T });
    storage.pqTrust.moveServerScopes(S_OLD, S_NEW);

    const base = "https://flagshipserver.example";
    const route = async (url: string, init: RequestInit = {}) => {
      const path = url.slice(base.length);
      const body = init.body ? JSON.parse(String(init.body)) : undefined;
      const m = path.match(/^\/api\/accounts\/([^/]+)\/(pq-key-bindings|assurance-policy-carries|assurance-policy)$/)!;
      const r =
        m[2] === "pq-key-bindings"
          ? await handlePutAccountPqKeyBinding(deps, m[1]!, body)
          : m[2] === "assurance-policy"
            ? await handlePostAssurancePolicyChange(deps, m[1]!, body)
            : await handleGetAssurancePolicyCarries(deps, m[1]!);
      return new Response(JSON.stringify(r.body), { status: r.status });
    };
    const out = await carryQuantumSafeToNewName({ newName: NEW, edSeed: seed(2), mldsaSeed: seed(102) }, { fetch: route, readFetch: route, apex: base, now: () => T + 1 });
    expect(out).toMatchObject({ bound: true, carried: 1, left: 0, pq: true });
    const got = (await handleGetAssurancePolicy(deps, NEW, "installation", S_NEW)).body as { state: { profile: string; generation: number }; chain: Array<{ carry?: unknown }> };
    expect(got.state).toMatchObject({ profile: "strict", generation: 2 });
    expect(got.chain[1]!.carry).toBeTruthy();

    // A browser whose ML-DSA half is not the bound one keeps the strict chain for an admin phone.
    const other = await carryQuantumSafeToNewName({ newName: NEW, edSeed: seed(2), mldsaSeed: seed(77) }, { fetch: route, readFetch: route, apex: base, now: () => T + 2 });
    expect(other).toMatchObject({ bound: false, pq: false, carried: 0, left: 0 });
  });
});
