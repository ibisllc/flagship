// Strict from genesis at install time (0.5 PQ gate B-1): everything a v2 first unlock needs exists before the reboot.
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ed, hybridSign, hybridSigKeygen, parseUnlockPolicy, signPqKeyBinding, TAG_PQ_KEY_BINDING, verifiedBootKey, verifyBootPq, verifyPqKeyBinding } from "@flagship/protocol";
import { bootPqPaths } from "../src/bootPq.js";
import { provisionInstallPq, rawStkHybridSigner, stkMldsaSeed } from "../src/installPq.js";

const DOMAIN = "home.alice.flagship.services";
const fill = (v: number) => new Uint8Array(32).fill(v);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const STK = fill(0x11);
const IRK = fill(0x31);
const BOOT_PEM = `-----BEGIN PRIVATE KEY-----\n${Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(fill(0x21))]).toString("base64")}\n-----END PRIVATE KEY-----\n`;

function irkBinding(mldsa = fill(0x32)) {
  const k = hybridSigKeygen(IRK, mldsa);
  return signPqKeyBinding(
    { role: "account-irk", subjectId: "alice", ed25519PubHex: hex(ed.getPublicKey(IRK)), mldsaPubHex: hex(k.publicKey.subarray(32)), issuedAt: 1 },
    (m) => hybridSign(k.secretKey, TAG_PQ_KEY_BINDING, m),
  );
}

/** A `.com` that keeps what it is sent and serves the account key's binding once `owner` is set. */
function fakeCom() {
  const held: { stk?: unknown; boot?: unknown } = {};
  const st = { owner: null as unknown, ownerReads: 0 };
  const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });
  const f = (async (input: string | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    const m = init?.method ?? "GET";
    if (path.endsWith("/pq-key-binding")) {
      if (m === "PUT") return (held.stk = JSON.parse(String(init!.body))), json({ ok: true });
      return held.stk ? json(held.stk) : json({ error: "none" }, 404);
    }
    if (path.endsWith("/boot-key")) {
      if (m === "PUT") return (held.boot = JSON.parse(String(init!.body))), json({ ok: true });
      return held.boot ? json(held.boot) : json({ error: "none" }, 404);
    }
    if (path.endsWith("/read-token")) return json({ token: "t", expiresAt: Date.now() + 60_000 });
    if (path.endsWith("/pq-key-bindings")) {
      st.ownerReads++;
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer t");
      return json({ username: "alice", accountIrk: st.owner, adminRoot: null, devices: [] });
    }
    return json({ error: "unexpected" }, 500);
  }) as typeof fetch;
  return { f, held, st };
}

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "install-pq-"));
  const paths = bootPqPaths(join(dir, "data"), dir);
  writeFileSync(paths.bootPem, BOOT_PEM);
  return { dir, paths };
}

async function args(com: ReturnType<typeof fakeCom>, paths: ReturnType<typeof bootPqPaths>, dir: string, over: Record<string, unknown> = {}) {
  const { seedHex } = await stkMldsaSeed({ identityDir: join(dir, "identity"), keydStateDir: join(dir, "keyd") });
  const { signer, mldsaPubHex } = rawStkHybridSigner(STK, seedHex);
  return {
    serverDomain: DOMAIN,
    username: "alice",
    irkPubHex: hex(ed.getPublicKey(IRK)),
    stkPubHex: hex(ed.getPublicKey(STK)),
    stk: (m: Uint8Array) => ed.sign(m, STK),
    stkHybrid: signer,
    mldsaPubHex,
    controlPlaneBaseUrl: "https://flagshipserver.com",
    paths,
    fetch: com.f,
    sleep: async () => undefined,
    pollMs: 1,
    ...over,
  };
}

describe("install-time PQ provisioning (strict from genesis, B-1)", () => {
  it("binds the STK, sends verifiable boot v2 material, writes the owner's key and strict before the first reboot", async () => {
    const { dir, paths } = setup();
    const com = fakeCom();
    com.st.owner = irkBinding();
    const a = await args(com, paths, dir);
    const r = await provisionInstallPq(a);
    expect(r).toEqual({ stkBinding: "bound", bootPq: "sent", ownerPq: "written", policy: "strict" });
    // What a phone checks at the first unlock: the STK binding under the pinned STK, the boot key under the STK, the v2
    // material under both.
    const stkBinding = verifyPqKeyBinding(com.held.stk, { role: "box-stk", subjectId: DOMAIN, ed25519PubHex: a.stkPubHex, now: Date.now() });
    const bootPubHex = verifiedBootKey(com.held.boot, { serverDomain: DOMAIN, stkPubHex: a.stkPubHex });
    expect(bootPubHex).toBe(hex(ed.getPublicKey(fill(0x21))));
    const v = verifyBootPq((com.held.boot as { pq: unknown }).pq, { serverDomain: DOMAIN, bootPubHex: bootPubHex!, stkBinding, now: Date.now() });
    expect(v.custody).toBe("software");
    // /boot: the boot ML-DSA seed, the lease key (software), the owner's hybrid key, strict; the lease key escrowed.
    for (const p of [paths.mldsa, paths.leaseFile, paths.escrow, paths.ownerPq]) expect(existsSync(p)).toBe(true);
    expect(readFileSync(paths.ownerPq, "utf8").trim()).toBe(hex(hybridSigKeygen(IRK, fill(0x32)).publicKey));
    expect(parseUnlockPolicy(readFileSync(paths.policy, "utf8"), true)).toBe("strict");
    // The STK's ML-DSA seed waits beside the STK for keyd's migrate, and it is the one .com holds.
    const seed = readFileSync(join(dir, "identity/identity-mldsa.priv.hex"), "utf8").trim();
    expect(stkBinding.mldsaPubHex).toBe(hex(hybridSigKeygen(STK, Buffer.from(seed, "hex")).publicKey.subarray(32)));
    // Again (a retried install step): nothing new is sent.
    expect(await provisionInstallPq(await args(com, paths, dir))).toEqual({ stkBinding: "ok", bootPq: "ok", ownerPq: "written", policy: "strict" });
  });

  it("waits for the account key's binding, and without one installs a box whose first unlock stays classical (no strict file)", async () => {
    const { dir, paths } = setup();
    const com = fakeCom();
    let t = 0;
    const r = await provisionInstallPq(await args(com, paths, dir, { now: () => (t += 1000), ownerWaitMs: 5000 }));
    expect(r).toMatchObject({ ownerPq: "absent", policy: "compat" });
    expect(com.st.ownerReads).toBeGreaterThan(1);
    expect(existsSync(paths.ownerPq)).toBe(false);
    expect(parseUnlockPolicy(readFileSync(paths.policy, "utf8"), false)).toBe("compat");
  });

  it("refuses an account-key binding under another key: nothing is written", async () => {
    const { dir, paths } = setup();
    const com = fakeCom();
    const other = fill(0x41);
    const k = hybridSigKeygen(other, fill(0x42));
    com.st.owner = signPqKeyBinding(
      { role: "account-irk", subjectId: "alice", ed25519PubHex: hex(ed.getPublicKey(other)), mldsaPubHex: hex(k.publicKey.subarray(32)), issuedAt: 1 },
      (m) => hybridSign(k.secretKey, TAG_PQ_KEY_BINDING, m),
    );
    await expect(provisionInstallPq(await args(com, paths, dir))).rejects.toThrow();
    expect(existsSync(paths.ownerPq)).toBe(false);
  });

  it("uses keyd's ML-DSA seed when keyd already made one, so its migrate never meets two different seeds", async () => {
    const dir = mkdtempSync(join(tmpdir(), "install-pq-seed-"));
    const keyd = join(dir, "keyd");
    const { mkdirSync } = await import("node:fs");
    mkdirSync(keyd);
    writeFileSync(join(keyd, "identity-mldsa.key"), "cd".repeat(32) + "\n", { mode: 0o400 });
    expect(await stkMldsaSeed({ identityDir: join(dir, "identity"), keydStateDir: keyd })).toEqual({ seedHex: "cd".repeat(32), source: "keyd" });
    expect(existsSync(join(dir, "identity/identity-mldsa.priv.hex"))).toBe(false);
    const fresh = await stkMldsaSeed({ identityDir: join(dir, "identity2"), keydStateDir: join(dir, "none") });
    expect(fresh.source).toBe("new");
    expect(await stkMldsaSeed({ identityDir: join(dir, "identity2"), keydStateDir: join(dir, "none") })).toEqual({ seedHex: fresh.seedHex, source: "installer" });
  });
});
