// THE GATE for the Go boot helper (installer/unseal-helper): unlock v3 (pq-suites.md §30.3-§30.9) made with the real
// @flagship/protocol from fresh random keys, opened by the BUILT binary through its CLI over a /boot directory laid
// out as the daemon writes it. The fixed vectors (test-vectors/boot-unlock-v3) pin the bytes; this pins that a
// projection, reply, lease and request made today interoperate, and that the request the binary signs verifies in TS.
import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  TAG_UNLOCK_AUTHORITY,
  buildBootReplyV3,
  canonicalJsonBytes,
  credentialId,
  hybridSealKeygen,
  hybridSigKeygen,
  hybridSign,
  mldsa65PublicKey,
  sealLeaseV4,
  sigKeyId,
  signCredential,
  verifySecretRequestV3,
} from "@flagship/protocol";
import { ed25519 } from "@noble/curves/ed25519.js";

const here = dirname(fileURLToPath(import.meta.url));
const helperDir = resolve(here, "../../../installer/unseal-helper");
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));
const rnd = (n: number): Uint8Array => Uint8Array.from(randomBytes(n));

let bin: string;
beforeAll(() => {
  const out = mkdtempSync(join(tmpdir(), "flagship-unseal-"));
  bin = join(out, "flagship-unseal");
  execFileSync("go", ["build", "-o", bin, "."], { cwd: helperDir, stdio: "pipe", env: { ...process.env, CGO_ENABLED: "0" } });
  expect(existsSync(bin)).toBe(true);
}, 180_000);

function helper(args: string[], input = ""): { code: number; out: string; err: string } {
  const r = spawnSync(bin, args, { input, encoding: "utf8" });
  return { code: r.status ?? -1, out: r.stdout.trim(), err: r.stderr.trim() };
}

function pem(seed: Uint8Array): string {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed)]);
  return `-----BEGIN PRIVATE KEY-----\n${der.toString("base64")}\n-----END PRIVATE KEY-----\n`;
}

function credential() {
  const edSeed = rnd(32);
  const mldsaSeed = rnd(32);
  const edPub = hex(ed25519.getPublicKey(edSeed));
  const mldsaPub = hex(mldsa65PublicKey(mldsaSeed));
  return { id: credentialId(unhex(edPub), unhex(mldsaPub)), edPub, mldsaPub, sign: (purpose: string, payload: Uint8Array) => signCredential({ edSeed, mldsaSeed }, purpose, payload) };
}

/** A box: its /boot as the daemon writes it, from fresh keys. */
function box(unlockMode: "approve" | "lease") {
  const now = Date.now();
  const stkEd = rnd(32);
  const stk = hybridSigKeygen(stkEd, rnd(32));
  const bootEd = rnd(32);
  const bootMl = rnd(32);
  const boot = hybridSigKeygen(bootEd, bootMl);
  const leaseSeed = rnd(32);
  const kBoot = rnd(64);
  const P = rnd(64);
  const accountId = hex(rnd(16));
  const serverId = sigKeyId(stk.publicKey);
  const phone = credential();
  const surface = credential();
  const stateHash = hex(rnd(32));
  const unlockers = [
    { id: phone.id, edPub: phone.edPub, mldsaPub: phone.mldsaPub, perm: "unlock" as const },
    { id: surface.id, edPub: surface.edPub, mldsaPub: surface.mldsaPub, perm: "lease" as const },
  ].sort((a, b) => (a.id < b.id ? -1 : 1));
  const body = { v: 1, accountId, serverId, version: 3, stateHash, shareGen: 2, shareId: hex(rnd(16)), issuedAt: now - 1000, unlockMode, unlockers, recoveryAuthorities: [] };
  const projection = { body, sig: hex(hybridSign(stk.secretKey, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(body))) };
  const dir = mkdtempSync(join(tmpdir(), "flagship-boot-"));
  const put = (name: string, text: string) => writeFileSync(join(dir, name), text, { mode: 0o600 });
  put("flagship-unlock-authority", JSON.stringify(projection));
  put("flagship-unlock-authority.floor", "3\n");
  put("flagship-stk-hybrid.pub", `${hex(stk.publicKey)}\n`);
  put("flagship-boot-share.key", JSON.stringify({ v: 1, shares: [{ gen: 1, key: hex(rnd(64)) }, { gen: 2, key: hex(kBoot) }] }));
  put("flagship-lease-kem.key", `${hex(leaseSeed)}\n`);
  put("flagship-boot-key.pem", pem(bootEd));
  put("flagship-boot-mldsa.key", `${hex(bootMl)}\n`);
  const share = P.map((b, i) => b ^ kBoot[i]!);
  const reproject = (over: Partial<typeof body>) => {
    const b2 = { ...body, ...over };
    put("flagship-unlock-authority", JSON.stringify({ body: b2, sig: hex(hybridSign(stk.secretKey, TAG_UNLOCK_AUTHORITY, canonicalJsonBytes(b2))) }));
  };
  return { reproject, now, dir, run: join(dir, "run"), stk, boot, leaseSeed, kBoot, P, share, accountId, serverId, phone, surface, stateHash };
}

describe("Go helper ↔ @flagship/protocol, unlock v3", () => {
  it("signs a request TS verifies, then opens the reply an app built for it, once", () => {
    const b = box("approve");
    const nonce = hex(rnd(32));
    const req = helper(["request", "--boot-dir", b.dir, "--run-dir", b.run, "--nonce-hex", nonce, "--server-domain", "home.alice.flagship.services", "--now-ms", String(b.now)]);
    expect(req.code, req.err).toBe(0);
    const wire = verifySecretRequestV3(JSON.parse(req.out), b.boot.publicKey, b.now);
    expect(wire).toMatchObject({ projVersion: 3, projHash: b.stateHash, shareGen: 2, nonce });

    const reply = buildBootReplyV3({ kind: "unlock", accountId: b.accountId, serverId: b.serverId, request: wire, signer: b.phone.id, secret: b.share, issuedAt: b.now }, b.phone.sign);
    const file = join(b.dir, "reply.json");
    writeFileSync(file, JSON.stringify(reply));
    const args = ["reply", "--boot-dir", b.dir, "--run-dir", b.run, "--nonce-hex", nonce, "--now-ms", String(b.now), "--response-json", file];
    const opened = helper(args);
    expect(opened.code, opened.err).toBe(0);
    expect(opened.out).toBe(hex(b.P));
    const again = helper(args);
    expect(again.code).not.toBe(0);
    expect(again.err).toContain("replayed");
    expect(readdirSync(b.run).sort()).toEqual([`${nonce}.req`, `${nonce}.used`]);
  });

  it("refuses a reply signed by a credential the projection does not hold, without spending the request", () => {
    const b = box("approve");
    const nonce = hex(rnd(32));
    const req = helper(["request", "--boot-dir", b.dir, "--run-dir", b.run, "--nonce-hex", nonce, "--server-domain", "home.alice.flagship.services", "--now-ms", String(b.now)]);
    const wire = verifySecretRequestV3(JSON.parse(req.out), b.boot.publicKey, b.now);
    const stranger = credential();
    const reply = buildBootReplyV3({ kind: "unlock", accountId: b.accountId, serverId: b.serverId, request: wire, signer: stranger.id, secret: b.share, issuedAt: b.now }, stranger.sign);
    const file = join(b.dir, "reply.json");
    writeFileSync(file, JSON.stringify(reply));
    const r = helper(["reply", "--boot-dir", b.dir, "--run-dir", b.run, "--nonce-hex", nonce, "--now-ms", String(b.now), "--response-json", file]);
    expect(r.err).toContain("signer-unknown");
    expect(existsSync(join(b.run, `${nonce}.key`))).toBe(true);
  });

  it("opens a lease only while unattended mode is on, and counts its uses on /boot", () => {
    const b = box("lease");
    const leaseId = hex(rnd(16));
    const lease = sealLeaseV4(
      {
        accountId: b.accountId, serverId: b.serverId, leaseKemPub: hex(hybridSealKeygen(b.leaseSeed).publicKey), leaseId, shareGen: 2, credId: b.surface.id,
        authVersion: 3, projHash: b.stateHash, share: b.share, issuedAt: b.now - 1000, expiresAt: b.now + 86_400_000, maxUses: 2,
      },
      b.surface.sign,
    );
    const file = join(b.dir, "lease.json");
    writeFileSync(file, JSON.stringify(lease));
    const args = ["lease", "--boot-dir", b.dir, "--now-ms", String(b.now), "--lease-json", file];
    for (let i = 0; i < 2; i++) {
      const r = helper(args);
      expect(r.code, r.err).toBe(0);
      expect(r.out).toBe(hex(b.P));
    }
    expect(helper(args).err).toContain("lease-exhausted");

    // The owner turned unattended mode off (§30.9 step 2, O-11): the same lease no longer opens.
    b.reproject({ unlockMode: "approve", version: 4 });
    writeFileSync(join(b.dir, "flagship-lease-uses", leaseId), "0\n");
    expect(helper(args).err).toContain("permission-denied");
  });
});
