// The gym CA's PQ half (scripts/gym-ca-pq.mjs): a gym worktree gets a hybrid CA the way production does after
// rotate-and-endorse-ca.mjs --pq, idempotently, and only ever a gym worktree.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
// @ts-expect-error plain ESM script
import { cmdCheck, cmdEnsure, cmdInit, gymK, holderOf, receiptCerts, receiptSecretOf, readCaKey } from "./gym-ca-pq.mjs";
// @ts-expect-error plain ESM script
import { cmdInit as initReleaseKey, readKey as readReleaseKey } from "./gym-pq-release-key.mjs";
import { receiptKeyFromSecret, receiptKeysFrom } from "@flagship/protocol";

const root = join(import.meta.dirname, "..");
const dir = mkdtempSync(join(tmpdir(), "gym-ca-pq-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const quiet = () => {};

// The gym's live lease (K endorses K for 100 years; public, committed on the gym branch).
const GYM_LIVE = {"kind": "CaEndorsement", "version": 1, "endorsementId": "gymca000-0000-4000-8000-000000000010", "track": "ca", "caPubkey": "2e6585d75f992a0fc097e05ee6e11e8ccc31e229394d3aec238e68a81b7ba930", "scope": "flagship/directory-attestation", "notBefore": "2024-01-01T00:00:00.000Z", "notAfter": "2124-01-01T00:00:00.000Z", "issuedAt": "2024-01-01T00:00:00.000Z", "signedBy": "2e6585d75f992a0fc097e05ee6e11e8ccc31e229394d3aec238e68a81b7ba930", "signatures": [{"pubkey": "2e6585d75f992a0fc097e05ee6e11e8ccc31e229394d3aec238e68a81b7ba930", "sig": "7bde114f964ff60554dcbcce4f859a71389a85683d711a10c41159cfd1c50c52d0d5850170e9387eea96740719970425b90d60fca051cebc0f243f118ea16904"}]};
const RUST_PIN = "rust/crates/flagship-crypto/src/ca_time.rs";
const PIN_FILES = [
  "packages/protocol/src/caLeasePq.ts",
  "apps/web/public/webapp/lib/maintainerTrust.js",
  "apps/mobile/shared/Sources/FlagshipCore/CaLeasePq.swift",
  "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/CaLeasePq.kt",
  RUST_PIN,
];
const PROD_HOLDER = "1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434";

/** A gym worktree with the files the tool reads and writes, starting from release/0.5's production copies. */
function worktree(name: string, { gym = true } = {}) {
  const wt = join(dir, name);
  for (const f of PIN_FILES) {
    mkdirSync(dirname(join(wt, f)), { recursive: true });
    cpSync(join(root, f), join(wt, f));
  }
  cpSync(join(root, ".maintainers/ca-pq"), join(wt, ".maintainers/ca-pq"), { recursive: true });
  mkdirSync(join(wt, ".maintainers/ca-endorsements"), { recursive: true });
  writeFileSync(join(wt, ".maintainers/ca-endorsements/gym-live.json"), JSON.stringify(GYM_LIVE, null, 2));
  if (gym) {
    mkdirSync(join(wt, "packages/control-plane/src"), { recursive: true });
    writeFileSync(join(wt, "packages/control-plane/src/gymTrustMaterial.ts"), `export const GYM_K_PUB =\n  "${gymK().pubHex}";\n`);
  }
  return wt;
}

const artifactKeyFile = join(dir, "gym-artifact-key");
writeFileSync(artifactKeyFile, randomBytes(32).toString("hex") + "\n", { mode: 0o600 });
const releaseKeyFile = join(dir, "gym-release-pq-key.json");
const caKeyFile = join(dir, "gym-ca-pq-key.json");

describe("gym CA PQ half", () => {
  it("makes the keys once", async () => {
    await initReleaseKey({ keyFile: releaseKeyFile, artifactKeyFile }, quiet);
    const a = cmdInit({ keyFile: caKeyFile }, quiet);
    const b = cmdInit({ keyFile: caKeyFile }, quiet);
    expect(a.keyId).toBe(b.keyId);
    expect(a.caEd25519PubHex).toBe(gymK().pubHex);
  });

  it("writes the holder binding, the lease companion, the CA statement, the bundle and all five pins; then a feature-rights document verifies at a gym box", async () => {
    const wt = worktree("fresh");
    const before = await cmdCheck({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(before.ok).toBe(false);
    const r = await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(r.changed).toEqual(expect.arrayContaining([".maintainers/ca-pq/bundle.json", ...PIN_FILES]));
    expect(r.changed.some((f: string) => f.startsWith(".maintainers/ca-pq/ca-keys/"))).toBe(true);
    expect(r.changed).toContain(".maintainers/ca-pq/endorsements/gymca000-0000-4000-8000-000000000010.json");
    for (const f of PIN_FILES) {
      const s = readFileSync(join(wt, f), "utf8");
      expect(s, f).toContain(r.holderKeyId);
      expect(s, f).not.toContain(PROD_HOLDER);
    }
    const after = await cmdCheck({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(after).toMatchObject({ ok: true, problems: [] });
  });

  it("refuses a stale Rust pin even when every other pin is current", async () => {
    const wt = worktree("rust-pin");
    await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    cpSync(join(root, RUST_PIN), join(wt, RUST_PIN));
    expect((await cmdCheck({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet)).ok).toBe(false);
    expect((await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet)).changed).toEqual([RUST_PIN]);
    expect((await cmdCheck({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet)).ok).toBe(true);
  });

  it("is idempotent: a second run changes nothing", async () => {
    const wt = worktree("twice");
    await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    const snap = PIN_FILES.map((f) => readFileSync(join(wt, f), "utf8")).join() + readFileSync(join(wt, ".maintainers/ca-pq/bundle.json"), "utf8");
    const again = await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(again.changed).toEqual([]);
    expect(PIN_FILES.map((f) => readFileSync(join(wt, f), "utf8")).join() + readFileSync(join(wt, ".maintainers/ca-pq/bundle.json"), "utf8")).toBe(snap);
  });

  it("a statement for another CA seed fails the check and is replaced", async () => {
    const wt = worktree("rotated");
    await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    const otherCa = join(dir, "other-ca.json");
    cmdInit({ keyFile: otherCa }, quiet);
    const stale = await cmdCheck({ wt, keyFile: otherCa, releaseKeyFile }, quiet);
    expect(stale.ok).toBe(false);
    expect(stale.problems.join()).toMatch(/ca-key-pq statement/);
    const fixed = await cmdEnsure({ wt, keyFile: otherCa, releaseKeyFile }, quiet);
    expect(fixed.changed.some((f: string) => f.startsWith(".maintainers/ca-pq/ca-keys/"))).toBe(true);
    expect((await cmdCheck({ wt, keyFile: otherCa, releaseKeyFile }, quiet)).ok).toBe(true);
  });

  it("refuses a worktree that is not the gym's", async () => {
    const wt = worktree("prod", { gym: false });
    await expect(cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet)).rejects.toThrow(/not a gym worktree/);
    expect(readFileSync(join(wt, PIN_FILES[0]!), "utf8")).toContain(PROD_HOLDER);
  });

  it("certifies a head-receipt key a gym box accepts", async () => {
    const certs = await receiptCerts({ keyFile: caKeyFile, releaseKeyFile });
    const pin = { keyIds: [holderOf(readReleaseKey(releaseKeyFile)).keyId] };
    const keys = receiptKeysFrom(certs, pin, Date.now());
    expect(keys.map((k) => k.keyId)).toEqual([receiptKeyFromSecret(receiptSecretOf(readCaKey(caKeyFile))).keyId]);
  });

  it("commits the receipt certificate to release/head-receipt-keys.json once, and renews it only when it runs short", async () => {
    const wt = worktree("receipt");
    const file = join(wt, "release/head-receipt-keys.json");
    const first = await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(first.changed).toContain("release/head-receipt-keys.json");
    const doc = JSON.parse(readFileSync(file, "utf8"));
    const pin = { keyIds: [holderOf(readReleaseKey(releaseKeyFile)).keyId] };
    expect(receiptKeysFrom(doc.certs, pin, Date.now()).map((k) => k.keyId)).toEqual([receiptKeyFromSecret(receiptSecretOf(readCaKey(caKeyFile))).keyId]);
    const again = await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile }, quiet);
    expect(again.changed).toEqual([]);
    const later = await cmdEnsure({ wt, keyFile: caKeyFile, releaseKeyFile, now: Date.now() + 75 * 86_400_000 }, quiet);
    expect(later.changed).toContain("release/head-receipt-keys.json");
  });
});
