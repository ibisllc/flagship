import { describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalPqKeyBinding, ed, hybridSigKeygen, hybridSign, releasePqKeyId } from "@flagship/protocol";
import {
  RECOVERY_RELEASE_PIN,
  TAG_RECOVERY_RELEASE,
  buildRecoveryAssets,
  canonicalRecoveryRelease,
  liveMismatches,
  manifestBytes,
  recoveryDeployGuardFindings,
  recoveryHeadersFile,
  recoveryManifest,
  sha256Hex,
  stampRecovery,
  verifyRecoveryRelease,
  type RecoveryDeployFacts,
  type RecoveryReleasePin,
} from "./recovery-release.js";
import { RELEASE_PQ_PIN } from "@flagship/protocol";
import { recoveryIsolationFindings } from "./static-assets.js";

const ROOT = join(import.meta.dirname, "..");
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

// A throwaway release key: Ed25519 half + ML-DSA half, bound like .maintainers/release-pq/bindings/.
const edSeed = new Uint8Array(32).fill(0x51);
const mlSeed = new Uint8Array(32).fill(0x52);
const { publicKey, secretKey } = hybridSigKeygen(edSeed, mlSeed);
const pub = hex(publicKey.subarray(0, 32));
const st = { role: "release-key" as const, subjectId: "flagship-release", ed25519PubHex: pub, mldsaPubHex: hex(publicKey.subarray(32)), issuedAt: 1 };
const binding = { v: 1 as const, ...st, signature: hex(hybridSign(secretKey, "flagship/pq-key-binding/v1", canonicalPqKeyBinding(st))) };
const PIN: RecoveryReleasePin = { ed25519PubHex: pub, pqKeyIds: [releasePqKeyId(st.ed25519PubHex, st.mldsaPubHex)] };
const COMMIT = "a".repeat(40);
const APEX = "flagshipserver.com";

function signed(manifestSha256: string, over: Record<string, unknown> = {}, opts: { pq?: boolean; key?: Uint8Array } = {}) {
  const statement = { manifestSha256, commit: COMMIT, issuedAt: 1_800_000_000_000 };
  const bytes = canonicalRecoveryRelease(statement);
  const doc: Record<string, unknown> = { v: 1, apex: APEX, ...statement, signedBy: pub, signature: hex(ed.sign(bytes, opts.key ?? edSeed)) };
  if (opts.pq !== false) doc.pq = { binding, signature: hex(hybridSign(secretKey, TAG_RECOVERY_RELEASE, bytes)) };
  return { ...doc, ...over };
}

function built() {
  const dir = mkdtempSync(join(tmpdir(), "recovery-build-"));
  buildRecoveryAssets(dir, { apex: APEX });
  return dir;
}

describe("the recovery release: assets and manifest", () => {
  it("builds the page, its translations, the phones' .well-known files and the signed _headers", () => {
    const dir = built();
    try {
      for (const f of ["index.html", "recovery.js", "rsFlows.js", "lib/credential.js", "vendor/mldsa-wasm/mldsa65.wasm", "i18n/es.json", "_headers", ".well-known/apple-app-site-association", ".well-known/assetlinks.json"]) {
        expect(existsSync(join(dir, f)), f).toBe(true);
      }
      const m = recoveryManifest(dir, APEX);
      expect(Object.keys(m.files)).toContain("/_headers");
      expect(Object.keys(m.files)).toContain("/.well-known/assetlinks.json");
      // stable: two builds of the same tree give the same digest
      const other = built();
      expect(sha256Hex(manifestBytes(recoveryManifest(other, APEX)))).toBe(sha256Hex(manifestBytes(m)));
      rmSync(other, { recursive: true, force: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("serves the recovery CSP: no inline script, no framing, and only .com's recovery routes to talk to", () => {
    const h = recoveryHeadersFile(APEX);
    expect(h).toMatch(/Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';/);
    expect(h).toContain("connect-src 'self' https://flagshipserver.com/api/recovery/;");
    expect(h).toContain("frame-ancestors 'none'");
    expect(h).toContain("X-Frame-Options: DENY");
    expect(h).toContain("Cache-Control: no-store");
    expect(h).toMatch(/\/\.well-known\/apple-app-site-association\n {2}Content-Type: application\/json/);
    expect(recoveryHeadersFile("gym.flagshipserver.com")).toContain("connect-src 'self' https://gym.flagshipserver.com/api/recovery/;");
  });

  it("the recovery host's .well-known files carry the phones' recovery passkey binding, and the apex's no longer do", () => {
    const aasa = JSON.parse(readFileSync(join(ROOT, "apps/web/public/recovery/.well-known/apple-app-site-association"), "utf8"));
    expect(aasa).toEqual({ webcredentials: { apps: ["8G8RHBU9BN.com.flagshipserver.app"] } });
    const links = JSON.parse(readFileSync(join(ROOT, "apps/web/public/recovery/.well-known/assetlinks.json"), "utf8"));
    expect(links[0].relation).toEqual(["delegate_permission/common.get_login_creds"]);
    const apexLinks = JSON.parse(readFileSync(join(ROOT, "apps/web/public/.well-known/assetlinks.json"), "utf8"));
    expect(links[0].target).toEqual(apexLinks[0].target);
    expect(apexLinks[0].relation).not.toContain("delegate_permission/common.get_login_creds");
    const apexAasa = JSON.parse(readFileSync(join(ROOT, "apps/web/public/.well-known/apple-app-site-association"), "utf8"));
    expect(apexAasa.webcredentials).toBeUndefined();
    expect(apexAasa.applinks).toBeDefined();
  });

  it("publishes the manifest and a matching signature beside the files, never as part of the manifest", () => {
    const dir = built();
    const sigs = mkdtempSync(join(tmpdir(), "recovery-sigs-"));
    try {
      const first = stampRecovery(dir, APEX, sigs);
      expect(first.signature).toBeNull();
      writeFileSync(join(sigs, `${first.manifestSha256}.json`), JSON.stringify(signed(first.manifestSha256)));
      const second = stampRecovery(dir, APEX, sigs);
      expect(second.manifestSha256).toBe(first.manifestSha256);
      expect(existsSync(join(dir, "release-signature.json"))).toBe(true);
      expect(Object.keys(recoveryManifest(dir, APEX).files)).not.toContain("/release-manifest.json");
    } finally {
      rmSync(dir, { recursive: true, force: true });
      rmSync(sigs, { recursive: true, force: true });
    }
  });
});

describe("the recovery release signature", () => {
  const sha = "b".repeat(64);
  const want = { manifestSha256: sha, apex: APEX, now: 1_800_000_000_000 };

  it("verifies the YubiKey half and the PQ half under the pin", () => {
    expect(verifyRecoveryRelease(signed(sha), want, PIN)).toMatchObject({ ok: true, statement: { commit: COMMIT } });
    expect(new TextDecoder().decode(canonicalRecoveryRelease({ manifestSha256: sha, commit: COMMIT, issuedAt: 7 }))).toBe(`flagship/recovery-release/v1|${sha}|${COMMIT}|7`);
  });

  it("refuses another build, another apex, another key, a forged signature and a missing or unpinned PQ half", () => {
    const r = (doc: unknown, pin = PIN) => verifyRecoveryRelease(doc, want, pin);
    expect(r(signed("c".repeat(64)))).toEqual({ ok: false, reason: "manifest-mismatch" });
    expect(r(signed(sha, { apex: "gym.flagshipserver.com" }))).toEqual({ ok: false, reason: "apex-mismatch" });
    expect(r(signed(sha, {}, { key: new Uint8Array(32).fill(9) }))).toEqual({ ok: false, reason: "signature-invalid" });
    expect(r(signed(sha, { signedBy: hex(ed.getPublicKey(new Uint8Array(32).fill(9))) }))).toEqual({ ok: false, reason: "unpinned-signer" });
    expect(r(signed(sha, { commit: "d".repeat(40) }))).toEqual({ ok: false, reason: "signature-invalid" });
    expect(r(signed(sha, {}, { pq: false }))).toEqual({ ok: false, reason: "pq-missing" });
    expect(r(signed(sha), { ...PIN, pqKeyIds: ["00".repeat(32)] })).toEqual({ ok: false, reason: "pq-key-not-pinned" });
    const pqForged = signed(sha) as { pq: { signature: string } };
    pqForged.pq.signature = "00" + pqForged.pq.signature.slice(2);
    expect(r(pqForged)).toEqual({ ok: false, reason: "pq-signature-invalid" });
    expect(r(signed(sha, { v: 2 }))).toEqual({ ok: false, reason: "unsupported-version" });
    expect(r(signed(sha, { issuedAt: 1_900_000_000_000 }))).toEqual({ ok: false, reason: "not-yet-valid" });
    expect(r(null)).toEqual({ ok: false, reason: "malformed" });
  });

  it("pins the release YubiKey and the pinned PQ release key", () => {
    expect(RECOVERY_RELEASE_PIN.ed25519PubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(RECOVERY_RELEASE_PIN.pqKeyIds).toEqual(RELEASE_PQ_PIN.keyIds);
    expect(RECOVERY_RELEASE_PIN.pqKeyIds.length).toBeGreaterThan(0);
    // the pinned Ed25519 key is the one the committed release-key binding names
    const bindings = JSON.parse(readFileSync(join(ROOT, ".maintainers/release-pq/bindings/1c07f1ffe8e6e8b8.json"), "utf8"));
    expect(bindings.ed25519PubHex).toBe(RECOVERY_RELEASE_PIN.ed25519PubHex);
    expect(releasePqKeyId(bindings.ed25519PubHex, bindings.mldsaPubHex)).toBe(RECOVERY_RELEASE_PIN.pqKeyIds[0]);
  });
});

describe("scripts/deploy-recovery-static.sh refuses", () => {
  const sha = "b".repeat(64);
  const good = verifyRecoveryRelease(signed(sha), { manifestSha256: sha, apex: APEX, now: 1_800_000_000_000 }, PIN);
  const base: RecoveryDeployFacts = {
    target: "prod",
    onMain: true,
    clean: true,
    env: { FLAGSHIP_RECOVERY_DEPLOY_TOKEN: "rt", FLAGSHIP_RECOVERY_ACCOUNT_ID: "acct" },
    args: [],
    ancestry: ["-zsh", "bash scripts/deploy-recovery-static.sh"],
    signature: good,
    signedCommitInHistory: true,
  };
  const why = (over: Partial<RecoveryDeployFacts>) => recoveryDeployGuardFindings({ ...base, ...over }).join("\n");

  it("nothing, for a clean signed main build on its own token", () => {
    expect(recoveryDeployGuardFindings(base)).toEqual([]);
  });

  it("an unsigned, wrongly signed or orphaned build", () => {
    expect(why({ signature: null })).toMatch(/no signature in release\/recovery\//);
    expect(why({ signature: { ok: false, reason: "pq-missing" } })).toMatch(/does not verify under RECOVERY_RELEASE_PIN \(pq-missing\)/);
    expect(why({ signedCommitInHistory: false })).toMatch(/not an ancestor of HEAD/);
  });

  it("off main, a dirty tree, and extra wrangler arguments, with no override", () => {
    expect(why({ onMain: false })).toMatch(/not on origin\/main/);
    expect(why({ clean: false })).toMatch(/uncommitted changes/);
    expect(why({ args: ["--name", "flagship-com"] })).toMatch(/unexpected arguments/);
    expect(why({ onMain: false, env: { ...base.env, FLAGSHIP_WEBAPP_DEPLOY_OVERRIDE: "I-AM-SHIPPING-AN-UNVERIFIED-TREE-TO-THE-PRODUCTION-WEBAPP-HOSTNAMES" } })).toMatch(/not on origin\/main/);
  });

  it("without its own token, with the broad token in its place, or with the gym's token too", () => {
    expect(why({ env: { FLAGSHIP_RECOVERY_ACCOUNT_ID: "acct", CLOUDFLARE_API_TOKEN: "broad" } })).toMatch(/FLAGSHIP_RECOVERY_DEPLOY_TOKEN is not set/);
    expect(why({ env: { ...base.env, CLOUDFLARE_API_TOKEN: "rt" } })).toMatch(/CLOUDFLARE_API_TOKEN holds the recovery token/);
    expect(why({ env: { ...base.env, FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN: "g" } })).toMatch(/hold only the token/);
    expect(why({ env: { FLAGSHIP_RECOVERY_DEPLOY_TOKEN: "rt" } })).toMatch(/FLAGSHIP_RECOVERY_ACCOUNT_ID is not set/);
  });

  it("inside the .com, webapp, release or gym pipelines", () => {
    expect(why({ ancestry: ["bash ../../scripts/predeploy-com.sh"] })).toMatch(/the \.com deploy/);
    expect(why({ ancestry: ["npm run deploy"] })).toMatch(/the \.com deploy/);
    expect(why({ ancestry: ["bash scripts/deploy-webapp-static.sh"] })).toMatch(/the webapp deploy/);
    expect(why({ ancestry: ["bash scripts/release.sh --phase B"] })).toMatch(/release\.sh/);
    expect(why({ ancestry: ["bash scripts/gym-refresh.sh"] })).toMatch(/under the gym/);
    expect(why({ env: { ...base.env, FLAGSHIP_GYM_DEPLOY: "1" } })).toMatch(/gym environment/);
  });

  it("the gym twin needs its own token and a clean tree, not the YubiKey signature", () => {
    const gym: RecoveryDeployFacts = { ...base, target: "gym", env: { FLAGSHIP_RECOVERY_GYM_DEPLOY_TOKEN: "g", FLAGSHIP_RECOVERY_ACCOUNT_ID: "acct" }, signature: null, onMain: false };
    expect(recoveryDeployGuardFindings(gym)).toEqual([]);
    expect(recoveryDeployGuardFindings({ ...gym, env: { ...gym.env, FLAGSHIP_RECOVERY_DEPLOY_TOKEN: "rt" } }).join("\n")).toMatch(/hold only the token/);
    expect(recoveryDeployGuardFindings({ ...gym, ancestry: ["bash ../../scripts/predeploy-com.sh"] }).join("\n")).toMatch(/the \.com deploy/);
    expect(recoveryDeployGuardFindings({ ...gym, clean: false }).join("\n")).toMatch(/uncommitted/);
  });
});

describe("the .com and webapp pipelines refuse the recovery surface", () => {
  const comToml = readFileSync(join(ROOT, "apps/com/wrangler.toml"), "utf8");

  it("the tree as committed is clean", () => {
    expect(recoveryIsolationFindings(ROOT, comToml, {})).toEqual([]);
  });

  it("a recovery. route on flagship-com, or the recovery token in reach", () => {
    const routed = comToml.replace(/^routes = \[\n/m, 'routes = [\n  { pattern = "recovery.flagshipserver.com", custom_domain = true },\n');
    expect(recoveryIsolationFindings(ROOT, routed, {}).map((f) => f.message).join("\n")).toMatch(/routes a recovery\. host/);
    expect(recoveryIsolationFindings(ROOT, comToml, { FLAGSHIP_RECOVERY_DEPLOY_TOKEN: "rt" }).map((f) => f.message).join("\n")).toMatch(/must never be in the \.com or webapp pipeline/);
  });

  it("the deploy script runs the guard first and wrangler with nothing but its own token", () => {
    const sh = readFileSync(join(ROOT, "scripts/deploy-recovery-static.sh"), "utf8");
    const guard = sh.indexOf("npx tsx scripts/recovery-release.ts deploy-guard");
    const deploy = sh.indexOf('"$wrangler_bin" deploy');
    expect(guard).toBeGreaterThan(0);
    expect(deploy).toBeGreaterThan(guard);
    expect(sh).toMatch(/env -i/);
    expect(sh).toContain('CLOUDFLARE_API_TOKEN="$token"');
    expect(sh).toContain("verify-live");
    expect(readFileSync(join(ROOT, "scripts/deploy-webapp-static.sh"), "utf8")).not.toMatch(/recovery-static|deploy-recovery/);
    expect(readFileSync(join(ROOT, "apps/com/package.json"), "utf8")).not.toMatch(/recovery-static|deploy-recovery/);
  });

  it("the recovery Worker owns recovery. (and its gym twin recovery.gym.) and nothing else", () => {
    const t = readFileSync(join(ROOT, "apps/recovery-static/wrangler.toml"), "utf8");
    expect(t).toMatch(/^name = "flagship-recovery"$/m);
    const patterns = [...t.matchAll(/pattern = "([^"]+)"/g)].map((m) => m[1]);
    expect(patterns).toEqual(["recovery.flagshipserver.com", "recovery.gym.flagshipserver.com"]);
    expect(t).toMatch(/not_found_handling = "none"/);
  });
});

describe("after the upload: the live host must serve the signed build", () => {
  it("reports every file whose live bytes differ or that is missing", async () => {
    const dir = built();
    try {
      const fake = (async (url: string) => {
        const path = new URL(url).pathname;
        if (path === "/recovery.css") return new Response("tampered", { status: 200 });
        if (path === "/recovery.js") return new Response("", { status: 404 });
        const rel = path === "/" ? "index.html" : path.slice(1);
        return new Response(readFileSync(join(dir, rel)), { status: 200 });
      }) as unknown as typeof fetch;
      const bad = await liveMismatches("https://recovery.flagshipserver.com", dir, fake);
      expect([...bad].sort()).toEqual(["/recovery.css: live bytes differ from the signed build", "/recovery.js: HTTP 404"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
