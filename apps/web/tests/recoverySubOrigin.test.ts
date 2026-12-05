import { describe, expect, it } from "vitest";
import { buildServer } from "../src/server.js";

/**
 * Task #73 — Sub-origin isolation for the WebAuthn-PRF recovery flow.
 *
 * The recovery page lives at `apps/web/public/recovery/`. In production
 * its own Worker (apps/recovery-static) serves it at `https://recovery.flagshipserver.com/`; in
 * the Fastify dev/test harness the same disk path is reachable at
 * `/recovery/...`.
 *
 * These tests pin the assets are wired up correctly + that the JS
 * declares the right rpId, postMessage origin, and crypto primitives.
 */
describe("recovery sub-origin static surface", () => {
  it("/recovery/ serves the dedicated recovery HTML shell", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("Flagship recovery");
    // Strict-mode JS module — no inline scripts at all on this origin.
    expect(r.body).toContain('<script type="module" src="/recovery.js">');
    expect(r.body).not.toContain("<script>");
    // No inline styles either.
    expect(r.body).not.toContain("style=");
    // The page declares the canonical sub-origin in its footer for
    // operator + reviewer-visible confirmation.
    expect(r.body).toContain("recovery.flagshipserver.com");
  });

  it("/recovery/recovery.js declares rpId = recovery.flagshipserver.com (NOT the apex)", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/recovery.js" });
    expect(r.statusCode).toBe(200);
    // The whole point of Task #73 is that the rpId is the sub-origin.
    expect(r.body).toContain('const RP_ID = OWN_HOST;');
    // One constant names the recovery host (the owner may move it); the RP ID is always the page's own host.
    expect(r.body).toContain('const RECOVERY_HOST_PREFIX = "recovery.";');
    expect(r.body).toMatch(/OWN_HOST = typeof location !== "undefined" && location\.hostname\.startsWith\(RECOVERY_HOST_PREFIX\) \? location\.hostname : `\$\{RECOVERY_HOST_PREFIX\}\$\{PROD_APEX_HOST\}`/);
    expect(r.body).toContain('const PROD_APEX_HOST = "flagshipserver.com";');
    // Critically NOT the apex — if this regresses an apex XSS could
    // reach the credential again.
    expect(r.body).not.toContain('const RP_ID = "flagshipserver.com"');
  });

  it("/recovery/recovery.js postMessages only to https://webapp.flagshipserver.com", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/recovery.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("PARENT_ORIGIN = `https://webapp.${APEX_HOST}`");
    // origin check on inbound messages
    expect(r.body).toContain("ev.origin !== PARENT_ORIGIN");
  });

  it("/recovery/recovery.js runs signup and enrol with WebAuthn PRF on this origin only", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/recovery.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("navigator.credentials.create");
    expect(r.body).toContain("navigator.credentials.get");
    expect(r.body).toContain("prf: { eval:");
    expect(r.body).toContain('userVerification: "required"');
    expect(r.body).toContain('from "./rsFlows.js"');
    // Record v3 and the UMK-in / UMK-out popup modes are gone (Q01 P12, owner decision D1).
    expect(r.body).not.toContain("flagship-recovery-enroll-payload");
    expect(r.body).not.toContain("flagship-recovery-recover-result");
    expect(r.body).not.toMatch(/\bumk\s*:/);
    expect(r.body).not.toContain("adminRootWrapKey");
  });

  it("the postMessage peer is checked by origin AND by window", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/recovery.js" });
    expect(r.body).toContain("ev.source !== window.opener");
    expect(r.body).toContain("window.opener.postMessage(msg, PARENT_ORIGIN)");
  });

  it("/recovery/recovery.css is reachable and self-hosted", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/recovery.css" });
    expect(r.statusCode).toBe(200);
    expect(r.headers["content-type"]).toMatch(/text\/css/);
    // No external @import / url(http...) — sub-origin must be hermetic
    // (the Worker's CSP forbids third-party fetches anyway, but we
    // also want clean reviewer-friendly source).
    expect(r.body).not.toMatch(/@import\s+url\(["']?https?:/);
  });
});

describe("webapp lib/recoverySurface.js — drives the surface", () => {
  it("opens the recovery origin as a top-level popup and pins its origin and window", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/webapp/lib/recoverySurface.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("window.open(");
    expect(r.body).toContain("ev.origin !== origin || ev.source !== popup");
    expect(r.body).toContain("acceptEnrolResult");
  });
});

describe("the passphrase and the UMK stay on the recovery origin", () => {
  it("rsSurface.js derives the record v4 PRF salt with the vendored Argon2id", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/rsSurface.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toMatch(/import\s*\{\s*argon2id\s*\}\s*from\s*["'].\/vendor\/noble-hashes\/argon2.js["']/);
    expect(r.body).toContain('"flagship/recovery-argon2/v4"');
    expect(r.body).toContain('"flagship/recovery-salt/v4"');
  });

  it("vendored noble argon2 module is reachable + minified-but-readable", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/vendor/noble-hashes/argon2.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("export ");
    expect(r.body).toContain("argon2id");
  });

  it("the flows wipe the UMK, the recovery seeds and the PRF outputs", async () => {
    const app = buildServer();
    const r = await app.inject({ method: "GET", url: "/recovery/rsFlows.js" });
    expect(r.statusCode).toBe(200);
    expect(r.body).toContain("wipe(umk, srk, ra.edSeed, ra.mldsaXi, ra.escrowKemSeed, ...tmp)");
    expect(r.body).toContain("wipe(f.umk, f.srk, f.prfSecond)");
  });
});
