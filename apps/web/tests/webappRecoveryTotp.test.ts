// The admin's code check on the cloud-recovery download, webapp side: the canonical bytes and secret digest match
// the shared vectors (packages/protocol/test-vectors/recovery-totp), and turning it on and off sends exactly the
// signed change, the set-up and one code.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

vi.mock("../public/webapp/lib/state.js", () => ({ getSession: () => ({ umk: null, username: "alice" }) }));

// @ts-expect-error plain browser module
import { canonicalRecoveryTotpBytes, recoveryTotpSecretDigestHex, setRecoveryTotp, RECOVERY_TOTP_ERRORS } from "../public/webapp/lib/recoveryTotp.js";

const v = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/recovery-totp/vectors.json"), "utf8"));

describe("recovery code check: shared vectors", () => {
  it("canonical bytes, digest and refusals", async () => {
    expect(await recoveryTotpSecretDigestHex(v.secretBase32)).toBe(v.secretDigestHex);
    for (const c of v.cases) expect(new TextDecoder().decode(canonicalRecoveryTotpBytes(c.change))).toBe(c.canonical);
    for (const c of v.invalid) expect(() => canonicalRecoveryTotpBytes(c.change), c.name).toThrow();
  });
});

describe("recovery code check: the requests", () => {
  it("on carries the signed change naming the secret, the set-up and the code; off carries neither", async () => {
    const sent: Array<{ url: string; body: Record<string, any> }> = [];
    const fetch = async (url: string, init: RequestInit) => {
      sent.push({ url, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ ok: true, totpRequired: sent.at(-1)!.body.change.enabled }), { status: 200 });
    };
    const sign = vi.fn(async () => ({ signatureHex: "ab".repeat(64), pqSignature: { suite: "hybrid-ed25519-mldsa65/v1", signature: "cd" } }));
    const begin = { secret: v.secretBase32, pending: "sealed" };
    await setRecoveryTotp({ username: "Alice", enabled: true, begin, code: "123 456" }, { fetch, sign, apex: "https://x", now: () => 5 });
    expect(sent[0]!.url).toBe("https://x/api/users/Alice/recovery-totp");
    expect(sent[0]!.body).toMatchObject({
      change: { username: "alice", enabled: true, secretDigestHex: v.secretDigestHex, issuedAt: 5 },
      signature: "ab".repeat(64),
      pqSignature: { suite: "hybrid-ed25519-mldsa65/v1" },
      pending: "sealed",
      code: "123456",
    });
    const bytes = (sign.mock.calls[0] as unknown[])[0] as Uint8Array;
    expect(new TextDecoder().decode(bytes)).toMatch(/^flagship\/recovery-totp\/v1\|alice\|on\|/);
    await setRecoveryTotp({ username: "alice", enabled: false }, { fetch, sign, apex: "https://x", now: () => 6 });
    expect(sent[1]!.body.change).toMatchObject({ enabled: false, secretDigestHex: "none" });
    expect(sent[1]!.body.pending).toBeUndefined();
    expect(sent[1]!.body.code).toBeUndefined();
  });

  it("says the admin-only sentence for a non-admin device", async () => {
    const fetch = async () => new Response(JSON.stringify({ code: "recovery-totp-admin-only", error: "x" }), { status: 403 });
    await expect(setRecoveryTotp({ username: "alice", enabled: false }, { fetch, sign: async () => ({ signatureHex: "00".repeat(64), pqSignature: null }), apex: "https://x" }))
      .rejects.toThrow(RECOVERY_TOTP_ERRORS["recovery-totp-admin-only"]);
  });
});
