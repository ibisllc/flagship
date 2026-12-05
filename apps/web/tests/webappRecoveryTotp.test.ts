// Each admin person's code check on their own recovery download, webapp side (pq-suites.md §32.1 R2, Q01 P25): the
// secret digest is the shared one, begin names this browser's person, and turning it on and off sends the person's
// `com.recovery-totp` command with the set-up and one code (on) or neither (off).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

const session = { accountId: "ab".repeat(16), credId: "c1", authState: { body: { credentials: [{ id: "c1", person: "cd".repeat(16) }] } } };
vi.mock("../public/webapp/lib/state.js", () => ({ getSession: () => session }));

// @ts-expect-error plain browser module
import { beginRecoveryTotp, recoveryTotpSecretDigestHex, sessionPerson, setRecoveryTotp, RECOVERY_TOTP_ERRORS } from "../public/webapp/lib/recoveryTotp.js";

const v = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/recovery-totp/vectors.json"), "utf8"));

describe("recovery code check per person: the requests", () => {
  it("the secret digest matches the shared vectors; the person comes from the verified head", async () => {
    expect(await recoveryTotpSecretDigestHex(v.secretBase32)).toBe(v.secretDigestHex);
    expect(sessionPerson(session)).toBe("cd".repeat(16));
    expect(sessionPerson({ ...session, credId: "other" })).toBeNull();
  });

  it("begin names the person; on carries the command naming the secret, the set-up and the code; off carries neither", async () => {
    const sent: Array<{ url: string; body: Record<string, any> }> = [];
    const fetch = async (url: string, init: RequestInit) => {
      sent.push({ url, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const signCommand = vi.fn(async (_s: unknown, x: { op: string; payload: Record<string, unknown> }) => ({ op: x.op, payload: x.payload, sig: "x" }));
    await beginRecoveryTotp({ fetch, apex: "https://x" });
    expect(sent[0]!.url).toBe(`https://x/api/accounts/${"ab".repeat(16)}/recovery-totp/begin`);
    expect(sent[0]!.body).toEqual({ personId: "cd".repeat(16) });
    await setRecoveryTotp({ enabled: true, begin: { secret: v.secretBase32, pending: "sealed" }, code: "123 456" }, { fetch, signCommand, apex: "https://x" });
    expect(sent[1]!.url).toBe(`https://x/api/accounts/${"ab".repeat(16)}/recovery-totp`);
    expect(sent[1]!.body).toMatchObject({ command: { op: "com.recovery-totp", payload: { enabled: true, secretDigest: v.secretDigestHex } }, pending: "sealed", code: "123456" });
    await setRecoveryTotp({ enabled: false }, { fetch, signCommand, apex: "https://x" });
    expect(sent[2]!.body.command.payload).toEqual({ enabled: false });
    expect(sent[2]!.body.pending).toBeUndefined();
    expect(sent[2]!.body.code).toBeUndefined();
  });

  it("says the admin-only sentence for a credential of a member", async () => {
    const fetch = async () => new Response(JSON.stringify({ code: "recovery-totp-admin-only", error: "x" }), { status: 403 });
    await expect(setRecoveryTotp({ enabled: false }, { fetch, signCommand: async () => ({}), apex: "https://x" })).rejects.toThrow(RECOVERY_TOTP_ERRORS["recovery-totp-admin-only"]);
  });
});
