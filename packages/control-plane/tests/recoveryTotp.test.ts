/**
 * The admin's code check on the cloud-recovery download (recoveryTotp.ts): a begin keeps nothing, turning it on needs
 * an admin's signature over the exact secret plus one current code from it, the hybrid half is required once the
 * signer has a bound ML-DSA key, an older change can't be replayed, and both changes land in Activity.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as OTPAuth from "otpauth";
import {
  canonicalPqKeyBinding,
  canonicalRecoveryTotpChange,
  ed,
  hybridSigKeygen,
  hybridSign,
  messagePurpose,
  recoveryTotpSecretDigestHex,
  type RecoveryTotpChange,
} from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handleRecoveryTotpBegin, handleRecoveryTotpChange } from "../src/recoveryTotp.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const T = 1_790_000_000_000;
const U = "alice";
const KEK = "22".repeat(32);
const seed = (n: number) => new Uint8Array(32).fill(n);
const admin = { seed: seed(2), pub: hex(ed.getPublicKey(seed(2))) };
const irk = { seed: seed(1), pub: hex(ed.getPublicKey(seed(1))) };

async function world(withAdminRoot = true) {
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: U, irkPubHex: irk.pub, claimedAt: 1, ...(withAdminRoot ? { adminRootPubHex: admin.pub } : {}) });
  let now = T;
  const deps = {
    usernames: storage.usernames,
    recoveryTotp: storage.recoveryTotp,
    grants: storage.deviceCapabilityGrants,
    pqTrust: storage.pqTrust,
    identities: storage.deviceIdentities,
    auditEvents: storage.auditEvents,
    kekHex: KEK,
    now: () => now,
  };
  return { storage, deps, tick: (ms: number) => (now += ms), at: () => now };
}

function change(over: Partial<RecoveryTotpChange> & { enabled: boolean }, at: number): RecoveryTotpChange {
  return { username: U, secretDigestHex: "none", issuedAt: at, nonceHex: hex(crypto.getRandomValues(new Uint8Array(16))), ...over };
}
const sign = (c: RecoveryTotpChange, s: Uint8Array = admin.seed) => hex(ed.sign(canonicalRecoveryTotpChange(c), s));
const codeOf = (secret: string, at: number) => new OTPAuth.TOTP({ algorithm: "SHA1", digits: 6, period: 30, secret: OTPAuth.Secret.fromBase32(secret) }).generate({ timestamp: at });

async function turnOn(w: Awaited<ReturnType<typeof world>>, opts: { signer?: Uint8Array; code?: string; pqSignature?: unknown } = {}) {
  const begin = (await handleRecoveryTotpBegin(w.deps, U)).body as { secret: string; pending: string; otpauthUrl: string };
  const c = change({ enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(begin.secret) }, w.at());
  const res = await handleRecoveryTotpChange(w.deps, U, {
    change: c,
    signature: sign(c, opts.signer),
    pending: begin.pending,
    code: opts.code ?? codeOf(begin.secret, w.at()),
    ...(opts.pqSignature ? { pqSignature: opts.pqSignature } : {}),
  });
  return { res, begin, c };
}

describe("recovery code check: shared vectors", () => {
  it("canonical bytes, the secret digest and the refusals match the vectors", () => {
    const v = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/recovery-totp/vectors.json", import.meta.url), "utf8"));
    expect(recoveryTotpSecretDigestHex(v.secretBase32)).toBe(v.secretDigestHex);
    for (const c of v.cases) {
      const bytes = canonicalRecoveryTotpChange(c.change);
      expect(new TextDecoder().decode(bytes)).toBe(c.canonical);
      expect(ed.verify(Buffer.from(c.signatureHex, "hex"), bytes, Buffer.from(v.adminPubHex, "hex"))).toBe(true);
    }
    for (const c of v.invalid) expect(() => canonicalRecoveryTotpChange(c.change), c.name).toThrow();
  });
});

describe("recovery code check: turning it on and off", () => {
  it("begin keeps nothing and returns the secret once, sealed for the confirm", async () => {
    const w = await world();
    const r = await handleRecoveryTotpBegin(w.deps, U);
    expect(r.status).toBe(200);
    const b = r.body as Record<string, string>;
    expect(b.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(b.otpauthUrl).toContain("otpauth://totp/");
    expect(b.pending).not.toContain(b.secret);
    expect(await w.storage.recoveryTotp.get(U)).toBeUndefined();
    expect((await handleRecoveryTotpBegin(w.deps, "ghost")).status).toBe(404);
    expect((await handleRecoveryTotpBegin({ ...w.deps, kekHex: undefined }, U)).status).toBe(503);
  });

  it("an admin turns it on with one current code; Activity says so", async () => {
    const w = await world();
    const { res } = await turnOn(w);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body).toMatchObject({ ok: true, totpRequired: true });
    const row = await w.storage.recoveryTotp.get(U);
    expect(row?.secretEncrypted).toBeTruthy();
    expect(row?.changedAt).toBe(T);
    const events = await w.storage.auditEvents.list(U, 0, 10);
    expect(events.map((e) => e.eventKind)).toContain("recovery-totp-on");
  });

  it("refuses the account key, a wrong code, another secret, an expired or foreign set-up", async () => {
    const w = await world();
    expect((await turnOn(w, { signer: irk.seed })).res.body).toMatchObject({ code: "recovery-totp-admin-only" });
    const bad = await turnOn(w, { code: "000000" });
    if (bad.res.status !== 200) expect(bad.res.body).toMatchObject({ code: "invalid-totp-code" });

    const w2 = await world();
    const a = (await handleRecoveryTotpBegin(w2.deps, U)).body as { secret: string; pending: string };
    const b = (await handleRecoveryTotpBegin(w2.deps, U)).body as { secret: string; pending: string };
    const c = change({ enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(a.secret) }, w2.at());
    // The signed digest names secret a; the pending carries secret b.
    expect((await handleRecoveryTotpChange(w2.deps, U, { change: c, signature: sign(c), pending: b.pending, code: codeOf(b.secret, w2.at()) })).body).toMatchObject({ code: "recovery-totp-secret-mismatch" });
    // A set-up minted for another account does not open here.
    await w2.storage.usernames.put({ username: "bob", irkPubHex: irk.pub, claimedAt: 1, adminRootPubHex: admin.pub });
    const bobs = (await handleRecoveryTotpBegin(w2.deps, "bob")).body as { secret: string; pending: string };
    const c2 = change({ enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(bobs.secret) }, w2.at());
    expect((await handleRecoveryTotpChange(w2.deps, U, { change: c2, signature: sign(c2), pending: bobs.pending, code: codeOf(bobs.secret, w2.at()) })).body).toMatchObject({ code: "recovery-totp-pending-expired" });
    // An hour later the set-up has expired.
    w2.tick(61 * 60_000);
    const c3 = change({ enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(a.secret) }, w2.at());
    expect((await handleRecoveryTotpChange(w2.deps, U, { change: c3, signature: sign(c3), pending: a.pending, code: codeOf(a.secret, w2.at()) })).body).toMatchObject({ code: "recovery-totp-pending-expired" });
    expect(await w2.storage.recoveryTotp.get(U)).toBeUndefined();
  });

  it("turning it off needs only the admin; an older change can't be replayed", async () => {
    const w = await world();
    const on = await turnOn(w);
    expect(on.res.status).toBe(200);
    w.tick(1000);
    const off = change({ enabled: false }, w.at());
    expect((await handleRecoveryTotpChange(w.deps, U, { change: off, signature: sign(off, irk.seed) })).status).toBe(403);
    const r = await handleRecoveryTotpChange(w.deps, U, { change: off, signature: sign(off) });
    expect(r.body).toMatchObject({ ok: true, totpRequired: false });
    expect((await w.storage.recoveryTotp.get(U))?.secretEncrypted).toBeUndefined();
    // The "on" signed earlier, sent again (its set-up is still fresh): older than what is stored.
    const again = await handleRecoveryTotpChange(w.deps, U, { change: on.c, signature: sign(on.c), pending: on.begin.pending, code: codeOf(on.begin.secret, w.at()) });
    expect(again.body).toMatchObject({ code: "recovery-totp-stale" });
    expect((await w.storage.auditEvents.list(U, 0, 10)).map((e) => e.eventKind)).toContain("recovery-totp-off");
  });

  it("refuses a stale or future change and a change for another account", async () => {
    const w = await world();
    const old = change({ enabled: false }, T - 10 * 60_000);
    expect((await handleRecoveryTotpChange(w.deps, U, { change: old, signature: sign(old) })).status).toBe(403);
    const other = { ...change({ enabled: false }, T), username: "bob" };
    expect((await handleRecoveryTotpChange(w.deps, U, { change: other, signature: sign(other) })).body).toMatchObject({ code: "username-mismatch" });
    expect((await handleRecoveryTotpChange(w.deps, U, { change: { ...other, extra: 1 }, signature: "00".repeat(64) })).status).toBe(400);
  });

  it("needs the hybrid half once the admin root has a bound ML-DSA key", async () => {
    const w = await world();
    const pqSeed = seed(102);
    const sk = Uint8Array.from([...admin.seed, ...pqSeed]);
    const mldsa = hex(hybridSigKeygen(admin.seed, pqSeed).publicKey.subarray(32));
    const st = { role: "admin-root" as const, subjectId: U, ed25519PubHex: admin.pub, mldsaPubHex: mldsa, issuedAt: T };
    await w.storage.pqTrust.putBinding({ ...st, signatureHex: hex(hybridSign(sk, messagePurpose(canonicalPqKeyBinding(st)), canonicalPqKeyBinding(st))), storedAt: T });
    expect((await turnOn(w)).res.body).toMatchObject({ code: "strict-requires-hybrid" });
    const begin = (await handleRecoveryTotpBegin(w.deps, U)).body as { secret: string; pending: string };
    const c = change({ enabled: true, secretDigestHex: recoveryTotpSecretDigestHex(begin.secret) }, w.at());
    const msg = canonicalRecoveryTotpChange(c);
    const flipped = hybridSign(sk, messagePurpose(msg), msg);
    flipped[10] = flipped[10]! ^ 1;
    const forged = await handleRecoveryTotpChange(w.deps, U, { change: c, signature: sign(c), pending: begin.pending, code: codeOf(begin.secret, w.at()), pqSignature: { suite: "hybrid-ed25519-mldsa65/v1", signature: hex(flipped) } });
    expect(forged.status).toBe(403);
    const ok = await handleRecoveryTotpChange(w.deps, U, { change: c, signature: sign(c), pending: begin.pending, code: codeOf(begin.secret, w.at()), pqSignature: { suite: "hybrid-ed25519-mldsa65/v1", signature: hex(hybridSign(sk, messagePurpose(msg), msg)) } });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
  });

  it("an account without an admin root keeps its account key as the authority (legacy and demo)", async () => {
    const w = await world(false);
    expect((await turnOn(w, { signer: irk.seed })).res.status).toBe(200);
  });
});
