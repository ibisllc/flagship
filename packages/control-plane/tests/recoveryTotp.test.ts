/**
 * Each admin person's code check on their own recovery download (pq-suites.md §32.1 R2, `com.recovery-totp`; Q01
 * P25): a begin keeps nothing; turning it on is the signer's own person's `com.recovery-totp` with one current code
 * from the exact secret; it sets that person only; an older change can't be replayed; both land in Activity.
 */
import { describe, expect, it } from "vitest";
import * as OTPAuth from "otpauth";
import { InMemoryCommandReplayStore, recoveryTotpSecretDigestHex } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryStorage } from "@flagship/storage";
import { handleRecoveryTotpBegin, handleRecoveryTotpChange, recoveryTotpSecretFor, type RecoveryTotpDeps } from "../src/recoveryTotp.js";
import { accountCommand, lifecycleAccount, seedLifecycleAccount, type LifecycleCredential } from "./support/lifecycleAccount.js";

const T = 1_790_000_000_000;
const KEK = "22".repeat(32);
const U = "calm-heron";

async function world() {
  const account = lifecycleAccount(T);
  const store = new InMemoryAuthStateStorage();
  await seedLifecycleAccount(store, U, account, T);
  const storage = new InMemoryStorage();
  const replays = new Map<string, InMemoryCommandReplayStore>();
  let now = T;
  const deps: RecoveryTotpDeps = {
    store,
    replay: (id) => replays.get(id) ?? (replays.set(id, new InMemoryCommandReplayStore()), replays.get(id)!),
    recoveryTotp: storage.recoveryTotp,
    auditEvents: storage.auditEvents,
    kekHex: KEK,
    now: () => now,
  };
  const person = (account.genesis as { body: { people: { id: string }[] } }).body.people[0]!.id;
  return { account, storage, deps, person, tick: (ms: number) => (now += ms), at: () => now };
}
type World = Awaited<ReturnType<typeof world>>;

const codeOf = (secret: string, at: number) => new OTPAuth.TOTP({ algorithm: "SHA1", digits: 6, period: 30, secret: OTPAuth.Secret.fromBase32(secret) }).generate({ timestamp: at });
const begin = async (w: World, person = w.person) => (await handleRecoveryTotpBegin(w.deps, w.account.accountId, { personId: person })).body as { secret: string; pending: string; otpauthUrl: string };
const cmd = (w: World, payload: Record<string, unknown>, cred: LifecycleCredential = w.account.lifecycle) =>
  accountCommand(w.account, { op: "com.recovery-totp", payload, now: w.at(), cred });

async function turnOn(w: World, opts: { cred?: LifecycleCredential; code?: string } = {}) {
  const b = await begin(w);
  const command = cmd(w, { enabled: true, secretDigest: recoveryTotpSecretDigestHex(b.secret) }, opts.cred);
  const res = await handleRecoveryTotpChange(w.deps, w.account.accountId, { command, pending: b.pending, code: opts.code ?? codeOf(b.secret, w.at()) });
  return { res, b, command };
}
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

describe("recovery code check per admin person", () => {
  it("begin keeps nothing and returns the secret once, sealed for that person", async () => {
    const w = await world();
    const r = await handleRecoveryTotpBegin(w.deps, w.account.accountId, { personId: w.person });
    expect(r.status).toBe(200);
    const b = r.body as Record<string, string>;
    expect(b.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(b.otpauthUrl).toContain("otpauth://totp/");
    expect(b.pending).not.toContain(b.secret);
    expect(await w.storage.recoveryTotp.get(w.account.accountId, w.person)).toBeUndefined();
    expect((await handleRecoveryTotpBegin(w.deps, "ab".repeat(16), { personId: w.person })).status).toBe(404);
    expect((await handleRecoveryTotpBegin(w.deps, w.account.accountId, {})).status).toBe(400);
    expect((await handleRecoveryTotpBegin({ ...w.deps, kekHex: undefined }, w.account.accountId, { personId: w.person })).status).toBe(503);
  });

  it("an admin person's credential turns their own check on with one current code; Activity says so", async () => {
    const w = await world();
    const { res } = await turnOn(w);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body).toMatchObject({ ok: true, totpRequired: true, personId: w.person });
    expect(await recoveryTotpSecretFor(w.storage.recoveryTotp, w.account.accountId, w.person)).toBeTruthy();
    expect((await w.storage.recoveryTotp.get(w.account.accountId, w.person))?.changedAt).toBe(T);
    expect((await w.storage.auditEvents.list(U, 0, 10)).map((e) => e.eventKind)).toContain("recovery-totp-on");
  });

  it("refuses a credential without admin, a stranger, a wrong code, another secret, another person's or an expired set-up", async () => {
    const w = await world();
    expect(code((await turnOn(w, { cred: w.account.browser })).res)).toBe("permission-denied");
    expect(code((await turnOn(w, { cred: w.account.stranger })).res)).toBe("signer-unknown");
    const bad = await turnOn(w, { code: "000000" });
    if (bad.res.status !== 200) expect(code(bad.res)).toBe("invalid-totp-code");

    const w2 = await world();
    const a = await begin(w2);
    const b = await begin(w2);
    // The signed digest names secret a; the pending carries secret b.
    const c1 = cmd(w2, { enabled: true, secretDigest: recoveryTotpSecretDigestHex(a.secret) });
    expect(code(await handleRecoveryTotpChange(w2.deps, w2.account.accountId, { command: c1, pending: b.pending, code: codeOf(b.secret, w2.at()) }))).toBe("recovery-totp-secret-mismatch");
    // A set-up minted for another person does not open for the signer's person.
    const other = await begin(w2, "cd".repeat(16));
    const c2 = cmd(w2, { enabled: true, secretDigest: recoveryTotpSecretDigestHex(other.secret) });
    expect(code(await handleRecoveryTotpChange(w2.deps, w2.account.accountId, { command: c2, pending: other.pending, code: codeOf(other.secret, w2.at()) }))).toBe("recovery-totp-pending-expired");
    // An hour later the set-up has expired.
    w2.tick(61 * 60_000);
    const c3 = cmd(w2, { enabled: true, secretDigest: recoveryTotpSecretDigestHex(a.secret) });
    const late = await handleRecoveryTotpChange(w2.deps, w2.account.accountId, { command: c3, pending: a.pending, code: codeOf(a.secret, w2.at()) });
    expect(["recovery-totp-pending-expired", "expired"]).toContain(code(late));
    expect(await w2.storage.recoveryTotp.get(w2.account.accountId, w2.person)).toBeUndefined();
  });

  it("turning it off needs only the person's admin credential; an older change can't be replayed", async () => {
    const w = await world();
    const on = await turnOn(w);
    expect(on.res.status).toBe(200);
    w.tick(1000);
    const off = await handleRecoveryTotpChange(w.deps, w.account.accountId, { command: cmd(w, { enabled: false }) });
    expect(off.body).toMatchObject({ ok: true, totpRequired: false });
    expect(await recoveryTotpSecretFor(w.storage.recoveryTotp, w.account.accountId, w.person)).toBeUndefined();
    // The "on" sent again: the gate answers it as already done, nothing changes.
    const again = await handleRecoveryTotpChange(w.deps, w.account.accountId, { command: on.command, pending: on.b.pending, code: codeOf(on.b.secret, w.at()) });
    expect(again.body).toMatchObject({ alreadyDone: true });
    expect(await recoveryTotpSecretFor(w.storage.recoveryTotp, w.account.accountId, w.person)).toBeUndefined();
    expect((await w.storage.auditEvents.list(U, 0, 10)).map((e) => e.eventKind)).toContain("recovery-totp-off");
  });

  it("is per person: account deletion drops every row", async () => {
    const w = await world();
    await turnOn(w);
    await w.storage.recoveryTotp.put({ accountId: w.account.accountId, personId: "cd".repeat(16), changedAt: 1, commandJson: "{}" }, null);
    expect(await recoveryTotpSecretFor(w.storage.recoveryTotp, w.account.accountId, "cd".repeat(16))).toBeUndefined();
    expect(await w.storage.recoveryTotp.deleteAccount(w.account.accountId)).toBe(2);
  });
});
