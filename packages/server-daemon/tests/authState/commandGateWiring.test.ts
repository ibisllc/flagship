/**
 * The command gate (P03) on the holder's real head (P05): the 24-hour rule comes from authState.ts
 * `receiptFreshness` over head receipts P46 verified (R2), a command naming a newer state makes the box fetch it once, and with no trusted head
 * every command is `auth-state-unknown` (OT-7, AT-10).
 */
import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { accessExecutionBytes, commandOpId, hybridSign, signCommand, stateHash, TAG_ACCESS_EXECUTION, type AccessExecutionBody, type CommandUnsigned } from "@flagship/protocol";
import { BoxAuthStateHolder } from "../../src/authState/holder.js";
import { BoxCommandGate } from "../../src/commandGate.js";
import { Chain, FakeSource, newServer, type Cred } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
const HOUR = 3_600_000;
let dir: string;
let now: number;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "auth-gate-"));
  now = T0 + 24 * HOUR;
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

function command(c: Chain, by: Cred, op: string, payload: Record<string, unknown>, head = c.head): ReturnType<typeof signCommand> {
  const unsigned: CommandUnsigned = {
    v: 1,
    op,
    accountId: c.accountId,
    serverId: c.server.entry.serverId,
    signer: by.id,
    authVersion: head.body.version,
    stateHash: stateHash(head.body),
    payload: { ...payload, opId: commandOpId(now) },
    nonce: randomBytes(16).toString("hex"),
    issuedAt: now,
    expiresAt: now + 60_000,
  };
  return signCommand(unsigned, by.secret.subarray(0, 32), by.secret.subarray(32));
}

async function setup(c: Chain, src: FakeSource) {
  const holder = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: src, now: () => now, receiptKeys: () => c.authority.keys(now), accessReceiptCaPin: c.authority.caPin });
  await holder.load();
  await holder.sync();
  const gate = new BoxCommandGate({
    dataDir: dir,
    serverId: c.server.entry.serverId,
    state: () => holder.commandState(),
    refresh: () => holder.sync(),
    now: () => now,
  });
  return { holder, gate };
}

describe("command gate on the holder's head", () => {
  it("catches up after revocation only with the executing box's receipt", async () => {
    const c = new Chain(T0, newServer("home", { ed: new Uint8Array(32).fill(14), mldsa: new Uint8Array(32).fill(15) }));
    const old = c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.softAdmin, ["admin", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
    const accepted = command(c, c.softAdmin, "members.access-mode", { ref: "alice--notes", mode: "open" }, old);
    const executedAt = now + 1;
    const body: AccessExecutionBody = {
      v: 1, executedAt,
      headReceipt: c.authority.receipt({ accountId: c.accountId, version: old.body.version, stateHash: stateHash(old.body), pending: "none", issuedAt: now }) as AccessExecutionBody["headReceipt"],
      receiptKey: c.authority.cert as AccessExecutionBody["receiptKey"],
    };
    const secret = new Uint8Array(64).fill(14, 0, 32).fill(15, 32);
    const signature = Buffer.from(hybridSign(secret, TAG_ACCESS_EXECUTION, accessExecutionBytes(accepted, body))).toString("hex");
    const backdated = command(c, c.softAdmin, "members.access-mode", { ref: "alice--notes", mode: "members" }, old);
    c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"])] }, now + HOUR);
    now += 30 * 24 * HOUR;
    const src = new FakeSource(c, () => now);
    src.hopsServed = [...c.entries];
    const { holder } = await setup(c, src);
    expect(holder.head()?.body.version).toBe(3);
    expect(holder.verifyRelayedBoxCommand(accepted, { ...body, signature })).toEqual({ ok: true, cmd: accepted });
    expect(holder.verifyRelayedBoxCommand(backdated, undefined)).toMatchObject({ ok: false });
    expect(holder.verifyRelayedBoxCommand(backdated, { ...body, signature })).toMatchObject({ ok: false });
  });

  it("an F order needs a head receipt younger than 24 h; routine orders do not", async () => {
    const c = new Chain(T0);
    c.change({
      credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.member, ["order:apps", "order:lifecycle", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    // .com's answers carry a receipt older than 24 h (it covers adoption, not freshness).
    const src = new FakeSource(c, () => now - 25 * HOUR);
    src.hopsServed = [...c.entries];
    const { gate } = await setup(c, src);
    let ran = 0;
    const run = async () => {
      ran++;
      return { done: true };
    };
    expect(await gate.submit(command(c, c.member, "server.power", { action: "restart" }), run)).toMatchObject({ ok: false, code: "auth-state-stale" });
    expect(ran).toBe(0);
    // R2 column F (finding 1): an install needs a receipt too; withdrawing an API key does not.
    expect(await gate.submit(command(c, c.member, "app.uninstall", { ref: "notes" }), run)).toMatchObject({ ok: false, code: "auth-state-stale" });
    expect(await gate.submit(command(c, c.member, "app.api-key-revoke", { ref: "notes", keyId: "11".repeat(16) }), run)).toMatchObject({ ok: true });
    // A fresh receipt naming the head makes it fresh.
    const { holder, gate: gate2 } = await setup(c, src);
    await holder.offerReceipt(c.receipt(now - HOUR));
    expect(await gate2.submit(command(c, c.member, "server.power", { action: "restart" }), run)).toMatchObject({ ok: true });
    expect(ran).toBe(2);
  });

  it("an admin-signed sensitive order is no longer its own checkpoint (R2)", async () => {
    const c = new Chain(T0);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"])] });
    const src = new FakeSource(c, () => now - 25 * HOUR);
    src.hopsServed = [...c.entries];
    const { gate } = await setup(c, src);
    expect(await gate.submit(command(c, c.admin, "server.power", { action: "restart" }), async () => "ok")).toMatchObject({ ok: false, code: "auth-state-stale" });
  });

  it("a command signed under a newer state makes the box fetch it once (AT-10: a revoked signer is then refused)", async () => {
    const c = new Chain(T0);
    c.change({
      credentials: [c.entry(c.admin, ["admin", "order:apps", "unlock:*"]), c.entry(c.member, ["order:apps", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    const src = new FakeSource(c, () => now);
    src.hopsServed = [...c.entries];
    const { holder, gate } = await setup(c, src);
    // The admin revokes the member; .com has the new state, the box has not fetched it yet.
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:apps", "unlock:*"])] });
    src.hopsServed = [...c.entries];
    const byAdmin = command(c, c.admin, "app.api-key-revoke", { ref: "notes", keyId: "11".repeat(16) });
    expect(await gate.submit(byAdmin, async () => "ok")).toMatchObject({ ok: true });
    expect(holder.head()!.body.version).toBe(3);
    const byMember = command(c, c.member, "app.api-key-revoke", { ref: "notes", keyId: "22".repeat(16) });
    expect(await gate.submit(byMember, async () => "ok")).toMatchObject({ ok: false, code: "signer-unknown" });
  });

  it("with no trusted head every command is auth-state-unknown", async () => {
    const c = new Chain(T0);
    const holder = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: new FakeSource(), now: () => now });
    await holder.load();
    const gate = new BoxCommandGate({ dataDir: dir, serverId: c.server.entry.serverId, state: () => holder.commandState(), refresh: () => holder.sync(), now: () => now });
    expect(await gate.submit(command(c, c.admin, "app.uninstall", { ref: "notes" }), async () => "ok")).toMatchObject({ ok: false, code: "auth-state-unknown" });
  });
});

describe("a com command .com relays (the account rename, Q01 P05R)", () => {
  function rename(c: Chain, by: Cred, head = c.head, at = now) {
    const unsigned: CommandUnsigned = {
      v: 1,
      op: "com.account-rename",
      accountId: c.accountId,
      serverId: "*",
      signer: by.id,
      authVersion: head.body.version,
      stateHash: stateHash(head.body),
      payload: { from: "brave-otter", to: "alice", opId: commandOpId(at) },
      nonce: randomBytes(16).toString("hex"),
      issuedAt: at,
      expiresAt: at + 60_000,
    };
    return signCommand(unsigned, by.secret.subarray(0, 32), by.secret.subarray(32));
  }

  it("verifies under the state the command names, at its own issuedAt, long after its window", async () => {
    const c = new Chain(T0);
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"]), c.entry(c.member, ["order:apps", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) });
    const signedAt = c.head;
    const byAdmin = rename(c, c.admin, signedAt);
    const byMember = rename(c, c.member, signedAt);
    // The head moves on afterwards (the member gains the right): the rename is still judged under its own state.
    c.change({ credentials: [c.entry(c.admin, ["admin", "order:lifecycle", "unlock:*"]), c.entry(c.member, ["order:apps", "order:lifecycle", "unlock:*"])].sort((a, b) => (a.id < b.id ? -1 : 1)) }, now + HOUR);
    const src = new FakeSource(c, () => now);
    src.hopsServed = [...c.entries];
    now += 30 * 24 * HOUR;
    const { holder } = await setup(c, src);
    expect(holder.head()?.body.version).toBe(3);
    expect(holder.verifyRelayedComCommand(byAdmin)).toBe("ok");
    expect(holder.verifyRelayedComCommand(byMember)).toBe("permission-denied");
    const tampered = { ...byAdmin, payload: { ...byAdmin.payload, to: "mallory" } };
    expect(holder.verifyRelayedComCommand(tampered)).not.toBe("ok");
    expect(holder.verifyRelayedComCommand({ ...byAdmin, authVersion: 9 })).toBe("auth-state-unknown");
    expect(holder.verifyRelayedComCommand({ ...byAdmin, stateHash: "00".repeat(32) })).toBe("auth-state-fork");
  });

  it("answers auth-state-unknown while no state is held", async () => {
    const c = new Chain(T0);
    const holder = new BoxAuthStateHolder({ dataDir: dir, pin: { accountId: c.accountId, genesisHash: c.genesisHash }, source: new FakeSource(), now: () => now });
    await holder.load();
    expect(holder.verifyRelayedComCommand(rename(c, c.admin))).toBe("auth-state-unknown");
  });
});
