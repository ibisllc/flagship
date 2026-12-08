import {describe, expect, it} from "vitest";
import {prepareCurrentIssuerOutput} from "../src/issuerOutputGate.js";
import type {IssuerRecoveryHead} from "../src/issuerRecoveryJournal.js";
const base = {sequence: 1, digest: "11".repeat(32)};
function setup() {
  let now = 1, nonce = 0, calls = 0, local: typeof base | null = {...base};
  const deployment = {epoch: 2, keyId: "22".repeat(32)};
  const deps = {localHead: () => local, now: () => now, nonce: () => (++nonce).toString(16).padStart(64, "0"), deployment,
    currentHead: async (n: string): Promise<IssuerRecoveryHead | null> => {calls++; return {...base, nonce: n, epoch: deployment.epoch, deploymentKeyId: deployment.keyId};}};
  const prepare = async () => "private-signed-output";
  return {deps, prepare, get calls() {return calls;}, setNow: (value: number) => {now = value;}, setLocal: (value: typeof base | null) => {local = value;}, run: () => prepareCurrentIssuerOutput(deps, prepare)};
}
describe("private issuer per-output journal fence", () => {
  it("rechecks an exact acknowledged prefix with two fresh nonces and never caches success", async () => {
    const t = setup();
    expect(await t.run()).toMatchObject({ok: true, value: "private-signed-output", head: {...base, epoch: 2}});
    expect(t.calls).toBe(2);
    t.deps.currentHead = async () => null;
    expect(await t.run()).toEqual({ok: false, reason: "journal-unavailable"});
  });
  it("holds an incompletely restored or unacknowledged local ledger without contacting the journal", async () => {
    const t = setup(); t.setLocal(null);
    expect(await t.run()).toEqual({ok: false, reason: "local-state-held"}); expect(t.calls).toBe(0);
  });
  it.each(["sequence", "digest", "epoch", "deploymentKeyId", "nonce"])("rejects a substituted initial %s before invoking the signer", async field => {
    const t = setup(); const original = t.deps.currentHead; let prepared = false;
    t.deps.currentHead = async n => ({...(await original(n))!, [field]: field === "sequence" ? 2 : field === "epoch" ? 3 : "33".repeat(32)});
    const result = await prepareCurrentIssuerOutput(t.deps, async () => {prepared = true; return "must-not-leave";});
    expect(result.ok).toBe(false); expect(prepared).toBe(false);
  });
  it.each(["journal", "local", "epoch", "key", "fence"])("discards prepared output if %s changes during signing", async change => {
    const t = setup();
    const result = await prepareCurrentIssuerOutput(t.deps, async () => {
      if (change === "journal") t.deps.currentHead = async n => ({...base, sequence: 2, nonce: n, epoch: 2, deploymentKeyId: t.deps.deployment.keyId});
      if (change === "local") t.setLocal({...base, sequence: 2});
      if (change === "epoch") t.deps.deployment.epoch = 3;
      if (change === "key") t.deps.deployment.keyId = "44".repeat(32);
      if (change === "fence") t.setLocal(null);
      return "must-not-leave";
    });
    expect(result.ok).toBe(false); expect(result).not.toHaveProperty("value");
  });
  it("rechecks local state after the final RPC before releasing output", async () => {
    const t = setup(); const original = t.deps.currentHead;
    t.deps.currentHead = async n => {const head = await original(n); if (t.calls === 2) t.setLocal(null); return head;};
    expect(await t.run()).toEqual({ok: false, reason: "head-changed"});
  });
  it.each(["slow", "backwards"])("holds output when the trusted clock goes %s", async mode => {
    const t = setup();
    const result = await prepareCurrentIssuerOutput(t.deps, async () => {t.setNow(mode === "slow" ? 5002 : 0); return "must-not-leave";});
    expect(result).toEqual({ok: false, reason: "deadline"});
  });
  it("refuses nonce reuse, invalid config and failed signing", async () => {
    const t = setup(); t.deps.nonce = () => "55".repeat(32);
    expect(await t.run()).toEqual({ok: false, reason: "invalid-configuration"});
    expect(await prepareCurrentIssuerOutput({...t.deps, maximumDurationMs: 30_001}, t.prepare)).toEqual({ok: false, reason: "invalid-configuration"});
    expect(await prepareCurrentIssuerOutput(setup().deps, async () => {throw new Error("signer unavailable");})).toEqual({ok: false, reason: "preparation-failed"});
  });
});
