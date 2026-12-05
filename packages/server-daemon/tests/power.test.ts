/**
 * `server.power` as a command (Q01 P29): the gate verified it; the executor records the requested mode and only then
 * locks and powers off or restarts (suppress BEFORE power; a restart that cannot lock becomes a shutdown).
 */
import { describe, expect, it } from "vitest";
import type { Command } from "@flagship/protocol";
import type { AutoUnlockSuppressor, HostPowerRunner } from "../src/hostPower.js";
import { executePowerCommand } from "../src/powerCommand.js";

function recordingFakes() {
  const trace: string[] = [];
  const suppressor: AutoUnlockSuppressor = { suppress: async () => void trace.push("suppress") };
  const runner: HostPowerRunner = { power: async (mode) => void trace.push(mode) };
  return { trace, suppressor, runner };
}
const cmd = (action: string) => ({ op: "server.power", payload: { action, opId: "00".repeat(16) } }) as unknown as Command;
const settle = () => new Promise((r) => setTimeout(r, 5));

describe("the power executor", () => {
  it("records the requested mode, then suppresses BEFORE powering off", async () => {
    const f = recordingFakes();
    const r = await executePowerCommand({ suppressor: f.suppressor, runner: f.runner }, cmd("power-off"));
    expect(r.outcome).toEqual({ requestedMode: "off" });
    expect(f.trace).toEqual([]);
    r.afterRecorded?.();
    await settle();
    expect(f.trace).toEqual(["suppress", "off"]);
  });

  it("restarts when the boot worker confirms the lock, else shuts down", async () => {
    const ok = recordingFakes();
    (await executePowerCommand({ suppressor: ok.suppressor, runner: ok.runner, suspender: { suspend: async () => ({ confirmed: true as const }) } }, cmd("restart"))).afterRecorded?.();
    await settle();
    expect(ok.trace).toEqual(["suppress", "restart"]);
    const no = recordingFakes();
    (await executePowerCommand({ suppressor: no.suppressor, runner: no.runner, suspender: null }, cmd("restart"))).afterRecorded?.();
    await settle();
    expect(no.trace).toEqual(["suppress", "off"]);
  });
});
