/**
 * Lock and power off or restart the box as the effect of a `server.power` command v1 (pq-suites.md §29.5:
 * `order:lifecycle`, F, window R; q01-plan-v2 P29). The box command gate has verified the command; once its outcome is
 * recorded the shared `executeLockAndPower` primitive runs: suppress the silent auto-unlock, then power off or restart
 * (a restart that cannot lock the boot worker becomes a shutdown). "Done" therefore means the power step started; the
 * spec notes two restarts are observable, so no reconciliation is attempted after a crash in between.
 */
import type { Command } from "@flagship/protocol";
import type { CommandExecution } from "./commandRoute.js";
import { executeLockAndPower, type AutoUnlockSuppressor, type BootSuspender, type HostPowerRunner } from "./hostPower.js";

export interface PowerCommandDeps {
  suppressor: AutoUnlockSuppressor;
  runner: HostPowerRunner;
  /** Posts the STK-signed boot suspension; without it a restart becomes a shutdown. */
  suspender?: BootSuspender | null;
  onLog?: (m: string) => void;
}

/** The executor of `server.power` (registered with the box command route). */
export async function executePowerCommand(deps: PowerCommandDeps, cmd: Command): Promise<CommandExecution> {
  const action = (cmd.payload as { action: "restart" | "power-off" | "shut-down" }).action;
  const mode = action === "restart" ? "restart" : "off";
  const log = deps.onLog ?? (() => {});
  return {
    outcome: { requestedMode: mode },
    afterRecorded: () =>
      void executeLockAndPower({ mode, suppressor: deps.suppressor, runner: deps.runner, suspender: deps.suspender ?? null, reason: "manual-lock" })
        .then((r) => log(`[power] ${r.requestedMode} ran as ${r.mode} (suspension ${r.suspension})`))
        .catch((e: Error) => log(`[power] the power step failed: ${e.message}`)),
  };
}
