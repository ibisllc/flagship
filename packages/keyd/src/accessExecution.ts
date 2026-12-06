import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { commandHash, verifyAccessExecutionReceipt, type AccessExecutionReceipt, type Command, type CommandContext, type ReceiptCaPin } from "@flagship/protocol";
import { KeydError } from "./wire.js";

export function writeDurable(path: string, contents: string): void {
  const tmp = `${path}.tmp`;
  const file = openSync(tmp, "w", 0o600);
  try {
    writeFileSync(file, contents);
    fsyncSync(file);
  } finally {
    closeSync(file);
  }
  renameSync(tmp, path);
  syncDirectory(dirname(path));
}

function syncDirectory(path: string): void {
  const directory = openSync(path, "r");
  try {
    fsyncSync(directory);
  } finally {
    closeSync(directory);
  }
}

export function recordAccessExecution(
  statePath: string,
  command: Command,
  context: CommandContext,
  stk: { ed: string; mldsa: string },
  caPin: ReceiptCaPin,
  issue: () => AccessExecutionReceipt,
): AccessExecutionReceipt {
  const dir = join(dirname(statePath), "access-execution");
  const path = join(dir, `${command.payload.opId}.json`);
  const hash = commandHash(command);
  try {
    let saved: string | undefined;
    try {
      saved = readFileSync(path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
    if (saved !== undefined) {
      const record = JSON.parse(saved) as { commandHash?: unknown; receipt?: unknown };
      if (record.commandHash !== hash) throw new KeydError("forbidden", "access execution operation already recorded");
      if (!verifyAccessExecutionReceipt(command, record.receipt, context, stk, caPin, context.now)) {
        throw new KeydError("failed", "access execution record is invalid");
      }
      syncDirectory(dir);
      return record.receipt as AccessExecutionReceipt;
    }
    mkdirSync(dir, { mode: 0o700, recursive: true });
    const receipt = issue();
    writeDurable(path, JSON.stringify({ commandHash: hash, command, receipt }));
    return receipt;
  } catch (e) {
    if (e instanceof KeydError) throw e;
    throw new KeydError("failed", "could not record access execution");
  }
}
