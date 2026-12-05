/**
 * The owner's server order (docs/server-order.md; q01-plan-v2 P29). The order is a `server.order` command v1
 * (pq-suites.md §29.5) deposited in the box command lane (boxCommandLane.ts), which checks it on `.com`'s head and
 * then keeps the newest one per account here, so `/pods` hands it to the apps and the heartbeat reply to the boxes
 * long after the lane row expired. `.com` is a relay, not the authority: each box verifies the command itself.
 */
import type { Command } from "@flagship/protocol";
import type { ServerOrderStorage } from "@flagship/storage";

/** The order as `/pods` and the heartbeat reply carry it. */
export interface ServerOrderWire {
  command: Command;
}

/** Keeps `command` as the account's order unless a newer one is held. */
export async function recordServerOrderCommand(serverOrders: ServerOrderStorage, username: string, command: Command): Promise<void> {
  await serverOrders.putIfNewer({ username: username.toLowerCase(), orderJson: JSON.stringify(command), signatureHex: "", issuedAt: command.issuedAt, pqSignatureJson: null });
}

/** The account's stored order, or null. */
export async function readServerOrder(serverOrders: ServerOrderStorage, username: string): Promise<ServerOrderWire | null> {
  const row = await serverOrders.get(username);
  if (!row) return null;
  try {
    const command = JSON.parse(row.orderJson) as Command;
    return command && typeof command === "object" && command.op === "server.order" ? { command } : null;
  } catch {
    return null;
  }
}
