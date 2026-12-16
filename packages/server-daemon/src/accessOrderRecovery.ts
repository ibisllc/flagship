import {parseCommand} from "@flagship/protocol";
import {entryHash, entryKey, JOURNAL_CAP, parseEntry, isOrderEntry, type AccessOrderEntry} from "./accessJournal.js";

export const ACCESS_ORDERS_ROW = "__access_orders_v1";
const MAX_ORDER_BYTES = 256 * 1024;
export type RecordedAccessOrders = Map<string, Map<string, AccessOrderEntry>>;

/** Shape only. A recovered entry must still pass the receiving box's command and keyd-receipt verification. */
function recordedOrder(value: unknown, ref: string): AccessOrderEntry {
  const entry = parseEntry(value);
  if (!entry || !isOrderEntry(entry) || !entry.receipt ||
      entry.command.payload.ref !== ref || !parseCommand(entry.command).ok || !Number.isSafeInteger(entry.command.issuedAt) || entry.command.issuedAt < 0 || Buffer.byteLength(JSON.stringify(entry)) > MAX_ORDER_BYTES) throw new Error("access-order-recovery: malformed");
  return structuredClone(entry);
}

/** Bind the retained proof to the exact mutation, never just an issuedAt collision or an unsigned wrapper. */
export function replicationOrderForMutation(method: string, args: Record<string, unknown>): AccessOrderEntry | null {
  if (args.replication === undefined) return null;
  if (typeof args.serviceRef !== "string") throw new Error("access-order-recovery: binding");
  const entry = recordedOrder(args.replication, args.serviceRef), command = entry.command, p = command.payload;
  const matches = command.issuedAt === args.issuedAt && (
    (method === "applyModeOrder" && (args.mode === "open" || args.mode === "restricted") && entry.kind === "mode" && p.mode === (args.mode === "restricted" ? "members" : "open")) ||
    (method === "applyRemoveOrder" && entry.kind === "remove" && p.target === args.aid) ||
    (method === "noteWithdrawn" && entry.kind === "withdraw-order" && p.inviteId === args.inviteId) ||
    (method === "setRole" && entry.kind === "rank" && p.target === args.targetKey && p.rank === args.role) ||
    (method === "setAccountRank" && entry.kind === "rank" && p.target === args.targetKey && p.rank === args.rank)
  );
  if (!matches) throw new Error("access-order-recovery: binding");
  return entry;
}

export function retainRecordedOrder(orders: RecordedAccessOrders, ref: string, entry: AccessOrderEntry): void {
  const accepted = recordedOrder(entry, ref), key = entryKey(accepted), held = orders.get(ref) ?? new Map<string, AccessOrderEntry>();
  if (!held.has(key) && held.size >= JOURNAL_CAP) throw new Error("access-order-recovery: capacity");
  const previous = held.get(key);
  if (previous) {
    if (entryHash(previous) === entryHash(accepted)) return;
    if (accepted.command.issuedAt <= previous.command.issuedAt) throw new Error("access-order-recovery: stale");
  }
  held.set(key, accepted); orders.set(ref, held);
}

export function readRecordedOrders(value: unknown): RecordedAccessOrders {
  const result: RecordedAccessOrders = new Map();
  if (value === undefined) return result;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("access-order-recovery: malformed");
  for (const [ref, entries] of Object.entries(value)) {
    if (!Array.isArray(entries) || entries.length > JOURNAL_CAP) throw new Error("access-order-recovery: malformed");
    for (const value of entries) {
      const entry = recordedOrder(value, ref);
      if (result.get(ref)?.has(entryKey(entry))) throw new Error("access-order-recovery: duplicate");
      retainRecordedOrder(result, ref, entry);
    }
  }
  return result;
}

export function recordedOrdersJson(orders: RecordedAccessOrders): Record<string, AccessOrderEntry[]> {
  return Object.fromEntries([...orders].map(([ref, entries]) => [ref, [...entries].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, entry]) => entry)]));
}

/** A late acknowledgement must never erase a newer operation under the same target key. */
export function releaseRecordedOrder(orders: RecordedAccessOrders, ref: string, entry: AccessOrderEntry): boolean {
  const accepted = recordedOrder(entry, ref), held = orders.get(ref), key = entryKey(accepted), previous = held?.get(key);
  if (!previous || entryHash(previous) !== entryHash(accepted)) return false;
  held!.delete(key);
  if (!held!.size) orders.delete(ref);
  return true;
}
