import { bytesToHex } from "@noble/hashes/utils";
import { sha256 } from "@noble/hashes/sha256";
import { AUTH_SKEW_MS, RECEIPT_MAX_AGE_MS } from "./authState.js";
import { commandHash, commandVerdict, type Command, type CommandContext } from "./command.js";
import { opIdExpired } from "./commandReplay.js";
import { verifyHeadReceipt, verifyReceiptKeyCert, type HeadReceiptWire, type ReceiptCaPin, type ReceiptKeyCertWire } from "./headReceipt.js";
import { HYBRID_SIG_LEN, SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, hybridVerify, pqKeyId } from "./pqHybrid.js";
import { canonicalJsonBytes, hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

export const TAG_ACCESS_EXECUTION = "flagship/access-execution/v1";
const ACCESS_OPS = new Set(["members.rank", "members.access-mode", "members.remove", "members.invite-withdraw"]);
const STK_MLDSA_BYTES = 1952;
const encoder = new TextEncoder();

export interface AccessExecutionBody {
  v: 1;
  executedAt: number;
  headReceipt: HeadReceiptWire;
  receiptKey: ReceiptKeyCertWire;
}

export interface AccessExecutionReceipt extends AccessExecutionBody {
  signature: string;
}

export function accessExecutionBytes(command: Command, body: AccessExecutionBody): Bytes {
  const digest = bytesToHex(sha256(canonicalJsonBytes(body.headReceipt)));
  return encoder.encode([
    TAG_ACCESS_EXECUTION, commandHash(command), command.serverId, body.executedAt, digest,
  ].join("|"));
}

function exactKeys(input: object, keys: readonly string[]): boolean {
  return Object.keys(input).length === keys.length && keys.every((key) => Object.hasOwn(input, key));
}

/** Keyd and the receiving boxes both judge authority at the recorded acceptance time. */
export function accessExecutionVerdict(
  input: unknown,
  body: AccessExecutionBody,
  context: Pick<CommandContext, "head" | "records" | "serverId">,
  caPin: ReceiptCaPin,
): Command | null {
  if (body.v !== 1 || !Number.isSafeInteger(body.executedAt) || body.executedAt < 0) return null;
  const key = verifyReceiptKeyCert(body.receiptKey, caPin, body.executedAt);
  if (!key.ok) return null;
  const headReceipt = verifyHeadReceipt(body.headReceipt, [key.key]);
  if (!headReceipt.ok) return null;
  const { receipt } = headReceipt;
  const head = context.head;
  if (receipt.accountId !== head.body.accountId || receipt.version !== head.body.version
    || receipt.stateHash !== head.stateHash || receipt.pending !== "none"
    || receipt.issuedAt > body.executedAt + AUTH_SKEW_MS
    || body.executedAt - receipt.issuedAt > RECEIPT_MAX_AGE_MS
    || !head.body.servers.some((server) => server.serverId === context.serverId)) return null;
  const verdict = commandVerdict(input, { ...context, now: body.executedAt, freshness: () => "fresh" });
  if (!verdict.ok || !ACCESS_OPS.has(verdict.cmd.op)) return null;
  const { opId } = verdict.cmd.payload;
  return typeof opId === "string" && !opIdExpired(opId, verdict.spec, body.executedAt) ? verdict.cmd : null;
}

export function verifyAccessExecutionReceipt(
  command: unknown,
  input: unknown,
  context: Pick<CommandContext, "head" | "records" | "serverId">,
  stk: { ed: string; mldsa: string },
  caPin: ReceiptCaPin,
  now: number,
): Command | null {
  if (!input || typeof input !== "object" || Array.isArray(input) || !exactKeys(input, ["v", "executedAt", "headReceipt", "receiptKey", "signature"])) return null;
  const receipt = input as AccessExecutionReceipt;
  if (!isLowerHex(receipt.signature, HYBRID_SIG_LEN) || !isLowerHex(stk.ed, 32)
    || !isLowerHex(stk.mldsa, STK_MLDSA_BYTES) || receipt.executedAt > now + AUTH_SKEW_MS) return null;
  const cmd = accessExecutionVerdict(command, receipt, context, caPin);
  if (!cmd) return null;
  try {
    const publicKey = hexToBytes(stk.ed + stk.mldsa);
    if (bytesToHex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, publicKey)) !== cmd.serverId) return null;
    hybridVerify(publicKey, TAG_ACCESS_EXECUTION, accessExecutionBytes(cmd, receipt), hexToBytes(receipt.signature));
    return cmd;
  } catch {
    return null;
  }
}
