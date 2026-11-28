/**
 * keyd's side of an account-key change (docs/account-key-rotation.md "Servers").
 *
 * keyd pins the owner's account key (IRK) and admin root from the boot ceremony (`owner.json`). After
 * an account-key change those are the keys the change replaced, and a removed device still holds the
 * old account key. keyd follows the change only on evidence it checks itself, never the daemon's word:
 *
 *   owner.rotate   the account's lane events, each verified under the root keyd holds at that point:
 *                  `flagship/admin-root-rotation/v1` (signed by the old root) moves the root;
 *                  `flagship/account-key-rotation/v1` (signed by the root it names) moves the IRK and
 *                  the epoch. Events before keyd's position are skipped; one that departs from it and
 *                  does not verify refuses the whole call.
 *   rekey.cgk      `flagship/cgk-rekey/v1` and `flagship/swk-rekey/v1`, signed by the admin root keyd
 *   rekey.swk      holds, for this box and for the epoch keyd reached: the slot's key is replaced once
 *                  per epoch. The SWK it replaces is kept (`swk-retired.key`) to open what was sealed
 *                  before, and derivations that must not change (app member ids, TLS-at-rest) keep
 *                  using the box's first SWK.
 *
 * State: `owner-key.json` (0600) `{ irkPubHex, adminRootPubHex, epoch, slots: { cgk, swk } }`, where
 * `slots` is the epoch each key was last replaced at.
 */
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { ed } from "@flagship/protocol";

const HEX64 = /^[0-9a-f]{64}$/;
const SIG = /^[0-9a-f]{128}$/;
const TAG_ROOT = "flagship/admin-root-rotation/v1";
const TAG_HOP = "flagship/account-key-rotation/v1";

export interface OwnerKeyState {
  irkPubHex: string;
  adminRootPubHex: string;
  /** The account-key epoch keyd verified; null until its first hop. */
  epoch: number | null;
  /** The epoch each key slot was last replaced at. */
  slots: { cgk?: number; swk?: number };
}

export function loadOwnerKeyState(path: string | null): OwnerKeyState | null {
  if (!path) return null;
  try {
    const v = JSON.parse(readFileSync(path, "utf8")) as Partial<OwnerKeyState>;
    if (typeof v.irkPubHex !== "string" || !HEX64.test(v.irkPubHex) || typeof v.adminRootPubHex !== "string" || !HEX64.test(v.adminRootPubHex)) return null;
    const epoch = typeof v.epoch === "number" && Number.isSafeInteger(v.epoch) && v.epoch >= 0 ? v.epoch : null;
    const s = (v.slots ?? {}) as Record<string, unknown>;
    const slot = (x: unknown) => (typeof x === "number" && Number.isSafeInteger(x) && x >= 0 ? x : undefined);
    const slots: OwnerKeyState["slots"] = {};
    const c = slot(s.cgk);
    const w = slot(s.swk);
    if (c !== undefined) slots.cgk = c;
    if (w !== undefined) slots.swk = w;
    return { irkPubHex: v.irkPubHex, adminRootPubHex: v.adminRootPubHex, epoch, slots };
  } catch {
    return null;
  }
}

export function saveOwnerKeyState(path: string | null, s: OwnerKeyState): void {
  if (!path) return;
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, JSON.stringify(s), { mode: 0o600 });
  renameSync(tmp, path);
}

function verify(sigHex: string, msg: string, pubHex: string): boolean {
  if (!SIG.test(sigHex) || !HEX64.test(pubHex)) return false;
  try {
    return ed.verify(Buffer.from(sigHex, "hex"), new TextEncoder().encode(msg), Buffer.from(pubHex, "hex"));
  } catch {
    return false;
  }
}

function uint(s: string | undefined): number | null {
  return s !== undefined && /^(0|[1-9][0-9]{0,15})$/.test(s) && Number.isSafeInteger(Number(s)) ? Number(s) : null;
}

export class OwnerRotateError extends Error {}

export interface LaneEventArg {
  kind: "admin-root-rotation" | "account-key-rotation";
  canonical: string;
  signatureHex: string;
}

export function parseLaneEvents(v: unknown): LaneEventArg[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > 64) throw new OwnerRotateError("events must be 1 to 64 lane events");
  return v.map((e) => {
    const o = e as Record<string, unknown> | null;
    if (!o || (o.kind !== "admin-root-rotation" && o.kind !== "account-key-rotation") || typeof o.canonical !== "string" || o.canonical.length > 4096 || typeof o.signatureHex !== "string") {
      throw new OwnerRotateError("malformed lane event");
    }
    return { kind: o.kind, canonical: o.canonical, signatureHex: o.signatureHex.toLowerCase() };
  });
}

/**
 * PURE: replay lane events from `from`. Returns the new state (slots untouched), or throws
 * OwnerRotateError when an event departs from keyd's position and does not verify.
 */
export function applyLaneEvents(from: OwnerKeyState, username: string, events: readonly LaneEventArg[]): OwnerKeyState {
  let { irkPubHex: irk, adminRootPubHex: root, epoch } = from;
  for (const e of events) {
    const f = e.canonical.split("|");
    if (e.kind === "admin-root-rotation") {
      if (f.length !== 5 || f[0] !== TAG_ROOT || f[1] !== username || !HEX64.test(f[2]!) || !HEX64.test(f[3]!) || uint(f[4]) === null) {
        throw new OwnerRotateError("malformed admin-root rotation");
      }
      if (f[2] !== root) continue;
      if (!verify(e.signatureHex, e.canonical, root)) throw new OwnerRotateError("an admin-root rotation is not signed by the root keyd holds");
      root = f[3]!;
      continue;
    }
    if (f.length !== 15 || f[0] !== TAG_HOP || f[1] !== username) throw new OwnerRotateError("malformed account-key change");
    const fromEpoch = uint(f[2]);
    const toEpoch = uint(f[3]);
    const [oldIrk, newIrk, , , , hopRoot] = [f[4]!, f[5]!, f[6], f[7], f[8], f[9]!];
    if (fromEpoch === null || toEpoch !== fromEpoch + 1 || !HEX64.test(oldIrk) || !HEX64.test(newIrk) || !HEX64.test(hopRoot)) {
      throw new OwnerRotateError("malformed account-key change");
    }
    if (oldIrk !== irk) continue;
    if (epoch !== null && fromEpoch !== epoch) throw new OwnerRotateError("the change does not start at the epoch keyd holds");
    if (hopRoot !== root || !verify(e.signatureHex, e.canonical, root)) throw new OwnerRotateError("the account-key change is not signed by the admin root keyd holds");
    irk = newIrk;
    epoch = toEpoch;
  }
  return { ...from, irkPubHex: irk, adminRootPubHex: root, epoch };
}

export function canonicalCgkRekeyText(serverDomain: string, toEpoch: number, sealedHex: string, issuedAt: number): string {
  return `flagship/cgk-rekey/v1|${serverDomain}|${toEpoch}|${sealedHex}|${issuedAt}`;
}

export function canonicalSwkRekeyText(serverDomain: string, toEpoch: number, oldSwkCommitHex: string, sealedHex: string, issuedAt: number): string {
  return `flagship/swk-rekey/v1|${serverDomain}|${toEpoch}|${oldSwkCommitHex}|${sealedHex}|${issuedAt}`;
}

export function verifyRekeyText(text: string, signatureHex: string, adminRootPubHex: string): boolean {
  return verify(signatureHex, text, adminRootPubHex);
}
