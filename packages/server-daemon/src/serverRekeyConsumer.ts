/**
 * The per-server re-keys after an account-key change (docs/account-key-rotation.md "Servers").
 *
 * A removed device that held the old UMK can still compute the account's gossip key (CGK) and this
 * server's workload key (SWK). Once the box has verified the hop itself (accountKeyRotationConsumer.ts)
 * it lists both as due in its pin; an admin device then sends each one replaced under the new UMK,
 * sealed to this box and signed by the admin root (`flagship/cgk-rekey/v1`, `flagship/swk-rekey/v1`),
 * through `.com`'s re-key lane (`GET /api/server/:host/rekey-deposit`, consume-once, the box's own read
 * token). A box that was off during the change finds them waiting when it comes back.
 *
 * The box takes a re-key only when: it names this box, its epoch is the one the box verified, the
 * family is still due, and the bare admin root the box pins signed it (with its hybrid half while the
 * box is strict: a deposit has no quantum-safe transport). Under keyd the key goes to keyd, which
 * checks the same signature itself; in-process the box opens it and swaps the file.
 *
 * Crash safety: verified re-keys are written to `<dataDir>/server-rekey-pending.json` before any is
 * applied, and each family leaves `rekeyDue` only after it applied, so a restart in between applies
 * the rest (an apply that already happened answers "already"). One that cannot apply yet (an epoch the
 * box has not verified) stays pending; one that is stale or not due is dropped.
 */
import {
  ed,
  parseDiskRekeyKeyPlain,
  parseRekeyCarrier,
  rekeyCanonical,
  type RekeyCarrier,
} from "@flagship/protocol";
import { authorizeSensitiveOrder } from "./adminAuthorityLocal.js";
import { hybridOrderSignature, type PqAuthorityContext } from "./pqAuthority.js";
import type { AccountKeyEpochGate, AccountKeyPin, AccountKeyPinStore } from "./accountKeyRotationConsumer.js";
import { keepCorruptAside, readStateFile, writeFileDurable } from "./durableFile.js";

export type RekeyFamily = "cgk" | "swk" | "disk";
const FAMILY: Record<RekeyCarrier["kind"], RekeyFamily> = { "cgk-rekey": "cgk", "swk-rekey": "swk", "disk-rekey": "disk" };
const FAMILY_NAME: Record<RekeyFamily, string> = { cgk: "server-to-server key", swk: "workload key", disk: "disk key" };

export interface ServerRekeyApply {
  /**
   * Switch to the carrier's key: "stored" (the box restarts under it), "moved" (done, no restart: the
   * disk's keyslot), "already" when this box holds it. Throws when it cannot.
   */
  apply(c: RekeyCarrier): Promise<"stored" | "moved" | "already">;
}

export interface ServerRekeyOptions {
  serverDomain: string;
  username: string;
  controlPlaneBaseUrl: string;
  /** The box's own-deposit fetch (read token). */
  fetchImpl: typeof fetch;
  pinStore: AccountKeyPinStore;
  gate: AccountKeyEpochGate;
  /** The admin root this box pins now (accountKeyRotationConsumer's pin, else the config's). */
  adminRootPub: () => Uint8Array | null;
  ownerIrkPub: () => Uint8Array;
  pendingPath: string;
  applier: ServerRekeyApply;
  pq?: PqAuthorityContext | null;
  note(kind: string, detail: string, ok: boolean): void;
  restart(reason: string): void;
  now?: () => number;
  log?: (m: string) => void;
}

export type RekeyPollOutcome =
  | { kind: "idle" }
  | { kind: "applied"; families: RekeyFamily[] }
  | { kind: "waiting"; pending: number }
  | { kind: "error"; reason: string };

/** Verifies one carrier against the box's state: "ok", "later" (an epoch not verified yet) or a refusal. */
export function checkRekey(c: RekeyCarrier, ctx: { serverDomain: string; username: string; pin: AccountKeyPin; adminRootPub: Uint8Array | null; ownerIrkPub: Uint8Array; pq?: PqAuthorityContext | null }): "ok" | "later" | string {
  if (c.rekey.serverDomain.toLowerCase() !== ctx.serverDomain.toLowerCase()) return "wrong-server";
  if (c.rekey.toEpoch > ctx.pin.epoch) return "later";
  if (c.rekey.toEpoch < ctx.pin.epoch) return "stale";
  if (!(ctx.pin.rekeyDue ?? []).includes(FAMILY[c.kind])) return "not-due";
  if (!ctx.adminRootPub) return "no-admin-root";
  const canonical = rekeyCanonical(c);
  // The disk's keyslot is confirmed by the new account key as well as signed by the admin root.
  if (c.kind === "disk-rekey") {
    let confirmed = false;
    try {
      confirmed = ed.verify(Uint8Array.from(Buffer.from(c.confirmHex, "hex")), canonical, ctx.ownerIrkPub);
    } catch {
      confirmed = false;
    }
    if (!confirmed) return "bad-confirmation";
  }
  const ok = authorizeSensitiveOrder({
    order: canonical,
    signature: Uint8Array.from(Buffer.from(c.signatureHex, "hex")),
    verify: (m, sig, pub) => {
      try {
        return ed.verify(sig, m, pub);
      } catch {
        return false;
      }
    },
    ownerIrkPub: ctx.ownerIrkPub,
    adminRootPub: ctx.adminRootPub,
    username: ctx.username,
    bareRootOnly: true,
    ...(c.pqSignature ? { hybrid: hybridOrderSignature(canonical, c.pqSignature) } : {}),
    ...(ctx.pq !== undefined ? { pq: ctx.pq } : {}),
  });
  return ok ? "ok" : "bad-signature";
}

async function readPending(path: string): Promise<RekeyCarrier[]> {
  const r = await readStateFile(path);
  if (r.kind === "missing") return [];
  try {
    if (r.kind === "unreadable") throw r.error;
    const v = JSON.parse(r.text) as { carriers?: unknown };
    if (!Array.isArray(v.carriers)) throw new Error("not a re-key list");
    return v.carriers.map(parseRekeyCarrier).filter((c): c is RekeyCarrier => c !== null);
  } catch (e) {
    await keepCorruptAside(path, e, "Re-keys this server had not applied yet are asked for again.");
    return [];
  }
}

async function writePending(path: string, carriers: readonly RekeyCarrier[]): Promise<void> {
  await writeFileDurable(path, JSON.stringify({ carriers }));
}

async function fetchDeposits(o: ServerRekeyOptions): Promise<RekeyCarrier[] | string> {
  const url = `${o.controlPlaneBaseUrl.replace(/\/+$/, "")}/api/server/${encodeURIComponent(o.serverDomain)}/rekey-deposit`;
  try {
    const res = await o.fetchImpl(url, { method: "GET" });
    if (res.status === 404) return [];
    if (!res.ok) return `rekey GET ${res.status}`;
    const body = (await res.json()) as { deposits?: unknown };
    if (!Array.isArray(body.deposits)) return "malformed re-key lane";
    return body.deposits.map(parseRekeyCarrier).filter((c): c is RekeyCarrier => c !== null);
  } catch (e) {
    return `rekey GET failed: ${(e as Error).message}`;
  }
}

const key = (c: RekeyCarrier) => `${c.kind}|${c.rekey.toEpoch}|${c.rekey.sealedHex}`;

export async function pollServerRekeys(o: ServerRekeyOptions): Promise<RekeyPollOutcome> {
  const log = o.log ?? (() => {});
  let pin: AccountKeyPin | null;
  try {
    pin = await o.pinStore.read();
  } catch (e) {
    return { kind: "error", reason: (e as Error).message };
  }
  if (!pin || pin.pendingApply) return { kind: "idle" };
  const pending = await readPending(o.pendingPath);
  const due = pin.rekeyDue ?? [];
  if (due.length === 0 && pending.length === 0) return { kind: "idle" };

  let fresh: RekeyCarrier[] = [];
  if (due.length > 0) {
    const got = await fetchDeposits(o);
    if (typeof got === "string") {
      if (pending.length === 0) return { kind: "error", reason: got };
      log(`[rekey] ${got}; applying what is already here`);
    } else {
      fresh = got;
    }
  }

  const ctx = { serverDomain: o.serverDomain, username: o.username, pin, adminRootPub: o.adminRootPub(), ownerIrkPub: o.ownerIrkPub(), pq: o.pq ?? null };
  const keep: RekeyCarrier[] = [];
  const ready: RekeyCarrier[] = [];
  const seen = new Set<string>();
  for (const c of [...pending, ...fresh]) {
    if (seen.has(key(c))) continue;
    seen.add(key(c));
    const verdict = checkRekey(c, ctx);
    if (verdict === "ok") ready.push(c);
    else if (verdict === "later") keep.push(c);
    else if (verdict !== "not-due" && verdict !== "stale") {
      log(`[rekey] refused a ${c.kind} for epoch ${c.rekey.toEpoch} (${verdict})`);
      o.note("account.key.rekey.refused", `This server refused a key change it could not check (${c.kind}, ${verdict}).`, false);
    }
  }
  // Everything verified goes to disk before the first key moves.
  await writePending(o.pendingPath, [...ready, ...keep]);

  const applied: RekeyFamily[] = [];
  let stillDue = [...due];
  const failed: RekeyCarrier[] = [];
  let changed = false;
  for (const c of ready) {
    const family = FAMILY[c.kind];
    if (!stillDue.includes(family)) continue;
    try {
      const r = await o.applier.apply(c);
      if (r === "stored") changed = true;
      stillDue = stillDue.filter((f) => f !== family);
      applied.push(family);
      // The family leaves the due list only once its key moved.
      pin = { ...pin, rekeyDue: stillDue };
      await o.pinStore.write(pin);
    } catch (e) {
      failed.push(c);
      log(`[rekey] ${c.kind} did not apply (${(e as Error).message}); it is tried again`);
      o.gate.setError(`a key change did not apply: ${(e as Error).message}`);
    }
  }
  o.gate.setTrusted(pin.epoch, stillDue);
  await writePending(o.pendingPath, [...failed, ...keep]);
  if (applied.length) {
    o.note(
      "account.key.rekeyed",
      `This server's ${applied.map((f) => FAMILY_NAME[f]).join(" and ")} changed to the new account key.` +
        (stillDue.length ? ` Still waiting for: ${stillDue.join(", ")}.` : ""),
      true,
    );
    if (changed) o.restart("account key change: keys replaced; restarting under them");
    return { kind: "applied", families: applied };
  }
  return keep.length || failed.length ? { kind: "waiting", pending: keep.length + failed.length } : { kind: "idle" };
}

export interface ServerRekeyPoller {
  pollOnce(): Promise<RekeyPollOutcome>;
  start(): void;
  stop(): void;
}

export function buildServerRekeyPoller(o: ServerRekeyOptions & { intervalMs?: number; guard?: <T>(f: () => Promise<T>) => Promise<T> }): ServerRekeyPoller {
  const intervalMs = o.intervalMs ?? 5 * 60_000;
  let timer: ReturnType<typeof setInterval> | null = null;
  let running: Promise<RekeyPollOutcome> | null = null;
  const pollOnce = (): Promise<RekeyPollOutcome> => {
    if (running) return running;
    running = (o.guard ?? ((f) => f()))(() => pollServerRekeys(o))
      .catch((e: Error): RekeyPollOutcome => ({ kind: "error", reason: e.message }))
      .finally(() => {
        running = null;
      });
    return running;
  };
  return {
    pollOnce,
    start() {
      if (timer) return;
      void pollOnce();
      timer = setInterval(() => void pollOnce(), intervalMs);
      if (typeof timer.unref === "function") timer.unref();
    },
    stop() {
      if (timer) clearInterval(timer);
      timer = null;
    },
  };
}

// ── The disk's keyslot ──────────────────────────────────────────────────

/**
 * Routes `disk-rekey` carriers to the keyslot change (diskRekey.ts) and everything else to `base`. The
 * passphrase comes out of the box seal only in its fixed shape, for this box and the carrier's epoch.
 */
export function withDiskRekey(
  base: ServerRekeyApply,
  disk: { serverDomain: string; openSealed(blob: Uint8Array): Uint8Array; change(req: { toEpoch: number; currentKey: Uint8Array }): Promise<"done" | "already"> },
): ServerRekeyApply {
  return {
    async apply(c) {
      if (c.kind !== "disk-rekey") return base.apply(c);
      const plain = disk.openSealed(Uint8Array.from(Buffer.from(c.rekey.sealedHex, "hex")));
      const key = parseDiskRekeyKeyPlain(plain, disk.serverDomain, c.rekey.toEpoch);
      plain.fill(0);
      if (!key) throw new Error("the sealed disk key is not for this server and change");
      try {
        return (await disk.change({ toEpoch: c.rekey.toEpoch, currentKey: key })) === "done" ? "moved" : "already";
      } finally {
        key.fill(0);
      }
    },
  };
}

// ── The in-process applier (no keyd) ─────────────────────────────────────

export interface InProcessKeyFiles {
  /** The SWK the box holds now (null when it has none). */
  currentSwk(): Uint8Array | null;
  currentCgk(): Uint8Array | null;
  /**
   * Opens a re-key hybrid-sealed to the box's receive key (boxKem.ts; purpose per kind, context the
   * server and the epoch). keyd holds that key on a box, so the daemon's own files cannot: production
   * passes one that refuses, tests one that holds a test key.
   */
  openRekey(kind: "cgk-rekey" | "swk-rekey", toEpoch: number, sealed: Uint8Array): Uint8Array;
  /** Appends the replaced SWK to the retired list, then writes the new one (in that order). */
  replaceSwk(oldSwk: Uint8Array, newSwk: Uint8Array): Promise<void>;
  replaceCgk(newCgk: Uint8Array): Promise<void>;
}

export function inProcessRekeyApplier(files: InProcessKeyFiles, swkCommit: (k: Uint8Array) => string): ServerRekeyApply {
  return {
    async apply(c) {
      if (c.kind === "disk-rekey") throw new Error("the disk's keyslot is not a key file");
      const key = files.openRekey(c.kind, c.rekey.toEpoch, Uint8Array.from(Buffer.from(c.rekey.sealedHex, "hex")));
      if (key.length !== 32) throw new Error("the sealed key is not 32 bytes");
      const eq = (a: Uint8Array | null) => a !== null && Buffer.from(a).equals(Buffer.from(key));
      if (c.kind === "cgk-rekey") {
        if (eq(files.currentCgk())) return "already";
        await files.replaceCgk(key);
        return "stored";
      }
      const cur = files.currentSwk();
      if (eq(cur)) return "already";
      if (!cur) throw new Error("no SWK to replace");
      if (swkCommit(cur) !== c.rekey.oldSwkCommitHex) throw new Error("the re-key does not replace the SWK this box holds");
      await files.replaceSwk(cur, key);
      return "stored";
    },
  };
}
