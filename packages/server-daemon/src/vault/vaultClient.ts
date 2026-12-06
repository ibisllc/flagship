/**
 * Flagship Vault from the box (docs/plans-and-backup-offer.md §10.4): while the backup policy's vault flag is on,
 * upload the newest saved backup (the `.flagship` file, sealed under the account's keys) to the vault, padded to a
 * 64 MiB step, in 64 MiB parts straight to the storage provider through URLs `.com` presigns.
 *
 * The box signs with its own random vault writer key (`<dir>/writer.json`), never its box key, so `.com` can't link
 * the vault to the server. An admin device registers that key for this server's slot at `.com` and then hands the
 * box the vault id and slot (`POST /api/screens/vault/config`).
 *
 * Owner routes (owner sessions only):
 *   GET    /api/screens/vault          → { writerPub, vaultId, slot, status, lastUpload }
 *   POST   /api/screens/vault/config   { vaultId, slot }
 *   DELETE /api/screens/vault/config
 */
import { randomBytes } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ed, hybridSigKeygen, signVaultRequest, type VaultSigner, VAULT_PAD_BYTES, vaultPaddedBytes, vaultPartsDigest, type VaultOp } from "@flagship/protocol";
import type { PairedSessionGate } from "../alertInboxHttp.js";
import type { HttpRequest, HttpResponse } from "../runtime.js";
import type { SavedBundle } from "../serverArchive/service.js";

const DAY = 86_400_000;
/** At most one upload a day; the newest 2 generations are kept per server. */
export const VAULT_EVERY_MS = DAY;
export const VAULT_KEEP_GENERATIONS = 2;
const HEX32 = /^[0-9a-f]{32}$/;
const J = { "content-type": "application/json" } as const;

export type VaultBoxState = "off" | "not-set-up" | "waiting-for-backup" | "uploading" | "ok" | "full" | "read-only" | "failing" | "vault-off";

export interface VaultRemoteStatus {
  capacityBytes: number;
  usedBytes: number;
  state: "active" | "read-only" | "held";
  readOnlySince: number | null;
  /** Downloads work until then. */
  restoreUntil: number | null;
  deleteAt: number | null;
}

interface Saved {
  vaultId: string | null;
  slot: string | null;
  last: { archiveId: string; at: number } | null;
  lastAttemptAt: number;
  lastError: string | null;
  remote: VaultRemoteStatus | null;
  /** Lapse warnings already put in Activity (days before deletion). */
  warned: number[];
}

export interface VaultClientOptions {
  dir: string;
  comBaseUrl: string;
  enabled: () => boolean;
  newestBundle: () => Promise<SavedBundle | null>;
  /** `.com` calls and the provider's presigned URLs (the box's ordinary outbound fetch). */
  fetch?: typeof fetch;
  note?: (kind: string, detail: string, ok?: boolean) => void;
  now?: () => number;
  log?: (m: string) => void;
}

export function buildVaultClient(opts: VaultClientOptions) {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? (() => {});
  const f = opts.fetch ?? fetch;
  const base = opts.comBaseUrl.replace(/\/+$/, "");
  let seed: Uint8Array | null = null;
  let saved: Saved | null = null;
  let state: VaultBoxState = "off";
  let uploading: string | null = null;

  const statePath = join(opts.dir, "state.json");
  const writerPath = join(opts.dir, "writer.json");

  async function writeAtomic(path: string, text: string): Promise<void> {
    await mkdir(opts.dir, { recursive: true, mode: 0o700 });
    await writeFile(`${path}.tmp`, text, { mode: 0o600 });
    await rename(`${path}.tmp`, path);
  }

  /**
   * The box's vault writer key (Q01 P39 B-18): a new one is hybrid (Ed25519 + ML-DSA-65, `hybridSeedHex`, 128 hex).
   * A box that already holds a classical `seedHex` key keeps it (the owner authorised that key); it moves to a hybrid
   * writer when the owner removes the writer file (a wipe) or revokes it.
   */
  async function writer(): Promise<{ signer: VaultSigner; pubHex: string }> {
    if (!seed) {
      try {
        const raw = JSON.parse(await readFile(writerPath, "utf8")) as { seedHex?: string; hybridSeedHex?: string };
        if (typeof raw.hybridSeedHex === "string" && /^[0-9a-f]{128}$/.test(raw.hybridSeedHex)) seed = Buffer.from(raw.hybridSeedHex, "hex");
        else if (typeof raw.seedHex === "string" && /^[0-9a-f]{64}$/.test(raw.seedHex)) seed = Buffer.from(raw.seedHex, "hex");
      } catch {
        /* none yet */
      }
      if (!seed) {
        seed = randomBytes(64);
        await writeAtomic(writerPath, JSON.stringify({ hybridSeedHex: Buffer.from(seed).toString("hex") }));
      }
    }
    if (seed.length === 64) {
      const k = hybridSigKeygen(seed.subarray(0, 32), seed.subarray(32));
      return { signer: { hybridSecretKey: seed }, pubHex: Buffer.from(k.publicKey).toString("hex") };
    }
    return { signer: { privateKey: seed, publicKey: ed.getPublicKey(seed) }, pubHex: Buffer.from(ed.getPublicKey(seed)).toString("hex") };
  }

  async function load(): Promise<Saved> {
    if (saved) return saved;
    try {
      saved = { vaultId: null, slot: null, last: null, lastAttemptAt: 0, lastError: null, remote: null, warned: [], ...(JSON.parse(await readFile(statePath, "utf8")) as Partial<Saved>) };
    } catch {
      saved = { vaultId: null, slot: null, last: null, lastAttemptAt: 0, lastError: null, remote: null, warned: [] };
    }
    return saved;
  }

  const save = async () => saved && writeAtomic(statePath, JSON.stringify(saved));

  class VaultRefusal extends Error {
    constructor(readonly code: string, readonly status: number) {
      super(code);
    }
  }

  async function call(op: VaultOp, slot: string, object: string, arg: string, extra: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const s = await load();
    const w = await writer();
    const request = { vaultId: s.vaultId!, signerPub: w.pubHex, op, slot, object, arg, issuedAt: now() };
    const signature = signVaultRequest(request, w.signer);
    const res = await f(`${base}/api/vault/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request, signature, ...extra }),
      signal: AbortSignal.timeout(60_000),
    });
    let body: Record<string, unknown> = {};
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      /* none */
    }
    if (!res.ok) throw new VaultRefusal(typeof body.code === "string" ? body.code : `http-${res.status}`, res.status);
    return body;
  }

  async function refreshRemote(s: Saved): Promise<VaultRemoteStatus | null> {
    try {
      const r = await call("status", "", "", "");
      const remote: VaultRemoteStatus = {
        capacityBytes: Number(r.capacityBytes ?? 0),
        usedBytes: Number(r.usedBytes ?? 0),
        state: r.state === "read-only" || r.state === "held" ? r.state : "active",
        readOnlySince: typeof r.readOnlySince === "number" ? r.readOnlySince : null,
        restoreUntil: typeof r.restoreUntil === "number" ? r.restoreUntil : null,
        deleteAt: typeof r.deleteAt === "number" ? r.deleteAt : null,
      };
      s.remote = remote;
      warnLapse(s, remote);
      return remote;
    } catch (e) {
      if (e instanceof VaultRefusal && e.code === "vault-off") state = "vault-off";
      return null;
    }
  }

  function warnLapse(s: Saved, r: VaultRemoteStatus): void {
    if (r.state === "active" || r.deleteAt === null) {
      s.warned = [];
      return;
    }
    const daysLeft = Math.ceil((r.deleteAt - now()) / DAY);
    for (const d of [30, 7, 1]) {
      if (daysLeft <= d && !s.warned.includes(d)) {
        s.warned.push(d);
        opts.note?.(
          "server.vault.lapse",
          r.state === "read-only" && r.restoreUntil !== null
            ? `Your vault is not paid. You can restore from it until ${new Date(r.restoreUntil).toISOString().slice(0, 10)}; its copies are deleted on ${new Date(r.deleteAt).toISOString().slice(0, 10)}.`
            : `Your vault is not paid. Its copies are deleted on ${new Date(r.deleteAt).toISOString().slice(0, 10)} unless it is paid before then.`,
          false,
        );
        break;
      }
    }
  }

  async function upload(s: Saved, b: SavedBundle): Promise<void> {
    const padded = vaultPaddedBytes(b.bytes);
    const start = await call("upload-start", s.slot!, b.archiveId, String(padded));
    const parts = Math.round(padded / VAULT_PAD_BYTES);
    const etags: string[] = [];
    try {
      for (let i = 0; i < parts; i++) {
        const from = i * VAULT_PAD_BYTES;
        const real = Math.max(0, Math.min(VAULT_PAD_BYTES, b.bytes - from));
        const body = Buffer.alloc(VAULT_PAD_BYTES);
        if (real > 0) (await b.read(from, real)).copy(body, 0);
        const u = await call("upload-part", s.slot!, b.archiveId, String(i + 1));
        if (typeof u.url !== "string") throw new Error("no upload address");
        const put = await f(u.url, { method: "PUT", body, signal: AbortSignal.timeout(30 * 60_000) });
        const etag = put.headers.get("etag");
        if (!put.ok || !etag) throw new Error(`the storage provider refused part ${i + 1} (${put.status})`);
        etags.push(etag);
      }
      await call("upload-complete", s.slot!, b.archiveId, vaultPartsDigest(etags), { etags, uploadId: start.uploadId });
    } catch (e) {
      await call("upload-abort", s.slot!, b.archiveId, "", { uploadId: start.uploadId }).catch(() => {});
      throw e;
    }
    // Keep the newest generations of this server only.
    const listed = await call("list", s.slot!, "", "");
    const objects = Array.isArray(listed.objects) ? (listed.objects as Array<{ object: string; createdAt: number }>) : [];
    const old = objects
      .filter((o) => HEX32.test(o.object))
      .sort((a, z) => z.createdAt - a.createdAt)
      .slice(VAULT_KEEP_GENERATIONS);
    for (const o of old) await call("delete", s.slot!, o.object, "").catch((e: Error) => log(`[vault] couldn't delete an old copy: ${e.message}`));
  }

  let inflight: Promise<VaultBoxState> | null = null;
  /** One look at a time; a caller during a run gets that run's answer. */
  function tick(): Promise<VaultBoxState> {
    inflight ??= run().finally(() => {
      inflight = null;
    });
    return inflight;
  }

  async function run(): Promise<VaultBoxState> {
    const s = await load();
    if (!opts.enabled()) return (state = "off");
    if (!s.vaultId || !s.slot) return (state = "not-set-up");
    const remote = await refreshRemote(s);
    if (state === "vault-off") return state;
    if (remote && remote.state !== "active") {
      await save();
      return (state = "read-only");
    }
    const b = await opts.newestBundle();
    if (!b) return (state = "waiting-for-backup");
    if (s.last?.archiveId === b.archiveId || (s.last && now() - s.last.at < VAULT_EVERY_MS)) {
      await save();
      return (state = s.lastError && now() - s.lastAttemptAt < DAY ? "failing" : "ok");
    }
    if (s.lastError && now() - s.lastAttemptAt < 60 * 60_000) return state;
    state = "uploading";
    uploading = b.archiveId;
    s.lastAttemptAt = now();
    try {
      await upload(s, b);
      s.last = { archiveId: b.archiveId, at: now() };
      s.lastError = null;
      state = "ok";
      await refreshRemote(s);
    } catch (e) {
      const code = e instanceof VaultRefusal ? e.code : null;
      s.lastError = code ?? (e as Error).message;
      if (code === "vault-full") {
        state = "full";
        opts.note?.("server.vault.full", "Your vault is full, so this server's newest backup didn't go there. Add space or remove old copies.", false);
      } else if (code === "vault-read-only") {
        state = "read-only";
      } else {
        state = "failing";
        log(`[vault] upload failed: ${s.lastError}`);
      }
    } finally {
      uploading = null;
    }
    await save();
    return state;
  }

  async function view() {
    const s = await load();
    const w = await writer();
    return {
      writerPub: w.pubHex,
      vaultId: s.vaultId,
      slot: s.slot,
      state,
      remote: s.remote,
      lastUpload: s.last,
      lastError: s.lastError,
    };
  }

  return {
    tick,
    status: view,
    pinnedArchiveIds(): Set<string> {
      return new Set(uploading ? [uploading] : []);
    },
    http(gate: PairedSessionGate) {
      const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
      return async (req: HttpRequest): Promise<HttpResponse | null> => {
        const path = req.path.split("?")[0];
        if (path !== "/api/screens/vault" && path !== "/api/screens/vault/config") return null;
        const denied = gate.check(req);
        if (denied) return denied;
        if (path === "/api/screens/vault") return req.method === "GET" ? json(200, await view()) : json(405, { error: "method not allowed" });
        const s = await load();
        if (req.method === "DELETE") {
          s.vaultId = null;
          s.slot = null;
          s.last = null;
          await save();
          return json(200, await view());
        }
        if (req.method !== "POST") return json(405, { error: "method not allowed" });
        let b: { vaultId?: unknown; slot?: unknown };
        try {
          b = JSON.parse(req.body.toString("utf8")) as typeof b;
        } catch {
          return json(400, { error: "invalid json" });
        }
        if (typeof b.vaultId !== "string" || !HEX32.test(b.vaultId) || typeof b.slot !== "string" || !HEX32.test(b.slot)) {
          return json(400, { error: "that vault setting is malformed", code: "malformed" });
        }
        if (s.vaultId !== b.vaultId || s.slot !== b.slot) s.last = null;
        s.vaultId = b.vaultId;
        s.slot = b.slot;
        s.lastError = null;
        await save();
        void tick().catch(() => {});
        return json(200, await view());
      };
    },
    start(everyMs = 30 * 60_000): () => void {
      const t = setInterval(() => void tick().catch((e: Error) => log(`[vault] tick failed: ${e.message}`)), everyMs);
      if (typeof t.unref === "function") t.unref();
      return () => clearInterval(t);
    },
    /** Forget the writer key (a wipe). */
    async forget(): Promise<void> {
      seed = null;
      saved = null;
      await rm(opts.dir, { recursive: true, force: true });
    },
  };
}

export type VaultClient = ReturnType<typeof buildVaultClient>;
