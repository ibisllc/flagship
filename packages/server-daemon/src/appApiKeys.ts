/**
 * API keys an owner's app accepts from machine clients (docs/app-apis.md §3).
 *
 *   POST   /api/screens/services/:id/api-keys          { command, receipt? } → 200 { ok, key }   (`app.api-key-create`)
 *   GET    /api/screens/services/:id/api-keys          → { keys:[{keyId, label, scope, createdAt, lastUsedAt, expiresAt}] }
 *   revoking is the `app.api-key-revoke` command (POST /api/commands); nothing else here carries an owner signature.
 *
 * The box command gate has verified the owner's credential, its `order:apps` permission and a head receipt before
 * `appApiKeyCreateExecutor` runs (Q01 P30b, pq-suites §29.5). The box mints the secret, returns the full
 * `fsk_<keyId>_<secret>` once (the reply of that one run; the gate records only the key id) and keeps only
 * SHA-256(secret) (the secret is 32 random bytes, so a fast hash is enough), sealed under the SWK in
 * `<dataDir>/data/app-api-keys.sealed`.
 *
 * The app proxy calls `authenticate` before the container sees a request:
 * wrong, revoked or expired ⇒ 401; a read key on a write method ⇒ 403; over the
 * per-key rate ⇒ 429.
 */
import type { TokenFamily } from "./authority/index.js";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { dirname } from "node:path";
import {
  APP_API_KEY_LABEL_MAX,
  apiKeyScopeAllows,
  formatAppApiKey,
  parseAppApiKey,
  type AppApiKeyScope,
  type Command,
} from "@flagship/protocol";
import { CommandEffectError, commandStatus, type CommandBeside, type CommandExecution } from "./commandRoute.js";
import { keepCorruptAside, writeFileDurable } from "./durableFile.js";
import type { SwkOps } from "./keyCustodian.js";
import type { HttpRequest, HttpResponse } from "./runtime.js";

type Swk = Pick<SwkOps, "sealWithSwk" | "openWithSwk">;

export interface ApiKeyView {
  keyId: string;
  label: string;
  scope: AppApiKeyScope;
  createdAt: number;
  lastUsedAt: number | null;
  expiresAt: number;
}

interface StoredKey extends ApiKeyView {
  serviceId: string;
  /** Lowercase hex SHA-256 of the secret's UTF-8 bytes. */
  secretSha256: string;
  /** The server that made the key. */
  serverDomain: string;
  /**
   * Set when the key arrived in an owner-sealed server backup made on another server: the server it now lives on.
   * Only the owner can open a backup, so the import is the owner's say-so.
   */
  importedFor?: string;
}

/** One key as a server backup carries it: its terms and the secret's hash (never the secret). */
export interface ArchivedApiKey {
  serverDomain: string;
  serviceId: string;
  keyId: string;
  scope: AppApiKeyScope;
  expiresAt: number;
  secretSha256: string;
  label: string;
  createdAt: number;
}

export type ApiKeyAuth =
  /** No `Authorization: Bearer fsk_…` on the request: not an API-key call. */
  | { kind: "none" }
  /** Wrong, revoked, expired, or for another app. */
  | { kind: "invalid" }
  | { kind: "scope"; keyId: string; scope: AppApiKeyScope }
  | { kind: "rate-limited"; keyId: string; retryAfterSec: number }
  | { kind: "ok"; keyId: string; scope: AppApiKeyScope };

export interface ApiKeyAuthenticator {
  authenticate(serviceId: string, method: string, headers: Record<string, string>): ApiKeyAuth;
}

export interface ApiKeyRateLimit {
  /** Requests a key may burst. */
  burst: number;
  /** Sustained requests per second. */
  perSecond: number;
}

export const DEFAULT_API_KEY_RATE: ApiKeyRateLimit = { burst: 120, perSecond: 10 };
/** lastUsedAt is written to disk at most this often per key. */
const LAST_USED_PERSIST_MS = 60_000;
const SAVE_DEBOUNCE_MS = 2_000;
const KEYS_PER_APP_MAX = 100;

const FSK_ANYWHERE = /fsk_/;

/**
 * The `fsk_` key a request carries, `"malformed"` when its Authorization
 * header mentions one but isn't exactly `Bearer fsk_<keyId>_<secret>`, or null
 * when it carries none (the app's own Authorization passes through untouched).
 */
export function apiKeyFromHeaders(headers: Record<string, string>): { keyId: string; secret: string } | "malformed" | null {
  const auth = headers["authorization"];
  if (typeof auth !== "string" || !FSK_ANYWHERE.test(auth)) return null;
  const m = /^\s*Bearer\s+(\S+)\s*$/i.exec(auth);
  const parsed = m ? parseAppApiKey(m[1]!) : null;
  return parsed ?? "malformed";
}

function sha256Hex(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

export interface AppApiKeyStoreOptions {
  now?: () => number;
  rate?: ApiKeyRateLimit;
}

export class AppApiKeyStore implements ApiKeyAuthenticator {
  private keys = new Map<string, StoredKey>();
  private buckets = new Map<string, { tokens: number; at: number }>();
  private persistedLastUsed = new Map<string, number>();
  private chain: Promise<void> = Promise.resolve();
  private saveTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly now: () => number;
  private readonly rate: ApiKeyRateLimit;

  /** `path` null ⇒ memory only (tests). */
  constructor(
    private readonly path: string | null,
    private readonly swk: Swk | null,
    opts: AppApiKeyStoreOptions = {},
  ) {
    this.now = opts.now ?? (() => Date.now());
    this.rate = opts.rate ?? DEFAULT_API_KEY_RATE;
  }

  /** Load the keys that name this server (or were imported for it). Returns how many were dropped. */
  async load(serverDomain: string): Promise<{ dropped: number }> {
    if (!this.path || !this.swk) return { dropped: 0 };
    let hexText: string;
    try {
      hexText = (await readFile(this.path, "utf8")).trim();
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { dropped: 0 };
      throw e;
    }
    let parsed: { keys?: unknown };
    try {
      const buf = Buffer.from(hexText, "hex");
      if (buf.length < 12) throw new Error(`${this.path} is truncated`);
      const plain = this.swk.openWithSwk({ nonce: buf.subarray(0, 12), ciphertext: buf.subarray(12) });
      parsed = JSON.parse(Buffer.from(plain).toString("utf8")) as { keys?: unknown };
    } catch (e) {
      // Closed (no key works); set aside so the next save doesn't overwrite it.
      await keepCorruptAside(this.path, e, "No app API key works until you make new ones.");
      throw e;
    }
    let dropped = 0;
    this.keys.clear();
    for (const raw of Array.isArray(parsed.keys) ? parsed.keys : []) {
      const k = raw as Partial<StoredKey>;
      if (
        typeof k.serviceId !== "string" ||
        typeof k.keyId !== "string" ||
        !/^[0-9a-f]{16}$/.test(k.keyId) ||
        (k.scope !== "read" && k.scope !== "write") ||
        typeof k.expiresAt !== "number" ||
        typeof k.serverDomain !== "string" ||
        (k.serverDomain !== serverDomain && k.importedFor !== serverDomain) ||
        typeof k.secretSha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(k.secretSha256) ||
        typeof k.label !== "string" ||
        typeof k.createdAt !== "number"
      ) {
        dropped++;
        continue;
      }
      const lastUsedAt = typeof k.lastUsedAt === "number" ? k.lastUsedAt : null;
      this.keys.set(k.keyId, {
        serviceId: k.serviceId,
        keyId: k.keyId,
        label: k.label,
        scope: k.scope,
        createdAt: k.createdAt,
        lastUsedAt,
        expiresAt: k.expiresAt,
        secretSha256: k.secretSha256,
        serverDomain: k.serverDomain,
        ...(k.importedFor === serverDomain && k.serverDomain !== serverDomain ? { importedFor: serverDomain } : {}),
      });
      if (lastUsedAt !== null) this.persistedLastUsed.set(k.keyId, lastUsedAt);
    }
    if (dropped > 0) await this.save();
    return { dropped };
  }

  list(serviceId: string): ApiKeyView[] {
    return [...this.keys.values()]
      .filter((k) => k.serviceId === serviceId)
      .sort((a, b) => b.createdAt - a.createdAt)
      .map(view);
  }

  /** keyIds are unique across the box (the key string carries only the keyId). */
  has(keyId: string): boolean {
    return this.keys.has(keyId);
  }

  count(serviceId: string): number {
    let n = 0;
    for (const k of this.keys.values()) if (k.serviceId === serviceId) n++;
    return n;
  }

  /** Mint the secret for a key the command gate has already authorized. Returns the full key (shown once). */
  async create(terms: { serverDomain: string; serviceId: string; keyId: string; scope: AppApiKeyScope; expiresAt: number }, label: string): Promise<{ key: string; view: ApiKeyView }> {
    if (this.keys.has(terms.keyId)) throw new Error("keyId exists");
    const secret = randomBytes(32).toString("base64url");
    const stored: StoredKey = {
      serviceId: terms.serviceId,
      keyId: terms.keyId,
      label,
      scope: terms.scope,
      createdAt: this.now(),
      lastUsedAt: null,
      expiresAt: terms.expiresAt,
      secretSha256: sha256Hex(secret),
      serverDomain: terms.serverDomain,
    };
    if (this.authority) {
      await this.authority.family.issue({
        ref: terms.keyId, service: terms.serviceId, parents: this.authority.parentOf(terms.serviceId), capability: terms.scope,
        expiresAt: terms.expiresAt === 0 ? null : terms.expiresAt, issuedAt: stored.createdAt,
      });
    }
    this.keys.set(terms.keyId, stored);
    await this.save();
    return { key: formatAppApiKey(terms.keyId, secret), view: view(stored) };
  }

  /**
   * N05 — API keys join the authority index. A key the index does not know or has revoked is
   * refused, a key's parent is its app (so stopping the app revokes its keys), and revoking a
   * parent grant removes the keys here. Existing keys are adopted once so an upgrade signs no one out.
   */
  private authority: { family: TokenFamily; parentOf: (serviceId: string) => string[] } | null = null;

  async attachAuthority(a: { family: TokenFamily; parentOf: (serviceId: string) => string[] }): Promise<void> {
    this.authority = a;
    for (const k of this.keys.values()) {
      await a.family.adopt({ ref: k.keyId, service: k.serviceId, parents: a.parentOf(k.serviceId), capability: k.scope, expiresAt: k.expiresAt === 0 ? null : k.expiresAt, issuedAt: k.createdAt });
    }
    a.family.onRevoked(async (ref) => {
      if (this.keys.delete(ref)) {
        this.buckets.delete(ref);
        await this.save();
      }
    });
  }

  /** A service's keys for a server backup. */
  exportService(serviceId: string): ArchivedApiKey[] {
    return [...this.keys.values()]
      .filter((k) => k.serviceId === serviceId)
      .map((k) => ({ serverDomain: k.serverDomain, serviceId: k.serviceId, keyId: k.keyId, scope: k.scope, expiresAt: k.expiresAt, secretSha256: k.secretSha256, label: k.label, createdAt: k.createdAt }));
  }

  /**
   * Take a service's keys from a server backup onto THIS server (`serverDomain`), so the clients that hold them keep
   * working. Only the owner can open a backup (it is sealed under the account's keys), so its keys are the owner's
   * say-so; each must name the service, and a keyId already here is skipped.
   */
  async importService(serviceId: string, keys: unknown, serverDomain: string): Promise<{ imported: number; dropped: number }> {
    let imported = 0;
    let dropped = 0;
    for (const raw of Array.isArray(keys) ? keys : []) {
      const k = raw as Partial<ArchivedApiKey>;
      if (
        typeof k.keyId !== "string" ||
        !/^[0-9a-f]{16}$/.test(k.keyId) ||
        (k.scope !== "read" && k.scope !== "write") ||
        typeof k.expiresAt !== "number" ||
        typeof k.serverDomain !== "string" ||
        k.serviceId !== serviceId ||
        this.keys.has(k.keyId) ||
        typeof k.secretSha256 !== "string" ||
        !/^[0-9a-f]{64}$/.test(k.secretSha256) ||
        typeof k.label !== "string"
      ) {
        dropped++;
        continue;
      }
      this.keys.set(k.keyId, {
        serviceId,
        keyId: k.keyId,
        label: k.label,
        scope: k.scope,
        createdAt: typeof k.createdAt === "number" ? k.createdAt : this.now(),
        lastUsedAt: null,
        expiresAt: k.expiresAt,
        secretSha256: k.secretSha256,
        serverDomain: k.serverDomain,
        ...(k.serverDomain !== serverDomain ? { importedFor: serverDomain } : {}),
      });
      imported++;
    }
    if (imported > 0) await this.save();
    return { imported, dropped };
  }

  async revoke(serviceId: string, keyId: string): Promise<boolean> {
    const k = this.keys.get(keyId);
    if (!k || k.serviceId !== serviceId) return false;
    this.keys.delete(keyId);
    this.buckets.delete(keyId);
    await this.save();
    await this.authority?.family.revoke(keyId, "key revoked").catch(() => {});
    return true;
  }

  /** Drop every key of a service that is no longer installed. */
  async pruneTo(installed: (serviceId: string) => boolean): Promise<number> {
    let n = 0;
    for (const [id, k] of this.keys) {
      if (!installed(k.serviceId)) {
        this.keys.delete(id);
        this.buckets.delete(id);
        await this.authority?.family.revoke(id, "app uninstalled").catch(() => {});
        n++;
      }
    }
    if (n > 0) await this.save();
    return n;
  }

  async dropService(serviceId: string): Promise<number> {
    return this.pruneTo((id) => id !== serviceId);
  }

  /** The key, when it is valid for this service right now (no rate or lastUsed accounting). */
  private match(serviceId: string, keyId: string, secret: string): StoredKey | null {
    const k = this.keys.get(keyId);
    const want = Buffer.from(k?.secretSha256 ?? "0".repeat(64), "hex");
    const got = createHash("sha256").update(secret, "utf8").digest();
    const same = timingSafeEqual(want, got);
    if (!k || !same || k.serviceId !== serviceId) return null;
    if (this.authority && !this.authority.family.isLive(k.keyId)) return null;
    if (k.expiresAt !== 0 && this.now() >= k.expiresAt) return null;
    return k;
  }

  authenticate(serviceId: string, method: string, headers: Record<string, string>): ApiKeyAuth {
    const presented = apiKeyFromHeaders(headers);
    if (presented === null) return { kind: "none" };
    if (presented === "malformed") return { kind: "invalid" };
    const k = this.match(serviceId, presented.keyId, presented.secret);
    if (!k) return { kind: "invalid" };
    const retryAfterSec = this.take(k.keyId);
    if (retryAfterSec > 0) return { kind: "rate-limited", keyId: k.keyId, retryAfterSec };
    this.touch(k);
    if (!apiKeyScopeAllows(k.scope, method)) return { kind: "scope", keyId: k.keyId, scope: k.scope };
    return { kind: "ok", keyId: k.keyId, scope: k.scope };
  }

  /** Token bucket per key. Returns 0 when the request may go, else seconds to wait. */
  private take(keyId: string): number {
    const now = this.now();
    const b = this.buckets.get(keyId) ?? { tokens: this.rate.burst, at: now };
    b.tokens = Math.min(this.rate.burst, b.tokens + ((now - b.at) / 1000) * this.rate.perSecond);
    b.at = now;
    this.buckets.set(keyId, b);
    if (b.tokens < 1) return Math.max(1, Math.ceil((1 - b.tokens) / this.rate.perSecond));
    b.tokens -= 1;
    return 0;
  }

  private touch(k: StoredKey): void {
    const now = this.now();
    k.lastUsedAt = now;
    const persisted = this.persistedLastUsed.get(k.keyId) ?? 0;
    if (now - persisted >= LAST_USED_PERSIST_MS) {
      this.persistedLastUsed.set(k.keyId, now);
      this.scheduleSave();
    }
  }

  private scheduleSave(): void {
    if (!this.path || this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      void this.save().catch(() => {});
    }, SAVE_DEBOUNCE_MS);
    this.saveTimer.unref?.();
  }

  /** Wait for pending writes (tests, shutdown). */
  async flush(): Promise<void> {
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
      await this.save();
    }
    await this.chain;
  }

  private save(): Promise<void> {
    const path = this.path;
    const swk = this.swk;
    if (!path || !swk) return Promise.resolve();
    const snapshot = { keys: [...this.keys.values()] };
    const next = this.chain.then(async () => {
      const blob = swk.sealWithSwk(new TextEncoder().encode(JSON.stringify(snapshot)));
      const hexText = Buffer.concat([Buffer.from(blob.nonce), Buffer.from(blob.ciphertext)]).toString("hex");
      await mkdir(dirname(path), { recursive: true });
      await writeFileDurable(path, hexText);
    });
    this.chain = next.catch(() => {});
    return next;
  }
}

function view(k: StoredKey): ApiKeyView {
  return {
    keyId: k.keyId,
    label: k.label,
    scope: k.scope,
    createdAt: k.createdAt,
    lastUsedAt: k.lastUsedAt,
    expiresAt: k.expiresAt,
  };
}

function safeDecode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// ── commands and screens API ──────────────────────────────────────────

/** The reply of one `app.api-key-create` run: the secret key, held until its HTTP request takes it, never stored. */
export class ApiKeyHandOver {
  private readonly held = new Map<string, string>();
  put(opId: string, key: string): void {
    this.held.set(opId, key);
    if (this.held.size > 64) this.held.delete(this.held.keys().next().value!);
  }
  take(opId: string): string | undefined {
    const k = this.held.get(opId);
    this.held.delete(opId);
    return k;
  }
}

export interface ApiKeyCommandOptions {
  store: AppApiKeyStore;
  serverDomain: string;
  installed: (serviceId: string) => boolean;
  handOver: ApiKeyHandOver;
}

/** `app.api-key-create`: the box mints the secret; the gate records only that the key exists. */
export function appApiKeyCreateExecutor(o: ApiKeyCommandOptions) {
  return async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; keyId: string; scope: AppApiKeyScope; label?: string; expiresAt?: number; opId: string };
    if (!o.installed(p.ref)) throw new CommandEffectError("no-such-app", "no such service");
    const label = (p.label ?? "").trim();
    if (label.length < 1 || [...label].length > APP_API_KEY_LABEL_MAX) throw new CommandEffectError("bad-label", `label must be 1–${APP_API_KEY_LABEL_MAX} characters`);
    if (/[\u0000-\u001f\u007f]/.test(label)) throw new CommandEffectError("bad-label", "label must be one line of plain text");
    if (o.store.has(p.keyId)) throw new CommandEffectError("key-exists", "keyId exists; pick a new one");
    if (o.store.count(p.ref) >= KEYS_PER_APP_MAX) throw new CommandEffectError("too-many-keys", `an app can have at most ${KEYS_PER_APP_MAX} API keys; revoke one first`);
    const { key } = await o.store.create({ serverDomain: o.serverDomain, serviceId: p.ref, keyId: p.keyId, scope: p.scope, expiresAt: p.expiresAt ?? 0 }, label);
    o.handOver.put(p.opId, key);
    return { outcome: { keyId: p.keyId } };
  };
}

/** `app.api-key-revoke`: idempotent. */
export function appApiKeyRevokeExecutor(o: Pick<ApiKeyCommandOptions, "store">) {
  return async (cmd: Command): Promise<CommandExecution> => {
    const p = cmd.payload as { ref: string; keyId: string };
    return { outcome: { keyId: p.keyId, revoked: await o.store.revoke(p.ref, p.keyId) } };
  };
}

export interface AppApiKeysHttpOptions {
  store: AppApiKeyStore;
  installed: (serviceId: string) => boolean;
  handOver: ApiKeyHandOver;
  /** Runs the command through the box command gate (`BoxCommandRouter.submit`). */
  submit: (command: unknown, beside: CommandBeside) => Promise<{ ok: true; state?: string } | { ok: false; code: string; detail?: string }>;
}

export interface AppApiKeysHttp {
  handle(path: string, method: string, req: HttpRequest, ctx: { companion: boolean }): Promise<HttpResponse | null>;
}

const J = { "content-type": "application/json" } as const;
const KEYS_RE = /^\/api\/screens\/services\/([^/]+)\/api-keys$/;

export function isAppApiKeysPath(path: string): boolean {
  return KEYS_RE.test(path);
}

const COMPANION_ERROR =
  "companion sessions are read-only: open your owner app to manage API keys";

/** Runs behind the paired-session gate (screensHttp). */
export function buildAppApiKeysHttp(opts: AppApiKeysHttpOptions): AppApiKeysHttp {
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  const err = (status: number, error: string, extra: Record<string, unknown> = {}): HttpResponse =>
    json(status, { error, ...extra });

  return {
    async handle(path, method, req, ctx) {
      const many = KEYS_RE.exec(path);
      if (!many) return null;
      const serviceId = safeDecode(many[1]!);
      if (serviceId === null) return err(400, "bad path");
      if (method === "GET") {
        if (!opts.installed(serviceId)) return err(404, "no such service");
        return json(200, { keys: opts.store.list(serviceId) });
      }
      if (method === "POST") {
        if (ctx.companion) return err(403, COMPANION_ERROR, { code: "companion-write-not-allowed" });
        if (!opts.installed(serviceId)) return err(404, "no such service");
        let body: { command?: unknown; receipt?: unknown };
        try {
          body = JSON.parse(req.body.toString("utf8"));
        } catch {
          return err(400, "invalid json");
        }
        const c = body?.command as { op?: unknown; payload?: { ref?: unknown; opId?: unknown } } | undefined;
        if (!c || c.op !== "app.api-key-create" || c.payload?.ref !== serviceId || typeof c.payload.opId !== "string") return err(400, "send an app.api-key-create command for this app");
        const r = await opts.submit(body.command, body.receipt !== undefined ? { receipt: body.receipt } : {});
        if (!r.ok) return json(commandStatus(r), r);
        if ("state" in r && r.state !== "done") return json(commandStatus(r as never), r);
        const key = opts.handOver.take(c.payload.opId);
        if (!key) return json(409, { ok: false, code: "already-made", error: "This key was already made. Sign a new request." });
        return json(200, { ok: true, key });
      }
      return err(405, "method not allowed");
    },
  };
}
