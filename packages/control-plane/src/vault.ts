// Flagship Vault at `.com` (docs/plans-and-backup-offer.md §10.4): end-to-end encrypted off-site space for a server's
// scheduled archive. `.com` keeps a vault by its UMK-derived id, checks every request's signature (the owner key, or a
// writer key the owner let write one slot), presigns the storage provider's URLs so the bytes never pass through
// here, counts the space, sells it in blocks, and runs the lapse.
//
// Privacy rules this file keeps:
// - No account name is ever stored with a vault. The one link is the included-space token batch, which records only
//   "account X took month M's tokens"; the tokens are blind and are redeemed against the vault without a credential.
// - Nothing about the caller (address, agent) is kept.
// - Refusals carry a machine `code`; the apps and the box turn it into their own sentence.
import {
  VAULT_PAD_BYTES,
  VAULT_REQUEST_SKEW_MS,
  parseVaultRequest,
  parseVoucher,
  planOfTier,
  signBlindedVoucher,
  vaultPartsDigest,
  vaultUnitMs,
  isHybridVaultKeyHex,
  isVaultKeyHex,
  vaultWriterId,
  verifyVaultOpen,
  verifyVaultRequest,
  verifyVaultWriter,
  verifyVoucher,
  voucherNullifier,
  type PaidPlan,
  type PaymentsConfig,
  type Voucher,
} from "@flagship/protocol";
import type { BlindVoucherStorage, MeterStorage, RightsPolicyStorage, TierStorage, VaultObjectRecord, VaultRecord, VaultStorage, VoucherSpendTxnStorage, VoucherSupplyStorage } from "@flagship/storage";
import { sha256 } from "@noble/hashes/sha256";
import { limitNumber, rightsPlanOfTier } from "@flagship/protocol";
import { activeRightsPolicy } from "./rightsPolicy.js";
import { ACCOUNT_KEY_HOLDERS_ONLY, ACCOUNT_READ_HEADERS, requireAccountRead, type AccountReadTokenDeps } from "./accountReadToken.js";
import { durableRowSpend, priorRowSpend, standInRowTxn, type RowSpendBuilt, type VoucherSigningKey } from "./blindVouchers.js";
import { effectiveTierOf, meterRecord, PLAN_GRACE_MS } from "./meter.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";
import type { VaultObjectStore } from "./vaultObjectStore.js";
import { exhaustedRefusal, noteSpend, splitSpend } from "./voucherSupply.js";

const DAY_MS = 86_400_000;
const GB = 1024 ** 3;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** The largest object a vault takes (5 TB, S3's object limit). */
const MAX_OBJECT_BYTES = 5 * 1024 ** 4;
const PRESIGN_TTL_SEC = 3600;
/** The most a pass-through download range carries. */
const RANGE_MAX_BYTES = 8 * 1024 * 1024;

function toBase64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
/** An upload not completed in this long is aborted by the sweep. */
export const VAULT_STALE_UPLOAD_MS = 2 * DAY_MS;
/** A vault opened and never paid for lapses after this long. */
export const VAULT_UNPAID_GRACE_MS = 30 * DAY_MS;

export interface VaultDeps {
  vaults: VaultStorage;
  store: VaultObjectStore;
  config: PaymentsConfig;
  meter: MeterStorage;
  tiers: TierStorage;
  now?: () => number;
  /** Q01 P39 B-18: refuse a legacy Ed25519 owner or writer key (a vault's keys must be hybrid). `.com` turns it on with VAULT_REQUIRE_HYBRID once the phones sign hybrid. */
  requireHybridKeys?: boolean;
}

const NO_STORE = { "cache-control": "no-store" } as const;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function refuse(status: number, code: string, extra: Record<string, unknown> = {}): HandlerResponseWithHeaders {
  return { status, body: { error: code, code, ...extra }, headers: { ...NO_STORE } };
}

const objectKey = (vaultId: string, slot: string, object: string) => `${vaultId}/${slot}/${object}`;
const monthOf = (ms: number) => new Date(ms).toISOString().slice(0, 7);

export type VaultLapseState = "active" | "read-only" | "held";

export interface VaultView {
  vaultId: string;
  state: VaultLapseState;
  capacityBytes: number;
  usedBytes: number;
  paidBlocks: number;
  paidUntil: number;
  includedBlocks: number;
  includedUntil: number;
  /** When the vault stopped taking uploads; null while paid. */
  readOnlySince: number | null;
  /** Downloads work until then. */
  restoreUntil: number | null;
  /** Every copy is deleted then. */
  deleteAt: number | null;
}

/** What a vault is right now: its space, and where it is in the lapse (§5.5). */
export function vaultView(cfg: PaymentsConfig, v: VaultRecord, now: number): VaultView {
  const blockBytes = cfg.vault.blockGb * GB;
  const paid = v.paidUntil + PLAN_GRACE_MS > now ? v.paidBlocks : 0;
  const included = v.includedUntil + PLAN_GRACE_MS > now ? v.includedBlocks : 0;
  const activeUntil = Math.max(v.paidUntil, v.includedUntil) + PLAN_GRACE_MS;
  // A vault never paid for is active (with no space) until the sweep lapses it a month after it was opened.
  const everPaid = v.paidUntil > 0 || v.includedUntil > 0;
  const lapse = v.lapsedAt ?? (everPaid && now >= activeUntil ? Math.max(v.createdAt, activeUntil) : null);
  const restoreUntil = lapse === null ? null : lapse + cfg.vault.readOnlyDays * DAY_MS;
  const deleteAt = lapse === null ? null : lapse + cfg.vault.deleteAfterDays * DAY_MS;
  return {
    vaultId: v.vaultId,
    state: lapse === null ? "active" : now < restoreUntil! ? "read-only" : "held",
    capacityBytes: (paid + included) * blockBytes,
    usedBytes: v.usedBytes,
    paidBlocks: v.paidBlocks,
    paidUntil: v.paidUntil,
    includedBlocks: v.includedBlocks,
    includedUntil: v.includedUntil,
    readOnlySince: lapse,
    restoreUntil,
    deleteAt,
  };
}

/** `POST /api/vault/open` `{vaultId, ownerPub, issuedAt, signature}`: the first owner key wins; the same key again is fine. */
export async function handleVaultOpen(deps: VaultDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || typeof body.vaultId !== "string" || typeof body.ownerPub !== "string" || typeof body.issuedAt !== "number") return refuse(400, "malformed");
  const o = { vaultId: body.vaultId, ownerPub: body.ownerPub.toLowerCase(), issuedAt: body.issuedAt };
  if (!HEX32.test(o.vaultId) || !isVaultKeyHex(o.ownerPub)) return refuse(400, "malformed");
  if (deps.requireHybridKeys && !isHybridVaultKeyHex(o.ownerPub)) return refuse(403, "classical-key");
  if (Math.abs(now - o.issuedAt) > VAULT_REQUEST_SKEW_MS) return refuse(401, "stale");
  if (!verifyVaultOpen(o, body.signature)) return refuse(403, "bad-signature");
  await deps.vaults.create(o.vaultId, o.ownerPub, now);
  const v = await deps.vaults.get(o.vaultId);
  if (!v || v.ownerPub !== o.ownerPub) return refuse(409, "vault-taken");
  return ok({ ok: true, vault: vaultView(deps.config, v, now) }, NO_STORE);
}

/** `POST /api/vault/writers` `{vaultId, slot, writerPub, issuedAt, signature}`: the owner lets a box write one slot. */
export async function handleVaultWriter(deps: VaultDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body) || typeof body.vaultId !== "string" || typeof body.slot !== "string" || typeof body.writerPub !== "string" || typeof body.issuedAt !== "number") {
    return refuse(400, "malformed");
  }
  const w = { vaultId: body.vaultId, slot: body.slot, writerPub: body.writerPub.toLowerCase(), issuedAt: body.issuedAt };
  if (!HEX32.test(w.vaultId) || !HEX32.test(w.slot) || !isVaultKeyHex(w.writerPub)) return refuse(400, "malformed");
  if (deps.requireHybridKeys && !isHybridVaultKeyHex(w.writerPub)) return refuse(403, "classical-key");
  if (Math.abs(now - w.issuedAt) > VAULT_REQUEST_SKEW_MS) return refuse(401, "stale");
  const v = await deps.vaults.get(w.vaultId);
  if (!v) return refuse(404, "vault-not-found");
  if (w.writerPub === v.ownerPub || !verifyVaultWriter(w, body.signature, v.ownerPub)) return refuse(403, "bad-signature");
  await deps.vaults.putWriter({ vaultId: w.vaultId, writerPub: vaultWriterId(w.writerPub), slot: w.slot, createdAt: now });
  return ok({ ok: true }, NO_STORE);
}

function storedRow(o: VaultObjectRecord) {
  return { slot: o.slot, object: o.object, bytes: o.bytes, createdAt: o.createdAt };
}

/**
 * `POST /api/vault/request` `{request, signature, etags?, uploadId?}`: every call on a vault, signed as
 * `flagship/vault-request/v1` by the owner key (any slot) or a writer (its own slot; never `writer-revoke`).
 */
export async function handleVaultRequest(deps: VaultDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!isObj(body)) return refuse(400, "malformed");
  const r = parseVaultRequest(body.request);
  if (!r) return refuse(400, "malformed");
  if (Math.abs(now - r.issuedAt) > VAULT_REQUEST_SKEW_MS) return refuse(401, "stale");
  if (deps.requireHybridKeys && !isHybridVaultKeyHex(r.signerPub)) return refuse(403, "classical-key");
  if (!verifyVaultRequest(r, body.signature)) return refuse(403, "bad-signature");
  const v = await deps.vaults.get(r.vaultId);
  if (!v) return refuse(404, "vault-not-found");
  const owner = r.signerPub === v.ownerPub;
  if (!owner) {
    const w = await deps.vaults.writer(r.vaultId, vaultWriterId(r.signerPub));
    if (!w || w.revokedAt !== null) return refuse(403, "not-a-writer");
    if (r.op === "writer-revoke") return refuse(403, "owner-only");
    if (r.op !== "status" && r.slot !== w.slot) return refuse(403, "not-your-slot");
  }
  const view = vaultView(deps.config, v, now);
  const key = objectKey(r.vaultId, r.slot, r.object);

  switch (r.op) {
    case "status":
      return ok(view, NO_STORE);
    case "list": {
      const objs = await deps.vaults.objects(r.vaultId, r.slot || undefined);
      return ok({ objects: objs.filter((o) => o.state === "stored").map(storedRow) }, NO_STORE);
    }
    case "upload-start": {
      if (view.state !== "active") return refuse(409, "vault-read-only", { restoreUntil: view.restoreUntil });
      const bytes = Number(r.arg);
      if (!Number.isSafeInteger(bytes) || bytes <= 0 || bytes % VAULT_PAD_BYTES !== 0 || bytes > MAX_OBJECT_BYTES) return refuse(400, "malformed");
      const existing = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (existing?.state === "stored") return refuse(409, "exists");
      if (existing?.state === "uploading") {
        // A box that restarted mid-upload starts again: the old upload goes.
        if (existing.uploadId) await deps.store.abort(key, existing.uploadId).catch(() => {});
        await deps.vaults.deleteObject(r.vaultId, r.slot, r.object);
        await deps.vaults.addUsed(r.vaultId, -existing.bytes, monthOf(now));
      }
      const used = existing?.state === "uploading" ? view.usedBytes - existing.bytes : view.usedBytes;
      if (used + bytes > view.capacityBytes) return refuse(409, "vault-full", { capacityBytes: view.capacityBytes, usedBytes: used });
      const uploadId = await deps.store.createMultipart(key);
      await deps.vaults.putObject({ vaultId: r.vaultId, slot: r.slot, object: r.object, bytes, state: "uploading", uploadId, createdAt: now });
      await deps.vaults.addUsed(r.vaultId, bytes, monthOf(now));
      return ok({ uploadId, parts: bytes / VAULT_PAD_BYTES, partBytes: VAULT_PAD_BYTES }, NO_STORE);
    }
    case "upload-part": {
      const o = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (!o || o.state !== "uploading" || !o.uploadId) return refuse(409, "no-upload");
      const n = Number(r.arg);
      if (!Number.isSafeInteger(n) || n < 1 || n > o.bytes / VAULT_PAD_BYTES) return refuse(400, "malformed");
      return ok({ url: await deps.store.presignPart(key, o.uploadId, n, PRESIGN_TTL_SEC), partBytes: VAULT_PAD_BYTES }, NO_STORE);
    }
    case "upload-complete": {
      const o = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (!o || o.state !== "uploading" || !o.uploadId) return refuse(409, "no-upload");
      const etags = body.etags;
      if (!Array.isArray(etags) || etags.length !== o.bytes / VAULT_PAD_BYTES || !etags.every((e) => typeof e === "string" && e.length > 0 && e.length <= 128)) {
        return refuse(400, "malformed");
      }
      if (vaultPartsDigest(etags as string[]) !== r.arg) return refuse(400, "parts-digest");
      try {
        await deps.store.complete(key, o.uploadId, etags as string[]);
      } catch {
        return refuse(502, "store-refused");
      }
      await deps.vaults.putObject({ ...o, state: "stored", uploadId: null });
      await meterRecord({ meter: deps.meter, tiers: deps.tiers, now: () => now }, `vault:${r.vaultId}`, "vault-upload", o.bytes);
      return ok({ ok: true, object: storedRow({ ...o, state: "stored" }) }, NO_STORE);
    }
    case "upload-abort": {
      const o = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (!o || o.state !== "uploading") return ok({ ok: true }, NO_STORE);
      if (o.uploadId) await deps.store.abort(key, o.uploadId).catch(() => {});
      await deps.vaults.deleteObject(r.vaultId, r.slot, r.object);
      await deps.vaults.addUsed(r.vaultId, -o.bytes, monthOf(now));
      return ok({ ok: true }, NO_STORE);
    }
    case "download": {
      if (view.state === "held") return refuse(409, "vault-held", { deleteAt: view.deleteAt });
      const o = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (!o || o.state !== "stored") return refuse(404, "not-found");
      // The webapp, whose page policy keeps it to `.com`, reads through here in ranges (ciphertext, never kept).
      if (isObj(body.range)) {
        const offset = Number(body.range.offset);
        const length = Number(body.range.length);
        if (!Number.isSafeInteger(offset) || offset < 0 || offset > o.bytes || !Number.isSafeInteger(length) || length < 1 || length > RANGE_MAX_BYTES) {
          return refuse(400, "malformed");
        }
        if (offset === o.bytes) return ok({ chunkB64: "", offset, bytes: o.bytes }, NO_STORE);
        try {
          const got = await deps.store.readRange(key, offset, Math.min(length, o.bytes - offset));
          return ok({ chunkB64: toBase64(got.bytes), offset, bytes: o.bytes }, NO_STORE);
        } catch {
          return refuse(502, "store-refused");
        }
      }
      return ok({ url: await deps.store.presignGet(key, PRESIGN_TTL_SEC), bytes: o.bytes }, NO_STORE);
    }
    case "delete": {
      const o = await deps.vaults.object(r.vaultId, r.slot, r.object);
      if (!o) return ok({ ok: true }, NO_STORE);
      if (o.state === "uploading" && o.uploadId) await deps.store.abort(key, o.uploadId).catch(() => {});
      else await deps.store.delete(key);
      await deps.vaults.deleteObject(r.vaultId, r.slot, r.object);
      await deps.vaults.addUsed(r.vaultId, -o.bytes, monthOf(now));
      return ok({ ok: true }, NO_STORE);
    }
    case "writer-revoke": {
      if (!HEX64.test(r.arg)) return refuse(400, "malformed");
      await deps.vaults.revokeWriter(r.vaultId, r.arg, now);
      return ok({ ok: true }, NO_STORE);
    }
  }
}

/**
 * The paid end after `n` vouchers for `blocks` blocks: from the current end while it is still in its grace and
 * the block count is the same; a different count converts the time left at the ratio of the unit lengths.
 */
export function vaultEndAfterSpend(cfg: PaymentsConfig, current: { blocks: number; paidUntil: number }, blocks: number, n: number, now: number): number {
  const unit = vaultUnitMs(cfg, blocks);
  let base = now;
  if (current.blocks > 0 && current.paidUntil + PLAN_GRACE_MS >= now) {
    if (current.blocks === blocks) base = Math.max(now, current.paidUntil);
    else if (current.paidUntil > now) base = now + Math.floor(((current.paidUntil - now) * unit) / vaultUnitMs(cfg, current.blocks));
  }
  return base + n * unit;
}

export interface VaultRedeemDeps {
  vaults: VaultStorage;
  config: PaymentsConfig;
  /** Voucher keys (paid blocks) and the included-space keys (never the same). */
  voucherKeys: VoucherSigningKey[];
  includedKeys: VoucherSigningKey[];
  store: BlindVoucherStorage;
  /** The durable spend (D1 0177 + 0180): nullifiers, the vault's blocks and the reply in one batch. Absent (tests): a
   *  stand-in with the same outcome. */
  spends?: VoucherSpendTxnStorage;
  now?: () => number;
}

function verified(keys: VoucherSigningKey[], raw: unknown[], max: number, now: number): Voucher[] | HandlerResponseWithHeaders {
  if (raw.length === 0) return refuse(400, "malformed");
  if (raw.length > max) return refuse(400, "too-many", { max });
  const out: Voucher[] = [];
  const seen = new Set<string>();
  for (const x of raw) {
    const v = parseVoucher(x);
    if (!v) return refuse(400, "malformed");
    const key = keys.find((k) => k.pub.keyId === v.k && (k.acceptUntil === 0 || now < k.acceptUntil));
    if (!key || !verifyVoucher(key.pub, v)) return refuse(400, "bad-voucher", { nullifier: voucherNullifier(v) });
    const nf = voucherNullifier(v);
    if (seen.has(nf)) return refuse(400, "malformed");
    seen.add(nf);
    out.push(v);
  }
  return out;
}

/**
 * The vault form of `POST /api/vouchers/redeem`, no credential (reachable through the private relay):
 *   `{v: 1, vault, for: "vault", blocks, vouchers}`   block-months for `blocks` blocks;
 *   `{v: 1, vault, for: "vault-included", vouchers}`  this month's included space: one token a block.
 */
export async function handleVaultVoucherRedeem(deps: VaultRedeemDeps, body: Record<string, unknown>): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const cfg = deps.config;
  if (body.v !== 1 || typeof body.vault !== "string" || !HEX32.test(body.vault) || !Array.isArray(body.vouchers)) return refuse(400, "malformed");
  const v = await deps.vaults.get(body.vault);
  if (!v) return refuse(404, "vault-not-found");
  const what = body.for;
  if (what !== "vault" && what !== "vault-included") return refuse(400, "malformed");
  const included = what === "vault-included";
  if (!included && (typeof body.blocks !== "number" || !Number.isSafeInteger(body.blocks) || body.blocks < 1 || body.blocks > cfg.vault.maxBlocks)) {
    return refuse(400, "vault-blocks", { max: cfg.vault.maxBlocks });
  }
  const vouchers = verified(included ? deps.includedKeys : deps.voucherKeys, body.vouchers, included ? 64 : cfg.maxPerRequest, now);
  if (!Array.isArray(vouchers)) return vouchers;
  const prior = await priorRowSpend(deps.spends ?? standInRowTxn(deps.store), body.op, `vault:${v.vaultId}`, what);
  if (prior) return prior;
  if (!included) {
    const blocks = body.blocks as number;
    if (vaultEndAfterSpend(cfg, { blocks: v.paidBlocks, paidUntil: v.paidUntil }, blocks, 0, now) - now > cfg.maxAheadDays * DAY_MS) {
      return refuse(409, "plan-paid-ahead", { paidUntil: v.paidUntil });
    }
  }
  if (body.op !== undefined && (typeof body.op !== "string" || !/^[0-9a-f]{32}$/.test(body.op))) return refuse(400, "malformed");
  const op = typeof body.op === "string" ? body.op : randomOpHex();
  const items = vouchers.map((x) => ({ nullifier: voucherNullifier(x), keyId: x.k }));
  // One D1 batch: the nullifiers, the vault's blocks (compare-and-set, 0180) and the reply; a retry of `op` gets it back.
  return durableRowSpend(deps.spends ?? standInRowTxn(deps.store), { op, owner: `vault:${v.vaultId}`, forWhat: what, items, now, rightsRevision: null }, async (fresh, spent): Promise<RowSpendBuilt | HandlerResponseWithHeaders> => {
    const cur = await deps.vaults.get(v.vaultId);
    if (!cur) return refuse(404, "vault-not-found");
    if (included) {
      const until = now + cfg.monthDays * DAY_MS;
      const after = { ...cur, includedBlocks: fresh.length, includedUntil: until, lapsedAt: null };
      return {
        reply: { ok: true, for: what, credited: fresh.length, spent, vault: vaultView(cfg, after, now) },
        row: {
          table: "vaults",
          id: v.vaultId,
          expectPaidUntil: cur.paidUntil,
          set: { included_blocks: fresh.length, included_until: until, lapsed_at: null },
          fallback: () => deps.vaults.setIncluded(v.vaultId, fresh.length, until).then(() => true),
        },
      };
    }
    const blocks = body.blocks as number;
    const paidUntil = vaultEndAfterSpend(cfg, { blocks: cur.paidBlocks, paidUntil: cur.paidUntil }, blocks, fresh.length, now);
    const after = { ...cur, paidBlocks: blocks, paidUntil, lapsedAt: null };
    return {
      reply: { ok: true, for: what, credited: fresh.length, spent, vault: vaultView(cfg, after, now) },
      row: {
        table: "vaults",
        id: v.vaultId,
        expectPaidUntil: cur.paidUntil,
        set: { paid_blocks: blocks, paid_until: paidUntil, lapsed_at: null },
        fallback: () => deps.vaults.setPaidIf(v.vaultId, blocks, paidUntil, cur.paidUntil),
      },
    };
  });
}

function randomOpHex(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/**
 * `POST /api/accounts/<u>/vault-included` `{k, blinded: [...]}` (the account's read token, a key holder): blind
 * signatures for this month's included space, one per block of the account's plan, once a month. The tokens are
 * redeemed against the vault with no credential, so `.com` can't tell which vault an account's space went to.
 */
export async function handleVaultIncludedIssue(
  deps: {
    vaults: VaultStorage;
    tiers: TierStorage;
    config: PaymentsConfig;
    includedKeys: VoucherSigningKey[];
    readTokens: AccountReadTokenDeps;
    /** The supply ceiling: included-space keys count under their own purpose. */
    supply: VoucherSupplyStorage;
    /** The feature-rights policy: `vault.included-blocks` for the account's plan; absent: the payment config's. */
    rights?: RightsPolicyStorage;
    now?: () => number;
  },
  username: string,
  authorization: string | null,
  body: unknown,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const u = username.toLowerCase();
  const read = await requireAccountRead(deps.readTokens, u, authorization, ACCOUNT_KEY_HOLDERS_ONLY);
  if (!read.ok) return { ...read.response, headers: { ...ACCOUNT_READ_HEADERS, ...(read.response.headers ?? {}) } };
  if (!isObj(body) || typeof body.k !== "string" || !Array.isArray(body.blinded)) return refuse(400, "malformed");
  const tier = await effectiveTierOf(deps.tiers, u, now);
  // The blocks come from the rights policy active at this issue (the plan it resolves for the account), else the
  // payment config. Only the count leaves here: the vault never learns the account.
  let blocks: number;
  if (deps.rights) {
    const a = await activeRightsPolicy(deps.rights, now).catch(() => null);
    if (!a?.ok) return { status: 503, body: { error: "rights-policy-unavailable", code: "rights-policy-unavailable" }, headers: NO_STORE };
    blocks = Math.min(limitNumber(a.active.policy.plans[rightsPlanOfTier(tier)]["vault.included-blocks"]), deps.config.vault.maxBlocks);
  } else {
    const plan: PaidPlan | null = planOfTier(tier);
    blocks = plan ? deps.config.vault.includedBlocks[plan] : 0;
  }
  if (blocks <= 0) return refuse(409, "no-included-space");
  if (body.blinded.length !== blocks) return refuse(400, "wrong-amount", { units: blocks });
  const key = deps.includedKeys.find((k) => k.pub.keyId === body.k && (k.issueUntil === 0 || now < k.issueUntil));
  if (!key) return refuse(409, "no-key");
  if (!body.blinded.every((b): b is string => typeof b === "string")) return refuse(400, "malformed");
  const blinded = body.blinded as string[];
  const sigs: string[] = [];
  for (const b of blinded) {
    try {
      sigs.push(signBlindedVoucher(key.sk, b));
    } catch {
      return refuse(400, "malformed");
    }
  }
  // A key recorded for another purpose never signs here; checked before the month is claimed so it can't strand it.
  const rec = await deps.supply.get(key.pub.keyId);
  if (rec && rec.purpose !== "vault-included") return refuse(409, "no-key");
  // One batch a month, retry-safe: the same blinded batch after a lost reply gets the same signatures (blind RSA is
  // deterministic) and counts once; a different batch is refused.
  const digest = [...sha256(new TextEncoder().encode(`flagship/vault-included-batch/v1|${key.pub.keyId}|${blinded.join(",")}`))]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
  const claim = await deps.vaults.claimIncludedIssue(u, monthOf(now), digest, now);
  if (claim === "other") return refuse(409, "already-issued");
  if (claim === "first" && !(await deps.supply.addSigned(key.pub.keyId, "vault-included", sigs.length))) return refuse(409, "no-key");
  return ok({ k: key.pub.keyId, sigs, blocks }, NO_STORE);
}

/** The vault keys the apps may blind against (the included-space keys), for `GET /api/payments/config`. */
export function vaultIncludedPublicKeys(keys: VoucherSigningKey[], now: number) {
  return keys.filter((k) => k.issueUntil === 0 || now < k.issueUntil).map((k) => k.pub);
}

/**
 * The daily sweep: mark vaults whose paid and included time both ended (past the grace) as lapsed, delete every copy
 * of a vault `deleteAfterDays` after its lapse, and abort uploads left unfinished for two days.
 */
export async function vaultSweep(deps: VaultDeps, limit = 200): Promise<{ lapsed: number; deleted: number; aborted: number }> {
  const now = (deps.now ?? Date.now)();
  let lapsed = 0;
  let deleted = 0;
  let aborted = 0;
  for (const v of await deps.vaults.endedBefore(now - PLAN_GRACE_MS, now - VAULT_UNPAID_GRACE_MS, limit)) {
    const everPaid = v.paidUntil > 0 || v.includedUntil > 0;
    await deps.vaults.setLapsed(v.vaultId, everPaid ? Math.max(v.createdAt, Math.max(v.paidUntil, v.includedUntil) + PLAN_GRACE_MS) : v.createdAt + VAULT_UNPAID_GRACE_MS);
    lapsed++;
  }
  for (const v of await deps.vaults.lapsedBefore(now - deps.config.vault.deleteAfterDays * DAY_MS, limit)) {
    for (const o of await deps.vaults.objects(v.vaultId)) {
      const key = objectKey(v.vaultId, o.slot, o.object);
      try {
        if (o.state === "uploading" && o.uploadId) await deps.store.abort(key, o.uploadId);
        else await deps.store.delete(key);
      } catch {
        continue;
      }
      await deps.vaults.deleteObject(v.vaultId, o.slot, o.object);
    }
    if ((await deps.vaults.objects(v.vaultId)).length === 0) {
      await deps.vaults.delete(v.vaultId);
      deleted++;
    }
  }
  for (const o of await deps.vaults.staleUploads(now - VAULT_STALE_UPLOAD_MS, limit)) {
    if (o.uploadId) await deps.store.abort(objectKey(o.vaultId, o.slot, o.object), o.uploadId).catch(() => {});
    await deps.vaults.deleteObject(o.vaultId, o.slot, o.object);
    await deps.vaults.addUsed(o.vaultId, -o.bytes, monthOf(now));
    aborted++;
  }
  return { lapsed, deleted, aborted };
}
