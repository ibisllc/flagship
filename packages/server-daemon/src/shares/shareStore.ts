/**
 * The shares this box honours (docs/share-a-server.md): each is the owner's
 * signed grant, kept with the other account's signed acceptance, plus the
 * share ids that ended (revoked or left), which never come back.
 *
 * `<dataDir>/shares.json` (mode 0600). Every grant re-verifies against the
 * owner's sensitive key on load, so a file edit can't add a share.
 */
import { readFile } from "node:fs/promises";
import { keepCorruptAside, writeFileDurable } from "../durableFile.js";
import { join } from "node:path";
import {
  isAcceptableEd25519PublicKey,
  parseSignedShareMemberRollover,
  parseServerShareAccept,
  SHARE_ROLLOVER_CHAIN_MAX,
  verifyShareMemberRolloverSignatures,
  parseServerShareGrant,
  parseShareAcceptAdminProof,
  verifyServerShareAccept,
  type ServerShareAccept,
  type ServerShareGrant,
  type ShareAcceptAdminProof,
  type ShareMemberRollover,
  type SignedRollover,
} from "@flagship/protocol";
import type { CoManagerCapRefusal } from "@flagship/protocol";
import type { AcceptAdminVerdict } from "./acceptAdmin.js";

export interface HeldShare {
  grant: ServerShareGrant;
  signature: string;
  accept: ServerShareAccept;
  acceptSignature: string;
  /** The joining account's admin proof, checked when the share went live (absent on shares from before 2026-10-16). */
  acceptAdmin?: ShareAcceptAdminProof;
  /**
   * The member key's moves after the other account changed its account key (identityRollover.ts), oldest first:
   * each from the key before it, the first from the acceptance's key. The share's key is the last one's new key.
   */
  rollovers?: SignedRollover<ShareMemberRollover>[];
  /** First grant for this id (ms). */
  sharedAt: number;
  lastSeenAt: number | null;
}

export interface EndedShare {
  shareId: string;
  label: string;
  endedAt: number;
  reason: "revoked" | "left";
}

/** The key the share's member signs with now: the last rollover's, else the acceptance's. */
export function memberKey(h: Pick<HeldShare, "accept" | "rollovers">): string {
  const r = h.rollovers;
  return r && r.length > 0 ? r[r.length - 1]!.rollover.newMemberPubHex : h.accept.memberPubHex;
}

/** Every key the share's member has held, oldest first (an owner's later grant may name any of them). */
export function memberKeys(h: Pick<HeldShare, "accept" | "rollovers">): string[] {
  return [h.accept.memberPubHex, ...(h.rollovers ?? []).map((r) => r.rollover.newMemberPubHex)];
}

/**
 * Whether `rollovers` is a chain from `firstKey` on `serverDomain`/`shareId`: each one moves the key before it, every
 * signature holds (the CA attestation was checked when each arrived), and no key comes back.
 */
export function rolloverChainOk(
  rollovers: readonly SignedRollover<ShareMemberRollover>[],
  serverDomain: string,
  shareId: string,
  firstKey: string,
): boolean {
  if (rollovers.length > SHARE_ROLLOVER_CHAIN_MAX) return false;
  const seen = new Set([firstKey]);
  let key = firstKey;
  for (const r of rollovers) {
    const x = r.rollover;
    if (x.serverDomain !== serverDomain || x.shareId !== shareId || x.oldMemberPubHex !== key || seen.has(x.newMemberPubHex)) return false;
    if (!verifyShareMemberRolloverSignatures(r).ok) return false;
    seen.add(x.newMemberPubHex);
    key = x.newMemberPubHex;
  }
  return true;
}

/**
 * The rollovers from `key` on, for an app journal's `share` entry: the owner's grant names `key` (the key it knew), so
 * the app's other servers follow the member's key from there.
 */
export function rolloversAfter(
  rollovers: readonly SignedRollover<ShareMemberRollover>[] | undefined,
  key: string,
): SignedRollover<ShareMemberRollover>[] {
  const all = rollovers ?? [];
  const i = all.findIndex((r) => r.rollover.oldMemberPubHex === key);
  return i < 0 ? [] : all.slice(i);
}

/**
 * The key a member signs with now, from the owner's grant and the moves after the key it names (as stored with a
 * signed list or carried by a journal entry); null when the moves don't chain from the grant's key.
 */
export function currentShareKey(grant: ServerShareGrant, rollovers: readonly unknown[] | undefined): string | null {
  if (!rollovers || rollovers.length === 0) return grant.memberPubHex;
  const chain = rollovers.map((x) => parseSignedShareMemberRollover(x));
  if (chain.some((x) => x === null)) return null;
  const c = chain as SignedRollover<ShareMemberRollover>[];
  if (!rolloverChainOk(c, grant.serverDomain, grant.shareId, grant.memberPubHex)) return null;
  return c[c.length - 1]!.rollover.newMemberPubHex;
}

export type RolloverShareResult =
  | { ok: true; applied: boolean; share: HeldShare; previousKey: string }
  | { ok: false; status: number; error: string; code: string };

export type PutShareResult =
  | { ok: true; created: boolean; share: HeldShare }
  | { ok: false; status: number; error: string; code?: string; extra?: Record<string, unknown> };

export interface ShareStoreOptions {
  serverDomain: string;
  /** The owner's sensitive key signed this grant. */
  verifyOwnerGrant: (g: ServerShareGrant, sig: Uint8Array) => boolean;
  /**
   * Only an admin device of the joining account accepts (acceptAdmin.ts):
   * checked once, on the first grant for a share id.
   */
  verifyAcceptAdmin: (accept: ServerShareAccept, proof: ShareAcceptAdminProof | undefined) => AcceptAdminVerdict;
  /** The account's co-manager cap (coManagerCap.ts): null lets a new share go live. */
  admitNew?: () => Promise<CoManagerCapRefusal | { error: "rights-unavailable"; code: "rights-unavailable" } | null>;
  now?: () => number;
}

const MAX_ACTIVE = 100;
const MAX_ENDED = 1000;

export class ShareStore {
  private readonly active = new Map<string, HeldShare>();
  private readonly ended = new Map<string, EndedShare>();
  /** `.com` share-ends cursor (ms). */
  private endsCursor = 0;
  private readonly now: () => number;
  /** New shares go live one at a time, so two can't both take the last slot. */
  private admitting: Promise<unknown> = Promise.resolve();

  /** `path` null ⇒ memory only (tests). */
  constructor(
    private readonly path: string | null,
    private readonly opts: ShareStoreOptions,
  ) {
    this.now = opts.now ?? (() => Date.now());
  }

  async load(): Promise<{ dropped: number }> {
    if (!this.path) return { dropped: 0 };
    let parsed: { active?: unknown[]; ended?: unknown[]; endsCursor?: unknown };
    try {
      parsed = JSON.parse(await readFile(this.path, "utf8")) as typeof parsed;
      if (!parsed || typeof parsed !== "object") throw new Error("not a share list");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { dropped: 0 };
      // Closed, not a crash loop: no share is held until the owner shares again.
      await keepCorruptAside(this.path, e, "Nobody you shared this server with can reach it until you share it again.");
      return { dropped: 0 };
    }
    let dropped = 0;
    for (const r of Array.isArray(parsed.ended) ? parsed.ended : []) {
      const e = r as Partial<EndedShare>;
      if (typeof e.shareId !== "string" || typeof e.endedAt !== "number") continue;
      this.ended.set(e.shareId, {
        shareId: e.shareId,
        label: typeof e.label === "string" ? e.label : "",
        endedAt: e.endedAt,
        reason: e.reason === "left" ? "left" : "revoked",
      });
    }
    for (const r of Array.isArray(parsed.active) ? parsed.active : []) {
      const h = this.verifyHeld(r);
      if (!h || this.ended.has(h.grant.shareId)) {
        dropped++;
        continue;
      }
      this.active.set(h.grant.shareId, h);
    }
    if (typeof parsed.endsCursor === "number") this.endsCursor = parsed.endsCursor;
    return { dropped };
  }

  private verifyHeld(r: unknown): HeldShare | null {
    const o = r as Record<string, unknown>;
    const grant = parseServerShareGrant(o?.grant);
    const accept = parseServerShareAccept(o?.accept);
    if (!grant || !accept || typeof o.signature !== "string" || typeof o.acceptSignature !== "string") return null;
    const rawRolls = o.rollovers === undefined ? [] : Array.isArray(o.rollovers) ? o.rollovers : null;
    const rollovers = rawRolls?.map((x) => parseSignedShareMemberRollover(x));
    if (!rollovers || rollovers.some((x) => x === null)) return null;
    const chain = rollovers as SignedRollover<ShareMemberRollover>[];
    if (!rolloverChainOk(chain, this.opts.serverDomain, grant.shareId, accept.memberPubHex)) return null;
    if (!this.chainOk(grant, o.signature, accept, o.acceptSignature, chain)) return null;
    const acceptAdmin = o.acceptAdmin === undefined ? undefined : parseShareAcceptAdminProof(o.acceptAdmin);
    return {
      grant,
      signature: o.signature,
      accept,
      acceptSignature: o.acceptSignature,
      ...(acceptAdmin ? { acceptAdmin } : {}),
      ...(chain.length > 0 ? { rollovers: chain } : {}),
      sharedAt: typeof o.sharedAt === "number" ? o.sharedAt : grant.issuedAt,
      lastSeenAt: typeof o.lastSeenAt === "number" ? o.lastSeenAt : null,
    };
  }

  private chainOk(
    grant: ServerShareGrant,
    sigHex: string,
    accept: ServerShareAccept,
    acceptSigHex: string,
    rollovers: readonly SignedRollover<ShareMemberRollover>[] = [],
  ): boolean {
    const sig = hexBytes(sigHex);
    const acceptSig = hexBytes(acceptSigHex);
    if (!sig || !acceptSig) return false;
    if (grant.serverDomain !== this.opts.serverDomain) return false;
    if (!this.opts.verifyOwnerGrant(grant, sig)) return false;
    if (accept.serverDomain !== grant.serverDomain || accept.shareId !== grant.shareId) return false;
    // The owner's grant names the key it knew: the acceptance's, or one the member rolled over to since.
    if (!memberKeys({ accept, rollovers: [...rollovers] }).includes(grant.memberPubHex)) return false;
    return verifyServerShareAccept(accept, acceptSig, hexBytes(accept.memberPubHex)!);
  }

  get(shareId: string): HeldShare | null {
    return this.active.get(shareId) ?? null;
  }

  isEnded(shareId: string): boolean {
    return this.ended.has(shareId);
  }

  list(): HeldShare[] {
    return [...this.active.values()].sort((a, b) => a.sharedAt - b.sharedAt);
  }

  listEnded(): EndedShare[] {
    return [...this.ended.values()].sort((a, b) => b.endedAt - a.endedAt);
  }

  cursor(): number {
    return this.endsCursor;
  }

  /**
   * Take a new or changed grant. The first grant for an id must carry the
   * other account's acceptance; a change keeps the same key and a later time.
   */
  put(
    grant: ServerShareGrant,
    signature: string,
    accept?: ServerShareAccept,
    acceptSignature?: string,
    acceptAdmin?: ShareAcceptAdminProof,
  ): Promise<PutShareResult> {
    const run = this.admitting.then(() => this.putNow(grant, signature, accept, acceptSignature, acceptAdmin));
    this.admitting = run.catch(() => {});
    return run;
  }

  private async putNow(
    grant: ServerShareGrant,
    signature: string,
    accept?: ServerShareAccept,
    acceptSignature?: string,
    acceptAdmin?: ShareAcceptAdminProof,
  ): Promise<PutShareResult> {
    if (grant.serverDomain !== this.opts.serverDomain) return { ok: false, status: 403, error: "grant is for a different server" };
    // A small-order or non-canonical key would let anyone sign as this co-manager.
    if (!isAcceptableEd25519PublicKey(grant.memberPubHex)) return { ok: false, status: 400, error: "unusable member key", code: "bad-public-key" };
    if (this.ended.has(grant.shareId)) return { ok: false, status: 410, error: "share-ended" };
    const held = this.active.get(grant.shareId);
    let a = accept;
    let aSig = acceptSignature;
    if (held) {
      if (!memberKeys(held).includes(grant.memberPubHex)) return { ok: false, status: 409, error: "a share keeps its key" };
      if (grant.issuedAt <= held.grant.issuedAt) return { ok: false, status: 409, error: "a newer grant is already applied" };
      a ??= held.accept;
      aSig ??= held.acceptSignature;
    }
    if (!a || !aSig) return { ok: false, status: 400, error: "the first grant needs the acceptance" };
    if (!this.chainOk(grant, signature, a, aSig, held?.rollovers)) return { ok: false, status: 403, error: "invalid signature" };
    if (!held) {
      const verdict = this.opts.verifyAcceptAdmin(a, acceptAdmin);
      if (!verdict.ok) return { ok: false, status: verdict.status, error: verdict.error, code: verdict.code };
    }
    for (const other of this.active.values()) {
      if (other.grant.shareId !== grant.shareId && memberKeys(other).includes(grant.memberPubHex)) {
        return { ok: false, status: 409, error: "this key already holds another share" };
      }
    }
    if (!held && this.active.size >= MAX_ACTIVE) return { ok: false, status: 409, error: "too many shares" };
    if (!held && this.opts.admitNew) {
      // An account already over its cap keeps its shares (changes above pass) but adds none.
      const refusal = await this.opts.admitNew();
      if (refusal) {
        if (refusal.code === "rights-unavailable") return { ok: false, status: 503, error: refusal.error, code: refusal.code };
        return { ok: false, status: 403, error: refusal.error, code: refusal.code, extra: { count: refusal.count, cap: refusal.cap, plan: refusal.plan } };
      }
    }
    const share: HeldShare = {
      grant,
      signature: signature.toLowerCase(),
      accept: a,
      acceptSignature: aSig.toLowerCase(),
      ...(held ? (held.acceptAdmin ? { acceptAdmin: held.acceptAdmin } : {}) : acceptAdmin ? { acceptAdmin } : {}),
      ...(held?.rollovers?.length ? { rollovers: held.rollovers } : {}),
      sharedAt: held?.sharedAt ?? this.now(),
      lastSeenAt: held?.lastSeenAt ?? null,
    };
    this.active.set(grant.shareId, share);
    await this.save();
    return { ok: true, created: !held, share };
  }

  /**
   * Move the share's member key (identityRollover.ts): the statement names this server and share, moves the key the
   * share has now, and holds its three signatures; `attested` checks `.com`'s word on the rollover key. The same
   * rollover again answers `applied: false`. One from an older key of this share (a second move from a key that
   * already moved) is refused: the first one in wins, and a removed device can't take the share from it.
   */
  rollover(signed: SignedRollover<ShareMemberRollover>, attested: (s: SignedRollover<ShareMemberRollover>) => { ok: true } | { ok: false; reason: string }): Promise<RolloverShareResult> {
    const run = this.admitting.then(() => this.rolloverNow(signed, attested));
    this.admitting = run.catch(() => {});
    return run;
  }

  private async rolloverNow(
    signed: SignedRollover<ShareMemberRollover>,
    attested: (s: SignedRollover<ShareMemberRollover>) => { ok: true } | { ok: false; reason: string },
  ): Promise<RolloverShareResult> {
    const r = signed.rollover;
    const no = (status: number, code: string, error: string): RolloverShareResult => ({ ok: false, status, code, error });
    if (r.serverDomain !== this.opts.serverDomain) return no(403, "other-server", "this rollover is for another server");
    if (this.ended.has(r.shareId)) return no(410, "share-ended", "share-ended");
    const held = this.active.get(r.shareId);
    if (!held) return no(404, "not-shared", "not-shared");
    const current = memberKey(held);
    const keys = memberKeys(held);
    if (r.newMemberPubHex === current && r.oldMemberPubHex === keys[keys.length - 2]) {
      const last = held.rollovers?.[held.rollovers.length - 1];
      if (last && last.rollover.rolloverKeyPubHex === r.rolloverKeyPubHex && last.rollover.issuedAt === r.issuedAt) {
        return { ok: true, applied: false, share: held, previousKey: r.oldMemberPubHex };
      }
    }
    if (r.oldMemberPubHex !== current) {
      return keys.includes(r.oldMemberPubHex)
        ? no(409, "already-moved", "this share's key already moved to another key")
        : no(403, "not-this-share", "not this share's key");
    }
    if (keys.includes(r.newMemberPubHex)) return no(409, "key-reused", "a share never takes back a key it held");
    if ((held.rollovers?.length ?? 0) >= SHARE_ROLLOVER_CHAIN_MAX) return no(409, "too-many", "this share's key moved too often");
    for (const other of this.active.values()) {
      if (other.grant.shareId !== r.shareId && memberKeys(other).includes(r.newMemberPubHex)) return no(409, "key-in-use", "this key already holds another share");
    }
    const sigs = verifyShareMemberRolloverSignatures(signed);
    if (!sigs.ok) return no(403, sigs.reason, "invalid signature");
    const att = attested(signed);
    if (!att.ok) return no(att.reason === "no-authorized-ca-keys" || att.reason === "pin-unconfigured" ? 503 : 403, att.reason, "the rollover key isn't vouched for");
    const next: HeldShare = { ...held, rollovers: [...(held.rollovers ?? []), signed] };
    this.active.set(r.shareId, next);
    await this.save();
    return { ok: true, applied: true, share: next, previousKey: current };
  }

  /** End a share for good. Returns the ended share, or null when it wasn't active or already ended. */
  async end(shareId: string, reason: EndedShare["reason"]): Promise<EndedShare | null> {
    if (this.ended.has(shareId)) return null;
    const held = this.active.get(shareId);
    this.active.delete(shareId);
    const e: EndedShare = { shareId, label: held?.grant.label ?? "", endedAt: this.now(), reason };
    this.ended.set(shareId, e);
    while (this.ended.size > MAX_ENDED) {
      const oldest = [...this.ended.values()].sort((x, y) => x.endedAt - y.endedAt)[0]!;
      this.ended.delete(oldest.shareId);
    }
    await this.save();
    return held ? e : null;
  }

  async touch(shareId: string): Promise<void> {
    const h = this.active.get(shareId);
    if (!h) return;
    h.lastSeenAt = this.now();
    await this.save();
  }

  async setCursor(ms: number): Promise<void> {
    if (ms <= this.endsCursor) return;
    this.endsCursor = ms;
    await this.save();
  }

  private save(): Promise<void> {
    if (!this.path) return Promise.resolve();
    const path = this.path;
    const body = JSON.stringify({ active: [...this.active.values()], ended: [...this.ended.values()], endsCursor: this.endsCursor });
    // Queued per path; one failed write no longer blocks every later one
    // (a revoke that never reached the disk came back on restart).
    return writeFileDurable(path, body);
  }
}

export function defaultShareStorePath(dataDir: string): string {
  return join(dataDir, "shares.json");
}

export function hexBytes(h: string): Uint8Array | null {
  if (typeof h !== "string" || !/^([0-9a-fA-F]{2})+$/.test(h)) return null;
  return Uint8Array.from(Buffer.from(h, "hex"));
}
