/**
 * Cluster backup, the holder's side (docs/plans-and-backup-offer.md §10.3): this box keeps the newest copy of a
 * sibling's scheduled archive, the `.flagship` file exactly as the sibling made it (sealed under the account's
 * keys: this box can't open it).
 *
 *   POST /api/cluster-backup/frame   header x-flagship-cluster-frame: base64url JSON {op, from, to, archiveId,
 *                                    offset, issuedAt, signature}; the body is the frame's payload.
 *
 * The frame is signed by the source's box key as `.com`'s `/pods` lists it for a live server of this account.
 *
 * `<dir>/<source>/`: `meta.json`, `<archiveId>.flagship` (the kept copy) and `<archiveId>.part` (one in progress).
 * A copy is kept until its source releases it or 90 days after the source last reached this box.
 */
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { appendFile, mkdir, open, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  CLUSTER_CHUNK_BYTES,
  CLUSTER_FRAME_SKEW_MS,
  clusterBodySha256,
  clusterFrameCanonicalBytes,
  parseClusterOffer,
  type ClusterFrame,
  type ClusterFrameOp,
  type ClusterOffer,
  type LanEndpoint,
} from "@flagship/protocol";
import { ed } from "@flagship/protocol";
import type { HttpRequest, HttpResponse } from "../runtime.js";

export const CLUSTER_FRAME_PATH = "/api/cluster-backup/frame";
export const CLUSTER_FRAME_HEADER = "x-flagship-cluster-frame";
/** A copy the source hasn't refreshed for this long is dropped. */
export const HELD_KEEP_MS = 90 * 86_400_000;
/** Bytes a held-copy download answers at most. */
export const HELD_CHUNK_BYTES = 4 * 1024 * 1024;

const DOMAIN = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const HEX32 = /^[0-9a-f]{32}$/;
const J = { "content-type": "application/json" } as const;

interface HeldMeta {
  /** The kept copy; null until the first commit. */
  kept: (ClusterOffer & { committedAt: number }) | null;
  /** The generation being sent. */
  partial: ClusterOffer | null;
  /** The last time the source reached this box. */
  refreshedAt: number;
}

export interface HeldCopy extends ClusterOffer {
  source: string;
  committedAt: number;
  refreshedAt: number;
}

export interface ClusterHolderOptions {
  dir: string;
  self: string;
  /** The box key `/pods` lists for a live, unrevoked server of this account (hex), else null. */
  siblingKey: (domain: string) => string | null;
  freeBytes: () => Promise<number>;
  diskBytes: () => Promise<number>;
  /** This box's LAN and direct endpoints, offered to the source so later frames can skip the relay. */
  lanEndpoints?: () => LanEndpoint[];
  directEndpoints?: () => LanEndpoint[];
  note?: (kind: string, detail: string, ok?: boolean) => void;
  now?: () => number;
  log?: (m: string) => void;
}

export interface SignedFrameHeader {
  op: ClusterFrameOp;
  from: string;
  to: string;
  archiveId: string;
  offset: number;
  issuedAt: number;
  signature: string;
}

export function encodeFrameHeader(h: SignedFrameHeader): string {
  return Buffer.from(JSON.stringify(h), "utf8").toString("base64url");
}

function decodeFrameHeader(v: string | undefined): SignedFrameHeader | null {
  if (!v || v.length > 4096) return null;
  try {
    const x = JSON.parse(Buffer.from(v, "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof x.op !== "string" || typeof x.from !== "string" || typeof x.to !== "string") return null;
    if (typeof x.archiveId !== "string" || typeof x.offset !== "number" || typeof x.issuedAt !== "number") return null;
    if (typeof x.signature !== "string" || !/^[0-9a-f]{128}$/.test(x.signature)) return null;
    return x as unknown as SignedFrameHeader;
  } catch {
    return null;
  }
}

export function buildClusterHolder(opts: ClusterHolderOptions) {
  const now = opts.now ?? (() => Date.now());
  const log = opts.log ?? (() => {});
  const self = opts.self.toLowerCase();
  const json = (status: number, body: unknown): HttpResponse => ({ status, headers: J, body: JSON.stringify(body) });
  const refuse = (status: number, code: string, error: string) => json(status, { error, code });
  /** One frame at a time per source, so appends never interleave. */
  const locks = new Map<string, Promise<unknown>>();

  const srcDir = (source: string) => join(opts.dir, source);
  const metaPath = (source: string) => join(srcDir(source), "meta.json");
  const keptPath = (source: string, id: string) => join(srcDir(source), `${id}.flagship`);
  const partPath = (source: string, id: string) => join(srcDir(source), `${id}.part`);

  async function loadMeta(source: string): Promise<HeldMeta> {
    try {
      const m = JSON.parse(await readFile(metaPath(source), "utf8")) as HeldMeta;
      return { kept: m.kept ?? null, partial: m.partial ?? null, refreshedAt: m.refreshedAt ?? 0 };
    } catch {
      return { kept: null, partial: null, refreshedAt: 0 };
    }
  }

  async function saveMeta(source: string, m: HeldMeta): Promise<void> {
    await mkdir(srcDir(source), { recursive: true, mode: 0o700 });
    const tmp = `${metaPath(source)}.tmp`;
    await writeFile(tmp, JSON.stringify(m), { mode: 0o600 });
    await rename(tmp, metaPath(source));
  }

  async function sizeOf(path: string): Promise<number> {
    try {
      return (await stat(path)).size;
    } catch {
      return 0;
    }
  }

  async function fileSha256(path: string): Promise<string> {
    const h = createHash("sha256");
    for await (const c of createReadStream(path)) h.update(c as Buffer);
    return h.digest("hex");
  }

  /** Drop every file of `source` but the kept copy and `keepPartial`. */
  async function tidy(source: string, m: HeldMeta): Promise<void> {
    let names: string[] = [];
    try {
      names = await readdir(srcDir(source));
    } catch {
      return;
    }
    for (const n of names) {
      if (n === "meta.json") continue;
      if (m.kept && n === `${m.kept.archiveId}.flagship`) continue;
      if (m.partial && n === `${m.partial.archiveId}.part`) continue;
      await rm(join(srcDir(source), n), { force: true });
    }
  }

  function endpoints() {
    const lan = opts.lanEndpoints?.() ?? [];
    const direct = opts.directEndpoints?.() ?? [];
    return { ...(lan.length ? { lan } : {}), ...(direct.length ? { direct } : {}) };
  }

  async function onFrame(h: SignedFrameHeader, body: Buffer): Promise<HttpResponse> {
    const source = h.from;
    const m = await loadMeta(source);
    m.refreshedAt = now();
    switch (h.op) {
      case "status": {
        await saveMeta(source, m);
        return json(200, { have: m.kept?.archiveId ?? null, partial: m.partial ? { archiveId: m.partial.archiveId, offset: await sizeOf(partPath(source, m.partial.archiveId)) } : null, ...endpoints() });
      }
      case "release": {
        await rm(srcDir(source), { recursive: true, force: true });
        opts.note?.("server.cluster.released", `${source} no longer keeps its copy on this server.`);
        return json(200, { ok: true });
      }
      case "offer": {
        let parsed: unknown;
        try {
          parsed = JSON.parse(body.toString("utf8"));
        } catch {
          return refuse(400, "malformed", "that offer is malformed");
        }
        const offer = parseClusterOffer(parsed);
        if (!offer || offer.archiveId !== h.archiveId) return refuse(400, "malformed", "that offer is malformed");
        if (m.kept?.archiveId === offer.archiveId) {
          await saveMeta(source, m);
          return json(200, { state: "have", offset: offer.bytes, ...endpoints() });
        }
        if (m.partial?.archiveId === offer.archiveId && m.partial.sha256 === offer.sha256 && m.partial.bytes === offer.bytes) {
          await saveMeta(source, m);
          return json(200, { state: "partial", offset: await sizeOf(partPath(source, offer.archiveId)), ...endpoints() });
        }
        const [free, disk] = await Promise.all([opts.freeBytes(), opts.diskBytes()]);
        if (free - offer.bytes < Math.floor(disk / 10)) {
          opts.note?.("server.cluster.holder-full", `There isn't room on this server for ${source}'s copy.`, false);
          return refuse(507, "holder-full", "this server hasn't the room for that copy");
        }
        m.partial = offer;
        await saveMeta(source, m);
        await tidy(source, m);
        await writeFile(partPath(source, offer.archiveId), Buffer.alloc(0), { mode: 0o600 });
        return json(200, { state: "partial", offset: 0, ...endpoints() });
      }
      case "put": {
        const p = m.partial;
        if (!p || p.archiveId !== h.archiveId) return refuse(409, "no-offer", "offer that copy first");
        const at = await sizeOf(partPath(source, p.archiveId));
        if (h.offset !== at) return json(409, { error: "out of order", code: "offset", offset: at });
        if (body.length === 0 || body.length > CLUSTER_CHUNK_BYTES || at + body.length > p.bytes) return refuse(400, "malformed", "that chunk doesn't fit the offer");
        await appendFile(partPath(source, p.archiveId), body);
        await saveMeta(source, m);
        return json(200, { offset: at + body.length });
      }
      case "commit": {
        const p = m.partial;
        if (!p || p.archiveId !== h.archiveId) return refuse(409, "no-offer", "offer that copy first");
        const path = partPath(source, p.archiveId);
        const ok = (await sizeOf(path)) === p.bytes && (await fileSha256(path)) === p.sha256;
        if (!ok) {
          m.partial = null;
          await saveMeta(source, m);
          await tidy(source, m);
          return refuse(409, "mismatch", "the copy didn't match its offer");
        }
        await rename(path, keptPath(source, p.archiveId));
        m.kept = { ...p, committedAt: now() };
        m.partial = null;
        await saveMeta(source, m);
        await tidy(source, m);
        return json(200, { ok: true, have: p.archiveId });
      }
    }
  }

  return {
    async handle(req: HttpRequest): Promise<HttpResponse | null> {
      if (req.path.split("?")[0] !== CLUSTER_FRAME_PATH) return null;
      if (req.method !== "POST") return json(405, { error: "method not allowed" });
      const h = decodeFrameHeader(req.headers[CLUSTER_FRAME_HEADER]);
      if (!h || !DOMAIN.test(h.from) || h.to !== self || h.from === self) return refuse(400, "malformed", "that frame is malformed");
      const frame: ClusterFrame = { op: h.op, from: h.from, to: h.to, archiveId: h.archiveId, offset: h.offset, bodySha256: clusterBodySha256(req.body), issuedAt: h.issuedAt };
      let canonical: Uint8Array;
      try {
        canonical = clusterFrameCanonicalBytes(frame);
      } catch {
        return refuse(400, "malformed", "that frame is malformed");
      }
      if (Math.abs(now() - h.issuedAt) > CLUSTER_FRAME_SKEW_MS) return refuse(401, "stale", "that frame is too old");
      const key = opts.siblingKey(h.from);
      if (!key) return refuse(403, "not-a-sibling", "only a server of this account may keep a copy here");
      let good = false;
      try {
        good = ed.verify(Buffer.from(h.signature, "hex"), canonical, Buffer.from(key, "hex"));
      } catch {
        good = false;
      }
      if (!good) return refuse(403, "bad-signature", "that frame isn't signed by its server");
      const prev = locks.get(h.from) ?? Promise.resolve();
      const run = prev.catch(() => {}).then(() => onFrame(h, req.body));
      locks.set(h.from, run);
      try {
        return await run;
      } catch (e) {
        log(`[cluster-backup] frame from ${h.from} failed: ${(e as Error).message}`);
        return refuse(500, "holder-error", "this server couldn't keep that copy");
      } finally {
        if (locks.get(h.from) === run) locks.delete(h.from);
      }
    },

    /** Every complete copy this box keeps, newest first. */
    async list(): Promise<HeldCopy[]> {
      let names: string[] = [];
      try {
        names = await readdir(opts.dir);
      } catch {
        return [];
      }
      const out: HeldCopy[] = [];
      for (const source of names) {
        if (!DOMAIN.test(source)) continue;
        const m = await loadMeta(source);
        if (m.kept && (await sizeOf(keptPath(source, m.kept.archiveId))) === m.kept.bytes) {
          out.push({ ...m.kept, source, refreshedAt: m.refreshedAt });
        }
      }
      return out.sort((a, b) => b.createdAt - a.createdAt);
    },

    /** Up to HELD_CHUNK_BYTES of a kept copy from `offset`; null when there is none. */
    async read(source: string, archiveId: string, offset: number): Promise<{ copy: HeldCopy; bytes: Buffer } | null> {
      if (!DOMAIN.test(source) || !HEX32.test(archiveId)) return null;
      const m = await loadMeta(source);
      if (!m.kept || m.kept.archiveId !== archiveId) return null;
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > m.kept.bytes) return null;
      const len = Math.min(HELD_CHUNK_BYTES, m.kept.bytes - offset);
      const buf = Buffer.alloc(len);
      const fh = await open(keptPath(source, archiveId), "r");
      try {
        let got = 0;
        while (got < len) {
          const r = await fh.read(buf, got, len - got, offset + got);
          if (r.bytesRead === 0) break;
          got += r.bytesRead;
        }
        if (got !== len) return null;
      } finally {
        await fh.close();
      }
      return { copy: { ...m.kept, source, refreshedAt: m.refreshedAt }, bytes: buf };
    },

    /** Drop copies whose source hasn't reached this box for HELD_KEEP_MS. */
    async sweep(): Promise<number> {
      let names: string[] = [];
      try {
        names = await readdir(opts.dir);
      } catch {
        return 0;
      }
      let dropped = 0;
      for (const source of names) {
        if (!DOMAIN.test(source)) continue;
        const m = await loadMeta(source);
        if (now() - m.refreshedAt > HELD_KEEP_MS) {
          await rm(srcDir(source), { recursive: true, force: true });
          opts.note?.("server.cluster.expired", `The copy of ${source} kept here was removed: that server hadn't reached this one for 90 days.`);
          dropped++;
        }
      }
      return dropped;
    },
  };
}

export type ClusterHolder = ReturnType<typeof buildClusterHolder>;
