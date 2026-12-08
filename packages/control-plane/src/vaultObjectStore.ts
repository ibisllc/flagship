import { parseVaultMultipartPage, parseVaultUploadId, readVaultS3Xml } from "./vaultS3Xml.js";
import { vaultCiphertextCommitmentV3, type VaultCiphertextPartV3 } from "@flagship/protocol";
// Where Flagship Vault keeps its bytes (docs/plans-and-backup-offer.md §10.4): any S3-compatible bucket (Backblaze B2,
// Cloudflare R2, Hetzner). `.com` never carries the bytes: it presigns each part's PUT and each download's GET for the
// box or the app, and makes the multipart calls (create, complete, abort, delete) itself. AWS Signature Version 4,
// with WebCrypto only, so it runs in the Worker and in Node alike.

export interface VaultObjectStore {
  createMultipart(key: string): Promise<string>;
  presignPart(key: string, uploadId: string, partNumber: number, ttlSec: number): Promise<string>;
  complete(key: string, uploadId: string, etags: string[]): Promise<void>;
  abort(key: string, uploadId: string): Promise<void>;
  presignGet(key: string, ttlSec: number): Promise<string>;
  delete(key: string): Promise<void>;
  /** Bytes [offset, offset+length) and the object's size: the webapp's restore, which its page policy keeps to `.com`. */
  readRange(key: string, offset: number, length: number): Promise<{ bytes: Uint8Array; total: number }>;
}

/** V3 uses a private provider namespace and immutable per-upload keys. */
export interface VaultBoundObjectStore extends VaultObjectStore {
  createBoundMultipart(key: string, bindingDigest: string): Promise<string>;
  listExactMultipartUploads(key: string): Promise<string[]>;
  presignBoundPart(key: string, uploadId: string, partNumber: number, ttlSec: number, bytes: number, sha256: string, issuedAt?: number): Promise<{url: string; headers: Record<string, string>}>;
  completeBoundMultipart(key: string, uploadId: string, parts: readonly VaultCiphertextPartV3[]): Promise<void>;
  /** 404 alone is absent; missing/invalid binding metadata or denied reads fail closed. */
  headBoundObject(key: string): Promise<{bytes: number; bindingDigest: string; checksumSha256: string} | null>;
}

export interface S3Config {
  /** `https://s3.us-west-004.backblazeb2.com`, `https://<account>.r2.cloudflarestorage.com`, … */
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  /** `path` (`<endpoint>/<bucket>/<key>`, the default) or `virtual` (`<bucket>.<host>/<key>`). */
  style?: "path" | "virtual";
}

const enc = new TextEncoder();
const base64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const checksumBase64 = (s: string) => {
  if (typeof s !== "string" || !/^[0-9a-f]{64}$/.test(s)) throw new Error("vault store: invalid SHA-256");
  return base64(Uint8Array.from(s.match(/../g)!.map(v => parseInt(v, 16))));
};
export async function vaultMultipartChecksumSha256(parts: readonly VaultCiphertextPartV3[]): Promise<string> {
  if (!Array.isArray(parts) || !parts.length || parts.length > 10_000) throw new Error("vault store: invalid parts");
  const bytes = new Uint8Array(parts.length * 32);
  Array.from(parts).forEach((part, i) => {
    const raw = atob(checksumBase64(part.sha256));
    bytes.set(Uint8Array.from(raw, v => v.charCodeAt(0)), i * 32);
  });
  return `${base64(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)))}-${parts.length}`;
}
const hex = (b: ArrayBuffer | Uint8Array) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");

async function sha256Hex(s: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}

async function hmac(key: Uint8Array | ArrayBuffer, msg: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", k, enc.encode(msg));
}

/** RFC 3986 encoding as SigV4 wants it (slashes kept in paths). */
function uriEncode(s: string, keepSlash: boolean): string {
  return Array.from(enc.encode(s), (b) => {
    const c = String.fromCharCode(b);
    if (/[A-Za-z0-9\-._~]/.test(c) || (keepSlash && c === "/")) return c;
    return `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }).join("");
}

function amzDates(now: Date): { amzDate: string; day: string } {
  const iso = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  return { amzDate: iso, day: iso.slice(0, 8) };
}

async function signingKey(secret: string, day: string, region: string): Promise<ArrayBuffer> {
  const kDate = await hmac(enc.encode(`AWS4${secret}`), day);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, "s3");
  return hmac(kService, "aws4_request");
}

function canonicalQuery(q: Record<string, string>): string {
  return Object.keys(q)
    .sort()
    .map((k) => `${uriEncode(k, false)}=${uriEncode(q[k]!, false)}`)
    .join("&");
}

function target(cfg: S3Config, key: string): { host: string; path: string; origin: string } {
  const u = new URL(cfg.endpoint);
  const objectPath = `/${key.split("/").map((p) => uriEncode(p, false)).join("/")}`;
  if (cfg.style === "virtual") {
    const host = `${cfg.bucket}.${u.host}`;
    return { host, path: objectPath, origin: `${u.protocol}//${host}` };
  }
  return { host: u.host, path: `/${uriEncode(cfg.bucket, false)}${objectPath}`, origin: `${u.protocol}//${u.host}` };
}

/** A presigned URL (query-string SigV4, UNSIGNED-PAYLOAD). */
export async function presignS3(cfg: S3Config, method: string, key: string, query: Record<string, string>, ttlSec: number, now = new Date(), part?: {bytes: number; sha256: string}): Promise<string> {
  const { host, path, origin } = target(cfg, key);
  const { amzDate, day } = amzDates(now);
  const scope = `${day}/${cfg.region}/s3/aws4_request`;
  const extra: Record<string, string> = {};
  if (part) {
    if (method !== "PUT" || !Number.isSafeInteger(part.bytes) || part.bytes < 1 || part.bytes > 5 * 1024 ** 3) throw new Error("vault store: invalid part");
    extra["content-length"] = String(part.bytes);
    extra["x-amz-checksum-sha256"] = checksumBase64(part.sha256);
  }
  const signedHeaders = ["host", ...Object.keys(extra)].sort().join(";");
  const canonicalHeaders = ["host", ...Object.keys(extra)].sort().map(name => `${name}:${name === "host" ? host : extra[name]}\n`).join("");
  const q: Record<string, string> = {
    ...query,
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${cfg.accessKeyId}/${scope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(ttlSec),
    "X-Amz-SignedHeaders": signedHeaders,
  };
  const cq = canonicalQuery(q);
  const canonicalRequest = [method, path, cq, canonicalHeaders, signedHeaders, "UNSIGNED-PAYLOAD"].join("\n");
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");
  const sig = hex(await hmac(await signingKey(cfg.secretAccessKey, day, cfg.region), toSign));
  return `${origin}${path}?${cq}&X-Amz-Signature=${sig}`;
}

/** A request signed in the Authorization header (the calls `.com` makes itself). */
export async function signS3Request(
  cfg: S3Config,
  method: string,
  key: string,
  query: Record<string, string>,
  body: string,
  now = new Date(),
  bindingDigest?: string,
  checksumHeaders: Record<string, string> = {},
): Promise<{ url: string; headers: Record<string, string> }> {
  const { host, path, origin } = target(cfg, key);
  const { amzDate, day } = amzDates(now);
  const scope = `${day}/${cfg.region}/s3/aws4_request`;
  const payloadHash = await sha256Hex(body);
  const cq = canonicalQuery(query);
  if (bindingDigest !== undefined && (typeof bindingDigest !== "string" || !/^[0-9a-f]{64}$/.test(bindingDigest))) throw new Error("vault store: invalid binding");
  for (const [name, value] of Object.entries(checksumHeaders)) {
    const allowed: Record<string, string> = {"x-amz-checksum-algorithm": "SHA256", "x-amz-checksum-type": "COMPOSITE", "x-amz-checksum-mode": "ENABLED"};
    if (allowed[name] !== value) throw new Error("vault store: invalid checksum header");
  }
  const headers: Record<string, string> = {...checksumHeaders, "x-amz-content-sha256": payloadHash, "x-amz-date": amzDate,
    ...(bindingDigest === undefined ? {} : {"x-amz-meta-flagship-v3": bindingDigest})};
  const names = ["host", ...Object.keys(headers)].sort();
  const canonicalHeaders = names.map(name => `${name}:${name === "host" ? host : headers[name]}\n`).join("");
  const signedHeaders = names.join(";");
  const canonicalRequest = [method, path, cq, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");
  const sig = hex(await hmac(await signingKey(cfg.secretAccessKey, day, cfg.region), toSign));
  return {
    url: `${origin}${path}${cq ? `?${cq}` : ""}`,
    headers: {
      ...headers,
      authorization: `AWS4-HMAC-SHA256 Credential=${cfg.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`,
    },
  };
}

const xmlEscape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function s3ObjectStore(cfg: S3Config, fetchImpl: typeof fetch = (u, i) => fetch(u, i)): VaultBoundObjectStore {
  async function call(method: string, key: string, query: Record<string, string>, body = "", bindingDigest?: string, checksumHeaders?: Record<string, string>): Promise<string> {
    const r = await signS3Request(cfg, method, key, query, body, new Date(), bindingDigest, checksumHeaders);
    const res = await fetchImpl(r.url, { method, headers: r.headers, ...(body ? { body } : {}) });
    const text = await res.text();
    if (!res.ok && !(method === "DELETE" && res.status === 404)) throw new Error(`vault store ${method} ${res.status}`);
    return text;
  }
  return {
    async createBoundMultipart(key, bindingDigest) {
      if (typeof bindingDigest !== "string" || !/^[0-9a-f]{64}$/.test(bindingDigest)) throw new Error("vault store: invalid binding");
      const xml = await call("POST", key, {uploads: ""}, "", bindingDigest, {"x-amz-checksum-algorithm": "SHA256", "x-amz-checksum-type": "COMPOSITE"});
      return parseVaultUploadId(xml);
    },
    async listExactMultipartUploads(key) {
      if (!/^v3\/[0-9a-f]{32}\/[0-9a-f]{64}\/[0-9a-f]{32}\/[0-9a-f]{32}\/[0-9a-f]{32}$/.test(key)) throw new Error("vault store: invalid generation key");
      let marker: {key: string; uploadId: string} | null = null;
      const seenMarkers = new Set<string>(), ids = new Set<string>();
      for (let page = 0; page < 8; page++) {
        const query = {uploads: "", prefix: key, "encoding-type": "url", "max-uploads": "1000",
          ...(marker ? {"key-marker": marker.key, "upload-id-marker": marker.uploadId} : {})};
        const signed = await signS3Request(cfg, "GET", "", query, "");
        const response = await fetchImpl(signed.url, {method: "GET", headers: signed.headers, redirect: "error", signal: AbortSignal.timeout(10_000)});
        if (response.status !== 200) {await response.body?.cancel(); throw new Error(`vault store LIST ${response.status}`);}
        const parsed = parseVaultMultipartPage(await readVaultS3Xml(response));
        for (const entry of parsed.uploads) {
          if (!entry.key.startsWith(key)) throw new Error("vault store: upload outside requested prefix");
          if (entry.key !== key) continue;
          if (ids.has(entry.uploadId)) throw new Error("vault store: repeated upload ID");
          ids.add(entry.uploadId);
          if (ids.size > 4096) throw new Error("vault store: upload recovery limit");
        }
        if (!parsed.next) return [...ids].sort();
        const next = JSON.stringify(parsed.next);
        if (!parsed.next.key.startsWith(key) || seenMarkers.has(next)) throw new Error("vault store: repeated or foreign upload marker");
        seenMarkers.add(next); marker = parsed.next;
      }
      throw new Error("vault store: upload recovery page limit");
    },
    async presignBoundPart(key, uploadId, partNumber, ttlSec, bytes, sha256, issuedAt = Date.now()) {
      if (typeof uploadId !== "string" || !uploadId.length || uploadId.length > 2048 || !Number.isSafeInteger(partNumber) ||
          partNumber < 1 || partNumber > 10_000 || !Number.isSafeInteger(issuedAt) || issuedAt < 0 || !Number.isSafeInteger(ttlSec) || ttlSec < 1 || ttlSec > 300) throw new Error("vault store: invalid bound part");
      const url = await presignS3(cfg, "PUT", key, {uploadId, partNumber: String(partNumber)}, ttlSec, new Date(issuedAt), {bytes, sha256});
      return {url, headers: {"content-length": String(bytes), "x-amz-checksum-sha256": checksumBase64(sha256)}};
    },
    async completeBoundMultipart(key, uploadId, parts) {
      vaultCiphertextCommitmentV3(parts.reduce((n, p) => n + p.bytes, 0), parts);
      const xml = parts.map((p, i) => `<Part><PartNumber>${i + 1}</PartNumber><ETag>${xmlEscape(p.etag)}</ETag><ChecksumSHA256>${checksumBase64(p.sha256)}</ChecksumSHA256></Part>`).join("");
      const result = await call("POST", key, {uploadId}, `<CompleteMultipartUpload>${xml}</CompleteMultipartUpload>`, undefined, {"x-amz-checksum-type": "COMPOSITE"});
      if (/<Error>/.test(result)) throw new Error("vault store: complete failed");
    },
    async headBoundObject(key) {
      const r = await signS3Request(cfg, "HEAD", key, {}, "", new Date(), undefined, {"x-amz-checksum-mode": "ENABLED"});
      const res = await fetchImpl(r.url, {method: "HEAD", headers: r.headers});
      if (res.status === 404) return null;
      if (res.status !== 200) throw new Error(`vault store HEAD ${res.status}`);
      const length = res.headers.get("content-length"), bindingDigest = res.headers.get("x-amz-meta-flagship-v3");
      if (!length || !/^(0|[1-9][0-9]*)$/.test(length) || !Number.isSafeInteger(Number(length)) ||
          !bindingDigest || !/^[0-9a-f]{64}$/.test(bindingDigest)) throw new Error("vault store: invalid bound object metadata");
      const checksumSha256 = res.headers.get("x-amz-checksum-sha256");
      if (res.headers.get("x-amz-checksum-type") !== "COMPOSITE" || !checksumSha256 || !/^[A-Za-z0-9+/]{43}=-([1-9][0-9]{0,3}|10000)$/.test(checksumSha256)) throw new Error("vault store: invalid object checksum");
      return {bytes: Number(length), bindingDigest, checksumSha256};
    },
    async createMultipart(key) {
      const xml = await call("POST", key, { uploads: "" });
      const m = /<UploadId>([^<]+)<\/UploadId>/.exec(xml);
      if (!m) throw new Error("vault store: no upload id");
      return m[1]!;
    },
    presignPart: (key, uploadId, partNumber, ttl) => presignS3(cfg, "PUT", key, { partNumber: String(partNumber), uploadId }, ttl),
    async complete(key, uploadId, etags) {
      const parts = etags.map((e, i) => `<Part><PartNumber>${i + 1}</PartNumber><ETag>${xmlEscape(e)}</ETag></Part>`).join("");
      const xml = await call("POST", key, { uploadId }, `<CompleteMultipartUpload>${parts}</CompleteMultipartUpload>`);
      if (/<Error>/.test(xml)) throw new Error("vault store: complete failed");
    },
    async abort(key, uploadId) {
      await call("DELETE", key, { uploadId });
    },
    presignGet: (key, ttl) => presignS3(cfg, "GET", key, {}, ttl),
    async delete(key) {
      await call("DELETE", key, {});
    },
    async readRange(key, offset, length) {
      const url = await presignS3(cfg, "GET", key, {}, 300);
      const res = await fetchImpl(url, { headers: { range: `bytes=${offset}-${offset + length - 1}` } });
      if (res.status !== 206 && res.status !== 200) throw new Error(`vault store GET ${res.status}`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      const total = Number(/\/(\d+)$/.exec(res.headers.get("content-range") ?? "")?.[1] ?? (res.status === 200 ? bytes.length : NaN));
      if (!Number.isSafeInteger(total)) throw new Error("vault store: no size");
      return { bytes: res.status === 200 ? bytes.subarray(offset, offset + length) : bytes, total };
    },
  };
}

/** The store from `.com`'s settings; null while any is missing (the vault is then off). */
export function s3ConfigFromEnv(env: {
  VAULT_S3_ENDPOINT?: string;
  VAULT_S3_BUCKET?: string;
  VAULT_S3_REGION?: string;
  VAULT_S3_ACCESS_KEY_ID?: string;
  VAULT_S3_SECRET_ACCESS_KEY?: string;
  VAULT_S3_STYLE?: string;
}): S3Config | null {
  const { VAULT_S3_ENDPOINT: endpoint, VAULT_S3_BUCKET: bucket, VAULT_S3_ACCESS_KEY_ID: accessKeyId, VAULT_S3_SECRET_ACCESS_KEY: secretAccessKey } = env;
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey || !/^https:\/\//.test(endpoint)) return null;
  return { endpoint, bucket, region: env.VAULT_S3_REGION || "auto", accessKeyId, secretAccessKey, style: env.VAULT_S3_STYLE === "virtual" ? "virtual" : "path" };
}

/** Retry a durably journaled completion only at its immutable provider key; the host supplies verified intent fields. */
export async function completeVaultBoundMultipart(
  store: VaultBoundObjectStore, key: string, uploadId: string,
  expected: {bytes: number; bindingDigest: string; contentCommitment: string; parts: readonly VaultCiphertextPartV3[]},
): Promise<void> {
  if (typeof expected.bindingDigest !== "string" || !/^[0-9a-f]{64}$/.test(expected.bindingDigest) ||
      vaultCiphertextCommitmentV3(expected.bytes, expected.parts) !== expected.contentCommitment) throw new Error("vault store: invalid completion binding");
  const checksum = await vaultMultipartChecksumSha256(expected.parts);
  const matches = (head: {bytes: number; bindingDigest: string; checksumSha256: string}): boolean => head.bytes === expected.bytes && head.bindingDigest === expected.bindingDigest && head.checksumSha256 === checksum;
  const prior = await store.headBoundObject(key);
  if (prior) {
    if (!matches(prior)) throw new Error("vault store: completion binding mismatch");
    return;
  }
  let failure: unknown;
  try { await store.completeBoundMultipart(key, uploadId, expected.parts); } catch (error) { failure = error; }
  // A completed upload ID disappears even when its successful response is lost. Never infer success from that error.
  const head = await store.headBoundObject(key);
  if (head && matches(head)) return;
  if (head) throw new Error("vault store: completion binding mismatch");
  if (failure !== undefined) throw failure;
  throw new Error("vault store: completion not yet verified");
}
