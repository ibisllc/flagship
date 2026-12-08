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
  /** 404 alone is absent; missing/invalid binding metadata or denied reads fail closed. */
  headBoundObject(key: string): Promise<{bytes: number; bindingDigest: string} | null>;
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
export async function presignS3(cfg: S3Config, method: string, key: string, query: Record<string, string>, ttlSec: number, now = new Date()): Promise<string> {
  const { host, path, origin } = target(cfg, key);
  const { amzDate, day } = amzDates(now);
  const scope = `${day}/${cfg.region}/s3/aws4_request`;
  const q: Record<string, string> = {
    ...query,
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${cfg.accessKeyId}/${scope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(ttlSec),
    "X-Amz-SignedHeaders": "host",
  };
  const cq = canonicalQuery(q);
  const canonicalRequest = [method, path, cq, `host:${host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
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
): Promise<{ url: string; headers: Record<string, string> }> {
  const { host, path, origin } = target(cfg, key);
  const { amzDate, day } = amzDates(now);
  const scope = `${day}/${cfg.region}/s3/aws4_request`;
  const payloadHash = await sha256Hex(body);
  const cq = canonicalQuery(query);
  if (bindingDigest !== undefined && (typeof bindingDigest !== "string" || !/^[0-9a-f]{64}$/.test(bindingDigest))) throw new Error("vault store: invalid binding");
  const headers: Record<string, string> = {"x-amz-content-sha256": payloadHash, "x-amz-date": amzDate,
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
  async function call(method: string, key: string, query: Record<string, string>, body = "", bindingDigest?: string): Promise<string> {
    const r = await signS3Request(cfg, method, key, query, body, new Date(), bindingDigest);
    const res = await fetchImpl(r.url, { method, headers: r.headers, ...(body ? { body } : {}) });
    const text = await res.text();
    if (!res.ok && !(method === "DELETE" && res.status === 404)) throw new Error(`vault store ${method} ${res.status}`);
    return text;
  }
  return {
    async createBoundMultipart(key, bindingDigest) {
      if (typeof bindingDigest !== "string" || !/^[0-9a-f]{64}$/.test(bindingDigest)) throw new Error("vault store: invalid binding");
      const xml = await call("POST", key, {uploads: ""}, "", bindingDigest);
      const m = /<UploadId>([^<]+)<\/UploadId>/.exec(xml);
      if (!m) throw new Error("vault store: no upload id");
      return m[1]!;
    },
    async headBoundObject(key) {
      const r = await signS3Request(cfg, "HEAD", key, {}, "");
      const res = await fetchImpl(r.url, {method: "HEAD", headers: r.headers});
      if (res.status === 404) return null;
      if (res.status !== 200) throw new Error(`vault store HEAD ${res.status}`);
      const length = res.headers.get("content-length"), bindingDigest = res.headers.get("x-amz-meta-flagship-v3");
      if (!length || !/^(0|[1-9][0-9]*)$/.test(length) || !Number.isSafeInteger(Number(length)) ||
          !bindingDigest || !/^[0-9a-f]{64}$/.test(bindingDigest)) throw new Error("vault store: invalid bound object metadata");
      return {bytes: Number(length), bindingDigest};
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
  store: VaultBoundObjectStore, key: string, uploadId: string, etags: string[], expected: {bytes: number; bindingDigest: string},
): Promise<void> {
  if (!Number.isSafeInteger(expected.bytes) || expected.bytes <= 0 || typeof expected.bindingDigest !== "string" ||
      !/^[0-9a-f]{64}$/.test(expected.bindingDigest)) throw new Error("vault store: invalid completion binding");
  const matches = (head: {bytes: number; bindingDigest: string}): boolean => head.bytes === expected.bytes && head.bindingDigest === expected.bindingDigest;
  const prior = await store.headBoundObject(key);
  if (prior) {
    if (!matches(prior)) throw new Error("vault store: completion binding mismatch");
    return;
  }
  let failure: unknown;
  try { await store.complete(key, uploadId, etags); } catch (error) { failure = error; }
  // A completed upload ID disappears even when its successful response is lost. Never infer success from that error.
  const head = await store.headBoundObject(key);
  if (head && matches(head)) return;
  if (head) throw new Error("vault store: completion binding mismatch");
  if (failure !== undefined) throw failure;
  throw new Error("vault store: completion not yet verified");
}
