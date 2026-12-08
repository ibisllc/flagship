import { vaultCiphertextCommitmentV3 } from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import { presignS3, s3ConfigFromEnv, s3ObjectStore, completeVaultBoundMultipart, vaultMultipartChecksumSha256, signS3Request, type S3Config } from "../src/vaultObjectStore.js";

// AWS's published Signature Version 4 examples (docs.aws.amazon.com, "Authenticating Requests: Using Query
// Parameters" and "Signature Calculations for the Authorization Header").
const aws: S3Config = {
  endpoint: "https://s3.amazonaws.com",
  bucket: "examplebucket",
  region: "us-east-1",
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  style: "virtual",
};
const at = new Date("2013-05-24T00:00:00Z");

describe("vault object store (SigV4)", () => {
  it("presigns as AWS's example does", async () => {
    const url = await presignS3(aws, "GET", "test.txt", {}, 86400, at);
    expect(url).toBe(
      "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
    );
  });
  it("signs a header request as AWS's example does", async () => {
    const r = await signS3Request(aws, "GET", "", { lifecycle: "" }, "", at);
    expect(r.headers.authorization).toBe(
      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
    );
  });
  it("is off until every setting is there", () => {
    expect(s3ConfigFromEnv({ VAULT_S3_ENDPOINT: "https://x", VAULT_S3_BUCKET: "b", VAULT_S3_ACCESS_KEY_ID: "a" })).toBeNull();
    expect(s3ConfigFromEnv({ VAULT_S3_ENDPOINT: "http://x", VAULT_S3_BUCKET: "b", VAULT_S3_ACCESS_KEY_ID: "a", VAULT_S3_SECRET_ACCESS_KEY: "s" })).toBeNull();
    expect(s3ConfigFromEnv({ VAULT_S3_ENDPOINT: "https://x", VAULT_S3_BUCKET: "b", VAULT_S3_ACCESS_KEY_ID: "a", VAULT_S3_SECRET_ACCESS_KEY: "s" })?.region).toBe("auto");
  });
});


describe("Vault v3 provider binding primitives (unactivated)", () => {
  const binding = "ab".repeat(32);
  it("signs the binding metadata with the upload creation request", async () => {
    const bound = await signS3Request(aws, "POST", "v3/immutable-key", {uploads: ""}, "", at, binding);
    expect(bound.headers["x-amz-meta-flagship-v3"]).toBe(binding);
    expect(bound.headers.authorization).toContain("SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-meta-flagship-v3,");
    const other = await signS3Request(aws, "POST", "v3/immutable-key", {uploads: ""}, "", at, "cd".repeat(32));
    expect(bound.headers.authorization).not.toBe(other.headers.authorization);
    await expect(signS3Request(aws, "POST", "v3/key", {}, "", at, "bad\nheader")).rejects.toThrow("invalid binding");
  });
  it("attaches the authenticated binding to the actual multipart creation call", async () => {
    const calls: {url: string; init: RequestInit}[] = [];
    const store = s3ObjectStore(aws, (async (url, init) => {
      calls.push({url: String(url), init: init!});
      return new Response("<InitiateMultipartUploadResult><UploadId>provider-id</UploadId></InitiateMultipartUploadResult>");
    }) as typeof fetch);
    expect(await store.createBoundMultipart("v3/key", binding)).toBe("provider-id");
    await expect(store.createBoundMultipart("v3/key", undefined as unknown as string)).rejects.toThrow("invalid binding");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.init.method).toBe("POST");
    expect(new Headers(calls[0]!.init.headers).get("x-amz-meta-flagship-v3")).toBe(binding);
    expect(new Headers(calls[0]!.init.headers).get("x-amz-checksum-algorithm")).toBe("SHA256");
    expect(new Headers(calls[0]!.init.headers).get("x-amz-checksum-type")).toBe("COMPOSITE");
    expect(new URL(calls[0]!.url).searchParams.has("uploads")).toBe(true);
  });
  it("reads only exact bound metadata with a signed HEAD request", async () => {
    const store = s3ObjectStore(aws, (async (_url, init) => {
      expect(init?.method).toBe("HEAD");
      expect(new Headers(init?.headers).get("authorization")).toContain("SignedHeaders=host;x-amz-checksum-mode;x-amz-content-sha256;x-amz-date,");
      return new Response(null, {headers: {"content-length": "67108864", "x-amz-meta-flagship-v3": binding, "x-amz-checksum-type": "COMPOSITE", "x-amz-checksum-sha256": "mi2y4j8VBM0FZgZVOsBJxecY6PnOkjOHbfGnoYIa+IU=-1"}});
    }) as typeof fetch);
    expect(await store.headBoundObject("v3/key")).toEqual({bytes: 67108864, bindingDigest: binding, checksumSha256: "mi2y4j8VBM0FZgZVOsBJxecY6PnOkjOHbfGnoYIa+IU=-1"});
  });
  it.each([206, 403, 500])("does not treat HTTP %s as evidence of absence or completion", async status => {
    const store = s3ObjectStore(aws, (async () => new Response(null, {status})) as typeof fetch);
    await expect(store.headBoundObject("v3/key")).rejects.toThrow(`HEAD ${status}`);
  });
  it("distinguishes a missing object from unverifiable metadata", async () => {
    const absent = s3ObjectStore(aws, (async () => new Response(null, {status: 404})) as typeof fetch);
    expect(await absent.headBoundObject("v3/key")).toBeNull();
    for (const headers of [{"content-length": "67108864"}, {"content-length": "-1", "x-amz-meta-flagship-v3": binding},
      {"content-length": "01", "x-amz-meta-flagship-v3": binding}, {"content-length": "9007199254740992", "x-amz-meta-flagship-v3": binding},
      {"content-length": "67108864", "x-amz-meta-flagship-v3": "old-or-unbound"}]) {
      const store = s3ObjectStore(aws, (async () => new Response(null, {headers})) as typeof fetch);
      await expect(store.headBoundObject("v3/key")).rejects.toThrow("invalid bound object metadata");
    }
  });
});


describe("Vault v3 completion reconciliation", () => {
  const parts = [{etag: "etag", bytes: 67108864, sha256: "ab".repeat(32)}];
  const expected = {bytes: 67108864, bindingDigest: "ab".repeat(32), parts,
    contentCommitment: vaultCiphertextCommitmentV3(67108864, parts), checksumSha256: "mi2y4j8VBM0FZgZVOsBJxecY6PnOkjOHbfGnoYIa+IU=-1"};
  const key = "v3/immutable-key";
  function fixture(heads: Array<typeof expected | null>, completeError?: Error) {
    const methods: string[] = [];
    const store = s3ObjectStore(aws);
    store.headBoundObject = async actual => {expect(actual).toBe(key); methods.push("HEAD"); if (!heads.length) throw new Error("unexpected HEAD"); return heads.shift()!;};
    store.completeBoundMultipart = async (actual, upload, tags) => {expect(actual).toBe(key); expect(upload).toBe("exact-upload"); expect(tags).toEqual(parts); methods.push("COMPLETE"); if (completeError) throw completeError;};
    return {store, methods, run: () => completeVaultBoundMultipart(store, key, "exact-upload", expected)};
  }
  it("returns a previously completed exact generation without repeating the remote effect", async () => {
    const x = fixture([expected]); await x.run(); expect(x.methods).toEqual(["HEAD"]);
  });
  it("verifies metadata and size even after an acknowledged completion", async () => {
    const x = fixture([null, expected]); await x.run(); expect(x.methods).toEqual(["HEAD", "COMPLETE", "HEAD"]);
  });
  it("recovers a lost completion response only from the matching resulting object", async () => {
    const x = fixture([null, expected], new Error("response lost / NoSuchUpload"));
    await x.run(); expect(x.methods).toEqual(["HEAD", "COMPLETE", "HEAD"]);
  });
  it.each([{...expected, bytes: expected.bytes + 1}, {...expected, bindingDigest: "cd".repeat(32)}, {...expected, checksumSha256: "eWnsD8uLZI394ksdCuJFaNOY3MOoO4CoUPlzI4zf09k=-1"}])("refuses an existing object with a different binding or size", async head => {
    const x = fixture([head]); await expect(x.run()).rejects.toThrow("binding mismatch"); expect(x.methods).toEqual(["HEAD"]);
  });
  it("does not interpret NoSuchUpload as proof of completion", async () => {
    const x = fixture([null, null], new Error("NoSuchUpload")); await expect(x.run()).rejects.toThrow("NoSuchUpload");
  });
  it("keeps an acknowledged but unverified completion pending", async () => {
    const x = fixture([null, null]); await expect(x.run()).rejects.toThrow("not yet verified");
  });
  it("fails closed on mismatched post-completion metadata", async () => {
    const x = fixture([null, {...expected, bindingDigest: "cd".repeat(32)}, {...expected, checksumSha256: "eWnsD8uLZI394ksdCuJFaNOY3MOoO4CoUPlzI4zf09k=-1"}]); await expect(x.run()).rejects.toThrow("binding mismatch");
  });
  it("rejects a substituted final content root before any provider effect", async () => {
    const x = fixture([]);
    await expect(completeVaultBoundMultipart(x.store, key, "exact-upload", {...expected, contentCommitment: "00".repeat(32)})).rejects.toThrow("invalid completion binding");
    expect(x.methods).toEqual([]);
  });
  it("does not perform a remote completion when HEAD cannot be authenticated", async () => {
    const x = fixture([]); x.store.headBoundObject = async () => {throw new Error("provider denied HEAD");};
    await expect(x.run()).rejects.toThrow("denied HEAD"); expect(x.methods).toEqual([]);
  });
});


describe("Vault v3 signed part checksums", () => {
  const part = {etag: "frozen-etag", bytes: 67108864, sha256: "ab".repeat(32)};
  it("matches an independently calculated composite SHA-256 vector", async () => {
    await expect(vaultMultipartChecksumSha256(new Array(1))).rejects.toThrow();
    expect(await vaultMultipartChecksumSha256([{...part, sha256: "00".repeat(32)}])).toBe("Zmh6rfhivXdsj8GLjp+OIAiXFIVu4jOzkCpZHQ1fKSU=-1");
  });
  it("binds part hash, length, destination, upload ID and index in the presigned capability", async () => {
    const q = {uploadId: "exact-upload", partNumber: "1"};
    const url = await presignS3(aws, "PUT", "v3/key", q, 60, at, part);
    expect(new URL(url).searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;host;x-amz-checksum-sha256");
    for (const [key, query, p] of [["v3/other", q, part], ["v3/key", {...q, uploadId: "other"}, part],
      ["v3/key", {...q, partNumber: "2"}, part], ["v3/key", q, {...part, sha256: "cd".repeat(32)}], ["v3/key", q, {...part, bytes: 2 * part.bytes}]] as const) {
      expect(await presignS3(aws, "PUT", key, query, 60, at, p)).not.toBe(url);
    }
    const store = s3ObjectStore(aws);
    const bound = await store.presignBoundPart("v3/key", "exact-upload", 1, 60, part.bytes, part.sha256);
    expect(bound.headers).toEqual({"content-length": String(part.bytes), "x-amz-checksum-sha256": "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="});
    await expect(store.presignBoundPart("v3/key", "exact-upload", 1, 301, part.bytes, part.sha256)).rejects.toThrow();
    await expect(store.presignBoundPart("v3/key", "exact-upload", 10001, 60, part.bytes, part.sha256)).rejects.toThrow();
  });
  it("sends the frozen part checksums in service-only completion", async () => {
    const store = s3ObjectStore(aws, (async (_url, init) => {
      expect(init?.method).toBe("POST");
      expect(String(init?.body)).toContain("<ETag>frozen-etag</ETag><ChecksumSHA256>q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=</ChecksumSHA256>");
      expect(new Headers(init?.headers).get("x-amz-checksum-type")).toBe("COMPOSITE");
      return new Response("<CompleteMultipartUploadResult/>");
    }) as typeof fetch);
    await store.completeBoundMultipart("v3/key", "exact-upload", [part]);
  });
  it("refuses providers that omit the cryptographic checksum", async () => {
    const store = s3ObjectStore(aws, (async () => new Response(null, {headers: {"content-length": String(part.bytes), "x-amz-meta-flagship-v3": "ab".repeat(32)}})) as typeof fetch);
    await expect(store.headBoundObject("v3/key")).rejects.toThrow("invalid object checksum");
  });
  it("refuses a late part replacement even if the provider reports successful completion", async () => {
    let heads = 0;
    const store = s3ObjectStore(aws, (async (_url, init) => {
      if (init?.method === "POST") return new Response("<CompleteMultipartUploadResult/>");
      if (!heads++) return new Response(null, {status: 404});
      return new Response(null, {headers: {"content-length": String(part.bytes), "x-amz-meta-flagship-v3": "ab".repeat(32),
        "x-amz-checksum-type": "COMPOSITE", "x-amz-checksum-sha256": "eWnsD8uLZI394ksdCuJFaNOY3MOoO4CoUPlzI4zf09k=-1"}});
    }) as typeof fetch);
    await expect(completeVaultBoundMultipart(store, "v3/key", "exact-upload", {bytes: part.bytes, bindingDigest: "ab".repeat(32), parts: [part],
      contentCommitment: vaultCiphertextCommitmentV3(part.bytes, [part])})).rejects.toThrow("binding mismatch");
  });
});
