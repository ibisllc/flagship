import { describe, expect, it } from "vitest";
import { presignS3, s3ConfigFromEnv, s3ObjectStore, completeVaultBoundMultipart, signS3Request, type S3Config } from "../src/vaultObjectStore.js";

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
    expect(new URL(calls[0]!.url).searchParams.has("uploads")).toBe(true);
  });
  it("reads only exact bound metadata with a signed HEAD request", async () => {
    const store = s3ObjectStore(aws, (async (_url, init) => {
      expect(init?.method).toBe("HEAD");
      expect(new Headers(init?.headers).get("authorization")).toContain("SignedHeaders=host;x-amz-content-sha256;x-amz-date,");
      return new Response(null, {headers: {"content-length": "67108864", "x-amz-meta-flagship-v3": binding}});
    }) as typeof fetch);
    expect(await store.headBoundObject("v3/key")).toEqual({bytes: 67108864, bindingDigest: binding});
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
  const expected = {bytes: 67108864, bindingDigest: "ab".repeat(32)};
  const key = "v3/immutable-key";
  function fixture(heads: Array<typeof expected | null>, completeError?: Error) {
    const methods: string[] = [];
    const store = s3ObjectStore(aws);
    store.headBoundObject = async actual => {expect(actual).toBe(key); methods.push("HEAD"); if (!heads.length) throw new Error("unexpected HEAD"); return heads.shift()!;};
    store.complete = async (actual, upload, tags) => {expect(actual).toBe(key); expect(upload).toBe("exact-upload"); expect(tags).toEqual(["etag"]); methods.push("COMPLETE"); if (completeError) throw completeError;};
    return {store, methods, run: () => completeVaultBoundMultipart(store, key, "exact-upload", ["etag"], expected)};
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
  it.each([{...expected, bytes: expected.bytes + 1}, {...expected, bindingDigest: "cd".repeat(32)}])("refuses an existing object with a different binding or size", async head => {
    const x = fixture([head]); await expect(x.run()).rejects.toThrow("binding mismatch"); expect(x.methods).toEqual(["HEAD"]);
  });
  it("does not interpret NoSuchUpload as proof of completion", async () => {
    const x = fixture([null, null], new Error("NoSuchUpload")); await expect(x.run()).rejects.toThrow("NoSuchUpload");
  });
  it("keeps an acknowledged but unverified completion pending", async () => {
    const x = fixture([null, null]); await expect(x.run()).rejects.toThrow("not yet verified");
  });
  it("fails closed on mismatched post-completion metadata", async () => {
    const x = fixture([null, {...expected, bindingDigest: "cd".repeat(32)}]); await expect(x.run()).rejects.toThrow("binding mismatch");
  });
  it("does not perform a remote completion when HEAD cannot be authenticated", async () => {
    const x = fixture([]); x.store.headBoundObject = async () => {throw new Error("provider denied HEAD");};
    await expect(x.run()).rejects.toThrow("denied HEAD"); expect(x.methods).toEqual([]);
  });
});
