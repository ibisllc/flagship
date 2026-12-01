import { describe, expect, it } from "vitest";
import { presignS3, s3ConfigFromEnv, signS3Request, type S3Config } from "../src/vaultObjectStore.js";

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
