import { describe, expect, it } from "vitest";
import { s3ObjectStore, type S3Config } from "../src/vaultObjectStore.js";
import { parseVaultMultipartPage, parseVaultUploadId, readVaultS3Xml } from "../src/vaultS3Xml.js";
const key = `v3/${"11".repeat(16)}/${"22".repeat(32)}/${"33".repeat(16)}/${"44".repeat(16)}/${"55".repeat(16)}`;
const config: S3Config = {endpoint: "https://s3.example.test", bucket: "private", region: "test", accessKeyId: "test", secretAccessKey: "test"};
const upload = (name: string, id: string) => `<Upload><Key>${encodeURIComponent(name)}</Key><UploadId>${id}</UploadId></Upload>`;
const page = (entries: string, next?: {key: string; id: string}) => `<?xml version="1.0"?><ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><EncodingType>url</EncodingType><IsTruncated>${!!next}</IsTruncated>${entries}${next ? `<NextKeyMarker>${encodeURIComponent(next.key)}</NextKeyMarker><NextUploadIdMarker>${next.id}</NextUploadIdMarker>` : ""}</ListMultipartUploadsResult>`;

describe("exact-generation multipart recovery", () => {
  it("signs both pagination markers and returns only exact-key IDs", async () => {
    const calls: URL[] = [];
    const store = s3ObjectStore(config, (async (url, init) => {
      const u = new URL(String(url)); calls.push(u);
      expect(init?.method).toBe("GET"); expect(init?.redirect).toBe("error");
      expect(new Headers(init?.headers).get("authorization")).toContain("AWS4-HMAC-SHA256");
      expect(u.searchParams.get("prefix")).toBe(key);
      expect(u.searchParams.get("encoding-type")).toBe("url");
      if (calls.length === 1) return new Response(page(upload(key, "b+id/=") + upload(key + "-neighbor", "ignore"), {key, id: "b+id/="}));
      expect(u.searchParams.get("key-marker")).toBe(key);
      expect(u.searchParams.get("upload-id-marker")).toBe("b+id/=");
      return new Response(page(upload(key, "a&amp;id")));
    }) as typeof fetch);
    expect(await store.listExactMultipartUploads(key)).toEqual(["a&id", "b+id/="]);
    expect(calls).toHaveLength(2);
  });
  it("refuses foreign keys, repeated IDs, incomplete pages and loops instead of returning partial evidence", async () => {
    const bad = [page(upload("v3/foreign", "id")), page(upload(key, "id") + upload(key, "id")),
      page("", {key, id: "next"}), page("", {key: "v3/foreign", id: "next"}),
      '<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>'];
    for (const xml of bad) {
      const store = s3ObjectStore(config, (async () => new Response(xml)) as typeof fetch);
      await expect(store.listExactMultipartUploads(key)).rejects.toThrow();
    }
  });
  it("bounds the number of pages even when markers keep advancing", async () => {
    let count = 0;
    const store = s3ObjectStore(config, (async () => new Response(page("", {key, id: String(++count)}))) as typeof fetch);
    await expect(store.listExactMultipartUploads(key)).rejects.toThrow("page limit");
    expect(count).toBe(8);
  });
  it("bounds the total recovered IDs and never yields a partial list", async () => {
    let count = 0;
    const store = s3ObjectStore(config, (async () => {
      const start = count++ * 1000;
      return new Response(page(Array.from({length: 1000}, (_, i) => upload(key, String(start + i))).join(""), {key, id: String(start + 999)}));
    }) as typeof fetch);
    await expect(store.listExactMultipartUploads(key)).rejects.toThrow("recovery limit");
    expect(count).toBe(5);
  });
  it.each([403, 404, 500])("does not interpret HTTP %s as an empty recovery list", async status => {
    const store = s3ObjectStore(config, (async () => new Response(null, {status})) as typeof fetch);
    await expect(store.listExactMultipartUploads(key)).rejects.toThrow(`LIST ${status}`);
  });
  it("does not query an unvalidated provider namespace", async () => {
    const store = s3ObjectStore(config, (async () => {throw new Error("should not fetch");}) as typeof fetch);
    await expect(store.listExactMultipartUploads(key + "/child")).rejects.toThrow("generation key");
  });
});

describe("bounded S3 XML reader", () => {
  it("decodes returned IDs exactly and never evaluates external entities", () => {
    expect(parseVaultUploadId('<InitiateMultipartUploadResult><UploadId>a&amp;b&#x2b;&#47;&#61;</UploadId></InitiateMultipartUploadResult>')).toBe("a&b+/=");
    for (const text of ['<!DOCTYPE x SYSTEM "https://untrusted.test/"><InitiateMultipartUploadResult><UploadId>id</UploadId></InitiateMultipartUploadResult>',
      '<InitiateMultipartUploadResult><UploadId>&constructor;</UploadId></InitiateMultipartUploadResult>',
      '<InitiateMultipartUploadResult><UploadId>a</UploadId><UploadId>b</UploadId></InitiateMultipartUploadResult>',
      '<InitiateMultipartUploadResult><UploadId>id</wrong></InitiateMultipartUploadResult>',
      '<InitiateMultipartUploadResult><UploadId>&#0;</UploadId></InitiateMultipartUploadResult>',
      '<InitiateMultipartUploadResult><UploadId>with space</UploadId></InitiateMultipartUploadResult>']) expect(() => parseVaultUploadId(text)).toThrow();
  });
  it("rejects malformed encoding, mixed content, repeated fields and too many entries", () => {
    for (const text of [page(upload(key, "id")).replace("url", "plain"), page(upload(key, "id")).replace("false", "unknown"),
      page(upload(key, "id")).replace("<Key>", "<Key>%ZZ"), page(upload(key, "id")).replace("<EncodingType>", "extra<EncodingType>"),
      page(upload(key, "id")).replace("<IsTruncated>", "<IsTruncated>false</IsTruncated><IsTruncated>"),
      page(Array.from({length: 1001}, () => upload(key, "id")).join(""))]) expect(() => parseVaultMultipartPage(text)).toThrow();
  });
  it("cancels an oversized streamed body and rejects invalid UTF-8", async () => {
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({pull(controller) {controller.enqueue(new Uint8Array(1_048_577));}, cancel() {cancelled = true;}});
    await expect(readVaultS3Xml(new Response(body))).rejects.toThrow("too large");
    expect(cancelled).toBe(true);
    await expect(readVaultS3Xml(new Response(new Uint8Array([0xc3, 0x28])))).rejects.toThrow();
  });
});
