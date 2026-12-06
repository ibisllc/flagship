// The webapp's port of the rescue hello (apps/web/public/webapp/lib/rescue.js) against the shared vectors in
// packages/protocol/test-vectors/rescue: the hello bytes and digest and the discovery id. No screen: a browser cannot do a
// LAN rescue.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

async function load(rel: string) {
  return import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", rel)).href);
}
const read = (f: string) => JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/rescue", f), "utf8"));
const V = read("vectors.json");
const hex = (h: string) => Uint8Array.from((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
const text = (b: Uint8Array) => new TextDecoder().decode(b);

describe("rescue hello (test-vectors/rescue/vectors.json)", () => {
  it.each(V.cases.map((c: any, i: number) => [i, c]))("case #%i", async (_i, c: any) => {
    const r = await load("lib/rescue.js");
    const x = { serverDomain: c.serverDomain, clientNonce: c.clientNonce, boxNonce: c.boxNonce, certSha256: c.certSha256, issuedAt: c.issuedAt };
    expect(text(r.rescueHelloCanonical(x))).toBe(c.helloCanonical);
    expect(r.rescueHelloDigest(x)).toBe(c.helloDigest);
    expect(await r.verifyRescueSignature(r.rescueHelloCanonical(x), hex(c.helloSignature), hex(c.stkPub))).toBe(true);
    expect(await r.rescueDiscoveryId(hex(c.stkPub), c.serverDomain)).toBe(c.discoveryId);
    expect(await r.rescueDiscoveryId(hex(c.stkPub), c.serverDomain.toUpperCase())).toBe(c.discoveryId);
  });
  it.each(V.invalid.map((c: any, i: number) => [i, c]))("refuses invalid #%i", async (_i, c: any) => {
    const r = await load("lib/rescue.js");
    expect(() => r.rescueHelloCanonical(c)).toThrow();
  });
});
