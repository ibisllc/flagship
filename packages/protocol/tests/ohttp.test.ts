import { describe, expect, it } from "vitest";
import {
  decapsulateOhttpRequest,
  decapsulateOhttpResponse,
  decodeBhttpRequest,
  decodeBhttpResponse,
  encapsulateOhttpRequest,
  encapsulateOhttpResponse,
  encodeBhttpRequest,
  encodeBhttpResponse,
  encodeOhttpKeyConfig,
  encodeOhttpKeys,
  ohttpGatewayKey,
  OhttpError,
  parseOhttpKeyConfig,
  parseOhttpKeys,
} from "../src/index.js";

const h = (s: string) => Uint8Array.from(Buffer.from(s.replace(/\s+/g, ""), "hex"));
const x = (b: Uint8Array) => Buffer.from(b).toString("hex");

// RFC 9458 Appendix A's classical suite (DHKEM X25519, id 0x0020): the example's key configuration and Encapsulated Request.
const CLASSICAL = {
  keyConfig: "01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003",
  encapsulatedRequest:
    "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525",
};

describe("OHTTP refuses the classical suite", () => {
  it("a client drops the X25519 key configuration", () => {
    expect(parseOhttpKeyConfig(h(CLASSICAL.keyConfig))).toBeNull();
    expect(parseOhttpKeys(Uint8Array.from([0, CLASSICAL.keyConfig.length / 2, ...h(CLASSICAL.keyConfig)]))).toEqual([]);
  });

  it("the gateway refuses an X25519 Encapsulated Request, whatever key id it names", () => {
    const key = ohttpGatewayKey(1, new Uint8Array(32).fill(4));
    const padded = Uint8Array.from([...h(CLASSICAL.encapsulatedRequest).subarray(0, 7), ...new Uint8Array(1120 + 16 + 20)]);
    expect(() => decapsulateOhttpRequest([key], padded)).toThrow(expect.objectContaining({ code: "key" }));
    expect(() => decapsulateOhttpRequest([key], h(CLASSICAL.encapsulatedRequest))).toThrow(OhttpError);
  });

  it("the key configuration is X-Wing: 1216-byte key, KEM 0x647a", () => {
    const key = ohttpGatewayKey(3, new Uint8Array(32).fill(4));
    const cfg = encodeOhttpKeyConfig(key);
    expect(key.publicKey.length).toBe(1216);
    expect((cfg[1]! << 8) | cfg[2]!).toBe(0x647a);
    expect(parseOhttpKeyConfig(cfg)?.keyId).toBe(3);
  });
});

describe("OHTTP round trip and refusals", () => {
  const key = ohttpGatewayKey(7, new Uint8Array(32).fill(9));

  it("round-trips a POST with headers and a body", () => {
    const req = {
      method: "POST",
      scheme: "https",
      authority: "flagshipserver.com",
      path: "/api/server/register",
      headers: [["content-type", "application/json"]] as Array<[string, string]>,
      body: new TextEncoder().encode('{"a":1}'),
    };
    const { encapsulated, context } = encapsulateOhttpRequest(key, encodeBhttpRequest(req));
    const g = decapsulateOhttpRequest([key], encapsulated);
    expect(decodeBhttpRequest(g.request)).toEqual(req);
    const res = { status: 201, headers: [["content-type", "application/json"]] as Array<[string, string]>, body: new TextEncoder().encode('{"ok":true}') };
    const back = decapsulateOhttpResponse(context, encapsulateOhttpResponse(g.context, encodeBhttpResponse(res)));
    expect(decodeBhttpResponse(back)).toEqual(res);
  });

  it("publishes keys as application/ohttp-keys and reads them back", () => {
    const other = ohttpGatewayKey(8, new Uint8Array(32).fill(3));
    const keys = parseOhttpKeys(encodeOhttpKeys([key, other]));
    expect(keys.map((k) => k.keyId)).toEqual([7, 8]);
    expect(x(keys[1]!.publicKey)).toBe(x(other.publicKey));
    expect(encodeOhttpKeyConfig(key).length).toBe(1225);
  });

  it("refuses an unknown key id, a tampered body, and garbage", () => {
    const { encapsulated } = encapsulateOhttpRequest(key, encodeBhttpRequest({ method: "GET", scheme: "https", authority: "a", path: "/", headers: [], body: new Uint8Array(0) }));
    const wrongId = Uint8Array.from(encapsulated);
    wrongId[0] = 9;
    expect(() => decapsulateOhttpRequest([key], wrongId)).toThrow(OhttpError);
    const tampered = Uint8Array.from(encapsulated);
    tampered[tampered.length - 1]! ^= 1;
    expect(() => decapsulateOhttpRequest([key], tampered)).toThrowError(/decrypt/);
    expect(() => decapsulateOhttpRequest([key], new Uint8Array(10))).toThrow(OhttpError);
    expect(() => decodeBhttpRequest(Uint8Array.of(0, 5))).toThrow(OhttpError);
  });
});
