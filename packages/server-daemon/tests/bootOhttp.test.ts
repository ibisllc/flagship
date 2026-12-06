import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { bootOhttpFile, bootOhttpKeeper, fallbackDetail, parseFallbackNote } from "../src/outboundProxy/bootOhttp.js";

const KEY = "0100201" + "a".repeat(70);
const cfg = (urls: string[], key: string | null = KEY) => ({ v: 1 as const, keyConfigHex: key, relays: urls.map((url) => ({ url, operator: "x", interim: false })) });

describe("boot unlock private relay settings", () => {
  it("writes up to three usable relays and the key, in the order given", () => {
    expect(bootOhttpFile(cfg(["https://a.example/ohttp", "http://plain.example/", "https://b.example/", "https://c.example/", "https://d.example/"]))).toBe(
      `relay=https://a.example/ohttp\nrelay=https://b.example/\nrelay=https://c.example/\nkey=${KEY}\n`,
    );
  });
  it("accepts an X-Wing key configuration (about 2.5k hex digits) and refuses an absurd one", () => {
    expect(bootOhttpFile(cfg(["https://a.example/"], "a".repeat(2460)))).toContain("key=" + "a".repeat(2460));
    expect(bootOhttpFile(cfg(["https://a.example/"], "a".repeat(4100)))).toBeNull();
  });
  it("gives nothing without a key or a usable relay", () => {
    expect(bootOhttpFile(cfg(["https://a.example/"], null))).toBeNull();
    expect(bootOhttpFile(cfg(["https://a.example/ x"]))).toBeNull();
    expect(bootOhttpFile(null)).toBeNull();
  });
  it("keeps the file only while a proxy is set, and turns the unlock's note into one owner warning", async () => {
    const d = mkdtempSync(join(tmpdir(), "boot-ohttp-"));
    const notes: Array<[string, string, boolean | undefined]> = [];
    const k = bootOhttpKeeper({ ohttpPath: join(d, "flagship-ohttp"), fallbackPath: join(d, "flagship-ohttp-fallback"), note: (a, b, o) => notes.push([a, b, o.ok]) });
    await k.sync(true, cfg(["https://a.example/"]));
    expect(readFileSync(join(d, "flagship-ohttp"), "utf8")).toContain("relay=https://a.example/");
    await k.sync(false, cfg(["https://a.example/"]));
    expect(existsSync(join(d, "flagship-ohttp"))).toBe(false);
    expect(await k.reportFallback()).toBeNull();
    writeFileSync(join(d, "flagship-ohttp-fallback"), "1764633600 relay-http-503\n");
    expect(await k.reportFallback()).toEqual({ at: 1764633600000, reason: "relay-http-503" });
    expect(notes).toEqual([["server.boot.private-relay-down", fallbackDetail("relay-http-503"), false]]);
    expect(existsSync(join(d, "flagship-ohttp-fallback"))).toBe(false);
  });
  it("reads the note strictly", () => {
    expect(parseFallbackNote("12 relay-unreachable\n")).toEqual({ at: 12000, reason: "relay-unreachable" });
    expect(parseFallbackNote("12 <script>")).toBeNull();
    expect(fallbackDetail("relay-http-403")).toContain("HTTP 403");
  });
});
