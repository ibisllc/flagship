import { describe, expect, it, vi } from "vitest";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const lib = (f: string) => import(pathToFileURL(resolve(__dirname, "..", "public", "webapp", "lib", f)).href);

describe("passphrase strength advice (runs on the device only)", () => {
  it("flags the reported example and other easy guesses", async () => {
    const { assessPassphrase } = await lib("passphraseStrength.js");
    for (const p of ["11111111", "12345678", "87654321", "abcdefgh", "qwertyui", "password", "P@ssw0rd123!", "abababab", "elephant", "flagship2026", "19841984"]) {
      expect(assessPassphrase(p).weak, p).toBe(true);
    }
  });

  it("leaves real passphrases alone", async () => {
    const { assessPassphrase } = await lib("passphraseStrength.js");
    for (const p of ["correct horse battery staple", "k3#Zq9!vLm2x", "MyDog Rex 2019", "jdhf8s7dhf"]) {
      expect(assessPassphrase(p).weak, p).toBe(false);
    }
  });

  it("never touches the network", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const { assessPassphrase } = await lib("passphraseStrength.js");
    assessPassphrase("11111111");
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});

describe("askLocalPassphrase", () => {
  const script = (answers: Array<string | null>) => {
    const prompt = vi.fn(async (o: { validate?: (v: string) => string | null }) => {
      const v = answers.shift() ?? null;
      if (v !== null && o.validate?.(v)) throw new Error(`validate refused ${v}`);
      return v;
    });
    return prompt;
  };

  it("lets someone keep a weak passphrase after the warning", async () => {
    const { askLocalPassphrase } = await lib("localPassphrase.js");
    const confirm = vi.fn(async () => true);
    expect(await askLocalPassphrase(script(["11111111", "11111111"]), confirm)).toBe("11111111");
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("asks again when they choose another", async () => {
    const { askLocalPassphrase } = await lib("localPassphrase.js");
    const confirm = vi.fn(async () => false);
    expect(await askLocalPassphrase(script(["11111111", "correct horse battery", "correct horse battery"]), confirm)).toBe("correct horse battery");
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("does not warn about a good passphrase", async () => {
    const { askLocalPassphrase } = await lib("localPassphrase.js");
    const confirm = vi.fn(async () => true);
    await askLocalPassphrase(script(["correct horse battery", "correct horse battery"]), confirm);
    expect(confirm).not.toHaveBeenCalled();
  });

  it("still enforces the 8-character floor", async () => {
    const { askLocalPassphrase } = await lib("localPassphrase.js");
    await expect(askLocalPassphrase(script(["short"]), vi.fn())).rejects.toThrow(/validate refused/);
  });
});

describe("shared vectors (TS, Swift and Kotlin agree)", () => {
  it("matches packages/protocol/test-vectors/passphrase-strength.json", async () => {
    const { readFileSync } = await import("node:fs");
    const v = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/passphrase-strength.json"), "utf8"));
    const { assessPassphrase } = await lib("passphraseStrength.js");
    for (const c of v.cases) expect(assessPassphrase(c.passphrase), c.passphrase).toEqual({ weak: c.weak, reasons: c.reasons });
  });
});

describe("word list parity", () => {
  it("is the same list in the webapp, iOS and Android", async () => {
    const { readFileSync } = await import("node:fs");
    const { COMMON_WORDS } = await lib("passphraseStrength.js");
    const root = resolve(__dirname, "../../..");
    const swift = readFileSync(resolve(root, "apps/mobile/ios/Sources/Flagship/PassphraseStrength.swift"), "utf8");
    const kotlin = readFileSync(resolve(root, "apps/mobile/android/app/src/main/java/com/flagshipserver/app/core/PassphraseStrength.kt"), "utf8");
    expect(swift).toContain(`commonWords = "${COMMON_WORDS}"`);
    expect(kotlin).toContain(`COMMON_WORDS = "${COMMON_WORDS}"`);
  });
});
