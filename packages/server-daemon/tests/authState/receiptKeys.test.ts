/**
 * The receipt keys a box trusts (pq-suites.md §26.7.1; Q01 P05R): its checkout's certificates plus `.com`'s, each only
 * under the baked CA pin.
 */
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ReceiptKeyRing, RECEIPT_KEYS_FILE } from "../../src/authState/receiptKeys.js";
import { ReceiptAuthority } from "./fixture.js";

const T0 = Date.UTC(2026, 11, 1);
let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "receipt-keys-"));
  await mkdir(join(dir, "release"), { recursive: true });
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("receipt key ring", () => {
  it("keeps the checkout's and .com's certificates that verify under the CA pin, and drops others", async () => {
    const a = new ReceiptAuthority(T0 - 86_400_000, T0 + 30 * 86_400_000);
    const b = new ReceiptAuthority(T0 - 86_400_000, T0 + 30 * 86_400_000);
    await writeFile(join(dir, RECEIPT_KEYS_FILE), JSON.stringify({ certs: [a.cert] }));
    const ring = new ReceiptKeyRing({ repoPath: dir, fetchCerts: async () => [b.cert], caPin: a.caPin, now: () => T0 });
    await ring.load();
    // b's certificate is signed by another CA: .com cannot add a key.
    expect(ring.keys().map((k) => k.keyId)).toEqual(a.keys(T0).map((k) => k.keyId));
  });

  it("a certificate past its end (plus the 24 h receipts it covered) no longer counts", async () => {
    const a = new ReceiptAuthority(T0 - 86_400_000, T0 + 86_400_000);
    let now = T0;
    const ring = new ReceiptKeyRing({ repoPath: null, fetchCerts: async () => [a.cert], caPin: a.caPin, now: () => now });
    await ring.load();
    expect(ring.keys()).toHaveLength(1);
    now = T0 + 3 * 86_400_000;
    expect(ring.keys()).toHaveLength(0);
  });

  it("an unreachable .com leaves the checkout's keys", async () => {
    const a = new ReceiptAuthority(T0 - 86_400_000, T0 + 30 * 86_400_000);
    await writeFile(join(dir, RECEIPT_KEYS_FILE), JSON.stringify({ certs: [a.cert] }));
    const ring = new ReceiptKeyRing({ repoPath: dir, fetchCerts: async () => Promise.reject(new Error("offline")), caPin: a.caPin, now: () => T0 });
    await ring.load();
    expect(ring.keys()).toHaveLength(1);
  });
});
